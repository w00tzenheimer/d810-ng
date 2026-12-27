"""A dispatcher whose state is also a return value must still be recovered.

The input is a small PE built here from hand-written instructions.  ``walk``
enumerates items through a flattened loop::

    item = next_item(list, 0);
    if (!item) return EMPTY;
    while (check_item(item)) {
        item = next_item(list, item);
        if (!item) return DONE;
    }
    return drop_item(item);

``EMPTY`` and ``DONE`` are state constants.  One shared leaf returns them, using
the register that the dispatcher loaded the state into.  That keeps the load
alive in front of the first comparison.  The load widens the state when the
function returns 64 bits.

``walk_open`` is the same function with its leaf at the very end.  IDA drops
that block, so the comparisons lead straight to the function end.

``walk_marked`` sets the low byte of the register in that leaf.  The function
then returns the state with a changed low byte.
"""

from __future__ import annotations

import pathlib
import re
import struct

import pytest

import ida_auto
import ida_funcs
import ida_hexrays
import ida_name
import ida_typeinf

from tests.system.helpers.synthetic_pe import (
    DATA_RVA,
    IMAGE_BASE,
    TEXT_RVA,
    rip_relative,
    write_pe,
)

FIRST = 0x21436587
EMPTY = 0x3344AB19
CHECK = 0x42F0C1D3
NEXT = 0x54D1E2F7
DONE = 0x65A7B3C5
REJECT = 0x7698BADC
PIVOT = 0x3FFFFFFF
STATES = (FIRST, EMPTY, CHECK, NEXT, DONE, REJECT, PIVOT)

FUNCTIONS = {
    "walk": TEXT_RVA,
    "walk_open": TEXT_RVA + 0x200,
    "next_item": TEXT_RVA + 0x400,
    "check_item": TEXT_RVA + 0x440,
    "drop_item": TEXT_RVA + 0x480,
    "walk_marked": TEXT_RVA + 0x600,
    "entry": TEXT_RVA + 0x4C0,  # IDA gives the entry point a DllMain signature
}

JE, JNE, JLE = b"\x0f\x84", b"\x0f\x85", b"\x0f\x8e"
JMP, CALL = b"\xe9", b"\xe8"


class _Code:
    """Instructions with named branch targets."""

    def __init__(self, base: int) -> None:
        self._base = base
        self._bytes = bytearray()
        self._labels: dict[str, int] = {}
        self._fixups: list[tuple[int, str]] = []

    def label(self, name: str) -> None:
        self._labels[name] = len(self._bytes)

    def emit(self, *parts: bytes) -> None:
        for part in parts:
            self._bytes += part

    def branch(self, opcode: bytes, target: str) -> None:
        self._bytes += opcode + bytes(4)
        self._fixups.append((len(self._bytes), target))

    def set_state(self, value: int) -> None:
        self.emit(b"\xc7\x44\x24\x28", struct.pack("<I", value))
        self.branch(JMP, "dispatch")

    def compare(self, value: int, opcode: bytes, target: str) -> None:
        self.emit(b"\x3d", struct.pack("<I", value))  # cmp eax, value
        self.branch(opcode, target)

    def finish(self) -> bytes:
        for end, target in self._fixups:
            if target in FUNCTIONS:
                offset = FUNCTIONS[target] - self._base
            else:
                offset = self._labels[target]
            struct.pack_into("<i", self._bytes, end - 4, offset - end)
        return bytes(self._bytes)


LOAD_LIST = b"\x48\x8b\x4c\x24\x38"  # mov rcx, [rsp+38h]
LOAD_ITEM = b"\x48\x8b\x4c\x24\x30"  # mov rcx, [rsp+30h]
LOAD_PREVIOUS = b"\x48\x8b\x54\x24\x30"  # mov rdx, [rsp+30h]
STORE_ITEM = b"\x48\x89\x44\x24\x30"  # mov [rsp+30h], rax
TEST_ITEM = b"\x48\x85\xc0"  # test rax, rax
LEAVE = b"\x48\x83\xc4\x48\xc3"  # add rsp, 48h; ret


def _walk(name: str) -> bytes:
    code = _Code(FUNCTIONS[name])
    code.emit(b"\x48\x83\xec\x48", b"\x48\x89\x4c\x24\x38")
    code.set_state(FIRST)

    code.label("dispatch")
    code.emit(b"\x8b\x44\x24\x28")  # mov eax, [rsp+28h]
    code.compare(PIVOT, JLE, "low")
    code.compare(CHECK, JE, "check")
    code.compare(NEXT, JE, "next")
    if name == "walk_marked":
        # Both comparisons reach the leaf directly, without a jump in between.
        code.compare(REJECT, JNE, "leave")
        code.branch(JMP, "drop")
    else:
        code.compare(REJECT, JE, "drop")
        code.branch(JMP, "leave")

    code.label("low")
    code.compare(FIRST, JNE, "leave")
    code.emit(LOAD_LIST, b"\x31\xd2")  # xor edx, edx
    code.branch(CALL, "next_item")
    code.emit(STORE_ITEM, TEST_ITEM)
    code.branch(JE, "empty")
    code.set_state(CHECK)
    code.label("empty")
    code.set_state(EMPTY)

    code.label("check")
    code.emit(LOAD_ITEM)
    code.branch(CALL, "check_item")
    code.emit(b"\x84\xc0")  # test al, al
    code.branch(JE, "reject")
    code.set_state(NEXT)
    code.label("reject")
    code.set_state(REJECT)

    code.label("next")
    code.emit(LOAD_LIST, LOAD_PREVIOUS)
    code.branch(CALL, "next_item")
    code.emit(STORE_ITEM, TEST_ITEM)
    code.branch(JE, "done")
    code.set_state(CHECK)
    code.label("done")
    code.set_state(DONE)

    def leave() -> None:
        code.label("leave")
        if name == "walk_marked":
            code.emit(b"\xb0\x01")  # mov al, 1
        code.emit(LEAVE)

    if name != "walk_open":
        leave()
    code.label("drop")
    code.emit(LOAD_ITEM)
    code.branch(CALL, "drop_item")
    code.emit(LEAVE)
    if name == "walk_open":
        leave()
    return code.finish()


def _build_pe(destination: pathlib.Path) -> None:
    def helper(name: str, cell: int) -> bytes:
        """Return ``cell[argument]``, so that the result stays unknown."""
        load = rip_relative(b"\x48\x8d\x05", FUNCTIONS[name], DATA_RVA + cell)
        return load + b"\x48\x8b\x04\xc8\xc3"  # mov rax, [rax+rcx*8]; ret

    write_pe(
        destination,
        code={
            FUNCTIONS["walk"]: _walk("walk"),
            FUNCTIONS["walk_open"]: _walk("walk_open"),
            FUNCTIONS["walk_marked"]: _walk("walk_marked"),
            FUNCTIONS["next_item"]: helper("next_item", 0x00),
            FUNCTIONS["check_item"]: helper("check_item", 0x40),
            FUNCTIONS["drop_item"]: helper("drop_item", 0x80),
            FUNCTIONS["entry"]: b"\xc3",
        },
        data={},
        entry_rva=FUNCTIONS["entry"],
    )


@pytest.fixture(scope="class")
def walk_database(ida_database, configure_hexrays):
    if not ida_hexrays.init_hexrays_plugin():
        pytest.skip("Hex-Rays decompiler plugin not available")
    for name, rva in FUNCTIONS.items():
        ida_funcs.add_func(IMAGE_BASE + rva)
        ida_name.set_name(IMAGE_BASE + rva, name, ida_name.SN_FORCE)
    ida_auto.auto_wait()
    return ida_database


def _set_return_type(return_type: str) -> None:
    """``walk`` returns what ``drop_item`` returns, so this sets both."""
    ea = IMAGE_BASE + FUNCTIONS["drop_item"]
    declaration = f"{return_type} __fastcall drop_item(__int64 item);"
    assert ida_typeinf.apply_cdecl(None, ea, declaration)


def _decompile(name: str) -> ida_hexrays.cfuncptr_t:
    ida_hexrays.clear_cached_cfuncs()
    failure = ida_hexrays.hexrays_failure_t()
    cfunc = ida_hexrays.decompile(IMAGE_BASE + FUNCTIONS[name], failure)
    assert cfunc is not None, failure.desc()
    return cfunc


def _compared_states(text: str) -> set[int]:
    """Return the state constants that a condition still compares with."""
    return {
        int(value, 0)
        for value in re.findall(r"(?:==|!=|<=|>=|<|>)\s*(0x[0-9A-Fa-f]+|\d+)", text)
        if int(value, 0) in STATES
    }


def _returned_constants(text: str) -> set[int]:
    return {
        int(value, 0)
        for value in re.findall(r"return (0x[0-9A-Fa-f]+|\d+)(?:LL)?;", text)
    }


@pytest.mark.ida_required
class TestDispatcherStateReturned:
    binary_name = "dispatcher_state_returned.dll"
    generated_binary_factory = staticmethod(_build_pe)

    @staticmethod
    def _texts(name, return_type, d810_state, pseudocode_to_string):
        """Return the pseudocode without and with D810."""
        _set_return_type(return_type)
        with d810_state() as state:
            state.stop_d810()
            before = pseudocode_to_string(_decompile(name).get_pseudocode())
            state.load_project(
                state.project_manager.index("default_unflattening_ollvm.json")
            )
            state.start_d810()
            after = pseudocode_to_string(_decompile(name).get_pseudocode())
            state.stop_d810()
        print(f"--- before\n{before}\n--- after\n{after}")
        assert _compared_states(before), before
        return before, after

    @pytest.mark.parametrize("return_type", ["int", "__int64"])
    def test_loop_is_recovered_and_both_states_are_returned(
        self, walk_database, d810_state, pseudocode_to_string, return_type
    ):
        _, text = self._texts("walk", return_type, d810_state, pseudocode_to_string)
        assert not _compared_states(text), text
        assert _returned_constants(text) == {EMPTY, DONE}, text
        assert re.search(r"return drop_item\(", text), text
        assert text.count("next_item(") == 2, text
        assert text.count("check_item(") in (1, 2), text
        assert re.search(r"\b(?:for|while|do)\b", text), text

    def test_returned_state_is_never_lost(
        self, walk_database, d810_state, pseudocode_to_string
    ):
        """The copy cannot move here, so recovery must not drop it."""
        _, text = self._texts("walk_open", "int", d810_state, pseudocode_to_string)
        if _compared_states(text):
            assert re.search(r"result = v\d+;", text), text
        else:
            assert _returned_constants(text) == {EMPTY, DONE}, text

    def test_a_byte_that_the_leaf_writes_is_not_overwritten(
        self, walk_database, d810_state, pseudocode_to_string
    ):
        """The copy cannot move behind a leaf that changes the register."""
        ea = IMAGE_BASE + FUNCTIONS["walk_marked"]
        assert ida_typeinf.apply_cdecl(
            None, ea, "int __fastcall walk_marked(__int64 list);"
        )
        _, text = self._texts("walk_marked", "int", d810_state, pseudocode_to_string)
        if _compared_states(text):
            assert re.search(r"LOBYTE\(result\) = 1;", text), text
        else:
            marked = {(state & ~0xFF) | 1 for state in (EMPTY, DONE)}
            assert _returned_constants(text) == marked, text
