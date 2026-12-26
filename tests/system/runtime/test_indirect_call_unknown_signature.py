"""Resolving an indirect call must keep its result and its uncertainty.

The input is a small PE built here from hand-written instructions.  It covers
two rules of ``IndirectCallResolver``:

* A call that Hex-Rays has not analysed yet has an unknown result.  Making its
  target direct must not declare that the call returns nothing.  In a tail
  transfer the callee's result is this function's result.
* The initial value of a pointer that the program can change is only one
  possible value, so a call through it must stay indirect.  A store of the same
  value changes nothing.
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

IMAGE_BASE = 0x180000000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000

COUNTER = DATA_RVA + 0x00
FIXED_POINTER = DATA_RVA + 0x40
WRITTEN_POINTER = DATA_RVA + 0x80
RESTORED_POINTER = DATA_RVA + 0xC0

HIGH_HALF = 0x12345678

FUNCTIONS = {
    "read_counter": TEXT_RVA + 0x000,
    "tail_through_fixed": TEXT_RVA + 0x040,
    "tail_through_written": TEXT_RVA + 0x080,
    "call_through_fixed": TEXT_RVA + 0x0C0,
    "call_through_written": TEXT_RVA + 0x100,
    "set_written_pointer": TEXT_RVA + 0x140,
    "partial_overwrite_returned": TEXT_RVA + 0x180,
    "read_other": TEXT_RVA + 0x1A0,
    "restore_pointer": TEXT_RVA + 0x1C0,
    "tail_through_restored": TEXT_RVA + 0x1E0,
}


def _rip(opcode: bytes, at: int, target: int) -> bytes:
    """Encode *opcode* followed by a RIP-relative displacement."""
    return opcode + struct.pack("<i", target - (at + len(opcode) + 4))


def _overlap() -> bytes:
    """Push rax, overwrite the high half of the saved slot, pop it back."""
    return b"\x50" + b"\xc7\x44\x24\x04" + struct.pack("<I", HIGH_HALF) + b"\x58"


def _bodies() -> dict[str, bytes]:
    def tail(name: str, pointer: int) -> bytes:
        prefix = _overlap()
        at = FUNCTIONS[name] + len(prefix)
        return prefix + _rip(b"\x48\xff\x25", at, pointer)

    def call(name: str, pointer: int) -> bytes:
        prefix = b"\x48\x83\xec\x28"  # sub rsp, 28h
        at = FUNCTIONS[name] + len(prefix)
        return (
            prefix
            + _rip(b"\xff\x15", at, pointer)
            + b"\x48\x83\xc0\x07"  # add rax, 7
            + b"\x48\x83\xc4\x28\xc3"  # add rsp, 28h; ret
        )

    def store(name: str, pointer: int, target: str) -> bytes:
        load = _rip(b"\x48\x8d\x05", FUNCTIONS[name], FUNCTIONS[target])
        at = FUNCTIONS[name] + len(load)
        return load + _rip(b"\x48\x89\x05", at, pointer) + b"\xc3"

    return {
        "read_counter": _rip(b"\x48\x8b\x05", FUNCTIONS["read_counter"], COUNTER)
        + b"\xc3",
        "tail_through_fixed": tail("tail_through_fixed", FIXED_POINTER),
        "tail_through_written": tail("tail_through_written", WRITTEN_POINTER),
        "call_through_fixed": call("call_through_fixed", FIXED_POINTER),
        "call_through_written": call("call_through_written", WRITTEN_POINTER),
        "set_written_pointer": store(
            "set_written_pointer", WRITTEN_POINTER, "read_other"
        ),
        "partial_overwrite_returned": _overlap() + b"\xc3",
        "read_other": _rip(b"\x48\x8b\x05", FUNCTIONS["read_other"], COUNTER + 8)
        + b"\xc3",
        "restore_pointer": store("restore_pointer", RESTORED_POINTER, "read_counter"),
        "tail_through_restored": tail("tail_through_restored", RESTORED_POINTER),
    }


def _build_pe(destination: pathlib.Path) -> None:
    text = bytearray(b"\xcc" * FILE_ALIGN)
    for name, body in _bodies().items():
        offset = FUNCTIONS[name] - TEXT_RVA
        text[offset : offset + len(body)] = body
    data = bytearray(FILE_ALIGN)
    struct.pack_into("<Q", data, COUNTER - DATA_RVA, 0x1122334455667788)
    for pointer in (FIXED_POINTER, WRITTEN_POINTER, RESTORED_POINTER):
        struct.pack_into(
            "<Q", data, pointer - DATA_RVA, IMAGE_BASE + FUNCTIONS["read_counter"]
        )

    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, FILE_ALIGN, FILE_ALIGN, 0,
        FUNCTIONS["set_written_pointer"], TEXT_RVA,
        IMAGE_BASE, SECTION_ALIGN, FILE_ALIGN,
        6, 0, 0, 0, 6, 0, 0,
        0x3000, FILE_ALIGN, 0, 2, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)  # fmt: skip

    def section(name: bytes, rva: int, raw: int, flags: int) -> bytes:
        return name.ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", FILE_ALIGN, rva, FILE_ALIGN, raw, 0, 0, 0, 0, flags
        )

    headers = (
        bytes(dos)
        + b"PE\0\0"
        + coff
        + optional
        + section(b".text", TEXT_RVA, FILE_ALIGN, 0x60000020)
        + section(b".data", DATA_RVA, 2 * FILE_ALIGN, 0xC0000040)
    )
    destination.write_bytes(headers.ljust(FILE_ALIGN, b"\0") + text + data)


@pytest.fixture(scope="class")
def pointer_call_database(ida_database, configure_hexrays):
    if not ida_hexrays.init_hexrays_plugin():
        pytest.skip("Hex-Rays decompiler plugin not available")
    for name, rva in FUNCTIONS.items():
        ida_funcs.add_func(IMAGE_BASE + rva)
        ida_name.set_name(IMAGE_BASE + rva, name, ida_name.SN_FORCE)
    ida_name.set_name(IMAGE_BASE + FIXED_POINTER, "fixed_pointer", ida_name.SN_FORCE)
    ida_name.set_name(
        IMAGE_BASE + WRITTEN_POINTER, "written_pointer", ida_name.SN_FORCE
    )
    ida_name.set_name(
        IMAGE_BASE + RESTORED_POINTER, "restored_pointer", ida_name.SN_FORCE
    )
    ida_auto.auto_wait()
    return ida_database


@pytest.mark.ida_required
class TestIndirectCallKeepsResultAndUncertainty:
    binary_name = "indirect_call_unknown_signature.dll"
    generated_binary_factory = staticmethod(_build_pe)

    @staticmethod
    def _decompile(name: str, d810_state, pseudocode_to_string) -> str:
        with d810_state() as state:
            state.load_project(
                state.project_manager.index("default_unflattening_ollvm.json")
            )
            state.start_d810()
            ida_hexrays.clear_cached_cfuncs()
            failure = ida_hexrays.hexrays_failure_t()
            cfunc = ida_hexrays.decompile(IMAGE_BASE + FUNCTIONS[name], failure)
            assert cfunc is not None, failure.desc()
            text = pseudocode_to_string(cfunc.get_pseudocode())
            state.stop_d810()
        print(f"--- {name}\n{text}")
        return text

    @pytest.mark.parametrize("name", ["tail_through_fixed", "tail_through_restored"])
    def test_resolved_tail_transfer_returns_callee_result(
        self, name, pointer_call_database, d810_state, pseudocode_to_string
    ):
        text = self._decompile(name, d810_state, pseudocode_to_string)
        assert re.search(r"return read_counter\(\);", text), text
        assert str(HIGH_HALF) not in text, text

    def test_resolved_call_result_stays_in_use(
        self, pointer_call_database, d810_state, pseudocode_to_string
    ):
        text = self._decompile("call_through_fixed", d810_state, pseudocode_to_string)
        assert re.search(r"return read_counter\(\) \+ 7;", text), text

    @pytest.mark.parametrize("name", ["tail_through_written", "call_through_written"])
    def test_call_through_written_pointer_stays_indirect(
        self, name, pointer_call_database, d810_state, pseudocode_to_string
    ):
        text = self._decompile(name, d810_state, pseudocode_to_string)
        assert re.search(r"return .*written_pointer\)?\(\)", text), text
        assert "read_counter" not in text, text
        assert "read_other" not in text, text

    def test_partial_overwrite_of_saved_register_is_kept(
        self, pointer_call_database, d810_state, pseudocode_to_string
    ):
        """Without a later call, the overwritten slot is the result."""
        text = self._decompile(
            "partial_overwrite_returned", d810_state, pseudocode_to_string
        )
        assert str(HIGH_HALF) in text or hex(HIGH_HALF)[2:] in text.lower(), text
