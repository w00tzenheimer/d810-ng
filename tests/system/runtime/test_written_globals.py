"""A global that code writes is never a constant (d81-vm9m).

The database holds only the initial value of a global.  These tests take a
table that nothing writes, check that every reader accepts it, then add one
write reference to one of its elements and check that every reader refuses it.
"""

from __future__ import annotations

import os
import platform

import ida_bytes
import ida_hexrays
import ida_xref
import idaapi
import idautils
import pytest

from d810.backends.hexrays import condition_chain_runtime
from d810.backends.hexrays.evidence.condition_chain_analysis import (
    _fetch_stable_global_value,
)
from d810.evaluator.hexrays_microcode.emulator import (
    MicroCodeEnvironment,
    MicroCodeInterpreter,
)
from d810.hexrays.utils.ida_utils import (
    fetch_constant_global,
    fetch_idb_value,
    is_never_written_var,
    never_written_item_end,
)
from d810.hexrays.utils.table_utils import (
    TableEncoding,
    read_constant_global,
    read_global_value,
    read_table_entries,
)
from d810.optimizers.microcode.flow.jumps.indirect_branch import (
    IndirectBranchResolver,
)

_ENTRY = 8
_COUNT = 4


def _default_binary() -> str:
    override = os.environ.get("D810_TEST_BINARY")
    if override:
        return override
    return (
        "libobfuscated.dylib" if platform.system() == "Darwin" else "libobfuscated.dll"
    )


def _global_move(address: int) -> ida_hexrays.minsn_t:
    """Build ``mov global.8, rax.8``."""
    instruction = ida_hexrays.minsn_t(idaapi.BADADDR)
    instruction.opcode = ida_hexrays.m_mov
    instruction.l.make_gvar(address)
    instruction.l.size = _ENTRY
    instruction.d.make_reg(ida_hexrays.mr_first, _ENTRY)
    return instruction


@pytest.fixture(scope="class")
def table(ida_database, configure_hexrays, setup_libobfuscated_funcs) -> int:
    """Address of a loaded data item with several entries and no writer."""
    if not idaapi.init_hexrays_plugin():
        pytest.skip("Hex-Rays decompiler plugin not available")
    for head in idautils.Heads():
        if (
            ida_bytes.is_data(ida_bytes.get_full_flags(head))
            and ida_bytes.is_loaded(head)
            and ida_bytes.get_item_size(head) >= _ENTRY * _COUNT
            and is_never_written_var(head)
        ):
            return head
    pytest.fail("the sample has no unwritten table")


@pytest.fixture
def written_element(table: int):
    """Make one function write the table's third element."""
    writer = next(iter(idautils.Functions()))
    target = table + 2 * _ENTRY
    assert ida_xref.add_dref(writer, target, ida_xref.dr_W | ida_xref.XREF_USER)
    yield target
    ida_xref.del_dref(writer, target)


@pytest.mark.ida_required
class TestWrittenGlobals:
    binary_name = _default_binary()

    def _emulate_read(self, address: int) -> int | None:
        instruction = _global_move(address)  # Owns the operand.
        return MicroCodeInterpreter().eval_mop(instruction.l, MicroCodeEnvironment())

    def test_unwritten_table_is_constant(self, table: int) -> None:
        value = fetch_idb_value(table, _ENTRY)

        assert never_written_item_end(table) == table + ida_bytes.get_item_size(table)
        assert condition_chain_runtime.is_never_written_var(table, _ENTRY)
        assert fetch_constant_global(table, _ENTRY) == value
        assert read_constant_global(table, _ENTRY) == value
        assert _fetch_stable_global_value(table, _ENTRY) == value
        assert len(read_table_entries(table, _COUNT)) == _COUNT
        assert self._emulate_read(table) == value

    def test_one_written_element_bars_the_whole_table(
        self, table: int, written_element: int
    ) -> None:
        # The first element itself has no writer; the item it belongs to does.
        assert never_written_item_end(table) is None
        assert not is_never_written_var(table, _ENTRY)
        assert not condition_chain_runtime.is_never_written_var(table, _ENTRY)
        assert fetch_constant_global(table, _ENTRY) is None
        assert read_constant_global(table, _ENTRY) is None
        assert _fetch_stable_global_value(table, _ENTRY) is None
        assert read_table_entries(table, _COUNT) == []
        assert self._emulate_read(table) is None
        # The raw read still works for callers that only inspect the bytes.
        assert read_global_value(table, _ENTRY) == fetch_idb_value(table, _ENTRY)

    def test_indirect_branch_ignores_a_written_operand(
        self, table: int, written_element: int
    ) -> None:
        instruction = _global_move(table)

        # Neither the initial value nor the global's address may stand in.
        assert IndirectBranchResolver._eval_operand_to_ea(instruction.l, {}) is None
        assert IndirectBranchResolver._resolve_base_offset_value(table, {}) is None

    def test_indirect_branch_rejects_a_partly_written_jump_table(self, table: int) -> None:
        targets = list(idautils.Functions())[:3]

        def decode(written: frozenset[int]) -> list[int]:
            return IndirectBranchResolver._decode_valid_targets(
                targets, TableEncoding.DIRECT, 0, 0, 0, 0, written
            )

        assert decode(frozenset()) == targets
        assert decode(frozenset({1})) == []

    def test_indirect_branch_uses_a_value_stored_just_before(
        self, table: int, written_element: int
    ) -> None:
        overrides = {table + i * _ENTRY: 0x1000 + i for i in range(2)}

        entries, written = IndirectBranchResolver._read_table_entries_with_overrides(
            table, _COUNT, entry_size=_ENTRY, global_overrides=overrides
        )

        assert entries[:2] == [0x1000, 0x1001]
        assert written == frozenset({2, 3})
