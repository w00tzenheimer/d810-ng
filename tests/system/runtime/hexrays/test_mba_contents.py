"""``mba_contents`` notices every change that Hex-Rays must be told about."""

from __future__ import annotations

import ida_funcs
import ida_hexrays
import idaapi
import pytest

from d810.hexrays.mba_serializer import mba_contents


def _microcode(name: str) -> ida_hexrays.mba_t:
    ea = idaapi.get_name_ea(idaapi.BADADDR, name)
    return ida_hexrays.gen_microcode(
        ida_hexrays.mba_ranges_t(ida_funcs.get_func(ea)),
        ida_hexrays.hexrays_failure_t(), None,
        ida_hexrays.DECOMP_NO_CACHE, ida_hexrays.MMAT_CALLS,
    )


def _first_instruction(mba: ida_hexrays.mba_t) -> ida_hexrays.minsn_t:
    return next(
        block.head for block in map(mba.get_mblock, range(mba.qty)) if block.head
    )


def _remove_instruction(mba: ida_hexrays.mba_t) -> None:
    block = next(b for b in map(mba.get_mblock, range(mba.qty)) if b.head)
    block.make_nop(block.head)


def _change_address(mba: ida_hexrays.mba_t) -> None:
    _first_instruction(mba).ea += 1


def _change_properties(mba: ida_hexrays.mba_t) -> None:
    _first_instruction(mba).iprops ^= ida_hexrays.IPROP_COMBINED


def _add_block(mba: ida_hexrays.mba_t) -> None:
    mba.insert_block(mba.qty - 1)


@pytest.mark.ida_required
class TestMbaContents:
    binary_name = "libobfuscated.dll"

    def test_an_unchanged_graph_is_equal(
        self, ida_database, configure_hexrays,
    ) -> None:
        mba = _microcode("abc_f6_xor_dispatch")
        assert mba_contents(mba) == mba_contents(mba)

    @pytest.mark.parametrize(
        "change",
        [_remove_instruction, _change_address, _change_properties, _add_block],
    )
    def test_a_changed_graph_differs(
        self, ida_database, configure_hexrays, change,
    ) -> None:
        mba = _microcode("abc_f6_xor_dispatch")
        before = mba_contents(mba)
        change(mba)
        assert mba_contents(mba) != before
