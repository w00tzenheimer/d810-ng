"""Unflattening must not depend on an earlier decompile of the function."""

import ida_funcs
import ida_hexrays
import ida_nalt
import ida_typeinf
import pytest

from d810.hexrays.mutation.ir_translator import capture_mop_snapshot
from d810.testing.runner import _resolve_test_project_index

FUNCTION_EA = 0x1800761C0
SSE_LOAD_EA = 0x180076239
REQUIRED_INSTRUCTION_RULES = {
    "ConstantSubtreeFoldRule",
    "FoldReadonlyDataRule",
    "ForwardConstantPropagationRule",
}


def _microcode(maturity: int) -> ida_hexrays.mba_t:
    failure = ida_hexrays.hexrays_failure_t()
    mba = ida_hexrays.gen_microcode(
        ida_hexrays.mba_ranges_t(ida_funcs.get_func(FUNCTION_EA)),
        failure,
        None,
        ida_hexrays.DECOMP_NO_CACHE,
        maturity,
    )
    assert mba is not None, failure.desc()
    return mba


@pytest.mark.ida_required
class TestFirstDecompileUnflattening:
    binary_name = "libobfuscated.dll"

    @pytest.fixture(autouse=True)
    def _no_stored_type(self, ida_database, configure_hexrays):
        """Hex-Rays stores the type it guessed; start as if it never had."""
        stored = ida_typeinf.tinfo_t()
        had_type = ida_nalt.get_tinfo(stored, FUNCTION_EA)
        ida_nalt.del_tinfo(FUNCTION_EA)
        yield
        if had_type:
            ida_nalt.set_tinfo(FUNCTION_EA, stored)
        else:
            ida_nalt.del_tinfo(FUNCTION_EA)

    def test_sse_load_is_recorded_as_pure(self):
        mba = _microcode(ida_hexrays.MMAT_GLBOPT1)
        block = mba.get_mblock(1)
        instruction = block.head
        while instruction is not None and instruction.ea != SSE_LOAD_EA:
            instruction = instruction.next
        assert instruction is not None
        assert capture_mop_snapshot(instruction.l).sub_call_is_pure

    def test_function_without_a_type_is_unflattened(self, d810_state):
        flattened = _microcode(ida_hexrays.MMAT_GLBOPT2).qty
        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "example_libobfuscated.json")
            )
            # Pattern and solver rules take most of the time and play no part.
            state.current_ins_rules = [
                rule
                for rule in state.current_ins_rules
                if type(rule).__name__ in REQUIRED_INSTRUCTION_RULES
            ]
            state.start_d810()
            unflattened = _microcode(ida_hexrays.MMAT_GLBOPT2).qty
        assert unflattened < flattened / 2
