"""D810 must not use a definition or operand that does not hold at the use.

``store_if_all_set`` lost its whole success path (d81-39pd) and
``clamped_window`` lost its clamp (d81-o5hg) when a proof was built from a
definition or a memory load that did not belong to the operand.
``sum_reused_register`` became ``(b ^ c) + b + a`` when a pattern replayed a
register after it was overwritten. ``difference_before_overwrite`` was proved
zero by reading an operand after a later write in the predecessor block.
"""

from __future__ import annotations

import ida_hexrays
import idaapi
import idc
import pytest

from d810.core import ida_compat
from d810.backends.ast.z3 import Z3MopProver
from d810.testing.runner import _resolve_test_project_index


def _function_ea(name: str) -> int:
    for candidate in (f"_{name}", name):
        ea = idc.get_name_ea_simple(candidate)
        if ea != idc.BADADDR:
            return ea
    pytest.fail(f"fixture export is absent: {name}")


@pytest.mark.ida_required
class TestZ3ProofSoundness:
    binary_name = "z3_proof_soundness_arm64.dylib"

    @pytest.mark.parametrize("function", ["store_if_all_set", "clamped_window"])
    def test_ordinary_function_is_unchanged(
        self, function, ida_database, configure_hexrays, d810_state, pseudocode_to_string
    ):
        ea = _function_ea(function)

        def decompile() -> str:
            cfunc = idaapi.decompile(ea, flags=idaapi.DECOMP_NO_CACHE)
            assert cfunc is not None
            return pseudocode_to_string(cfunc.get_pseudocode())

        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "default_instruction_only.json")
            )
            state.stop_d810()
            native = decompile()
            state.start_d810()
            optimized = decompile()

        assert optimized == native

    def test_sum_does_not_replay_overwritten_register(
        self, ida_database, configure_hexrays, d810_state, pseudocode_to_string
    ):
        ea = _function_ea("sum_reused_register")
        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "mba_compiler_shape_catalogue.json")
            )
            state.start_d810()
            cfunc = idaapi.decompile(ea, flags=idaapi.DECOMP_NO_CACHE)
            assert cfunc is not None
            text = pseudocode_to_string(cfunc.get_pseudocode())

        returned = text.split("return ")[1].split(";")[0]
        assert sorted(returned.split(" + ")) == ["a1", "a2", "a3"]

    @pytest.mark.parametrize(
        "maturity", [ida_hexrays.MMAT_LOCOPT, ida_hexrays.MMAT_CALLS]
    )
    def test_operand_is_resolved_before_later_write_in_predecessor(
        self, maturity, ida_database, configure_hexrays
    ):
        ea = _function_ea("difference_before_overwrite")
        ranges = ida_compat.microcode_ranges(
            ida_hexrays, ida_compat.get_func(idaapi, ea)
        )
        failure = ida_hexrays.hexrays_failure_t()
        mba = ida_hexrays.gen_microcode(
            ranges,
            failure,
            None,
            ida_hexrays.DECOMP_NO_WAIT,
            maturity,
        )
        assert mba is not None, failure.desc()
        # The second null check is the only one reached from another null check.
        branches = {
            serial: mba.get_mblock(serial)
            for serial in range(mba.qty)
            if mba.get_mblock(serial).tail is not None
            and ida_hexrays.is_mcode_jcond(mba.get_mblock(serial).tail.opcode)
        }
        block = next(
            blk
            for blk in branches.values()
            if blk.npred() == 1 and blk.pred(0) in branches
        )
        tail = block.tail

        prover = Z3MopProver(blk=block, ins=tail)

        assert not prover.is_always_zero(tail.l)
        assert not prover.is_always_nonzero(tail.l)
