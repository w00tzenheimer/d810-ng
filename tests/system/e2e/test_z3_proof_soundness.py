"""Ordinary AArch64 code must survive D810's Z3 predicate rules unchanged.

``store_if_all_set`` lost its whole success path (d81-39pd) and
``clamped_window`` lost its clamp (d81-o5hg) when a proof was built from a
definition or a memory load that did not belong to the operand.
"""

from __future__ import annotations

import idaapi
import idc
import pytest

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
