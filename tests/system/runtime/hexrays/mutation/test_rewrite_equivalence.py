"""Tests for comparing planned rewrites with a live function."""

from __future__ import annotations

from dataclasses import replace

import ida_funcs
import ida_hexrays
import idaapi
import pytest

import d810.hexrays.mutation.patch_transaction as patch_transaction
from d810.analyses.control_flow.rewrite_lockstep import LockstepResult
from d810.hexrays.mutation.ir_translator import lift
from d810.hexrays.mutation.rewrite_equivalence import (
    compare_planned_rewrite,
    registers_spoiled_by_calls,
    result_registers,
)
from d810.testing.runner import _resolve_test_project_index

FLATTENED = "test_function_ollvm_fla_bcf_sub"


def _register(name: str) -> int:
    return ida_hexrays.reg2mreg(idaapi.str2reg(name))


def _microcode(name: str, maturity: int) -> ida_hexrays.mba_t:
    ea = idaapi.get_name_ea(idaapi.BADADDR, name)
    failure = ida_hexrays.hexrays_failure_t()
    return ida_hexrays.gen_microcode(
        ida_hexrays.mba_ranges_t(ida_funcs.get_func(ea)), failure, None,
        ida_hexrays.DECOMP_NO_CACHE, maturity,
    )


@pytest.mark.ida_required
class TestRewriteEquivalence:
    binary_name = "libobfuscated.dll"

    def test_result_registers_cover_integers_and_floats(
        self, ida_database, configure_hexrays,
    ) -> None:
        found = result_registers()
        assert set(range(_register("rax"), _register("rax") + 8)) <= found
        assert len(found) == 16

    def test_calls_keep_the_registers_of_the_calling_convention(
        self, ida_database, configure_hexrays,
    ) -> None:
        spoiled = registers_spoiled_by_calls(
            _microcode(FLATTENED, ida_hexrays.MMAT_GLBOPT1)
        )
        assert spoiled is not None
        for name in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
            assert _register(name) in spoiled, name
        for name in ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"):
            assert _register(name) not in spoiled, name

    def test_spoiled_registers_are_unknown_before_call_analysis(
        self, ida_database, configure_hexrays,
    ) -> None:
        mba = _microcode(FLATTENED, ida_hexrays.MMAT_LOCOPT)
        assert registers_spoiled_by_calls(mba) is None

    def test_a_removed_call_is_found(self, ida_database, configure_hexrays) -> None:
        mba = _microcode(FLATTENED, ida_hexrays.MMAT_GLBOPT1)
        graph = lift(mba)
        assert compare_planned_rewrite(mba, graph, graph).accepted
        serial, block = next(
            (serial, block) for serial, block in graph.blocks.items()
            if any(item.is_call for item in block.insn_snapshots)
        )
        kept = tuple(item for item in block.insn_snapshots if not item.is_call)
        changed = replace(
            graph,
            blocks={**graph.blocks, serial: replace(block, insn_snapshots=kept)},
        )
        assert not compare_planned_rewrite(mba, graph, changed).accepted

    def test_a_plan_that_fails_is_not_applied(
        self, ida_database, configure_hexrays, d810_state, monkeypatch,
    ) -> None:
        ea = idaapi.get_name_ea(idaapi.BADADDR, "abc_f6_xor_dispatch")
        compared: list[int] = []

        def refuse(mba, original, planned) -> LockstepResult:
            compared.append(original.func_ea)
            return LockstepResult(False, "refused by the test")

        def text() -> str:
            result = idaapi.decompile(ea, flags=idaapi.DECOMP_NO_CACHE)
            assert result is not None
            return str(result)

        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "example_libobfuscated.json")
            )
            state.start_d810()
            with monkeypatch.context() as patched:
                patched.setattr(patch_transaction, "compare_planned_rewrite", refuse)
                refused = text()
            applied = text()
        assert ea in compared
        assert applied.count("while") < refused.count("while")
