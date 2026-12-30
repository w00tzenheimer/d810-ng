"""Tests for comparing planned rewrites with a live function."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace

import ida_funcs
import ida_hexrays
import idaapi
import pytest

import d810.hexrays.mutation.patch_transaction as patch_transaction
from d810.analyses.control_flow.rewrite_lockstep import LockstepResult
from d810.hexrays.mutation.ir_translator import capture_mop_snapshot, lift
from d810.hexrays.mutation.patch_transaction import (
    HexRaysPatchTransactionParticipant,
)
from d810.hexrays.mutation.rewrite_equivalence import (
    compare_applied_rewrite,
    compare_planned_rewrite,
    registers_spoiled_by_calls,
    result_registers,
)
from d810.ir.flowgraph import InsnKind, OperandKind
from d810.testing.runner import _resolve_test_project_index
from d810.transforms.graph_modification import RetargetOutputStore, ZeroStateWrite
from tests.typed_patch_authority import compile_patch_plan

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


@contextmanager
def _unflattening(d810_state) -> Iterator[Callable[[], str]]:
    """Yield a function that decompiles one small flattened sample."""

    ea = idaapi.get_name_ea(idaapi.BADADDR, "abc_f6_xor_dispatch")

    def text() -> str:
        result = idaapi.decompile(ea, flags=idaapi.DECOMP_NO_CACHE)
        assert result is not None
        return str(result)

    with d810_state() as state:
        state.load_project(
            _resolve_test_project_index(state, "example_libobfuscated.json")
        )
        state.start_d810()
        yield text


@pytest.mark.ida_required
class TestRewriteEquivalence:
    binary_name = "libobfuscated.dll"

    def test_a_pair_keeps_its_low_and_high_half(
        self, ida_database, configure_hexrays,
    ) -> None:
        pair = ida_hexrays.mop_t()
        pair.make_reg_pair(8, 24, 4)
        captured = capture_mop_snapshot(pair)
        assert captured.kind is OperandKind.PAIR
        assert (captured.sub_l.reg, captured.sub_l.size) == (8, 4)
        assert (captured.sub_r.reg, captured.sub_r.size) == (24, 4)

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
        unchanged = compile_patch_plan((), graph)
        assert compare_planned_rewrite(mba, graph, graph, unchanged).accepted
        serial, block = next(
            (serial, block) for serial, block in graph.blocks.items()
            if any(item.is_call for item in block.insn_snapshots)
        )
        kept = tuple(item for item in block.insn_snapshots if not item.is_call)
        changed = replace(
            graph,
            blocks={**graph.blocks, serial: replace(block, insn_snapshots=kept)},
        )
        assert not compare_planned_rewrite(mba, graph, changed, unchanged).accepted

    def test_edits_of_single_instructions_are_compared(
        self, ida_database, configure_hexrays,
    ) -> None:
        mba = _microcode(FLATTENED, ida_hexrays.MMAT_GLBOPT1)
        graph = lift(mba)
        serial, stored = next(
            (serial, item) for serial, block in graph.blocks.items()
            for item in block.insn_snapshots if item.kind is InsnKind.STORE
        )
        cleared = compile_patch_plan(
            (ZeroStateWrite(block_serial=serial, insn_ea=stored.ea),), graph,
        )
        assert not compare_planned_rewrite(mba, graph, graph, cleared).accepted
        unknown = compile_patch_plan((RetargetOutputStore(
            block_serial=serial, host_ea=stored.ea, host_opcode=stored.opcode,
            alias_token="%var_370", output_token="%var_30",
        ),), graph)
        assert "RetargetOutputStore" in compare_planned_rewrite(
            mba, graph, graph, unknown,
        ).reason

    def test_the_applied_graph_is_compared_with_the_original(
        self, ida_database, configure_hexrays,
    ) -> None:
        mba = _microcode(FLATTENED, ida_hexrays.MMAT_GLBOPT1)
        graph = lift(mba)
        assert compare_applied_rewrite(mba, graph, graph).accepted
        serial, block = next(
            (serial, block) for serial, block in graph.blocks.items()
            if any(item.kind is InsnKind.STORE for item in block.insn_snapshots)
        )
        kept = tuple(
            item for item in block.insn_snapshots if item.kind is not InsnKind.STORE
        )
        changed = replace(
            graph,
            blocks={**graph.blocks, serial: replace(block, insn_snapshots=kept)},
        )
        assert not compare_applied_rewrite(mba, graph, changed).accepted

    def test_a_plan_that_fails_is_not_applied(
        self, ida_database, configure_hexrays, d810_state, monkeypatch,
    ) -> None:
        compared: list[int] = []

        def refuse(mba, original, planned, plan) -> LockstepResult:
            compared.append(original.func_ea)
            return LockstepResult(False, "refused by the test")

        with _unflattening(d810_state) as text:
            with monkeypatch.context() as patched:
                patched.setattr(patch_transaction, "compare_planned_rewrite", refuse)
                refused = text()
            applied = text()
        assert compared
        assert applied.count("while") < refused.count("while")

    def test_an_applied_rewrite_that_fails_is_dropped(
        self, ida_database, configure_hexrays, d810_state, monkeypatch,
    ) -> None:
        compared: list[int] = []

        def refuse(mba, original, applied) -> LockstepResult:
            compared.append(original.func_ea)
            return LockstepResult(False, "refused by the test")

        with _unflattening(d810_state) as text:
            applied = text()
            monkeypatch.setattr(patch_transaction, "compare_applied_rewrite", refuse)
            text()
            assert len(compared) == 1
            # The function is decompiled again, this time without the rewrite.
            restarted = text()
        assert len(compared) == 1
        assert applied.count("while") < restarted.count("while")

    def test_a_compared_plan_needs_no_other_check(
        self, ida_database, configure_hexrays, d810_state, monkeypatch,
    ) -> None:
        """The authority checks run only for a plan that cannot be compared."""

        checked: list[bool] = []
        check = HexRaysPatchTransactionParticipant._check_authority

        def record(participant, snapshot, projection):
            checked.append(participant.plan.unflatten_proposal is not None)
            return check(participant, snapshot, projection)

        monkeypatch.setattr(
            HexRaysPatchTransactionParticipant, "_check_authority", record,
        )
        with _unflattening(d810_state) as text:
            compared = text()
            assert True not in checked
            monkeypatch.setattr(
                patch_transaction, "compare_planned_rewrite",
                lambda *_args: LockstepResult(False, comparable=False),
            )
            assert text() == compared
            assert True in checked
