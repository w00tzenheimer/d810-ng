from __future__ import annotations

import gc
import weakref
from dataclasses import replace

import pytest

from d810.analyses.control_flow.dispatcher_resolution import (
    DispatcherCandidateIdentity,
)
from d810.capabilities.dispatcher import RouterKind
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.ir.maturity import IRMaturity
from d810.passes.unflatten.dispatcher_progress import (
    DispatcherProgressLedger,
    FlowGraphSummary,
    UnchangedRoundMemo,
    UnflattenRoundInputs,
    flowgraph_content,
    flowgraph_content_fingerprint,
)


_OUTER = DispatcherCandidateIdentity(
    resolver_name="equality_chain",
    router_kind=RouterKind.CONDITION_CHAIN,
    table_provenance=None,
    dispatcher_entry_ea=0x401100,
    state_location_kind="stack",
    state_location_value=0xC,
)
_MAT = IRMaturity.GLOBAL_ANALYZED
_MAT2 = IRMaturity.GLOBAL_OPTIMIZED


def test_repeated_no_progress_excludes_only_candidate_on_exact_graph():
    ledger = DispatcherProgressLedger(stall_threshold=2)

    ledger.record_no_progress(0x401000, _MAT, "graph-a", _OUTER)
    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset()

    ledger.record_no_progress(0x401000, _MAT, "graph-a", _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset(
        {_OUTER}
    )
    assert ledger.excluded_identities(0x401000, _MAT, "graph-b") == frozenset()
    assert ledger.excluded_identities(0x401000, _MAT2, "graph-a") == frozenset()


def test_committed_progress_clears_stall_history_for_candidate():
    ledger = DispatcherProgressLedger(stall_threshold=2)
    ledger.record_no_progress(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_no_progress(0x401000, _MAT, "graph-a", _OUTER)
    assert _OUTER in ledger.excluded_identities(0x401000, _MAT, "graph-a")

    ledger.record_progress(0x401000, _MAT, _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset()


def test_clean_noop_fence_counts_distinct_graph_revisions_only():
    ledger = DispatcherProgressLedger(
        stall_threshold=2,
        clean_noop_graph_threshold=3,
    )

    ledger.record_clean_noop(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_clean_noop(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_clean_noop(0x401000, _MAT, "graph-b", _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-c") == frozenset()

    ledger.record_clean_noop(0x401000, _MAT, "graph-c", _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-d") == frozenset(
        {_OUTER}
    )


def test_clean_noop_fence_is_maturity_scoped_and_clears_on_progress():
    ledger = DispatcherProgressLedger(
        stall_threshold=2,
        clean_noop_graph_threshold=2,
    )
    ledger.record_clean_noop(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_clean_noop(0x401000, _MAT, "graph-b", _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-c") == frozenset(
        {_OUTER}
    )
    assert ledger.excluded_identities(0x401000, _MAT2, "graph-c") == frozenset()

    ledger.record_progress(0x401000, _MAT, _OUTER)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-c") == frozenset()


def test_clean_noop_exhaustion_is_maturity_scoped():
    ledger = DispatcherProgressLedger(
        stall_threshold=2,
        clean_noop_graph_threshold=2,
    )
    ledger.record_clean_noop(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_clean_noop(0x401000, _MAT, "graph-b", _OUTER)
    excluded = ledger.excluded_identities(0x401000, _MAT, "graph-c")

    assert ledger.all_excluded_by_cross_graph_clean_noop(
        0x401000, _MAT, excluded
    )
    ledger.record_exhausted(
        0x401000,
        _MAT,
        "graph-c",
        cross_graph_clean_noop=True,
    )

    assert ledger.is_maturity_exhausted(0x401000, _MAT)
    assert ledger.is_exhausted(0x401000, _MAT, "graph-d")
    assert not ledger.is_maturity_exhausted(0x401000, _MAT2)


def test_repeated_rejected_plan_exhausts_only_that_attempt_digest():
    ledger = DispatcherProgressLedger(stall_threshold=2)

    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    assert not ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-a"
    )

    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")

    assert ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-a"
    )
    assert not ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-b"
    )
    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset()


def test_rejected_plan_deferral_is_one_shot_and_maturity_scoped():
    ledger = DispatcherProgressLedger(stall_threshold=2)
    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    ledger.record_rejected_plan(0x401000, _MAT2, _OUTER, "attempt-a", "failure-a")
    ledger.record_rejected_plan(0x401000, _MAT2, _OUTER, "attempt-a", "failure-a")

    assert ledger.take_rejected_plan_deferrals(0x401000, _MAT) == frozenset({_OUTER})
    assert ledger.take_rejected_plan_deferrals(0x401000, _MAT) == frozenset()
    assert ledger.take_rejected_plan_deferrals(0x401000, _MAT2) == frozenset({_OUTER})
    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset()


def test_distinct_rejected_plan_failure_codes_do_not_combine():
    ledger = DispatcherProgressLedger(stall_threshold=2)

    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-b")

    assert not ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-a"
    )


def test_committed_progress_clears_rejected_plan_fence():
    ledger = DispatcherProgressLedger(stall_threshold=2)
    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "attempt-a", "failure-a")
    assert ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-a"
    )

    ledger.record_progress(0x401000, _MAT, _OUTER)

    assert not ledger.is_rejected_plan_exhausted(
        0x401000, _MAT, _OUTER, "attempt-a"
    )


def test_exact_graph_exhaustion_does_not_become_maturity_wide():
    ledger = DispatcherProgressLedger(stall_threshold=2)
    ledger.record_exhausted(0x401000, _MAT, "graph-a")

    assert ledger.is_exhausted(0x401000, _MAT, "graph-a")
    assert not ledger.is_exhausted(0x401000, _MAT, "graph-b")
    assert not ledger.is_exhausted(0x401000, _MAT2, "graph-a")


def test_reset_function_does_not_clear_other_function_history():
    ledger = DispatcherProgressLedger(stall_threshold=1)
    ledger.record_no_progress(0x401000, _MAT, "graph-a", _OUTER)
    ledger.record_no_progress(0x402000, _MAT, "graph-b", _OUTER)

    ledger.reset_function(0x401000)

    assert ledger.excluded_identities(0x401000, _MAT, "graph-a") == frozenset()
    assert ledger.excluded_identities(0x402000, _MAT, "graph-b") == frozenset(
        {_OUTER}
    )


def test_exhausted_graph_is_exact_and_cleared_by_function_reset():
    ledger = DispatcherProgressLedger()

    ledger.record_exhausted(0x401000, _MAT, "graph-a")

    assert ledger.is_exhausted(0x401000, _MAT, "graph-a")
    assert not ledger.is_exhausted(0x401000, _MAT, "graph-b")
    assert not ledger.is_exhausted(0x401000, _MAT2, "graph-a")
    ledger.reset_function(0x401000)
    assert not ledger.is_exhausted(0x401000, _MAT, "graph-a")


def test_graph_fingerprint_ignores_instruction_changes_without_topology_change():
    def graph_with_instruction(opcode: int, value: int) -> FlowGraph:
        insn = InsnSnapshot(
            opcode=opcode,
            ea=0x401100,
            operands=(),
            kind=InsnKind.MOV,
            l=MopSnapshot(kind=OperandKind.NUMBER, value=value),
        )
        block = BlockSnapshot(
            serial=0,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0x401100,
            insn_snapshots=(insn,),
        )
        return FlowGraph(
            blocks={0: block},
            entry_serial=0,
            func_ea=0x401000,
            metadata={"maturity_name": "MMAT_GLBOPT1"},
        )

    baseline = flowgraph_content_fingerprint(graph_with_instruction(1, 0x10))

    assert baseline == flowgraph_content_fingerprint(graph_with_instruction(2, 0x10))
    assert baseline == flowgraph_content_fingerprint(graph_with_instruction(1, 0x20))


def test_graph_fingerprint_changes_when_topology_changes():
    def graph_with_successors(*successors: int) -> FlowGraph:
        blocks = {
            serial: BlockSnapshot(
                serial=serial,
                block_type=0,
                succs=(() if serial else tuple(successors)),
                preds=(() if serial == 0 else (0,)),
                flags=0,
                start_ea=0x401100 + serial * 0x10,
                insn_snapshots=(),
            )
            for serial in range(max(successors, default=0) + 1)
        }
        return FlowGraph(
            blocks=blocks,
            entry_serial=0,
            func_ea=0x401000,
            metadata={"maturity_name": "MMAT_GLBOPT1"},
        )

    assert flowgraph_content_fingerprint(
        graph_with_successors(1)
    ) != flowgraph_content_fingerprint(graph_with_successors(1, 2))


def test_graph_fingerprint_ignores_control_tail_rewrites_when_edges_are_unchanged():
    def graph_with_tail(display_text: str) -> FlowGraph:
        tail = InsnSnapshot(
            opcode=1,
            ea=0x401100,
            operands=(),
            display_text=display_text,
            kind=InsnKind.GOTO,
            d=MopSnapshot(kind=OperandKind.BLOCK, block_ref=1),
        )
        return FlowGraph(
            blocks={
                0: BlockSnapshot(
                    serial=0,
                    block_type=1,
                    succs=(1,),
                    preds=(),
                    flags=0,
                    start_ea=0x401100,
                    insn_snapshots=(tail,),
                ),
                1: BlockSnapshot(
                    serial=1,
                    block_type=0,
                    succs=(),
                    preds=(0,),
                    flags=0,
                    start_ea=0x401110,
                    insn_snapshots=(),
                ),
            },
            entry_serial=0,
            func_ea=0x401000,
        )

    assert flowgraph_content_fingerprint(
        graph_with_tail("goto 1")
    ) == flowgraph_content_fingerprint(graph_with_tail("goto blk1"))


def _round_graph(value: int) -> FlowGraph:
    operand = MopSnapshot(t=2, size=4, value=value, kind=OperandKind.NUMBER)
    insn = InsnSnapshot(
        opcode=4, ea=0x401000, operands=(), l=operand, kind=InsnKind.MOV
    )
    block = BlockSnapshot(
        serial=0,
        block_type=1,
        succs=(),
        preds=(),
        flags=0,
        start_ea=0x401000,
        insn_snapshots=(insn,),
    )
    return FlowGraph(blocks={0: block}, entry_serial=0, func_ea=0x401000)


def _round_inputs(value: int = 1, **changes: object) -> UnflattenRoundInputs:
    """Build equal, but not identical, inputs on each call."""
    fields: dict[str, object] = {
        "func_ea": 0x401000,
        "maturity": _MAT,
        "excluded_identities": frozenset(),
        "graph_content": flowgraph_content(_round_graph(value)),
        "fact_view": None,
        "recovery_evidence": (),
    }
    fields.update(changes)
    return UnflattenRoundInputs(**fields)


def test_unchanged_round_is_found_again_by_equal_inputs():
    memo = UnchangedRoundMemo()
    assert memo.find(_round_inputs()) is None

    memo.record(_round_inputs(), _noop)

    assert memo.find(_round_inputs()) is _noop


def _noop() -> None:
    return None


def test_round_runs_again_when_any_input_changed():
    memo = UnchangedRoundMemo()
    memo.record(_round_inputs(), _noop)

    # Same topology, different instruction operand.
    assert flowgraph_content_fingerprint(
        _round_graph(1)
    ) == flowgraph_content_fingerprint(_round_graph(2))
    assert memo.find(_round_inputs(value=2)) is None
    assert memo.find(_round_inputs(maturity=_MAT2)) is None
    assert memo.find(_round_inputs(excluded_identities=frozenset({_OUTER}))) is None
    assert memo.find(_round_inputs(fact_view="new facts")) is None
    assert memo.find(_round_inputs(recovery_evidence=(1, ()))) is None


def _with_insn(**changes: object) -> FlowGraph:
    graph = _round_graph(1)
    block = graph.blocks[0]
    insn = replace(block.insn_snapshots[0], **changes)
    return replace(graph, blocks={0: replace(block, insn_snapshots=(insn,))})


@pytest.mark.parametrize(
    "changed",
    [
        _with_insn(ea=0x401004),
        _with_insn(display_text="mov #1.4, eax.4"),
        _with_insn(opcode_attrs={"width": 4}),
        _with_insn(d=MopSnapshot(t=1, size=4, reg=8, kind=OperandKind.REGISTER)),
        replace(_round_graph(1), func_ea=0x402000),
        replace(
            _round_graph(1), blocks={0: replace(_round_graph(1).blocks[0], flags=1)}
        ),
    ],
    ids=["address", "text", "attributes", "operand", "function", "block"],
)
def test_graph_content_differs_when_anything_in_the_graph_differs(changed):
    assert flowgraph_content(_round_graph(1)) == flowgraph_content(_round_graph(1))
    assert flowgraph_content(changed) != flowgraph_content(_round_graph(1))


def test_graph_content_does_not_keep_live_operands():
    class LiveOperand:
        pass

    operand = LiveOperand()
    alive = weakref.ref(operand)
    graph = _with_insn(operands=(operand,), operand_slots=(("l", operand),))
    content = flowgraph_content(graph)
    del operand, graph
    gc.collect()

    assert alive() is None
    assert content == flowgraph_content(_round_graph(1))


def test_skipped_rejection_still_makes_way_for_the_alternate():
    ledger = DispatcherProgressLedger(stall_threshold=2)
    memo = UnchangedRoundMemo()

    def reject() -> None:
        ledger.record_rejected_plan(0x401000, _MAT, _OUTER, "plan", "failure")

    reject()
    memo.record(_round_inputs(), reject)
    memo.find(_round_inputs())()

    assert ledger.take_rejected_plan_deferrals(0x401000, _MAT) == frozenset({_OUTER})


def test_unchanged_round_memo_is_bounded_and_resets_per_function():
    memo = UnchangedRoundMemo()
    for value in range(memo.MAX_ROUNDS + 1):
        memo.record(_round_inputs(value), _noop)
    memo.record(_round_inputs(func_ea=0x402000), _noop)

    assert memo.find(_round_inputs(0)) is None
    assert memo.find(_round_inputs(1)) is _noop

    memo.reset_function(0x401000)
    assert memo.find(_round_inputs(1)) is None
    assert memo.find(_round_inputs(func_ea=0x402000)) is _noop

    memo.reset_all()
    assert memo.find(_round_inputs(func_ea=0x402000)) is None


def test_a_graph_gets_one_cleanup_turn():
    ledger = DispatcherProgressLedger()

    assert ledger.take_cleanup_turn(0x401000, _MAT, "graph")
    assert not ledger.take_cleanup_turn(0x401000, _MAT, "graph")
    assert ledger.take_cleanup_turn(0x401000, _MAT, "changed graph")
    assert ledger.take_cleanup_turn(0x402000, _MAT, "graph")

    ledger.reset_function(0x401000)
    assert ledger.take_cleanup_turn(0x401000, _MAT, "graph")
    assert not ledger.take_cleanup_turn(0x402000, _MAT, "graph")

    ledger.reset_all()
    assert ledger.take_cleanup_turn(0x402000, _MAT, "graph")


def test_graph_summary_is_computed_once_per_graph_object():
    summary = FlowGraphSummary()
    first, second = _round_graph(1), _round_graph(2)

    content = summary.content(first)
    assert content == flowgraph_content(first)
    assert summary.content(first) is content
    assert summary.fingerprint(first) == flowgraph_content_fingerprint(first)

    assert summary.content(second) == flowgraph_content(second)
    changed = replace(second, blocks={0: replace(second.blocks[0], start_ea=0x402000)})
    assert summary.fingerprint(changed) == flowgraph_content_fingerprint(changed)
    assert summary.fingerprint(changed) != flowgraph_content_fingerprint(second)
