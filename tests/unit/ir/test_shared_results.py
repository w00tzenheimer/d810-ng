"""Results shared between the readers of one immutable snapshot."""

from __future__ import annotations

from dataclasses import replace

import pytest

from d810.ir import graph_fingerprint, insn_projection
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.ir.shared_results import shared, shared_results
from d810.transforms import minimal_unflatten_emit


def _graph(value: int = 1) -> FlowGraph:
    write = InsnSnapshot(
        4, 0x1000, (), kind=InsnKind.MOV,
        l=MopSnapshot(kind=OperandKind.NUMBER, size=4, value=value),
        d=MopSnapshot(kind=OperandKind.STACK, size=4, stkoff=8),
    )
    block = BlockSnapshot(
        serial=0, block_type=1, succs=(), preds=(), flags=0,
        start_ea=0x1000, insn_snapshots=(write,),
    )
    return FlowGraph({0: block}, entry_serial=0, func_ea=0x1000)


def test_results_are_shared_only_until_the_outermost_scope_ends():
    calls = []

    def ask() -> int:
        return shared(("test", 1), None, lambda: calls.append(1) or len(calls))

    assert (ask(), ask()) == (1, 2)
    with shared_results():
        with shared_results():
            assert ask() == 3
        assert ask() == 3
    assert ask() == 4


def test_a_failed_computation_is_not_remembered():
    def fail() -> int:
        raise ValueError("no")

    with shared_results():
        with pytest.raises(ValueError):
            shared("key", None, fail)
        assert shared("key", None, lambda: 5) == 5


def test_snapshots_stay_alive_while_their_ids_are_in_use():
    with shared_results():
        # Temporary graphs would otherwise reuse each other's ids.
        found = {
            graph_fingerprint.portable_graph_fingerprint(_graph(value))
            for value in range(200)
        }
    assert len(found) == 200


def test_fingerprint_is_shared_per_graph_and_sees_replaced_blocks(monkeypatch):
    calls = []
    original = graph_fingerprint._fingerprint_values
    monkeypatch.setattr(
        graph_fingerprint, "_fingerprint_values",
        lambda *args: calls.append(args) or original(*args),
    )
    graph = _graph()
    changed = {0: replace(graph.blocks[0], flags=4)}
    fingerprint = graph_fingerprint.portable_graph_fingerprint

    expected = fingerprint(graph), fingerprint(graph, blocks=changed)
    assert expected[0] != expected[1]
    calls.clear()
    with shared_results():
        for _ in range(3):
            assert fingerprint(graph) == expected[0]
            assert fingerprint(graph, blocks=changed) == expected[1]
    assert len(calls) == 2


def test_instructions_and_liveness_are_shared_per_snapshot():
    graph = _graph()
    insn = graph.blocks[0].insn_snapshots[0]
    project = insn_projection.project_instruction_sequence
    live_in = minimal_unflatten_emit._storage_live_in_bytes

    expected = project(insn), live_in(graph)
    with shared_results():
        assert project(insn) is project(insn)
        assert live_in(graph) is live_in(graph)
        assert (project(insn), live_in(graph)) == expected
