"""Deliberately wrong rewrites must be rejected; the correct one must pass."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import replace

import pytest

from d810.analyses.control_flow.graph_checks import (
    check_effectful_reachability_preserved,
    check_entry_reachability_not_collapsed,
    check_terminal_reachability_preserved,
)
from d810.ir.flowgraph import BlockSnapshot, FlowGraph
from d810.transforms.cfg_transaction import CfgProjection
from d810.transforms.unflatten_authority import model, transaction_api
from d810.transforms.unflatten_authority.gates import GenericCfgGateBundle

from .test_transaction_api import _c1_direct_preparation_case

Blocks = dict[int, BlockSnapshot]


def _prepare(corrupt: Callable[[Blocks, int, int], None] | None) -> object:
    """Check the planned rewrite after ``corrupt`` changed its result."""

    fixture, source, plan, projected, _gates = _c1_direct_preparation_case()
    blocks = dict(projected.blocks)
    if corrupt is not None:
        feeder = next(
            serial for serial, block in blocks.items()
            if block.succs != source.blocks[serial].succs
        )
        corrupt(blocks, feeder, source.blocks[feeder].succs[0])
        predecessors = defaultdict(set)
        for serial, block in blocks.items():
            for successor in block.succs:
                predecessors[successor].add(serial)
        blocks = {
            serial: replace(block, preds=tuple(sorted(predecessors[serial])))
            for serial, block in blocks.items()
        }
    graph = FlowGraph(
        blocks, projected.entry_serial, projected.func_ea, projected.metadata,
    )
    effectful = check_effectful_reachability_preserved(source, post_cfg=graph)
    return transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, graph),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=GenericCfgGateBundle(
            check_entry_reachability_not_collapsed(source, post_cfg=graph),
            effectful,
            effectful,
            check_terminal_reachability_preserved(source, post_cfg=graph),
        ),
    )


def _route_to_wrong_target(blocks: Blocks, feeder: int, old_target: int) -> None:
    right = blocks[feeder].succs[0]
    wrong = next(
        serial for serial in sorted(blocks)
        if serial not in (feeder, right, old_target)
    )
    blocks[feeder] = replace(blocks[feeder], succs=(wrong,))


def _leave_route_unchanged(blocks: Blocks, feeder: int, old_target: int) -> None:
    blocks[feeder] = replace(blocks[feeder], succs=(old_target,))


def _lose_first_instruction_of_target(
    blocks: Blocks, feeder: int, _old_target: int,
) -> None:
    target = blocks[feeder].succs[0]
    blocks[target] = replace(
        blocks[target], insn_snapshots=blocks[target].insn_snapshots[1:],
    )


def _make_target_unreachable(
    blocks: Blocks, feeder: int, _old_target: int,
) -> None:
    target = blocks[feeder].succs[0]
    for serial, block in blocks.items():
        if target in block.succs:
            blocks[serial] = replace(
                block,
                succs=tuple(
                    serial if successor == target else successor
                    for successor in block.succs
                ),
            )


def _lose_target_block(blocks: Blocks, feeder: int, _old_target: int) -> None:
    target = blocks[feeder].succs[0]
    _make_target_unreachable(blocks, feeder, _old_target)
    del blocks[target]


def test_the_correct_rewrite_is_accepted() -> None:
    result = _prepare(None)

    assert isinstance(result, model.UnflattenAuthorityPreparationAccepted)


@pytest.mark.parametrize("corrupt", (
    _route_to_wrong_target,
    _leave_route_unchanged,
    _lose_first_instruction_of_target,
    _make_target_unreachable,
    _lose_target_block,
))
def test_a_wrong_rewrite_is_rejected(
    corrupt: Callable[[Blocks, int, int], None],
) -> None:
    result = _prepare(corrupt)

    assert isinstance(result, model.UnflattenAuthorityPreparationRejected)
    assert result.verdict.accepted is False
