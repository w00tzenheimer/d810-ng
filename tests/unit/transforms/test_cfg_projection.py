from __future__ import annotations

import d810.transforms.contract as contract_module
import pytest

from d810.ir.flowgraph import (
    BlockKind,
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.transforms.cfg_transaction import CfgProjection, LogicalBlockRef, PlanBlockRef
from d810.transforms.contract import CfgContract, CfgContractViolationError
from d810.transforms.edit_simulator import project_patch_plan
from d810.transforms.plan import (
    PatchBlockSpec,
    PatchInsertBlock,
    PatchPlan,
    PatchRelocationMap,
)


def _graph_with_unfocused_violation() -> FlowGraph:
    return FlowGraph(
        blocks={
            0: BlockSnapshot(
                serial=0,
                block_type=2,
                succs=(),
                preds=(),
                flags=0,
                start_ea=0,
                insn_snapshots=(),
                tail_opcode=0,
                kind=BlockKind.ZERO_WAY,
                tail_kind=InsnKind.NOP,
            ),
            1: BlockSnapshot(
                serial=1,
                block_type=3,
                succs=(),
                preds=(),
                flags=0,
                start_ea=1,
                insn_snapshots=(),
                tail_opcode=2,
                kind=BlockKind.ONE_WAY,
                tail_kind=InsnKind.GOTO,
            ),
        },
        entry_serial=0,
        func_ea=0,
    )


def test_verify_projection_does_not_treat_logical_refs_as_live_coordinates() -> None:
    """A logical identity cannot be interpreted as a projected block serial."""
    projection = CfgProjection(
        plan_id="plan-1",
        snapshot_id="snapshot-1",
        graph=_graph_with_unfocused_violation(),
        focus_refs=(LogicalBlockRef("session-1", "proxy-0", 0),),
    )

    with pytest.raises(CfgContractViolationError, match="CFG_50860_SUCC_MISMATCH"):
        CfgContract().verify_projection(projection)


def test_verify_projection_checks_created_blocks_when_focus_is_mixed() -> None:
    """A synthetic focus ref must widen projection checks beyond source refs."""
    projection = CfgProjection(
        plan_id="plan-1",
        snapshot_id="snapshot-1",
        graph=_graph_with_unfocused_violation(),
        focus_refs=(
            LogicalBlockRef("session-1", "proxy-0", 0),
            PlanBlockRef("plan-1", "created:0"),
        ),
    )

    with pytest.raises(CfgContractViolationError, match="CFG_50860_SUCC_MISMATCH"):
        CfgContract().verify_projection(projection)


def test_verify_projection_reports_invalid_projected_graph() -> None:
    """A full projection check must reject the invalid goto shape."""
    projection = CfgProjection(
        plan_id="plan-1",
        snapshot_id="snapshot-1",
        graph=_graph_with_unfocused_violation(),
    )

    with pytest.raises(CfgContractViolationError, match="CFG_50860_SUCC_MISMATCH"):
        CfgContract().verify_projection(projection, scope="full")


def test_contract_module_has_no_patch_plan_binding() -> None:
    """The contract boundary must not retain PatchPlan-specific imports."""
    assert not hasattr(contract_module, "PatchPlan")


def test_project_patch_plan_keeps_created_blocks_plan_qualified() -> None:
    """Two plans may assign one serial without sharing a synthetic focus ref."""
    first_plan_id = "first-plan"
    block_id = PlanBlockRef(first_plan_id, "created:0")
    plan = PatchPlan(
        plan_id=first_plan_id,
        snapshot_id="snapshot-1",
        new_blocks=(PatchBlockSpec(block_id=block_id, kind="insert_block"),),
        relocation_map=PatchRelocationMap(planned_lineage=((block_id, None),)),
    )
    pre_cfg = _graph_with_unfocused_violation()

    first = project_patch_plan(pre_cfg, plan, snapshot_id="snapshot-1")
    second = project_patch_plan(
        pre_cfg,
        PatchPlan(
            plan_id="second-plan",
            snapshot_id="snapshot-1",
            new_blocks=(
                PatchBlockSpec(
                    block_id=PlanBlockRef("second-plan", "created:0"),
                    kind="insert_block",
                ),
            ),
            relocation_map=PatchRelocationMap(
                planned_lineage=((PlanBlockRef("second-plan", "created:0"), None),)
            ),
        ),
        snapshot_id="snapshot-1",
    )

    assert first.focus_refs == (PlanBlockRef(first.plan_id, "created:0"),)
    assert second.focus_refs == (PlanBlockRef(second.plan_id, "created:0"),)
    assert first.focus_refs != second.focus_refs


def test_new_blocks_move_jumps_to_the_stop_block() -> None:
    """New blocks take the stop block's serial, so jumps to it must follow."""

    def block(serial, succs, preds, kind, *insns) -> BlockSnapshot:
        return BlockSnapshot(
            serial=serial, block_type=-1, succs=succs, preds=preds, flags=0,
            start_ea=0x1000 + serial, insn_snapshots=insns, kind=kind,
            tail_kind=insns[-1].kind if insns else None,
        )

    def target(serial: int) -> MopSnapshot:
        return MopSnapshot(kind=OperandKind.BLOCK, block_ref=serial)

    branch = InsnSnapshot(
        opcode=-1, ea=0x1000, operands=(), kind=InsnKind.EQUALITY_JUMP,
        l=MopSnapshot(kind=OperandKind.REGISTER, reg=8, size=4),
        r=MopSnapshot(kind=OperandKind.NUMBER, value=0, size=4), d=target(3),
        is_conditional_jump=True,
    )
    switch = InsnSnapshot(
        opcode=-1, ea=0x1001, operands=(), kind=InsnKind.TABLE_JUMP,
        l=MopSnapshot(kind=OperandKind.REGISTER, reg=8, size=4),
        r=MopSnapshot(
            kind=OperandKind.CASE_LIST, switch_cases=(((1,), 2), ((), 3)),
        ),
    )
    graph = FlowGraph(
        blocks={
            0: block(0, (1, 3), (), BlockKind.TWO_WAY, branch),
            1: block(1, (2, 3), (0,), BlockKind.N_WAY, switch),
            2: block(2, (3,), (1,), BlockKind.ONE_WAY),
            3: block(3, (), (0, 1, 2), BlockKind.STOP),
        },
        entry_serial=0, func_ea=0x1000,
    )
    added = PlanBlockRef("plan", "created:0")
    refs = [LogicalBlockRef("session", f"block:{serial}", 0) for serial in range(4)]
    plan = PatchPlan(
        plan_id="plan", snapshot_id="snapshot",
        source_coordinates=tuple((ref, serial) for serial, ref in enumerate(refs)),
        steps=(
            PatchInsertBlock(
                block_id=added, pred_serial=refs[2], succ_serial=refs[3],
                instructions=(),
            ),
        ),
        new_blocks=(PatchBlockSpec(block_id=added, kind="insert_block"),),
        relocation_map=PatchRelocationMap(planned_lineage=((added, None),)),
    )

    projected = project_patch_plan(graph, plan, snapshot_id="snapshot").graph

    assert projected.blocks[0].succs == (1, 4)
    assert projected.blocks[0].insn_snapshots[-1].d.block_ref == 4
    assert projected.blocks[1].insn_snapshots[-1].r.switch_cases == (
        ((1,), 2), ((), 4),
    )
