"""Move a router's state-to-register copy behind the leaves that need it.

The move takes two rounds, and each round keeps the program correct on its own:

1. Repeat the copy behind every leaf from which the register may still be read.
   The register already equals the state there, so this changes no value.
2. Once nothing reads the head's copy any more, remove it.  It stays when the
   comparisons use it; recovery accepts that, as no leaf depends on it.

What remains at the head is a plain comparison, which dispatcher recovery
understands.
"""

from __future__ import annotations

from dataclasses import dataclass

from d810.analyses.value_flow.router_state_copy import (
    RouterAccess,
    RouterStateCopy,
    copy_can_move_behind,
    live_router_leaves,
)
from d810.ir.flowgraph import FlowGraph
from d810.transforms.graph_modification import InsertBlock, RemoveInstruction
from d810.transforms.materialization_payload import CapturedBlockBody
from d810.transforms.plan_fragment import (
    FAMILY_CLEANUP,
    BenefitMetrics,
    OwnershipScope,
    PlanFragment,
)

ROUTER_STATE_COPY_EVIDENCE_METADATA_KEY = "router_state_copy_evidence"

__all__ = [
    "ROUTER_STATE_COPY_EVIDENCE_METADATA_KEY",
    "RouterStateCopyEvidence",
    "RouterStateCopyStrategy",
    "build_router_state_copy_modifications",
]


@dataclass(frozen=True, slots=True)
class RouterStateCopyEvidence:
    """A router copy, what the blocks do with it, and the captured copy."""

    copy: RouterStateCopy
    access: RouterAccess
    body: CapturedBlockBody | None = None


def build_router_state_copy_modifications(
    graph: FlowGraph,
    evidence: RouterStateCopyEvidence,
) -> list[InsertBlock | RemoveInstruction]:
    """Return the next correct step, or nothing when the copy must stay."""
    copy = evidence.copy
    live = live_router_leaves(graph, copy, evidence.access)
    if not live:
        if copy.used_by_router:
            return []
        return [
            RemoveInstruction(
                block_serial=copy.head_serial,
                block_start_ea=copy.head_start_ea,
                insn_ea=copy.insn_ea,
                ordinal=copy.ordinal,
                opcode=copy.opcode,
                destination_kind="register",
                destination_id=copy.register,
                destination_size=copy.size,
            )
        ]
    # Moving the copy behind some leaves only would leave the head's copy in
    # use and gain nothing.
    if evidence.body is None or not all(
        copy_can_move_behind(graph, copy, evidence.access, leaf) for leaf in live
    ):
        return []
    return [
        InsertBlock(
            pred_serial=leaf,
            succ_serial=successor,
            old_target_serial=successor,
            captured_body=evidence.body,
        )
        for leaf in live
        for successor in graph.successors(leaf)
    ]


def _planned(
    graph: FlowGraph | None,
) -> list[tuple[RouterStateCopyEvidence, list[InsertBlock | RemoveInstruction]]]:
    if graph is None:
        return []
    rows = graph.metadata.get(ROUTER_STATE_COPY_EVIDENCE_METADATA_KEY, ())
    planned = [(row, build_router_state_copy_modifications(graph, row)) for row in rows]
    return [(row, steps) for row, steps in planned if steps]


class RouterStateCopyStrategy:
    """Cleanup-family strategy for a copy in front of a comparison router."""

    name = "router_state_copy"
    family = "cleanup"

    def is_applicable(self, snapshot) -> bool:
        return bool(_planned(snapshot.flow_graph))

    def plan(self, snapshot) -> PlanFragment | None:
        planned = _planned(snapshot.flow_graph)
        if not planned:
            return None
        return PlanFragment(
            strategy_name=self.name,
            family=FAMILY_CLEANUP,
            ownership=OwnershipScope(
                blocks=frozenset(row.copy.head_serial for row, _ in planned),
                edges=frozenset(
                    (step.pred_serial, step.succ_serial)
                    for _, steps in planned
                    for step in steps
                    if isinstance(step, InsertBlock)
                ),
                transitions=frozenset(),
            ),
            prerequisites=[],
            expected_benefit=BenefitMetrics(
                handlers_resolved=0,
                transitions_resolved=0,
                blocks_freed=0,
                conflict_density=0.0,
            ),
            risk_score=0.02,
            metadata={"safeguard_min_required": 1},
            modifications=[step for _, steps in planned for step in steps],
        )
