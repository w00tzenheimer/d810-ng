"""CFGShapeCollector - microcode CFG topology metrics.

Consumes a portable ``d810.ir`` FlowGraph -- the HIGH layer lifts
the live ``mba`` once at the FLOWGRAPH_READY boundary (E4a); the
collector never touches a live ``mba_t``/``mblock_t`` (ticket llr-zeyu).

Maturities fired: MMAT_CALLS (3), MMAT_PREOPTIMIZED (5).
"""

from __future__ import annotations

import time
from types import MappingProxyType

from d810.analyses.control_flow.collection_context import (
    PreanalysisCollectionContext,
    coerce_preanalysis_collection_context,
)
from d810.analyses.control_flow.models import CandidateFlag, PreanalysisResult

# IDA maturity constants - duplicated here so this file has no IDA dependency.
_MMAT_CALLS = 3
_MMAT_PREOPTIMIZED = 5

# Threshold above which a block's in-degree is flagged as a dispatcher candidate.
_HIGH_INDEGREE_THRESHOLD = 3


def _collect_from_portable_cfg(
    target,
) -> tuple[set[int], dict[int, tuple[int, ...]], dict[int, set[int]]]:
    """Extract nodes/succs/preds from a portable FlowGraph."""
    nodes: set[int] = set(target.blocks.keys())
    succs: dict[int, tuple[int, ...]] = {}
    preds: dict[int, set[int]] = {}
    for serial, blk in target.blocks.items():
        succs[serial] = blk.succs
        preds.setdefault(serial, set())
        for s in blk.succs:
            preds.setdefault(s, set()).add(serial)
    # Ensure all nodes have entries
    for n in nodes:
        preds.setdefault(n, set())
        succs.setdefault(n, ())
    return nodes, succs, preds


def _reentry_scores(
    entry: int | None,
    nodes: set[int],
    succs: dict[int, tuple[int, ...]],
    preds: dict[int, set[int]],
) -> tuple[float, float]:
    """Return dominance coverage for any loop and for a shared re-entry hub.

    A high-fan-in exit elsewhere in the graph says nothing about the loop.
    Count distinct returning predecessors of the same reachable header.
    """
    if entry is None or entry not in nodes or len(nodes) <= 1:
        return 0.0, 0.0

    # BFS reachability
    visited: set[int] = set()
    queue = [entry]
    while queue:
        cur = queue.pop()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in succs.get(cur, ()):
            if nxt not in visited:
                queue.append(nxt)
    reachable = visited
    if len(reachable) <= 1:
        return 0.0, 0.0

    # Dataflow dominators (iterative)
    dom: dict[int, set[int]] = {}
    for node in reachable:
        dom[node] = {entry} if node == entry else set(reachable)

    changed = True
    while changed:
        changed = False
        for node in reachable:
            if node == entry:
                continue
            predset = [p for p in preds.get(node, set()) if p in reachable]
            if predset:
                inter = set(dom[predset[0]])
                for p in predset[1:]:
                    inter &= dom[p]
            else:
                inter = set()
            new_dom = {node} | inter
            if new_dom != dom[node]:
                dom[node] = new_dom
                changed = True

    best = hub = 0.0
    denom = float(len(reachable))
    for block in reachable:
        dominated = {n for n in reachable if block in dom.get(n, set())}
        if not dominated:
            continue
        returns = preds.get(block, set()) & dominated
        if not returns:
            continue
        score = float(len(dominated)) / denom
        if score > best:
            best = score
        # Hex-Rays can merge returning switch arms into a single latch
        # (abc_or_dispatch). Require the arms to feed that exact latch.
        shared_latch = False
        if len(returns) < 3:
            # The default case may continue independently of the latch.
            arms = succs[block]
            if len(arms) == 1:
                arms = succs[arms[0]]
            if len(arms) >= 3:
                cases = set(arms) & dominated
                shared_latch = any(
                    succs[latch] == (block,) and len(cases & preds[latch]) >= 3
                    for latch in returns
                )
        # A single continue plus the loop tail already gives two returns.
        if len(returns) >= 3 or shared_latch:
            hub = max(hub, score)
    return best, hub


class CFGShapeCollector:
    """Collect CFG topology metrics from microcode at MMAT_CALLS and MMAT_PREOPTIMIZED.

    Metrics produced:
        - ``block_count``: total number of basic blocks
        - ``edge_count``: total number of CFG edges
        - ``max_in_degree``: maximum number of predecessors any block has
        - ``flattening_score``: ``float`` in ``[0.0, 1.0]`` - fraction of
          reachable blocks dominated by the strongest hub with back-edges

        - ``dispatcher_hub_score``: coverage requiring multiple returning predecessors

    Candidates flagged:
        - ``"high_indegree_block"`` when ``max_in_degree >= 3``
    """

    name: str = "CFGShapeCollector"
    maturities: frozenset[int] = frozenset({_MMAT_CALLS, _MMAT_PREOPTIMIZED})
    level: str = "microcode"

    def collect(
        self,
        target,
        context: PreanalysisCollectionContext | None = None,
        func_ea: int | None = None,
        **legacy_fields: object,
    ) -> PreanalysisResult:
        "Collect CFG shape metrics.\n\n        :param target: portable ``d810.ir`` ``FlowGraph``.\n        :param func_ea: Function effective address.\n        :param maturity: Current maturity level.\n        :return: Frozen ``PreanalysisResult`` with CFG shape metrics.\n"
        context = coerce_preanalysis_collection_context(
            context,
            func_ea=func_ea,
            legacy_fields=legacy_fields,
        )
        nodes, succs, preds = _collect_from_portable_cfg(target)
        entry = getattr(target, "entry_serial", None)

        block_count = len(nodes)
        edge_count = sum(len(s) for s in succs.values())
        max_in_degree = max((len(p) for p in preds.values()), default=0)
        score, hub_score = _reentry_scores(entry, nodes, succs, preds)

        metrics = MappingProxyType(
            {
                "block_count": block_count,
                "edge_count": edge_count,
                "max_in_degree": max_in_degree,
                "flattening_score": score,
                "dispatcher_hub_score": hub_score,
            }
        )

        candidates: list[CandidateFlag] = []
        if max_in_degree >= _HIGH_INDEGREE_THRESHOLD:
            # Find block(s) with the highest in-degree
            hub_serial = max(nodes, key=lambda n: len(preds.get(n, set())))
            candidates.append(
                CandidateFlag(
                    kind="high_indegree_block",
                    block_serial=hub_serial,
                    confidence=min(
                        1.0, (max_in_degree - _HIGH_INDEGREE_THRESHOLD + 1) * 0.2
                    ),
                    detail=f"block {hub_serial} has {max_in_degree} predecessors",
                )
            )

        return PreanalysisResult(
            collector_name=self.name,
            func_ea=context.func_ea,
            provider_level=context.provider_level,
            timestamp=time.time(),
            metrics=metrics,
            candidates=tuple(candidates),
        )
