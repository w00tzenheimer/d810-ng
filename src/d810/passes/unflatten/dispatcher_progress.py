"""Session-local progress accounting for layered dispatcher recovery."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, fields
import hashlib
from operator import attrgetter

from d810.analyses.control_flow.dispatcher_resolution import (
    DispatcherCandidateIdentity,
)
from d810.core.typing import Callable
from d810.ir.flowgraph import BlockSnapshot, FlowGraph, InsnSnapshot
from d810.ir.maturity import IRMaturity


_AttemptKey = tuple[int, IRMaturity, str, DispatcherCandidateIdentity]
_RejectedPlanKey = tuple[int, IRMaturity, DispatcherCandidateIdentity, str, str]
_RejectedPlanDeferralKey = tuple[int, IRMaturity]
_CandidateKey = tuple[int, IRMaturity, DispatcherCandidateIdentity]
_GraphKey = tuple[int, IRMaturity, str]
_MaturityKey = tuple[int, IRMaturity]


def flowgraph_content_fingerprint(graph: object) -> str:
    """Hash the topology epoch used for candidate progress accounting.

    Instruction optimizers may rewrite unrelated handler expressions between
    optblock callbacks without changing whether a dispatcher candidate is
    actionable.  Hashing every instruction turns that ordinary churn into a
    fresh recovery opportunity and defeats the no-progress bound on large
    functions.  Dispatcher fallback is reopened when block identity, type, or
    edges change; tail rendering and block flags are intentionally excluded.
    """
    blocks = getattr(graph, "blocks")
    content = tuple(
        (
            int(serial),
            int(getattr(block, "start_ea", 0)),
            int(getattr(block, "native_start_ea", 0) or 0),
            int(getattr(block, "block_type", 0)),
            tuple(int(succ) for succ in getattr(block, "succs", ())),
            tuple(int(pred) for pred in getattr(block, "preds", ())),
        )
        for serial, block in sorted(blocks.items())
    )
    digest = hashlib.sha256(repr(content).encode("utf-8")).hexdigest()
    return f"flowgraph-topology-epoch-v1:{digest}"


@dataclass(slots=True)
class DispatcherProgressLedger:
    """Exclude a stalled candidate only after repeated no-op attempts.

    Ordinary no-progress attempts remain graph-scoped: a Hex-Rays rewrite or
    optimizer change therefore makes the candidate eligible again.  Clean
    no-ops additionally use a bounded distinct-fingerprint fence.  Rejected
    PatchPlans are fenced separately by their canonical attempt digest: they
    do not become topology or candidate exclusions.
    """

    stall_threshold: int = 2
    clean_noop_graph_threshold: int = 3
    _no_progress_counts: dict[_AttemptKey, int] = field(default_factory=dict)
    _rejected_plan_counts: dict[_RejectedPlanKey, int] = field(
        default_factory=dict
    )
    _rejected_plan_deferrals: dict[
        _RejectedPlanDeferralKey, set[DispatcherCandidateIdentity]
    ] = field(default_factory=dict)
    _clean_noop_graphs: dict[_CandidateKey, set[str]] = field(default_factory=dict)
    _exhausted_graphs: set[_GraphKey] = field(default_factory=set)
    _cross_graph_clean_noop_exhausted: set[_MaturityKey] = field(
        default_factory=set
    )
    _cleanup_turns: set[_GraphKey] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.stall_threshold < 1:
            raise ValueError("stall_threshold must be positive")
        if self.clean_noop_graph_threshold < 1:
            raise ValueError("clean_noop_graph_threshold must be positive")

    def take_cleanup_turn(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
    ) -> bool:
        """Return whether recovery may still wait for a cleanup of this graph.

        True once for each graph.  A graph that comes back unchanged was not
        cleaned up, and waiting again would not help.
        """
        key = (int(func_ea), maturity, str(graph_fingerprint))
        if key in self._cleanup_turns:
            return False
        self._cleanup_turns.add(key)
        return True

    def record_no_progress(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
        identity: DispatcherCandidateIdentity,
    ) -> None:
        key = (
            int(func_ea),
            maturity,
            str(graph_fingerprint),
            identity,
        )
        self._no_progress_counts[key] = self._no_progress_counts.get(key, 0) + 1

    def no_progress_count(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
        identity: DispatcherCandidateIdentity,
    ) -> int:
        """Attempts recorded for this exact candidate.  Diagnostic only."""
        key = (
            int(func_ea),
            maturity,
            str(graph_fingerprint),
            identity,
        )
        return int(self._no_progress_counts.get(key, 0))

    def record_clean_noop(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
        identity: DispatcherCandidateIdentity,
    ) -> None:
        """Record a no-op and fence it after bounded graph revision churn.

        A clean no-op means recovery selected a stable candidate but published
        no mutation and raised no preflight failure.  The exact-graph counter
        still provides the original two-attempt fence.  The separate bounded
        fingerprint set handles Hex-Rays repeatedly relifting the same
        candidate with unrelated instruction changes; repeated observations of
        one fingerprint do not consume the cross-graph budget.
        """
        graph_fingerprint = str(graph_fingerprint)
        self.record_no_progress(func_ea, maturity, graph_fingerprint, identity)
        key = (int(func_ea), maturity, identity)
        fingerprints = self._clean_noop_graphs.setdefault(key, set())
        if len(fingerprints) < self.clean_noop_graph_threshold:
            fingerprints.add(graph_fingerprint)

    def record_rejected_plan(
        self,
        func_ea: int,
        maturity: IRMaturity,
        identity: DispatcherCandidateIdentity,
        attempt_digest: str,
        failure_fingerprint: str,
    ) -> None:
        """Record one rejected canonical plan without excluding its candidate."""
        key = (
            int(func_ea),
            maturity,
            identity,
            str(attempt_digest),
            str(failure_fingerprint),
        )
        count = self._rejected_plan_counts.get(key, 0) + 1
        self._rejected_plan_counts[key] = count
        # Queue once per completed threshold interval.  Taking the deferral
        # removes it immediately; another identical rejection sequence may
        # later queue one more alternate-candidate round.
        if count % self.stall_threshold == 0:
            self._rejected_plan_deferrals.setdefault(
                (int(func_ea), maturity), set()
            ).add(identity)

    def is_rejected_plan_exhausted(
        self,
        func_ea: int,
        maturity: IRMaturity,
        identity: DispatcherCandidateIdentity,
        attempt_digest: str,
    ) -> bool:
        """Return whether this exact rejected plan reached the retry fence."""
        return any(
            count >= self.stall_threshold
            for (
                candidate_func,
                candidate_maturity,
                candidate_identity,
                candidate_attempt_digest,
                _failure,
            ), count in self._rejected_plan_counts.items()
            if candidate_func == int(func_ea)
            and candidate_maturity is maturity
            and candidate_identity == identity
            and candidate_attempt_digest == str(attempt_digest)
        )

    def take_rejected_plan_deferrals(
        self,
        func_ea: int,
        maturity: IRMaturity,
    ) -> frozenset[DispatcherCandidateIdentity]:
        """Consume one callback's transient alternate-candidate deferrals."""
        return frozenset(self._rejected_plan_deferrals.pop(
            (int(func_ea), maturity), set()
        ))

    def record_progress(
        self,
        func_ea: int,
        maturity: IRMaturity,
        identity: DispatcherCandidateIdentity,
    ) -> None:
        self._no_progress_counts = {
            key: count
            for key, count in self._no_progress_counts.items()
            if not (
                key[0] == int(func_ea)
                and key[1] is maturity
                and key[3] == identity
            )
        }
        self._rejected_plan_counts = {
            key: count
            for key, count in self._rejected_plan_counts.items()
            if not (
                key[0] == int(func_ea)
                and key[1] is maturity
                and key[2] == identity
            )
        }
        self._clean_noop_graphs.pop((int(func_ea), maturity, identity), None)
        deferral_key = (int(func_ea), maturity)
        pending = self._rejected_plan_deferrals.get(deferral_key)
        if pending is not None:
            pending.discard(identity)
            if not pending:
                self._rejected_plan_deferrals.pop(deferral_key, None)
        self._cross_graph_clean_noop_exhausted.discard((int(func_ea), maturity))

    def excluded_identities(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
    ) -> frozenset[DispatcherCandidateIdentity]:
        excluded = {
            identity
            for (candidate_func, candidate_maturity, fingerprint, identity), count
            in self._no_progress_counts.items()
            if candidate_func == int(func_ea)
            and candidate_maturity is maturity
            and fingerprint == str(graph_fingerprint)
            and count >= self.stall_threshold
        }
        excluded.update(
            identity
            for (candidate_func, candidate_maturity, identity), fingerprints
            in self._clean_noop_graphs.items()
            if candidate_func == int(func_ea)
            and candidate_maturity is maturity
            and len(fingerprints) >= self.clean_noop_graph_threshold
        )
        return frozenset(excluded)

    def all_excluded_by_cross_graph_clean_noop(
        self,
        func_ea: int,
        maturity: IRMaturity,
        identities: frozenset[DispatcherCandidateIdentity],
    ) -> bool:
        """Return whether every filtered candidate hit the clean-noop fence."""
        if not identities:
            return False
        return identities <= {
            identity
            for (candidate_func, candidate_maturity, identity), fingerprints
            in self._clean_noop_graphs.items()
            if candidate_func == int(func_ea)
            and candidate_maturity is maturity
            and len(fingerprints) >= self.clean_noop_graph_threshold
        }

    def record_exhausted(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
        *,
        cross_graph_clean_noop: bool = False,
    ) -> None:
        if cross_graph_clean_noop:
            self._cross_graph_clean_noop_exhausted.add((int(func_ea), maturity))
        if not cross_graph_clean_noop:
            self._exhausted_graphs.add(
                (int(func_ea), maturity, str(graph_fingerprint))
            )

    def is_exhausted(
        self,
        func_ea: int,
        maturity: IRMaturity,
        graph_fingerprint: str,
    ) -> bool:
        return (
            (int(func_ea), maturity) in self._cross_graph_clean_noop_exhausted
            or (
                int(func_ea),
                maturity,
                str(graph_fingerprint),
            ) in self._exhausted_graphs
        )

    def is_maturity_exhausted(self, func_ea: int, maturity: IRMaturity) -> bool:
        """Return whether a graph-independent fence exhausted this maturity.

        This graph-independent query lets the live callback exit before it
        rebuilds another portable graph snapshot. Exact-graph exhaustion is
        intentionally omitted because a changed graph may make that candidate
        eligible again.
        """
        return (
            (int(func_ea), maturity) in self._cross_graph_clean_noop_exhausted
        )

    def reset_function(self, func_ea: int) -> None:
        self._no_progress_counts = {
            key: count
            for key, count in self._no_progress_counts.items()
            if key[0] != int(func_ea)
        }
        self._rejected_plan_counts = {
            key: count
            for key, count in self._rejected_plan_counts.items()
            if key[0] != int(func_ea)
        }
        self._rejected_plan_deferrals = {
            key: identities
            for key, identities in self._rejected_plan_deferrals.items()
            if key[0] != int(func_ea)
        }
        self._clean_noop_graphs = {
            key: fingerprints
            for key, fingerprints in self._clean_noop_graphs.items()
            if key[0] != int(func_ea)
        }
        self._exhausted_graphs = {
            key for key in self._exhausted_graphs if key[0] != int(func_ea)
        }
        self._cleanup_turns = {
            key for key in self._cleanup_turns if key[0] != int(func_ea)
        }
        self._cross_graph_clean_noop_exhausted = {
            key
            for key in self._cross_graph_clean_noop_exhausted
            if key[0] != int(func_ea)
        }

    def reset_all(self) -> None:
        self._no_progress_counts.clear()
        self._rejected_plan_counts.clear()
        self._rejected_plan_deferrals.clear()
        self._clean_noop_graphs.clear()
        self._exhausted_graphs.clear()
        self._cleanup_turns.clear()
        self._cross_graph_clean_noop_exhausted.clear()


def _all_fields_except(snapshot_type: type, *excluded: str) -> attrgetter:
    """Read every field but ``excluded``, including fields added later."""
    return attrgetter(
        *(item.name for item in fields(snapshot_type) if item.name not in excluded)
    )


_block_content = _all_fields_except(BlockSnapshot, "insn_snapshots")
# These two hold operands that can own live IDA objects. ``l``, ``r`` and ``d``
# describe the same operands as plain data.
_insn_content = _all_fields_except(InsnSnapshot, "operands", "operand_slots")


def flowgraph_content(graph: FlowGraph) -> tuple[object, ...]:
    """Return everything in ``graph`` as plain data that compares by value.

    Unlike :func:`flowgraph_content_fingerprint`, this covers every instruction
    and operand. Unlike the graph itself, it is safe to keep: it holds no live
    IDA objects.
    """
    if type(graph) is not FlowGraph:
        raise TypeError("flowgraph_content requires a FlowGraph")
    return (
        graph.func_ea,
        graph.entry_serial,
        {
            serial: (
                _block_content(block),
                tuple(map(_insn_content, block.insn_snapshots)),
            )
            for serial, block in graph.blocks.items()
        },
    )


class FlowGraphSummary:
    """Remember the fingerprint and content of the last graph object."""

    def __init__(self) -> None:
        self._graph: FlowGraph | None = None
        self._fingerprint: str | None = None
        self._content: tuple[object, ...] | None = None

    def fingerprint(self, graph: FlowGraph) -> str:
        """Return :func:`flowgraph_content_fingerprint` of ``graph``."""
        self._select(graph)
        if self._fingerprint is None:
            self._fingerprint = flowgraph_content_fingerprint(graph)
        return self._fingerprint

    def content(self, graph: FlowGraph) -> tuple[object, ...]:
        """Return :func:`flowgraph_content` of ``graph``."""
        self._select(graph)
        if self._content is None:
            self._content = flowgraph_content(graph)
        return self._content

    def _select(self, graph: FlowGraph) -> None:
        if graph is not self._graph:
            self._graph = graph
            self._fingerprint = None
            self._content = None


@dataclass(frozen=True, slots=True)
class UnflattenRoundInputs:
    """Everything one unflattening round reads, as plain data.

    A round has to give the same result again only if all of this is equal.
    ``graph_content`` comes from :func:`flowgraph_content`.
    """

    func_ea: int
    maturity: IRMaturity
    excluded_identities: frozenset[DispatcherCandidateIdentity]
    graph_content: tuple[object, ...]
    fact_view: object
    recovery_evidence: tuple[object, ...]


class UnchangedRoundMemo:
    """Remember rounds that changed nothing, so that they are not repeated.

    Each entry keeps the ledger update of its round. The caller repeats that
    update when it skips a round; otherwise a rejected candidate would never
    make way for its alternate.
    """

    #: A rejected plan alternates with its fallback, so a few entries are enough.
    MAX_ROUNDS = 4

    def __init__(self) -> None:
        self._rounds: dict[
            int, deque[tuple[UnflattenRoundInputs, Callable[[], None]]]
        ] = {}

    def find(self, inputs: UnflattenRoundInputs) -> Callable[[], None] | None:
        """Return the ledger update of an earlier round with equal inputs."""

        for known, repeat_outcome in self._rounds.get(int(inputs.func_ea), ()):
            if known == inputs:
                return repeat_outcome
        return None

    def record(
        self, inputs: UnflattenRoundInputs, repeat_outcome: Callable[[], None]
    ) -> None:
        self._rounds.setdefault(
            int(inputs.func_ea), deque(maxlen=self.MAX_ROUNDS)
        ).append((inputs, repeat_outcome))

    def reset_function(self, func_ea: int) -> None:
        self._rounds.pop(int(func_ea), None)

    def reset_all(self) -> None:
        self._rounds.clear()


__all__ = [
    "DispatcherProgressLedger",
    "FlowGraphSummary",
    "UnchangedRoundMemo",
    "UnflattenRoundInputs",
    "flowgraph_content",
    "flowgraph_content_fingerprint",
]
