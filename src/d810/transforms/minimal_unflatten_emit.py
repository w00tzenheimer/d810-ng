"""Direct unflatten emission from the interval-set graph (epic d81-jfg2).

No ``StateDag`` materialization: the interval-set dispatcher (state -> handler)
plus :func:`recover_state_write_transitions` (dispatcher back-edge -> folded
next-state) *is* the state-transition graph.  This module walks that graph and
emits the CFG redirects that bypass the dispatcher.

The transition points are the dispatcher's **predecessors** — every block that
writes the state variable then re-enters the comparison tree.  For each such
back-edge ``P`` writing state ``S``, re-point ``P -> dispatcher`` onto
``route(S)`` (the routed handler), or onto the dispatcher's default
(shared-return) block when ``S`` routes to the exit/STOP/default.  The function
prologue's dispatcher edge is bridged to ``route(initial_state)``.

Anchoring on back-edges (not on the dispatcher's routed *targets*) is robust to
handlers that share suffixes or chain through one another's entry blocks: those
interior fall-throughs are left as natural control flow and only the dispatcher
back-edge is rewritten.  Once every back-edge is re-pointed, the dispatcher block
becomes unreachable and IDA DCEs it (with the state-var writes, whose only reader
was the dispatcher comparison).  Explicit state-var DSE is therefore not emitted
here unless a later verification shows residual reads.

Portable transforms-layer: consumes a ``FlowGraph`` + ``IntervalDispatcher``;
emits ``GraphModification`` values compiled to a ``PatchPlan``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
import re
import hashlib

from d810.analyses.control_flow.branch_witness import (
    BranchWitnessAbstain,
    BranchWitnessConflict,
    BranchWitnessRow,
    ExactBranchWitness,
    resolve_exact_branch_witness,
    static_witness_for_state,
)
from d810.analyses.control_flow.concrete_state_route import (
    ConcreteStateRoute,
    resolve_concrete_state_route,
)
from d810.analyses.control_flow.branch_witness_provider import (
    block_has_unresolved_indirect_state_store,
    indirect_state_store_branch_witness,
)
from d810.analyses.control_flow.graph_checks import (
    check_effectful_reachability_preserved,
    effectful_loss_coordinates,
)
from d810.analyses.control_flow.effect_branch_exclusion import (
    ExactStateBranchEffectExclusion,
    build_exact_state_branch_effect_exclusion,
)
from d810.analyses.control_flow.detached_handler_island import (
    AppliedDetachedSnippetDirectBoundaryPort,
    AppliedDetachedSnippetConditionalBoundaryPort,
    DetachedSnippetBoundaryPortOwner,
    DetachedSnippetConditionalBoundaryPort,
)
from d810.analyses.control_flow.minimal_state_recovery import (
    CandidatePrefixStatus,
    CandidateScopedPrefixAuthority,
    HandlerTransition,
    StateWriteTransition,
    TransitionArm,
    _route_u32_state_through_decision_dag,
    _exact_state_normalizer_step,
    _fresh_load_leaf_transition_has_direct_entry,
    _has_exact_current_direct_state_write,
    _is_exact_u32_literal_state_move,
    _is_weak_region_seeded_interval_state,
    _unique_current_physical_u32_state_move,
    _revalidate_candidate_scoped_prefix_authority,
    _candidate_prefix_selects_root,
    _resolved_dispatcher_target,
    _observe_current_u32_decision_forest,
    _CurrentU32DecisionForestStatus,
    TransitionProof,
    _source_local_constant_register_write,
    _is_goto_insn,
    _is_nop_insn,
    block_has_live_carrier_write,
    collect_candidate_prefix_alternate_corridor_proofs,
    recover_handler_transitions,
    enrich_native_bound_transition_routes,
    _native_bound_physical_state_write_witness,
    _native_bound_route_receipt_index,
    _unique_native_bound_receipt,
    resolve_materialized_handler_exit_states,
    resolve_materialized_handler_transition_targets,
    recover_state_write_transitions_via_partitioned_fixpoint,
    route_current_u32_decision_forest,
    observe_candidate_scoped_prefix_authority,
    transition_uses_terminal_stack_alias_guard,
    resolve_materialized_indirect_transfer_targets,
    _completed_route_fact_matches_transition,
    _storage_dest_locator,
    build_current_u32_decision_forest,
    ExactU32DispatcherRouteReceipt,
    IntervalHandlerLeafReplayCatalog,
)
from d810.analyses.control_flow.semantic_transition import (
    NativeBoundRouteBindingEvidence,
    NativeBoundTransitionRoute,
)
from d810.analyses.control_flow.dispatcher_resolution import (
    InitialStateWriteWitness,
    StateDispatcherMap,
    bind_initial_state_write_witness,
)
from d810.analyses.control_flow.interval_map import IntervalDispatcher, IntervalRow
from d810.analyses.control_flow.route_exactness import (
    dispatcher_written_state_set,
    is_exact_route_interval,
)
from d810.analyses.control_flow.condition_chain_model import (
    ConditionChainRouteEndpointKind,
    ConditionChainRouteEvidence,
)
from d810.analyses.control_flow.predecessor_dispatcher_target import (
    resolve_predecessor_dispatcher_target,
)
from d810.analyses.control_flow.semantic_route_evidence import (
    CanonicalSemanticEvidence,
    CanonicalSemanticEvidenceProductionContext,
    build_canonical_semantic_evidence,
    canonical_semantic_evidence_from_proofs,
    route_join_binding,
    SemanticRouteFact,
    SemanticRouteFactKind,
    SemanticPartitionMemberReplacementWitness,
    StatePartitionGroupWitness,
    StatePartitionMemberWitness,
    semantic_route_proof_kind_for_fact,
    SemanticRouteProof,
    SemanticRouteProofKind,
    SemanticRouteShape,
    SemanticRouteDestination,
    SemanticEdgeRole,
    SemanticStateWriteProof,
    SemanticTerminalDeliveryProof,
    SemanticReturnValueTransportProof,
    SemanticCorridorPoint,
    SemanticRecoveredStateWriteWitness,
    DecisionDagRouteWitness,
    DecisionDagComparisonWitness,
    SemanticDagEndpointKind,
    SemanticLogicalDagEndpoint,
    StatePartitionSwitchTableWitness,
)
from d810.analyses.control_flow.logical_route_endpoint import (
    is_exact_logical_function_exit_shape,
)


from d810.analyses.control_flow.materialized_indirect_transfer import (
    MaterializedIndirectTransfer,
    MaterializedStateRoute,
    condition_code_predicate,
    find_unique_target_entry_block,
    is_conditional_handler_bridge_kind,
    lookup_state_keyed_transfer_target,
    plan_resolver_proven_indirect_call_neutralizations,
    unique_materialized_equality_target_eas,
)
from d810.analyses.control_flow.native_preanalysis_session import (
    BootstrapRouteBindingEvidence,
)
from d810.analyses.control_flow.route_predicate import (
    DecisionDag,
    satisfying_set,
)
from d810.analyses.control_flow.route_comparison import (
    current_u32_route_comparison,
    exact_u32_xdu_namespace_bridge,
)
from d810.analyses.control_flow.residual_entry_bridge import EntryBridgeEvidence
from d810.analyses.control_flow.state_machine_analysis import (
    _is_stop_block,
    run_snapshot_constant_fixpoint,
)
from d810.analyses.control_flow.switch_table_analysis import (
    analyze_switch_table_at_dispatcher,
    exact_u32_switch_case_routes,
)
from d810.capabilities.dispatcher import RouterKind, TableProvenance
from d810.analyses.control_flow.state_carrier import (
    ExactStateTransformFeeder,
    expected_u32_state_identities,
    observes_u32_carrier_feeder_candidate,
    prove_exact_u32_carrier_state_write,
    prove_exact_u32_state_transform_feeder,
)
from d810.analyses.value_flow import (
    LOOP_PREDICATE_VALUE_FACT_TYPE,
    OBSERVABLE_OUTPUT_FACT_TYPE,
    POINTS_TO_FACT_TYPE,
    SCALAR_REPLACEMENT_FACT_TYPE,
    SYMBOLIC_EXPRESSION_FACT_TYPE,
    project_value_flow_facts,
)
from d810.core import logging
from d810.core.native_preanalysis_key import NativePreanalysisKey
from d810.core.runtime_identity import RuntimeAuthorityRef
from d810.core.observability_unflat import note_unflat_counters
from d810.core.typing import Mapping
from d810.core.observability_preanalysis import (
    observe_branch_witness_decisions,
    observe_exit_path_shortcut_decisions,
)
from d810.ir.block_identity import (
    NativeEaInterval,
    SnapshotBlockCoordinate,
    StableBlockIdentity,
    block_label,
    snapshot_block_coordinate_from_snapshot,
    stable_block_identity_semantic_anchor,
)
from d810.ir.flowgraph import (
    BlockKind,
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    OperandKind,
)
from d810.ir.expressions import ValueOpKind
from d810.ir.graph_fingerprint import InsnRecord, _instruction_projection
from d810.ir.maturity import MaturityEnvelope
from d810.ir.varnode import Space, Varnode
from d810.ir.insn_projection import (
    operand_kinds,
    operand_storages,
    project_instruction_effect_sites,
)
from d810.ir.semantics import ControlTransferKind, PredicateKind
from d810.ir.storage_identity import StorageIdentity, StorageIdentityKind, storage_identity_from_mop_snapshot
from d810.transforms.exit_path_liveness_policy import (
    block_defined_variables,
    exit_path_blocks_live_violations,
    evaluate_exit_path_shortcut,
    live_in_variables,
)
from d810.transforms.graph_modification import (
    CanonicalizeJumpTableCaseOverlap,
    ConvertToGoto,
    EdgeRedirectViaPredSplit,
    LowerConditionalStateTransition,
    NopInstructions,
    PreserveLivePredicateCondition,
    RedirectBranch,
    RedirectGoto,
    RetargetOutputStore,
    ScalarizeLocalAliasAccess,
    SyntheticCounterBoundCondition,
    SyntheticRegisterNonzeroCondition,
    SyntheticStackValueEqualsCondition,
    ZeroStateWrite,
)
from d810.transforms.plan import (
    PatchPlan,
    compile_patch_plan,
)
from d810.transforms.cfg_transaction import LogicalBlockRef, NativeBlockRef
from d810.transforms.edit_simulator import project_patch_plan
from d810.transforms.exit_path_effect_emission import (
    plan_state_exit_path_effect_lowerings,
)
from d810.transforms.dispatcher_corridor_coverage import (
    analyze_dispatcher_corridor_coverage,
    build_detached_dead_handler_component_analysis,
    build_dispatcher_removal_forecast,
    forecast_terminal_switch_cycle_break,
)
from d810.transforms.use_def_redirect_filter import (
    audit_use_def_severances,
    severance_bail_enabled,
)
from d810.transforms.unflatten_authority.ids import content_id
from d810.transforms.unflatten_authority.producer_api import (
    BootstrapEntryRouteForecast,
    ConcreteEntryRouteForecast,
    ConditionalEntryBridgeForecast,
    ConditionalArmRouteForecast,
    adapt_conditional_entry_route,
    adapt_conditional_arm_route,
    adapt_native_bound_transition_route,
    adapt_state_transition_route,
    build_source_identity_catalog,
    build_use_def_fragment_witness,
    derive_authoritative_handler_serials,
    is_unowned_structural_logical_stop,
    native_instruction_origins,
    resolve_concrete_entry_route,
    resolve_bootstrap_entry_route,
    TransitionRouteSelectionIndex,
)
from d810.transforms.unflatten_authority.proposal import (
    attach_typed_proposal,
    canonical_redirect_manifest,
    _entry_liveness_route_proof_rejection_detail,
)
from d810.transforms.unflatten_authority.model import (
    EntryEndpointLivenessForecast,
    EntryEndpointLivenessReason,
    canonical_cfg_ref_order,
)

logger = logging.getLogger("d810.transforms.minimal_unflatten_emit")


@dataclass(frozen=True, slots=True)
class _PlannedEntryEndpointLiveness:
    """Private planner carrier for a no-provider live-safe entry redirect."""

    state: int
    entry_predecessor_serial: int
    dispatcher_serial: int
    replacement_serial: int
    exit_path_serials: tuple[int, ...]
    cut_exit_path_uses: bool
    initial_state_write_witness: InitialStateWriteWitness | None = None


def _entry_liveness_exit_path_blocks(
    proposed_blocks: tuple[int, ...],
    dispatcher_serial: int,
) -> tuple[int, ...]:
    """Close no-provider liveness evidence over the redirected old target."""

    return tuple(sorted({
        int(dispatcher_serial),
        *(int(serial) for serial in proposed_blocks),
    }))


@dataclass(frozen=True, slots=True)
class _LoopGuardTerminalDeliveryForecast:
    """Immutable raw source receipt for one terminal-delivery redirect."""

    source_serial: int
    old_target: int
    new_target: int
    state_identity: StorageIdentity
    state_write: InsnRecord
    state_constant: int
    decision_dag_witness: DecisionDagRouteWitness
    exit_entry_serial: int
    return_move: InsnRecord
    return_source_identity: StorageIdentity
    return_destination_identity: StorageIdentity
    carrier_serial: int
    carrier_xdu: InsnRecord
    logical_exit_serial: int

    def __post_init__(self) -> None:
        if any(type(value) is not int or value < 0 for value in (
            self.source_serial, self.old_target, self.new_target,
            self.exit_entry_serial, self.carrier_serial, self.logical_exit_serial,
        )):
            raise ValueError("loop-guard terminal forecast requires exact non-negative coordinates")
        if (
            not isinstance(self.state_identity, StorageIdentity)
            or type(self.state_write) is not InsnRecord
            or not isinstance(self.decision_dag_witness, DecisionDagRouteWitness)
            or type(self.return_move) is not InsnRecord
            or not isinstance(self.return_source_identity, StorageIdentity)
            or not isinstance(self.return_destination_identity, StorageIdentity)
            or type(self.carrier_xdu) is not InsnRecord
        ):
            raise TypeError("loop-guard terminal forecast requires typed source evidence")
        if type(self.state_constant) is not int or not 0 <= self.state_constant <= 0xFFFFFFFF:
            raise ValueError("loop-guard terminal forecast requires exact U32 state")
        if (
            self.decision_dag_witness.state_identity != self.state_identity
            or self.decision_dag_witness.state_constant != self.state_constant
            or self.decision_dag_witness.entry_serial != self.old_target
            or self.exit_entry_serial != self.new_target
        ):
            raise ValueError("loop-guard terminal forecast has inconsistent DAG coordinates")

TERMINAL_CARRIER_CONVERGENCE_METADATA = "terminal_carrier_convergence"
TERMINAL_CARRIER_CONVERGENCE_REASON_METADATA = "terminal_carrier_convergence_reason"


@dataclass(frozen=True, slots=True)
class _DispatcherRemovalIntent:
    """Producer-owned eligibility for transaction corridor validation."""

    exists: bool
    reason: str


def _dispatcher_removal_intent(
    projected_graph: FlowGraph,
    coverage,
    dispatcher_entry_serial: int,
) -> _DispatcherRemovalIntent:
    """Classify projected dispatcher-removal intent without source candidates."""

    if type(projected_graph) is not FlowGraph:
        raise TypeError("projected dispatcher graph must be FlowGraph")
    if type(dispatcher_entry_serial) is not int:
        raise TypeError("dispatcher entry serial must be int")
    entry_serial = projected_graph.entry_serial
    if type(entry_serial) is not int or entry_serial not in projected_graph.blocks:
        raise ValueError("projected graph entry is missing or invalid")

    reachable: set[int] = set()
    pending = [entry_serial]
    while pending:
        serial = pending.pop()
        if serial in reachable:
            continue
        block = projected_graph.blocks.get(serial)
        if block is None:
            raise ValueError("projected traversal reached missing block")
        successors = getattr(block, "succs", None)
        if type(successors) is not tuple:
            raise ValueError("projected block successors are malformed")
        reachable.add(serial)
        for successor in successors:
            if type(successor) is not int:
                raise ValueError("projected block successor is malformed")
            if successor not in projected_graph.blocks:
                raise ValueError("projected block successor is missing")
            if successor not in reachable:
                pending.append(successor)

    if dispatcher_entry_serial not in projected_graph.blocks:
        return _DispatcherRemovalIntent(True, "dispatcher_absent")
    if dispatcher_entry_serial not in reachable:
        return _DispatcherRemovalIntent(True, "dispatcher_unreachable")
    if coverage.cycle_break is not None:
        return _DispatcherRemovalIntent(True, "terminal_cycle")
    if coverage.detached_dead_handler_component is not None:
        return _DispatcherRemovalIntent(True, "detached_component")
    return _DispatcherRemovalIntent(False, "dispatcher_reachable")


__all__ = [
    "ConditionalStateTransitionCandidate",
    "emit_minimal_unflatten",
    "build_state_write_redirects",
    "build_conditional_arm_redirects",
    "build_exact_terminal_state_route_redirects",
    "build_materialized_state_route_redirects",
    "build_source_keyed_handler_redirects",
    "build_materialized_conditional_handler_bridges",
    "build_stack_carried_state_selector_lowerings",
    "build_resolver_proven_indirect_call_neutralizations",
    "build_shared_merge_conditional_redirects",
    "build_loop_guard_exit_redirects",
    "build_folded_loop_guard_lowerings",
    "build_folded_loop_guard_transitions",
    "build_local_alias_scalarizations",
    "build_output_store_retargets",
    "build_loop_carrier_latch_redirects",
    "build_loop_carrier_guard_lowerings",
    "build_loop_carrier_guard_transitions",
    "lower_conditional_transition_candidates",
    "TERMINAL_CARRIER_CONVERGENCE_METADATA",
    "TERMINAL_CARRIER_CONVERGENCE_REASON_METADATA",
]


@dataclass(frozen=True, slots=True)
class ConditionalStateTransitionCandidate:
    """One first-class conditional state edge in the interval-spine model.

    ``minimal_unflatten_emit`` deliberately avoids materializing the historical
    StateDag, but it still needs the same semantic vocabulary: a source block owns
    a ``CONDITIONAL_TRANSITION`` whose true/false arms route to two state-machine
    successors.  Producers recover evidence; this DTO is the boundary between
    evidence recovery and backend mutation lowering.
    """

    source_serial: int
    old_dispatcher_serial: int
    rewrite_from_ea: int
    condition_operand: object
    false_target_serial: int
    true_target_serial: int
    proof_id: str | None = None
    reason: str = "conditional_state_transition"
    suppressed_redirect_sources: frozenset[int] = frozenset()
    edge_kind: str = "CONDITIONAL_TRANSITION"


@dataclass(frozen=True, slots=True)
class ConditionalEntryBridgePlan:
    """One atomic conditional entry-tree or forest selection forecast."""

    forecasts: tuple[ConditionalEntryBridgeForecast, ...]
    root_source_serials: tuple[int, ...]


def lower_conditional_transition_candidates(
    candidates: (
        tuple[ConditionalStateTransitionCandidate, ...]
        | list[ConditionalStateTransitionCandidate]
    ),
) -> tuple[list[object], set[int]]:
    """Lower semantic conditional transitions to backend mutation primitives."""
    lowerings: list[object] = []
    suppressed: set[int] = set()
    for candidate in candidates:
        if candidate.edge_kind != "CONDITIONAL_TRANSITION":
            continue
        lowerings.append(
            LowerConditionalStateTransition(
                source_serial=int(candidate.source_serial),
                old_dispatcher_serial=int(candidate.old_dispatcher_serial),
                rewrite_from_ea=int(candidate.rewrite_from_ea),
                condition_operand=candidate.condition_operand,
                false_target_serial=int(candidate.false_target_serial),
                true_target_serial=int(candidate.true_target_serial),
                proof_id=candidate.proof_id,
                reason=candidate.reason,
            )
        )
        suppressed.update(int(src) for src in candidate.suppressed_redirect_sources)
    return lowerings, suppressed


def _carrier_return_via_routes(
    flow_graph,
    transitions: tuple[StateWriteTransition, ...],
    *,
    disp: int,
    state_var_stkoff: int | None,
    default_target: int | None,
) -> dict[int, int]:
    """Map each carrier-bearing shared ``via_block`` -> its single exit route.

    A predecessor-partitioned ``via_block`` is normally pure state-glue and the
    emitter bypasses it; but a conditional handler whose arms converge on one
    shared block can carry a LIVE non-state assignment (the Approov ``v4 = a1``
    carrier).  That carrier is the function's RETURN value -- live only on the arm
    whose state routes to the exit -- so the return must flow THROUGH the carrier
    block.  This identifies, for each such block, the single exit route to which it
    should be redirected (keeping the return arm's edge into it intact while the
    loop-continue arms bypass).

    A via_block qualifies only when: it is the canonical shared-glue shape (single
    successor == dispatcher), it carries a live non-state write, AND exactly one
    distinct exit route is needed across its return arms.  When no return arm
    exists, or the return arms route to two different exits, the block is omitted
    and falls back to the plain bypass (byte-identical to the pre-change path).
    Returns ``{}`` when ``state_var_stkoff`` is unknown.
    """
    if state_var_stkoff is None:
        return {}
    # via_block -> set of distinct return routes its live-carrier arms need.  The
    # carrier is the function's RETURN value, so the arm that must keep it is the
    # one whose route reaches an ACTUAL function return (a STOP terminal) -- NOT the
    # one whose ``is_return`` flag is set merely because it routes to the
    # dispatcher's default/gap target (which loops back; the Approov 0xF6A1E handler
    # doubles as the gap target so is_return is True there but it does not return).
    # ``_routes_to_function_return`` is the precise discriminator.
    candidate: dict[int, set[int]] = {}
    blocked: set[int] = set()
    for transition in transitions:
        vb = transition.via_block
        if vb is None:
            continue
        vbi = int(vb)
        if vbi in blocked:
            continue
        route = transition.target_handler
        if route is None and transition.is_return:
            route = default_target
        if route is None:
            continue  # unresolved arm -- leave to the bypass
        if not _routes_to_function_return(flow_graph, int(route), disp=int(disp)):
            continue  # a continue / default-gap arm, not a real return -- skip
        vb_block = flow_graph.get_block(vbi)
        if vb_block is None:
            blocked.add(vbi)
            candidate.pop(vbi, None)
            continue
        if tuple(int(s) for s in vb_block.succs) != (int(disp),):
            blocked.add(vbi)
            candidate.pop(vbi, None)
            continue
        if not block_has_live_carrier_write(vb_block, int(state_var_stkoff)):
            blocked.add(vbi)
            candidate.pop(vbi, None)
            continue
        candidate.setdefault(vbi, set()).add(int(route))
    return {
        vbi: next(iter(routes))
        for vbi, routes in candidate.items()
        if vbi not in blocked and len(routes) == 1
    }


def _routes_to_function_return(
    flow_graph, start: int, *, disp: int, bound: int = 16
) -> bool:
    """``True`` if ``start`` reaches a STOP/return terminal without re-entering the
    dispatcher (a bounded forward walk).

    Distinguishes a real exit handler (reaches a function return) from the
    dispatcher's default/gap target, which routes back through the dispatcher and
    so loops rather than returning.  Used to pick the carrier-return arm: the
    carrier is the return value, so it must flow through the block whose route
    actually terminates the function.
    """
    seen: set[int] = set()
    stack = [int(start)]
    steps = 0
    while stack and steps < bound:
        steps += 1
        cur = stack.pop()
        if cur in seen or cur == disp:
            continue
        seen.add(cur)
        block = flow_graph.get_block(cur)
        if block is None:
            continue
        succs = tuple(int(s) for s in block.succs)
        if not succs or _is_stop_block(block):
            return True  # a terminal/return reached
        for s in succs:
            if s == disp:
                # this path loops back to the dispatcher -- not a return path, but
                # other successors may still terminate, so keep scanning them.
                continue
            if s not in seen:
                stack.append(s)
    return False


def _return_redirect_target(
    flow_graph, target_handler: int | None, *, default_target: int | None
) -> int | None:
    """Pick the redirect target for a ``is_return`` back-edge.

    A return transition is ``_classify``'d True in three cases (see
    :func:`recover_state_write_transitions`):

    * the routed target IS the dispatcher's ``default_target`` (catch-all),
    * the routed target is an actual STOP/return block, or
    * the state is unresolved (``target_handler is None``).

    The historical emit collapsed all three onto ``default_target`` — correct for
    the hodur / approov shape where the catch-all default IS the function's
    return/STOP block.  But a flattened chain can route its EXIT state via an
    EXPLICIT map row to a STOP block (``0xBFF7ACB5 -> 126``) while ``default_target``
    is a SEPARATE catch-all that loops back to the dispatcher; collapsing onto that
    catch-all stranded the terminal output write inside a ``while(1)`` (no exit
    edge, ``returns=0``).  When the routed ``target_handler`` is itself a STOP block
    DISTINCT from ``default_target``, redirect the back-edge straight onto that STOP
    so the function actually returns (ticket llr-gpt3).

    Behaviour-neutral for the existing corpus: when ``target_handler`` is None /
    equals ``default_target`` / is not a STOP block, this returns ``default_target``
    exactly as before.
    """
    if (
        target_handler is not None
        and (default_target is None or int(target_handler) != int(default_target))
        and _is_stop_block(flow_graph.get_block(int(target_handler)))
    ):
        return int(target_handler)
    return default_target


def _exact_state_carrier_native_redirect_target(
    flow_graph,
    transition: StateWriteTransition,
) -> tuple[bool, int | None]:
    """Return one typed carrier's native destination, or a sealed abstention.

    A coarse recovery pass may still label a transition as ``is_return`` after
    the exact carrier proof has bound its concrete native destination.  The
    logical function-exit sibling in that proof is closure evidence only; it
    must never replace the carrier destination through ``default_target``.

    The boolean distinguishes an ordinary non-carrier transition from a stale
    or malformed typed carrier.  The latter returns ``(True, None)`` so the
    emitter fails closed instead of falling back to generic return routing.
    """

    fact = transition.semantic_route_fact
    if fact is None or fact.kind is not SemanticRouteFactKind.STATE_CARRIER:
        return False, None
    if not _completed_route_fact_matches_transition(fact, transition):
        return True, None
    target_serial = int(fact.target_serial)
    target = flow_graph.get_block(target_serial)
    if (
        target is None
        or is_exact_logical_function_exit_shape(target)
        or not _block_has_stable_native_anchor(target)
    ):
        return True, None
    return True, target_serial


def _is_exact_return_dag_with_logical_exit(
    flow_graph,
    transition: StateWriteTransition,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
) -> bool:
    """Whether one return redirect has a complete typed logical-DAG closure.

    A return row normally has no route authority because generic terminal
    routing is only a structural fallback.  The narrow exception is a completed
    decision-DAG fact whose selected executable destination remains native and
    whose sibling is the exact logical function exit admitted by the same
    canonical witness.  The logical endpoint therefore closes the selected
    route claim without becoming a redirect target itself.
    """

    if not transition.is_return:
        return False
    fact = transition.semantic_route_fact
    if (
        fact is None
        or fact.kind is not SemanticRouteFactKind.DECISION_DAG
        or not _completed_route_fact_matches_transition(fact, transition)
        or fact.decision_dag_witness is None
        or transition.target_handler is None
    ):
        return False
    target_serial = int(transition.target_handler)
    target = flow_graph.get_block(target_serial)
    if (
        type(block_refs_by_serial.get(target_serial)) is not NativeBlockRef
        or target is None
        or not _block_has_stable_native_anchor(target)
    ):
        return False
    logical_endpoints = dict(_logical_function_exit_endpoints(
        flow_graph, block_refs_by_serial,
    ))
    if not logical_endpoints:
        return False
    path_serials = frozenset(
        int(serial) for serial in fact.decision_dag_witness.path_serials
    )
    state = int(fact.state_constant) & 0xFFFFFFFF
    for witness in fact.decision_dag_witness.comparisons:
        if int(witness.serial) not in path_serials:
            continue
        comparison = witness.comparison
        selected_true = satisfying_set(
            32, comparison.op, int(comparison.const),
        ).contains(state)
        selected_serial = int(
            comparison.true_target if selected_true else comparison.false_target
        )
        sibling_serial = int(
            comparison.false_target if selected_true else comparison.true_target
        )
        endpoint = logical_endpoints.get(sibling_serial)
        if (
            selected_serial == target_serial
            and endpoint is not None
            and int(endpoint.serial) == sibling_serial
        ):
            return True
    return False


def _native_terminal_alias_entry(
    flow_graph,
    target_handler: int | None,
    aliases: Mapping[int, int],
) -> int | None:
    """Return the unique current native GOTO entry for a logical STOP route.

    Decision-DAG routing deliberately follows pure GOTO aliases through the
    canonical Hex-Rays STOP block.  That is the right semantic leaf, but the
    STOP has no native address and therefore cannot anchor Stage C's native CFG
    contract.  For an explicitly opted-in native-persistence run, retain the
    first exact alias on that same route.  Every alias edge is replayed against
    the current reciprocal CFG and must remain a control-only GOTO.
    """

    if target_handler is None:
        return None
    target = int(target_handler)
    if not _is_stop_block(flow_graph.get_block(target)):
        return target
    current_aliases = {int(source): int(destination) for source, destination in aliases.items()}
    if not current_aliases:
        return target

    alias_destinations = frozenset(current_aliases.values())
    roots = []
    for source in sorted(current_aliases):
        if source in alias_destinations:
            continue
        current = source
        seen: set[int] = set()
        while current in current_aliases and current not in seen:
            seen.add(current)
            destination = int(current_aliases[current])
            block = flow_graph.get_block(current)
            destination_block = flow_graph.get_block(destination)
            if block is None or destination_block is None:
                break
            native_ea = int(block.native_start_ea or block.start_ea)
            semantic = tuple(
                instruction
                for instruction in block.insn_snapshots
                if instruction.kind is not InsnKind.NOP
            )
            exact_goto = bool(
                (not semantic and block.tail_kind is InsnKind.GOTO)
                or (
                    len(semantic) == 1
                    and semantic[0].kind is InsnKind.GOTO
                    and not semantic[0].is_call
                )
            )
            if (
                not 0 < native_ea < 0xFFFFFFFFFFFFFFFF
                or tuple(int(item) for item in block.succs) != (destination,)
                or current not in tuple(int(item) for item in destination_block.preds)
                or not exact_goto
            ):
                break
            current = destination
        else:
            if current == target:
                roots.append(source)
    return roots[0] if len(roots) == 1 else target


def _exact_native_terminal_redirect_target(
    flow_graph,
    target_handler: int | None,
) -> int | None:
    """Map an exact native epilogue target onto the MBA's canonical STOP."""
    if target_handler is None:
        return None
    target = flow_graph.get_block(int(target_handler))
    if target is None or target.nsucc != 0:
        return int(target_handler)
    if _is_stop_block(target):
        return int(target_handler)
    stop_targets = {
        int(serial)
        for serial, block in flow_graph.blocks.items()
        if _is_stop_block(block)
    }
    return next(iter(stop_targets)) if len(stop_targets) == 1 else int(target_handler)


def _writes_storage(
    instruction: InsnSnapshot, stkoff: int | None, register: int | None,
) -> bool:
    """Whether ``instruction`` directly writes the given stack or register slot."""

    destination = instruction.d
    if destination is None or instruction.is_assert:
        return False
    if destination.kind is OperandKind.STACK:
        start, wanted = destination.stkoff, stkoff
    elif destination.kind is OperandKind.REGISTER:
        start, wanted = destination.reg, register
    else:
        return False
    if start is None or wanted is None:
        return False
    return int(start) <= int(wanted) < int(start) + max(1, int(destination.size))


def _last_state_write(
    block: object, state_var_stkoff: int | None, state_var_reg: int | None,
) -> InsnSnapshot | None:
    """Return the last instruction in ``block`` that writes the state variable."""

    return next(
        (
            instruction for instruction in reversed(block.insn_snapshots)
            if _writes_storage(instruction, state_var_stkoff, state_var_reg)
        ),
        None,
    )


def _written_state(write: InsnSnapshot | None) -> int | None:
    """Return the literal state stored by ``write``, if it stores one."""

    if write is None or write.kind is not InsnKind.MOV:
        return None
    value = _mop_number_value(write.l)
    return None if value is None else int(value) & 0xFFFFFFFF


def _successors_after_redirects(
    flow_graph: FlowGraph, modifications: Iterable[object],
) -> dict[int, set[int]]:
    """Return every block's successors once the planned redirects are applied."""

    successors = {
        int(serial): {int(target) for target in block.succs}
        for serial, block in flow_graph.blocks.items()
    }
    for modification in modifications:
        if isinstance(modification, (RedirectGoto, RedirectBranch)):
            targets = successors[int(modification.from_serial)]
            targets.discard(int(modification.old_target))
            targets.add(int(modification.new_target))
        elif isinstance(modification, ConvertToGoto):
            successors[int(modification.block_serial)] = {
                int(modification.goto_target)
            }
    return successors


def _changed_state_reentry(
    flow_graph: FlowGraph,
    entry_pred: int,
    dispatcher_entry: int,
    initial_state: int,
    *,
    planned: Iterable[object],
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> int | None:
    """Return a block whose state write re-enters over the prologue edge.

    An edge from the function entry to the dispatcher can also be a loop edge:
    the handlers of an inner state machine return to the outer dispatcher, which
    leads back to the same edge with a new state.  Such an edge must not be
    bound to the initial state, unless the ``planned`` redirects already lead
    those handlers elsewhere.  Writes that the dispatcher cannot reach belong to
    the prologue, whose value initial-state recovery already established.
    """

    successors = _successors_after_redirects(flow_graph, planned)
    revisited: set[int] = set()
    pending = [int(dispatcher_entry)]
    while pending:
        serial = pending.pop()
        if serial not in revisited:
            revisited.add(serial)
            pending.extend(successors.get(serial, ()))
    if int(entry_pred) not in revisited:
        return None
    predecessors: dict[int, list[int]] = {}
    for serial in revisited:
        for target in successors.get(serial, ()):
            predecessors.setdefault(target, []).append(serial)
    pending, seen = [int(entry_pred)], set()
    while pending:
        serial = pending.pop()
        if serial in seen:
            continue
        seen.add(serial)
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        write = _last_state_write(block, state_var_stkoff, state_var_reg)
        if write is None:
            pending.extend(predecessors.get(serial, ()))
        elif _written_state(write) != int(initial_state) & 0xFFFFFFFF:
            return serial
    return None


def _apply_entry_bridge(
    flow_graph,
    dispatcher,
    disp: int,
    first: int,
    initial_state_u: int,
    prologue_preds: set[int],
    state_var_stkoff: int | None,
    branch_witness_map: object | None,
    branch_witness_emu: object | None,
    entry_bridge_exit_path_blocks: tuple[int, ...],
    entry_bridge_requires_witness: bool,
    allow_multi_entry_witness_fallback: bool,
    cut_exit_path_uses: bool,
    entry_endpoint_liveness_carriers: list[_PlannedEntryEndpointLiveness] | None,
    initial_state_write_witness: InitialStateWriteWitness | None,
    _add,
) -> None:
    """Apply entry-bridge redirects, gated on exact branch witness resolution.

    When a ``BranchWitnessMap`` is available, resolve the exact branch witness
    path for ``initial_state_u`` and apply exit-path liveness before shortcutting.
    Abstain / conflict / unsafe exit path preserves CFG (no redirects emitted).
    Witness-required entry bridges fall back to exit-path liveness when no
    provider supplied a map: live stack/register definitions preserve CFG;
    live-safe exit paths keep legacy endpoint shortcutting.
    """
    if branch_witness_map is None:
        if entry_bridge_requires_witness:
            exit_path_blocks = _entry_liveness_exit_path_blocks(
                entry_bridge_exit_path_blocks, int(disp),
            )
            unsafe = exit_path_blocks_live_violations(
                flow_graph,
                exit_path_blocks,
                int(first),
                state_var_stkoff,
                source_blocks=tuple(sorted(int(p) for p in prologue_preds)),
                old_target=int(disp),
                cut_exit_path_uses=cut_exit_path_uses,
            )
            reason = (
                "no_provider_exit_path_liveness_unsafe"
                if unsafe
                else "no_provider_exit_path_live_safe_endpoint"
            )
            _observe_branch_witness_result(
                flow_graph,
                state=initial_state_u,
                dispatcher_entry_block=disp,
                witness_result=BranchWitnessAbstain(reason),
            )
            _observe_exit_path_shortcut_decision(
                flow_graph,
                source_blocks=prologue_preds,
                old_target=disp,
                shortcut_target=first,
                witness_result=BranchWitnessAbstain(reason),
                decision_reason=reason,
                decision_allowed=not unsafe,
                exit_path_blocks=exit_path_blocks,
                live_definitions=tuple(sorted(unsafe)),
            )
            if not unsafe:
                if logger.info_on:
                    logger.info(
                        "unflat entry bridge: LEGACY_ENDPOINT state=0x%X "
                        "reason=%s target=%s exit_path=%s",
                        initial_state_u,
                        reason,
                        _format_block_label(flow_graph, first),
                        _format_block_labels(flow_graph, exit_path_blocks),
                    )
                for entry_pred in sorted(prologue_preds):
                    epblk = flow_graph.get_block(int(entry_pred))
                    if epblk is None:
                        continue
                    if entry_endpoint_liveness_carriers is not None:
                        entry_endpoint_liveness_carriers.append(
                            _PlannedEntryEndpointLiveness(
                                int(initial_state_u), int(entry_pred), int(disp),
                                int(first), exit_path_blocks, bool(cut_exit_path_uses),
                                initial_state_write_witness,
                            )
                        )
                    _add(int(entry_pred), disp, int(first), two_way=(epblk.nsucc == 2))
                return
            if logger.info_on:
                logger.info(
                    "unflat entry bridge: PRESERVED state=0x%X "
                    "reason=%s target=%s exit_path=%s live=%s",
                    initial_state_u,
                    reason,
                    _format_block_label(flow_graph, first),
                    _format_block_labels(flow_graph, exit_path_blocks),
                    sorted(unsafe),
                )
            return
        # No witness required: legacy endpoint-truth shortcut.
        for entry_pred in sorted(prologue_preds):
            epblk = flow_graph.get_block(int(entry_pred))
            if epblk is None:
                continue
            _add(int(entry_pred), disp, int(first), two_way=(epblk.nsucc == 2))
        return

    witness = resolve_exact_branch_witness(
        flow_graph,
        dispatcher,
        initial_state_u,
        state_var_stkoff,
        branch_witness_map=branch_witness_map,
        emu=branch_witness_emu,
    )
    _observe_branch_witness_result(
        flow_graph,
        state=initial_state_u,
        dispatcher_entry_block=disp,
        witness_result=witness,
    )
    decision = evaluate_exit_path_shortcut(
        flow_graph, witness, int(first), state_var_stkoff
    )
    _observe_exit_path_shortcut_decision(
        flow_graph,
        source_blocks=prologue_preds,
        old_target=disp,
        shortcut_target=first,
        witness_result=witness,
        decision_reason=decision.reason,
        decision_allowed=decision.allowed,
        exit_path_blocks=decision.exit_path_blocks,
        live_definitions=decision.live_definitions,
    )
    if not decision.allowed:
        if (
            allow_multi_entry_witness_fallback
            and isinstance(witness, BranchWitnessAbstain)
            and witness.reason == "selected_successor_not_dispatcher_endpoint"
        ):
            exit_path_blocks = _entry_liveness_exit_path_blocks(
                entry_bridge_exit_path_blocks, int(disp),
            )
            unsafe = exit_path_blocks_live_violations(
                flow_graph,
                exit_path_blocks,
                int(first),
                state_var_stkoff,
                source_blocks=tuple(sorted(int(p) for p in prologue_preds)),
                old_target=int(disp),
                cut_exit_path_uses=cut_exit_path_uses,
            )
            _observe_exit_path_shortcut_decision(
                flow_graph,
                source_blocks=prologue_preds,
                old_target=disp,
                shortcut_target=first,
                witness_result=witness,
                decision_reason=(
                    "multi_entry_exact_map_live_safe"
                    if not unsafe
                    else "multi_entry_exact_map_liveness_unsafe"
                ),
                decision_allowed=not unsafe,
                exit_path_blocks=exit_path_blocks,
                live_definitions=tuple(sorted(unsafe)),
            )
            if not unsafe:
                if logger.info_on:
                    logger.info(
                        "unflat entry bridge: MULTI_ENTRY_EXACT state=0x%X "
                        "reason=selected_successor_not_dispatcher_endpoint "
                        "target=%s exit_path=%s",
                        initial_state_u,
                        _format_block_label(flow_graph, first),
                        _format_block_labels(flow_graph, exit_path_blocks),
                    )
                for entry_pred in sorted(prologue_preds):
                    epblk = flow_graph.get_block(int(entry_pred))
                    if epblk is None:
                        continue
                    _add(int(entry_pred), disp, int(first), two_way=(epblk.nsucc == 2))
                return
        if logger.info_on:
            logger.info(
                "unflat entry bridge: PRESERVED state=0x%X reason=%s "
                "target=%s exit_path=%s",
                initial_state_u,
                decision.reason,
                _format_block_label(flow_graph, first),
                _format_block_labels(flow_graph, decision.exit_path_blocks),
            )
        return  # preserve CFG
    for entry_pred in sorted(prologue_preds):
        epblk = flow_graph.get_block(int(entry_pred))
        if epblk is None:
            continue
        _add(int(entry_pred), disp, int(first), two_way=(epblk.nsucc == 2))


def _has_multi_entry_forward_chain(
    transitions: tuple[StateWriteTransition, ...],
    first_handler: int,
    *,
    min_edges: int = 3,
) -> bool:
    """Whether recovered redirects form a non-cyclic chain from the entry target."""

    next_by_source: dict[int, int] = {}
    multi_entry_sources: set[int] = set()
    for transition in transitions:
        if transition.next_state is None or transition.target_handler is None:
            continue
        if transition.is_return:
            continue
        source = int(transition.write_block)
        target = int(transition.target_handler)
        if source == target:
            continue
        next_by_source.setdefault(source, target)
        if transition.via_block is not None:
            multi_entry_sources.add(source)

    seen: set[int] = set()
    current = int(first_handler)
    edges = 0
    used_multi_entry = False
    while current in next_by_source:
        if current in seen:
            return False
        seen.add(current)
        used_multi_entry = used_multi_entry or current in multi_entry_sources
        current = int(next_by_source[current])
        edges += 1
    return used_multi_entry and edges >= min_edges


def _flow_graph_func_ea(flow_graph: object) -> int | None:
    func_ea = getattr(flow_graph, "func_ea", None)
    return _int_or_none(func_ea)


def _format_block_label(flow_graph: object, serial: object | None) -> str:
    try:
        return block_label(flow_graph, None if serial is None else int(serial))  # type: ignore[arg-type]
    except Exception:
        return "blk[?]@?" if serial is None else f"blk[{serial}]@?"


def _format_block_labels(flow_graph: object, serials: object) -> list[str]:
    return [_format_block_label(flow_graph, serial) for serial in serials]  # type: ignore[union-attr]


def _observe_branch_witness_result(
    flow_graph: object,
    *,
    state: int,
    dispatcher_entry_block: int | None,
    witness_result: object,
) -> None:
    func_ea = _flow_graph_func_ea(flow_graph)
    if func_ea is None:
        return
    rows: list[dict[str, object]] = []
    if isinstance(witness_result, tuple):
        for witness in witness_result:
            rows.append(
                {
                    "state": int(getattr(witness, "state")),
                    "dispatcher_entry_block": dispatcher_entry_block,
                    "compare_block": int(getattr(witness, "compare_block")),
                    "predicate": getattr(witness, "predicate", None),
                    "compare_const": getattr(witness, "compare_const", None),
                    "selected_successor": int(getattr(witness, "selected_successor")),
                    "rejected_successors": tuple(
                        int(s) for s in getattr(witness, "rejected_successors", ())
                    ),
                    "target_block": int(getattr(witness, "target_block")),
                    "proof_kind": getattr(witness, "proof_kind", None),
                    "outcome": "accepted",
                    "reason": None,
                    "evidence": getattr(witness, "evidence", None),
                }
            )
    elif isinstance(witness_result, BranchWitnessAbstain):
        rows.append(
            {
                "state": int(state),
                "dispatcher_entry_block": dispatcher_entry_block,
                "outcome": "abstained",
                "reason": witness_result.reason,
            }
        )
    elif isinstance(witness_result, BranchWitnessConflict):
        rows.append(
            {
                "state": int(state),
                "dispatcher_entry_block": dispatcher_entry_block,
                "outcome": "conflict",
                "reason": ";".join(str(r) for r in witness_result.reasons),
            }
        )
    if rows:
        observe_branch_witness_decisions(func_ea=func_ea, rows=tuple(rows))


def _observe_exit_path_shortcut_decision(
    flow_graph: object,
    *,
    source_blocks: set[int],
    old_target: int,
    shortcut_target: int,
    witness_result: object,
    decision_reason: str,
    decision_allowed: bool,
    exit_path_blocks: tuple[int, ...] = (),
    live_definitions: tuple[tuple[str, int], ...] = (),
) -> None:
    func_ea = _flow_graph_func_ea(flow_graph)
    if func_ea is None:
        return
    rejected_successors: list[int] = []
    witness_compare_blocks: list[int] = []
    if isinstance(witness_result, tuple):
        for witness in witness_result:
            witness_compare_blocks.append(int(getattr(witness, "compare_block")))
            rejected_successors.extend(
                int(s) for s in getattr(witness, "rejected_successors", ())
            )
    rows = [
        {
            "source_block": int(source_block),
            "old_target": int(old_target),
            "shortcut_target": int(shortcut_target),
            "witness_compare_blocks": tuple(witness_compare_blocks),
            "exit_path_blocks": tuple(int(b) for b in exit_path_blocks),
            "rejected_successors": tuple(rejected_successors),
            "outcome": "allowed" if decision_allowed else "rejected",
            "reason": decision_reason,
            "live_definitions": tuple(
                {"kind": kind, "value": int(value)} for kind, value in live_definitions
            ),
        }
        for source_block in sorted(source_blocks)
    ]
    if rows:
        observe_exit_path_shortcut_decisions(func_ea=func_ea, rows=tuple(rows))


def _state_predicate_successor_for_value(
    block: object,
    *,
    state_var_stkoff: int,
    value: int,
) -> int | None:
    """Return the successor selected when a state-slot predicate sees ``value``."""

    succs = tuple(int(s) for s in getattr(block, "succs", ()) or ())
    if len(succs) != 2:
        return None
    insns = tuple(getattr(block, "insn_snapshots", ()) or ())
    if not insns:
        return None
    tail = insns[-1]
    if not getattr(tail, "is_conditional_jump", False):
        return None
    left = getattr(tail, "l", None)
    right = getattr(tail, "r", None)
    left_state = int(state_var_stkoff) in _mop_stack_refs(left)
    right_state = int(state_var_stkoff) in _mop_stack_refs(right)
    left_value = _mop_number_value(left)
    right_value = _mop_number_value(right)
    compares_value = (
        left_state and right_value is not None and int(right_value) == int(value)
    ) or (right_state and left_value is not None and int(left_value) == int(value))
    if not compares_value:
        return None
    predicate = getattr(tail, "branch_predicate", None)
    if predicate is PredicateKind.EQ:
        return succs[1]
    if predicate is PredicateKind.NE:
        return succs[0]
    return None


def _terminal_alias_materializer_parent_redirects(
    flow_graph,
    transition: StateWriteTransition,
    *,
    initial_state: int | None,
    state_var_stkoff: int | None,
) -> tuple[tuple[int, int, int], ...]:
    """Retarget infeasible sibling edges through the proven alias materializer.

    A terminal stack-alias proof means ``src -> via`` is the path that sets the
    terminal state-store pointer to the dispatcher state slot before ``via`` stores
    the terminal state and result carrier.  In the nested OLLVM join shape the
    parent is a two-way state predicate with successors ``{src, via}``; for the
    current dispatcher state, only the ``src`` arm is feasible, while the sibling
    ``via`` arm keeps the shared dispatcher fallback alive and structures as a
    residual loop.  When the parent predicate structurally selects ``src`` for the
    recovered initial state, fold the sibling arm back through ``src``.
    """

    if initial_state is None or state_var_stkoff is None:
        return ()
    if not transition_uses_terminal_stack_alias_guard(transition):
        return ()
    vb = transition.via_block
    if vb is None:
        return ()
    src = int(transition.write_block)
    via = int(vb)
    src_block = flow_graph.get_block(src)
    if src_block is None or tuple(int(s) for s in src_block.succs) != (via,):
        return ()
    out: list[tuple[int, int, int]] = []
    for parent_serial in tuple(int(p) for p in getattr(src_block, "preds", ()) or ()):
        parent = flow_graph.get_block(parent_serial)
        if parent is None or int(getattr(parent, "nsucc", 0)) != 2:
            continue
        succs = tuple(int(s) for s in getattr(parent, "succs", ()) or ())
        if set(succs) != {src, via}:
            continue
        selected = _state_predicate_successor_for_value(
            parent,
            state_var_stkoff=int(state_var_stkoff),
            value=int(initial_state),
        )
        if selected != src:
            continue
        out.append((parent_serial, via, src))
    return tuple(out)


def _recover_register_conditional_entry(
    flow_graph,
    dispatcher,
    disp: int,
    *,
    state_var_reg: int,
    materialized_indirect_transfers: tuple[MaterializedIndirectTransfer, ...] = (),
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    materialized_handler_by_state: Mapping[int, int] | None = None,
    condition_chain_handlers: frozenset[int] = frozenset(),
    entry_bridge_evidence: EntryBridgeEvidence | None = None,
) -> list[tuple[int, int, int]]:
    """Recover a prologue conditional carried in a NON-state register.

    Some comparison-tree dispatchers select their initial dispatch state in a
    scratch register while the state var itself carries a non-leaf decoy. The state-var fixpoint
    therefore recovers no leaf arm transition, but the conditional's *values* still
    route through the dispatcher's equality leaves.

    Walk back from the dispatcher through single-predecessor prologue glue to the
    prologue MERGE (the first block with >= 2 prologue-reachable predecessors),
    fold each merge-predecessor's registers with the register-domain fixpoint, and
    for every predecessor whose folded register value is a dispatcher leaf yield
    ``(pred, merge, handler)``. An asymmetric arm containing a range pivot rather
    than a leaf is simply absent from the result --
    the raw-target pass (step 2) owns it. Returns ``[]`` when no register
    conditional feeds the dispatcher, so non-conditional prologues are untouched.
    """
    entry = flow_graph.entry_serial
    # Prologue reachability: blocks reached from the function entry WITHOUT passing
    # through the dispatcher (so handler back-edges never count as prologue paths).
    prologue_reach: set[int] = set()
    stack = [int(entry)]
    while stack:
        s = stack.pop()
        if s in prologue_reach or s == int(disp):
            continue
        blk = flow_graph.get_block(s)
        if blk is None:
            continue
        prologue_reach.add(s)
        stack.extend(int(x) for x in blk.succs if int(x) != int(disp))

    merge: int | None = None
    if entry_bridge_evidence is not None:
        source_store_ea = int(entry_bridge_evidence.source_store_ea)
        anchored_merges = tuple(
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(
                int(instruction.ea) == source_store_ea
                for instruction in block.insn_snapshots
            )
        )
        if len(anchored_merges) != 1:
            return []
        anchored_merge = anchored_merges[0]
        if anchored_merge not in prologue_reach or anchored_merge == int(disp):
            return []
        merge = anchored_merge
    else:
        # Backward glue walk: from the dispatcher, follow the unique
        # prologue-reachable predecessor chain until a merge (>= 2
        # prologue-reachable preds) is found.
        cur = int(disp)
        visited: set[int] = set()
        while True:
            blk = flow_graph.get_block(cur)
            if blk is None:
                return []
            p_reach = [int(p) for p in blk.preds if int(p) in prologue_reach]
            if len(p_reach) >= 2:
                merge = cur
                break
            if len(p_reach) == 1:
                nxt = p_reach[0]
                if nxt in visited:
                    return []
                visited.add(nxt)
                cur = nxt
                continue
            return []  # no merge on the prologue path -> not a conditional entry

    merge_blk = flow_graph.get_block(merge)
    if merge_blk is None:
        return []
    fp = run_snapshot_constant_fixpoint(flow_graph, -1)
    routes: list[tuple[int, int, int]] = []

    def _materialized_target(state: int) -> int | None:
        targets = {
            int(route.target_handler_serial)
            for route in materialized_state_routes
            if (int(route.state_constant) & 0xFFFFFFFF) == (int(state) & 0xFFFFFFFF)
        }
        if len(targets) != 1:
            return None
        target = next(iter(targets))
        if condition_chain_handlers and target not in condition_chain_handlers:
            return None
        return target

    def _exact_equality_target(state: int) -> int | None:
        state_u = int(state) & 0xFFFFFFFF
        candidates: set[int] = set()
        for transfer in materialized_indirect_transfers:
            selector = transfer.selector_state_constant
            compared = transfer.selector_compare_constant
            if selector is None and (
                compared is None
                or (int(compared) & 0xFFFFFFFF) != state_u
                or transfer.condition_code not in (4, 5)
            ):
                continue
            if selector is not None and (int(selector) & 0xFFFFFFFF) != state_u:
                continue
            target = lookup_state_keyed_transfer_target(
                flow_graph,
                transfer,
                state_u,
                state_var_reg=int(state_var_reg),
            )
            if target is None:
                continue
            target_block = flow_graph.get_block(int(target))
            if target_block is None or target_block.kind is BlockKind.EXTERNAL:
                continue
            candidates.add(int(target))
        return next(iter(candidates)) if len(candidates) == 1 else None

    def _portable_handler_target(state: int) -> int | None:
        if not materialized_handler_by_state:
            return None
        target = materialized_handler_by_state.get(int(state) & 0xFFFFFFFF)
        if target is None:
            return None
        target = int(target)
        target_block = flow_graph.get_block(target)
        if target_block is None or target_block.kind is BlockKind.EXTERNAL:
            return None
        if condition_chain_handlers and target not in condition_chain_handlers:
            return None
        return target

    def _resolve_state_target(value: int) -> int | None:
        handler = _exact_equality_target(int(value))
        if handler is None:
            handler = _portable_handler_target(int(value))
        if handler is None:
            # A materialized route is exact resolver evidence.  In particular,
            # it must not be hidden by the dispatcher's raw default/sentinel
            # row when the normalized handler catalogue is intentionally
            # unavailable at this low-level helper boundary.
            handler = _materialized_target(int(value))
        if handler is None:
            handler = dispatcher.lookup(int(value) & 0xFFFFFFFF)
            if (
                handler is not None
                and condition_chain_handlers
                and int(handler) not in condition_chain_handlers
            ):
                handler = None
        return int(handler) if handler is not None else None

    prologue_preds = tuple(
        int(pred) for pred in merge_blk.preds if int(pred) in prologue_reach
    )
    if len(prologue_preds) < 2:
        return []
    pred_register_maps = tuple(fp.out_reg_maps.get(pred, {}) for pred in prologue_preds)
    shared_registers = set(pred_register_maps[0])
    for register_map in pred_register_maps[1:]:
        shared_registers &= set(register_map)

    # Select ONE register across the whole merge.  Choosing the first
    # dispatcher-valued register independently on each predecessor can mix
    # unrelated registers and route both arms to a coincidental state.  A real
    # conditional carrier is present on every arm and changes value across the
    # merge.  If more than one such register proves a different route set, fail
    # closed instead of guessing.
    candidate_route_sets: set[tuple[tuple[int, int, int], ...]] = set()
    for register in sorted(shared_registers):
        values = tuple(
            int(register_map[register]) & 0xFFFFFFFF
            for register_map in pred_register_maps
        )
        if len(set(values)) < 2:
            continue
        register_routes = tuple(
            (pred, int(merge), handler)
            for pred, value in zip(prologue_preds, values)
            for handler in (_resolve_state_target(value),)
            if handler is not None
        )
        if register_routes:
            candidate_route_sets.add(register_routes)

    if len(candidate_route_sets) != 1:
        return []
    routes.extend(next(iter(candidate_route_sets)))
    # Require at least one resolvable arm AND >= 2 prologue arms overall (a genuine
    # conditional); a single prologue arm is the scalar-initial-state case.
    if not routes:
        return []
    if logger.info_on:
        logger.info(
            "unflat register-conditional entry routes: %s",
            [
                (
                    _format_block_label(flow_graph, pred),
                    _format_block_label(flow_graph, merge_serial),
                    _format_block_label(flow_graph, handler),
                )
                for pred, merge_serial, handler in routes
            ],
        )
    return routes


def _strict_one_way_path_enters_region(
    flow_graph,
    start_serial: int,
    region_serials: frozenset[int],
    *,
    state_var_reg: int,
    resolver_cut_endpoint_serials: frozenset[int] = frozenset(),
    max_hops: int = 8,
) -> frozenset[tuple[str, int]] | None:
    """Prove a transparent route and return register defs it bypasses.

    Hex-Rays can split one conditional arm into a one-way trampoline before
    the comparison-tree block.  Optional NOPs, one terminal GOTO, and
    register copies and address formation are structurally transparent.  Their
    destinations are returned so the caller can independently prove they are
    dead at every direct handler target before bypassing them.
    """
    current = int(start_serial)
    region = frozenset(int(serial) for serial in region_serials)
    seen: set[int] = set()
    bypassed_definitions: set[tuple[str, int]] = set()
    for _hop in range(int(max_hops) + 1):
        if current in region:
            return frozenset(bypassed_definitions)
        if current in seen:
            return None
        seen.add(current)
        block = flow_graph.get_block(current)
        if block is None or int(block.nsucc) != 1:
            return None
        semantic_insns = tuple(
            instruction
            for instruction in block.insn_snapshots
            if instruction.kind is not InsnKind.NOP
        )
        goto_insns = tuple(
            instruction
            for instruction in semantic_insns
            if instruction.kind is InsnKind.GOTO
        )
        transparent_moves = tuple(
            instruction
            for instruction in semantic_insns
            if instruction.kind is InsnKind.MOV
            and instruction.l is not None
            and instruction.l.kind in {OperandKind.REGISTER, OperandKind.ADDRESS}
            and instruction.d is not None
            and instruction.d.kind is OperandKind.REGISTER
            and instruction.d.reg is not None
            and int(instruction.d.reg) != int(state_var_reg)
        )
        standard_transparent = (
            len(goto_insns) <= 1
            and len(goto_insns) + len(transparent_moves) == len(semantic_insns)
            and (not goto_insns or semantic_insns[-1] is goto_insns[0])
        )
        if standard_transparent:
            pass
        elif current in resolver_cut_endpoint_serials:
            if len(goto_insns) != 1 or semantic_insns[-1] is not goto_insns[0]:
                return None
            pure_definitions: set[tuple[str, int]] = set()
            for instruction in semantic_insns[:-1]:
                if instruction.kind in {
                    InsnKind.CALL,
                    InsnKind.COND_JUMP,
                    InsnKind.EQUALITY_JUMP,
                    InsnKind.GOTO,
                    InsnKind.INDIRECT_JUMP,
                    InsnKind.RET,
                    InsnKind.STORE,
                    InsnKind.TABLE_JUMP,
                }:
                    return None
                destination = instruction.d
                if (
                    destination is None
                    or destination.kind is not OperandKind.REGISTER
                    or destination.reg is None
                    or int(destination.reg) == int(state_var_reg)
                ):
                    return None
                pure_definitions.add(("reg", int(destination.reg)))
            bypassed_definitions.update(pure_definitions)
        else:
            return None
        successor = int(block.succs[0])
        if goto_insns:
            destination = goto_insns[0].d
            if (
                destination is not None
                and destination.block_ref is not None
                and int(destination.block_ref) != successor
            ):
                return None
        bypassed_definitions.update(
            ("reg", int(instruction.d.reg)) for instruction in transparent_moves
        )
        current = successor
    return None


def _strict_paths_converge_on_indirect_endpoint(
    flow_graph,
    start_serials: tuple[int, ...],
    *,
    state_var_reg: int,
    expected_endpoint_serial: int | None = None,
    max_hops: int = 8,
) -> tuple[frozenset[tuple[str, int]], ...] | None:
    """Prove pure one-way arms converge on one unresolved indirect jump.

    Detached PREOPT snippets can retain the native computed-jump router after
    the state-cell load has already folded into the branch at the snippet
    root.  Bypassing that router is safe only when every arm reaches the same
    terminal indirect jump through NOPs, terminal GOTOs, and register copies.
    Copy destinations are returned for the caller's handler-liveness veto.
    """
    if len(start_serials) < 2:
        return None

    endpoints: list[int] = []
    path_definitions: list[frozenset[tuple[str, int]]] = []
    for start_serial in start_serials:
        current = int(start_serial)
        seen: set[int] = set()
        definitions: set[tuple[str, int]] = set()
        endpoint: int | None = None
        for _hop in range(int(max_hops) + 1):
            if current in seen:
                return None
            seen.add(current)
            block = flow_graph.get_block(current)
            if block is None:
                return None
            semantic_insns = tuple(
                instruction
                for instruction in block.insn_snapshots
                if instruction.kind is not InsnKind.NOP
            )
            if int(block.nsucc) == 0:
                if (
                    len(semantic_insns) != 1
                    or semantic_insns[0].kind is not InsnKind.INDIRECT_JUMP
                ):
                    return None
                endpoint = current
                break
            if int(block.nsucc) != 1:
                return None
            goto_insns = tuple(
                instruction
                for instruction in semantic_insns
                if instruction.kind is InsnKind.GOTO
            )
            register_copies = tuple(
                instruction
                for instruction in semantic_insns
                if instruction.kind is InsnKind.MOV
                and instruction.l is not None
                and instruction.l.kind is OperandKind.REGISTER
                and instruction.d is not None
                and instruction.d.kind is OperandKind.REGISTER
                and instruction.d.reg is not None
                and int(instruction.d.reg) != int(state_var_reg)
            )
            if (
                len(goto_insns) > 1
                or len(goto_insns) + len(register_copies) != len(semantic_insns)
                or (goto_insns and semantic_insns[-1] is not goto_insns[0])
            ):
                return None
            successor = int(block.succs[0])
            if goto_insns:
                destination = goto_insns[0].d
                if (
                    destination is not None
                    and destination.block_ref is not None
                    and int(destination.block_ref) != successor
                ):
                    return None
            definitions.update(
                ("reg", int(instruction.d.reg)) for instruction in register_copies
            )
            current = successor
        if endpoint is None:
            return None
        endpoints.append(endpoint)
        path_definitions.append(frozenset(definitions))

    if len(set(endpoints)) != 1:
        return None
    if expected_endpoint_serial is not None and endpoints[0] != int(
        expected_endpoint_serial
    ):
        return None
    return tuple(path_definitions)


def _applied_resolver_cut_conditional_endpoints(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetConditionalBoundaryPort, ...],
    *,
    router_blocks: frozenset[int],
    state_var_reg: int,
) -> dict[int, frozenset[tuple[str, int]]]:
    """Bind exact applied resolver-cut predicates whose arms enter routers."""
    routers = frozenset(int(serial) for serial in router_blocks)
    endpoints: dict[int, frozenset[tuple[str, int]]] = {}

    def anchored_blocks(anchor_eas: tuple[int, ...]) -> set[int]:
        anchors = {int(ea) for ea in anchor_eas}
        return {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(int(insn.ea) in anchors for insn in block.insn_snapshots)
        }

    for evidence in evidence_rows:
        port = evidence.port
        if (
            port.resolver_kind != "resolver_proven_register_compare_cut"
            or port.logical_source_anchor_ea is not None
            or port.taken_target_ea == port.fallthrough_target_ea
        ):
            continue
        predicate_blocks = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.nsucc) == 2
            and block.insn_snapshots
            and block.insn_snapshots[-1].is_conditional_jump
            and int(block.insn_snapshots[-1].ea) == int(port.predicate_ea)
        }
        taken_targets = anchored_blocks(evidence.taken_target_anchor_eas)
        fallthrough_targets = anchored_blocks(evidence.fallthrough_target_anchor_eas)
        if logger.info_on:
            logger.info(
                "applied resolver-cut conditional candidate: predicate=0x%X "
                "predicate_blocks=%s taken_blocks=%s fallthrough_blocks=%s "
                "taken_router=%s fallthrough_router=%s",
                int(port.predicate_ea),
                [
                    _format_block_label(flow_graph, serial)
                    for serial in sorted(predicate_blocks)
                ],
                [
                    _format_block_label(flow_graph, serial)
                    for serial in sorted(taken_targets)
                ],
                [
                    _format_block_label(flow_graph, serial)
                    for serial in sorted(fallthrough_targets)
                ],
                bool(taken_targets and taken_targets <= routers),
                bool(fallthrough_targets and fallthrough_targets <= routers),
            )
        if (
            len(predicate_blocks) != 1
            or len(taken_targets) != 1
            or len(fallthrough_targets) != 1
        ):
            continue
        endpoint = next(iter(predicate_blocks))
        taken_target = next(iter(taken_targets))
        fallthrough_target = next(iter(fallthrough_targets))
        if (
            taken_target not in routers
            or fallthrough_target not in routers
            or taken_target == fallthrough_target
        ):
            continue
        block = flow_graph.get_block(endpoint)
        assert block is not None
        tail = block.insn_snapshots[-1]
        taken_start = tail.d.block_ref if tail.d is not None else None
        if taken_start is None or int(taken_start) not in block.succs:
            continue
        fallthrough_starts = tuple(
            int(successor)
            for successor in block.succs
            if int(successor) != int(taken_start)
        )
        if len(fallthrough_starts) != 1:
            continue
        taken_proof = _strict_one_way_path_enters_region(
            flow_graph,
            int(taken_start),
            frozenset({taken_target}),
            state_var_reg=int(state_var_reg),
        )
        fallthrough_proof = _strict_one_way_path_enters_region(
            flow_graph,
            fallthrough_starts[0],
            frozenset({fallthrough_target}),
            state_var_reg=int(state_var_reg),
        )
        if taken_proof is None or fallthrough_proof is None:
            if logger.info_on:
                logger.info(
                    "applied resolver-cut conditional abstained: predicate=0x%X "
                    "gate=arm_path taken=%s fallthrough=%s",
                    int(port.predicate_ea),
                    taken_proof is not None,
                    fallthrough_proof is not None,
                )
            continue
        definitions = frozenset({*taken_proof, *fallthrough_proof})
        existing = endpoints.get(endpoint)
        if existing is not None and existing != definitions:
            endpoints.pop(endpoint, None)
            continue
        endpoints[endpoint] = definitions
    return endpoints


def _strict_paths_converge_on_applied_conditional_endpoint(
    flow_graph,
    start_serials: tuple[int, ...],
    endpoint_definitions: Mapping[int, frozenset[tuple[str, int]]],
    *,
    state_var_reg: int,
    max_hops: int = 8,
) -> tuple[frozenset[tuple[str, int]], ...] | None:
    """Prove pure one-way arms converge on one receipt-bound predicate."""
    if len(start_serials) < 2 or not endpoint_definitions:
        return None
    endpoints: list[int] = []
    path_definitions: list[frozenset[tuple[str, int]]] = []
    forbidden_kinds = {
        InsnKind.CALL,
        InsnKind.COND_JUMP,
        InsnKind.EQUALITY_JUMP,
        InsnKind.GOTO,
        InsnKind.INDIRECT_JUMP,
        InsnKind.RET,
        InsnKind.STORE,
        InsnKind.TABLE_JUMP,
    }
    for start_serial in start_serials:
        current = int(start_serial)
        seen: set[int] = set()
        definitions: set[tuple[str, int]] = set()
        endpoint: int | None = None
        for _hop in range(int(max_hops) + 1):
            if current in endpoint_definitions:
                endpoint = current
                definitions.update(endpoint_definitions[current])
                break
            if current in seen:
                return None
            seen.add(current)
            block = flow_graph.get_block(current)
            if block is None or int(block.nsucc) != 1:
                return None
            semantic_insns = tuple(
                instruction
                for instruction in block.insn_snapshots
                if instruction.kind is not InsnKind.NOP
            )
            goto_insns = tuple(
                instruction
                for instruction in semantic_insns
                if instruction.kind is InsnKind.GOTO
            )
            if len(goto_insns) > 1 or (
                goto_insns and semantic_insns[-1] is not goto_insns[0]
            ):
                return None
            for instruction in semantic_insns[:-1] if goto_insns else semantic_insns:
                destination = instruction.d
                if (
                    instruction.kind in forbidden_kinds
                    or destination is None
                    or destination.kind is not OperandKind.REGISTER
                    or destination.reg is None
                    or int(destination.reg) == int(state_var_reg)
                ):
                    return None
                definitions.add(("reg", int(destination.reg)))
            successor = int(block.succs[0])
            if goto_insns:
                destination = goto_insns[0].d
                if (
                    destination is not None
                    and destination.block_ref is not None
                    and int(destination.block_ref) != successor
                ):
                    return None
            current = successor
        if endpoint is None:
            return None
        endpoints.append(endpoint)
        path_definitions.append(frozenset(definitions))
    if len(set(endpoints)) != 1:
        return None
    return tuple(path_definitions)


def _resolver_cut_endpoint_serials(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetDirectBoundaryPort, ...],
    router_blocks: frozenset[int],
) -> frozenset[int]:
    """Imported endpoints whose exact resolver target enters this router."""

    def matching_blocks(anchor_eas: tuple[int, ...]) -> set[int]:
        anchors = {int(ea) for ea in anchor_eas}
        return {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(int(insn.ea) in anchors for insn in block.insn_snapshots)
        }

    endpoints: set[int] = set()
    for evidence in evidence_rows:
        if evidence.port.delivery_mode != "terminal_goto":
            continue
        endpoint_blocks = matching_blocks(evidence.endpoint_anchor_eas)
        target_blocks = matching_blocks(evidence.target_anchor_eas)
        if logger.info_on:
            logger.info(
                "resolver-cut endpoint mapping: source=0x%X endpoint_anchors=%s "
                "endpoint_blocks=%s target=0x%X target_anchors=%s target_blocks=%s",
                int(evidence.port.source_instruction_ea),
                tuple(hex(int(ea)) for ea in evidence.endpoint_anchor_eas),
                tuple(
                    _format_block_label(flow_graph, serial)
                    for serial in sorted(endpoint_blocks)
                ),
                int(evidence.port.target_ea),
                tuple(hex(int(ea)) for ea in evidence.target_anchor_eas),
                tuple(
                    _format_block_label(flow_graph, serial)
                    for serial in sorted(target_blocks)
                ),
            )
        if len(endpoint_blocks) != 1 or len(target_blocks) != 1:
            continue
        endpoint_root = next(iter(endpoint_blocks))
        target_block = next(iter(target_blocks))
        if target_block not in router_blocks:
            continue
        corridor: set[int] = set()
        visiting: set[int] = set()
        memo: dict[int, bool] = {}

        def reaches_exact_target(serial: int) -> bool:
            serial = int(serial)
            if serial == target_block:
                return True
            if serial in memo:
                return memo[serial]
            if serial in visiting or serial in router_blocks or len(corridor) >= 32:
                return False
            block = flow_graph.get_block(serial)
            if block is None or int(block.nsucc) == 0:
                return False
            visiting.add(serial)
            corridor.add(serial)
            valid_path = all(
                reaches_exact_target(int(successor)) for successor in block.succs
            )
            visiting.remove(serial)
            memo[serial] = valid_path
            return valid_path

        if not reaches_exact_target(endpoint_root):
            continue
        endpoints.update(corridor)
    return frozenset(endpoints)


def _resolver_proven_live_terminal_endpoint_serials(
    flow_graph,
    transfers: tuple[MaterializedIndirectTransfer, ...],
    *,
    imported_endpoint_serials: frozenset[int],
) -> frozenset[int]:
    """Return unique live ``ijmp`` endpoints with exact two-arm replay.

    PREOPT import can clone the handler that owns an equality state while the
    original live handler still owns a folded stack predicate.  A detached
    static replay authorizes that original handler only when it names one
    unambiguous live indirect-jump instruction and proves both branch arms.
    Imported resolver-cut endpoints are excluded so clone ownership cannot
    replace the live dispatcher frontier.
    """
    endpoints: set[int] = set()
    for transfer in transfers:
        true_target_ea = transfer.true_target_ea
        false_target_ea = transfer.false_target_ea
        if (
            transfer.resolver_kind != "detached_static_fixpoint"
            or condition_code_predicate(transfer.condition_code) is None
            or true_target_ea is None
            or false_target_ea is None
            or int(true_target_ea) == int(false_target_ea)
            or {int(true_target_ea), int(false_target_ea)}
            != {int(target_ea) for target_ea in transfer.target_eas}
        ):
            continue
        matching = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.serial) not in imported_endpoint_serials
            and any(
                instruction.kind is InsnKind.INDIRECT_JUMP
                and int(instruction.ea) == int(transfer.source_jmp_ea)
                for instruction in block.insn_snapshots
            )
        }
        if len(matching) == 1:
            endpoints.update(matching)
    return frozenset(endpoints)


def _native_stack_carried_choice_owners(
    flow_graph,
    choices: tuple[MaterializedIndirectTransfer, ...],
    *,
    eligible_serials: frozenset[int],
    imported_serials: frozenset[int],
    carrier_vd_stkoffs_by_store_ea: Mapping[int, int],
    native_consumer_serials_by_load_ea: Mapping[int, int],
) -> tuple[
    dict[MaterializedIndirectTransfer, int],
    frozenset[MaterializedIndirectTransfer],
]:
    """Choose the live semantic owner of each native stack-carried choice.

    PREOPT can import the native load/re-entry block as a detached clone while
    LOCOPT keeps the same selector as a connected comparison of the top-level
    stack cell.  At CALLS-pre that comparison can still use a BST threshold;
    state equality appears only after route rewrites.  Prefer exactly one such
    connected folded consumer.  If none exists, retain the unique native
    load-EA owner.  Multiple folded consumers are ambiguous and deliberately
    suppress the choice instead of falling back to a clone.
    """
    owners: dict[MaterializedIndirectTransfer, int] = {}
    folded_owners: set[MaterializedIndirectTransfer] = set()
    eligible = frozenset(int(serial) for serial in eligible_serials)
    imported = frozenset(int(serial) for serial in imported_serials)

    for choice in choices:
        if (
            choice.resolver_kind != "static_stack_carried_state_choice"
            or choice.state_carrier_store_ea is None
            or choice.predicate_true_state is None
            or choice.predicate_false_state is None
        ):
            continue
        store_ea = int(choice.state_carrier_store_ea)
        carrier_stkoff = carrier_vd_stkoffs_by_store_ea.get(store_ea)
        if carrier_stkoff is None:
            continue
        states = frozenset(
            {
                int(choice.predicate_true_state) & 0xFFFFFFFF,
                int(choice.predicate_false_state) & 0xFFFFFFFF,
            }
        )
        if len(states) != 2:
            continue

        live_folded_candidates: set[int] = set()
        for block in flow_graph.blocks.values():
            if (
                int(block.serial) not in eligible
                or int(block.serial) in imported
                or int(block.npred) == 0
                or int(block.nsucc) != 2
                or not block.insn_snapshots
            ):
                continue
            tail = block.insn_snapshots[-1]
            if not tail.is_conditional_jump:
                continue
            stack_operands = tuple(
                operand
                for operand in (tail.l, tail.r)
                if operand is not None
                and operand.kind is OperandKind.STACK
                and operand.stkoff is not None
            )
            number_operands = tuple(
                operand
                for operand in (tail.l, tail.r)
                if operand is not None
                and operand.kind is OperandKind.NUMBER
                and operand.value is not None
            )
            if (
                len(stack_operands) == 1
                and len(number_operands) == 1
                and int(stack_operands[0].stkoff) == int(carrier_stkoff)
            ):
                live_folded_candidates.add(int(block.serial))

        if len(live_folded_candidates) == 1:
            owners[choice] = next(iter(live_folded_candidates))
            folded_owners.add(choice)
            continue
        if live_folded_candidates:
            continue

        native_candidates = {
            int(serial)
            for load_ea in choice.state_carrier_consumer_load_eas
            if (
                (serial := native_consumer_serials_by_load_ea.get(int(load_ea)))
                is not None
                and int(serial) in eligible
                and flow_graph.get_block(int(serial)) is not None
            )
        }
        if len(native_candidates) == 1:
            owners[choice] = next(iter(native_candidates))

    return owners, frozenset(folded_owners)


def build_stack_carried_state_selector_lowerings(
    flow_graph,
    dispatcher,
    *,
    state_var_reg: int | None,
    dispatcher_region_serials: frozenset[int],
    handler_serials: frozenset[int],
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    materialized_indirect_transfers: tuple[MaterializedIndirectTransfer, ...] = (),
    imported_direct_boundary_evidence: tuple[
        AppliedDetachedSnippetDirectBoundaryPort, ...
    ] = (),
    imported_conditional_boundary_evidence: tuple[
        AppliedDetachedSnippetConditionalBoundaryPort, ...
    ] = (),
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None = None,
    handler_entry_eas_by_serial: Mapping[int, int] | None = None,
    state_carrier_vd_stkoffs_by_store_ea: Mapping[int, int] | None = None,
    native_carrier_consumer_serials_by_load_ea: Mapping[int, int] | None = None,
) -> list[object]:
    """Lower a two-valued stack-ferried state at its live handler consumer.

    A prologue diamond may select one of two dispatcher states into a stack
    cell.  Much later, a handler reloads that cell into the register-resident
    state variable and enters the comparison tree.  Recover the two constants
    from the unique reaching-definition diamond and replace the handler's
    router edge with ``stack_cell == state`` routed directly to both handlers.

    The proof is intentionally strict: one cell write in the whole snapshot,
    one canonical two-arm merge, two distinct folded constants, one consumer
    load, and two known handler targets.  Any ambiguity abstains.
    """
    if state_var_reg is None or not dispatcher_region_serials or not handler_serials:
        return []

    state_register = int(state_var_reg)
    router_blocks = frozenset(int(serial) for serial in dispatcher_region_serials)
    resolver_cut_endpoints = _resolver_cut_endpoint_serials(
        flow_graph,
        imported_direct_boundary_evidence,
        router_blocks,
    )
    resolver_proven_terminal_endpoints = (
        _resolver_proven_live_terminal_endpoint_serials(
            flow_graph,
            materialized_indirect_transfers,
            imported_endpoint_serials=resolver_cut_endpoints,
        )
    )
    if logger.info_on and imported_conditional_boundary_evidence:
        logger.info(
            "applied conditional boundary inventory: %s",
            [
                {
                    "predicate": f"0x{int(evidence.port.predicate_ea):X}",
                    "kind": evidence.port.resolver_kind,
                    "logical_source": (
                        None
                        if evidence.port.logical_source_anchor_ea is None
                        else f"0x{int(evidence.port.logical_source_anchor_ea):X}"
                    ),
                }
                for evidence in imported_conditional_boundary_evidence
            ],
        )
    applied_conditional_endpoints = _applied_resolver_cut_conditional_endpoints(
        flow_graph,
        imported_conditional_boundary_evidence,
        router_blocks=router_blocks,
        state_var_reg=state_register,
    )
    if logger.info_on:
        logger.info(
            "applied resolver-cut conditional endpoints: %s",
            {
                _format_block_label(flow_graph, serial): sorted(definitions)
                for serial, definitions in sorted(applied_conditional_endpoints.items())
            },
        )
    handler_entry_eas = handler_entry_eas_by_serial or {}
    imported_native_eas = imported_native_eas_by_serial or {}
    carrier_vd_stkoffs = state_carrier_vd_stkoffs_by_store_ea or {}
    native_consumer_serials = native_carrier_consumer_serials_by_load_ea or {}
    portable_choice_owners, folded_portable_choice_owners = (
        _native_stack_carried_choice_owners(
            flow_graph,
            materialized_indirect_transfers,
            eligible_serials=frozenset(
                {
                    *(int(serial) for serial in handler_serials),
                    *(int(serial) for serial in dispatcher_region_serials),
                }
            ),
            imported_serials=frozenset(int(serial) for serial in imported_native_eas),
            carrier_vd_stkoffs_by_store_ea=carrier_vd_stkoffs,
            native_consumer_serials_by_load_ea=native_consumer_serials,
        )
    )
    portable_owner_serials = frozenset(portable_choice_owners.values())
    equality_targets = unique_materialized_equality_target_eas(
        materialized_indirect_transfers,
        state_register,
        validated_candidate_target_eas=frozenset(
            int(ea) for ea in handler_entry_eas.values()
        ),
    )
    exact_handler_targets: dict[int, int] = {}
    for state, target_ea in equality_targets.items():
        matching_serials = {
            int(serial)
            for serial, entry_ea in handler_entry_eas.items()
            if int(entry_ea) == int(target_ea)
            and flow_graph.get_block(int(serial)) is not None
        }
        if len(matching_serials) == 1:
            exact_handler_targets[int(state) & 0xFFFFFFFF] = next(
                iter(matching_serials)
            )
    known_handlers = frozenset(
        {
            *(int(serial) for serial in handler_serials),
            *(int(serial) for serial in exact_handler_targets.values()),
        }
    )
    fixpoint = run_snapshot_constant_fixpoint(flow_graph, -1)
    if logger.info_on:
        logger.info(
            "stack-carried selector scan: state_reg=%d handlers=%d routers=%d "
            "native_consumers=%s",
            state_register,
            len(known_handlers),
            len(router_blocks),
            {
                f"0x{int(load_ea):X}": (
                    _format_block_label(flow_graph, int(serial))
                    if flow_graph.get_block(int(serial)) is not None
                    else "missing"
                )
                for load_ea, serial in sorted(native_consumer_serials.items())
            },
        )
    writes_by_stkoff: dict[int, list[tuple[object, object]]] = {}
    for block in flow_graph.blocks.values():
        for instruction in block.insn_snapshots:
            destination = instruction.d
            if (
                instruction.kind is InsnKind.MOV
                and destination is not None
                and destination.kind is OperandKind.STACK
                and destination.stkoff is not None
            ):
                writes_by_stkoff.setdefault(int(destination.stkoff), []).append(
                    (block, instruction)
                )

    route_targets: dict[int, set[int]] = {
        int(state): {int(target)} for state, target in exact_handler_targets.items()
    }
    for route in materialized_state_routes:
        state = int(route.state_constant) & 0xFFFFFFFF
        # A unique imported equality target is the exact owner of this state.
        # Later route recovery can still retain the pre-import comparison leaf
        # as a snapshot-local endpoint; unioning that stale owner with the exact
        # target would turn a proven two-arm selector into an ambiguity.
        if state in exact_handler_targets:
            continue
        target = int(route.target_handler_serial)
        if target not in known_handlers:
            continue
        route_targets.setdefault(
            state,
            set(),
        ).add(target)

    def resolve_state_target(state: int) -> int | None:
        state_u = int(state) & 0xFFFFFFFF
        live_target = dispatcher.lookup(state_u)
        if live_target is not None and int(live_target) in known_handlers:
            # Imported equality evidence proves the semantic state mapping, but
            # the current dispatcher map owns the maturity-local live frontier.
            # Never replace that live handler with a detached clone.
            return int(live_target)
        exact = route_targets.get(state_u, set())
        if len(exact) > 1:
            return None
        if exact:
            return next(iter(exact))
        return None

    def resolve_folded_native_state_target(state: int) -> int | None:
        """Prefer exact ownership after a native choice reaches a live source."""
        state_u = int(state) & 0xFFFFFFFF
        exact = route_targets.get(state_u, set())
        if len(exact) > 1:
            return None
        if exact:
            return next(iter(exact))
        return resolve_state_target(state_u)

    lowerings: list[object] = []
    for consumer in flow_graph.blocks.values():
        if (
            int(consumer.serial) not in known_handlers
            and int(consumer.serial) not in router_blocks
        ) or int(consumer.nsucc) != 2:
            continue
        loads = []
        for instruction in consumer.insn_snapshots:
            source = instruction.l
            destination = instruction.d
            if (
                instruction.kind is InsnKind.MOV
                and source is not None
                and source.kind is OperandKind.STACK
                and source.stkoff is not None
                and destination is not None
                and destination.kind is OperandKind.REGISTER
                and destination.reg is not None
                and int(destination.reg) == state_register
            ):
                loads.append(instruction)
        tail = consumer.insn_snapshots[-1] if consumer.insn_snapshots else None
        if tail is None or not tail.is_conditional_jump or int(tail.ea) <= 0:
            if logger.info_on:
                logger.info(
                    "stack-carried selector abstained: source=%s "
                    "tail_kind=%s tail_ea=0x%X conditional=%s",
                    _format_block_label(flow_graph, int(consumer.serial)),
                    None if tail is None else tail.kind.value,
                    0 if tail is None else int(tail.ea),
                    False if tail is None else tail.is_conditional_jump,
                )
            continue
        direct_stack_operands = tuple(
            operand
            for operand in (tail.l, tail.r)
            if operand is not None
            and operand.kind is OperandKind.STACK
            and operand.stkoff is not None
        )
        direct_number_operands = tuple(
            operand
            for operand in (tail.l, tail.r)
            if operand is not None and operand.kind is OperandKind.NUMBER
        )
        direct_folded_stack_source = (
            len(direct_stack_operands) == 1 and len(direct_number_operands) == 1
        )
        loaded_stack_source = loads[0].l if len(loads) == 1 else None
        load_matches_direct_source = (
            direct_folded_stack_source
            and loaded_stack_source is not None
            and loaded_stack_source.stkoff is not None
            and int(loaded_stack_source.stkoff) == int(direct_stack_operands[0].stkoff)
        )
        if load_matches_direct_source:
            stack_source = loaded_stack_source
        elif direct_folded_stack_source:
            stack_source = direct_stack_operands[0]
        elif loaded_stack_source is not None:
            stack_source = loaded_stack_source
        elif int(consumer.serial) in portable_owner_serials:
            stack_source = None
        else:
            continue
        if stack_source is not None and stack_source.stkoff is None:
            continue
        successor_paths = tuple(
            (
                int(successor),
                _strict_one_way_path_enters_region(
                    flow_graph,
                    int(successor),
                    router_blocks,
                    state_var_reg=state_register,
                    resolver_cut_endpoint_serials=resolver_cut_endpoints,
                ),
            )
            for successor in consumer.succs
        )
        if not all(proof is not None for _successor, proof in successor_paths):
            converged_definitions = None
            if (
                direct_folded_stack_source
                and int(consumer.serial) in exact_handler_targets.values()
            ):
                converged_definitions = _strict_paths_converge_on_indirect_endpoint(
                    flow_graph,
                    tuple(int(successor) for successor in consumer.succs),
                    state_var_reg=state_register,
                )
            elif direct_folded_stack_source:
                terminal_proofs = []
                for endpoint_serial in sorted(resolver_proven_terminal_endpoints):
                    proof = _strict_paths_converge_on_indirect_endpoint(
                        flow_graph,
                        tuple(int(successor) for successor in consumer.succs),
                        state_var_reg=state_register,
                        expected_endpoint_serial=endpoint_serial,
                    )
                    if proof is not None:
                        terminal_proofs.append(proof)
                if len(terminal_proofs) == 1:
                    converged_definitions = terminal_proofs[0]
            if converged_definitions is None and (
                direct_folded_stack_source or loaded_stack_source is not None
            ):
                converged_definitions = (
                    _strict_paths_converge_on_applied_conditional_endpoint(
                        flow_graph,
                        tuple(int(successor) for successor in consumer.succs),
                        applied_conditional_endpoints,
                        state_var_reg=state_register,
                    )
                )
            if converged_definitions is None:
                if logger.info_on:
                    logger.info(
                        "stack-carried selector abstained: source=%s "
                        "dispatcher_paths=%s",
                        _format_block_label(flow_graph, int(consumer.serial)),
                        [
                            (
                                _format_block_label(flow_graph, successor),
                                proof is not None,
                                tuple(
                                    instruction.kind.value
                                    for instruction in (
                                        flow_graph.get_block(successor).insn_snapshots
                                        if flow_graph.get_block(successor) is not None
                                        else ()
                                    )
                                ),
                            )
                            for successor, proof in successor_paths
                        ],
                    )
                continue
            successor_paths = tuple(
                (int(successor), definitions)
                for successor, definitions in zip(
                    consumer.succs,
                    converged_definitions,
                )
            )
        consumer_instruction_eas = {
            int(instruction.ea) for instruction in consumer.insn_snapshots
        }
        portable_choices = {
            transfer
            for transfer in materialized_indirect_transfers
            if transfer.resolver_kind == "static_stack_carried_state_choice"
            and transfer.state_carrier_store_ea is not None
            and transfer.state_carrier_ida_stkoff is not None
            and transfer.predicate_true_state is not None
            and transfer.predicate_false_state is not None
            and int(transfer.state_carrier_store_ea) in carrier_vd_stkoffs
            and portable_choice_owners.get(transfer) == int(consumer.serial)
        }
        if logger.info_on and int(consumer.serial) in set(
            native_consumer_serials.values()
        ):
            logger.info(
                "native stack-carried selector match: source=%s choices=%d "
                "instruction_eas=%s",
                _format_block_label(flow_graph, int(consumer.serial)),
                len(portable_choices),
                [f"0x{int(ea):X}" for ea in sorted(consumer_instruction_eas)],
            )
        if len(portable_choices) == 1:
            portable_choice = next(iter(portable_choices))
            assert portable_choice.state_carrier_store_ea is not None
            assert portable_choice.predicate_true_state is not None
            assert portable_choice.predicate_false_state is not None
            true_state = int(portable_choice.predicate_true_state) & 0xFFFFFFFF
            false_state = int(portable_choice.predicate_false_state) & 0xFFFFFFFF
            resolve_portable_target = (
                resolve_folded_native_state_target
                if portable_choice in folded_portable_choice_owners
                else resolve_state_target
            )
            true_target = resolve_portable_target(true_state)
            false_target = resolve_portable_target(false_state)
            matching_load_eas = tuple(
                sorted(
                    int(load_ea)
                    for load_ea in portable_choice.state_carrier_consumer_load_eas
                    if portable_choice in folded_portable_choice_owners
                    or int(load_ea) in consumer_instruction_eas
                    or native_consumer_serials.get(int(load_ea)) == int(consumer.serial)
                )
            )
            if (
                true_target is not None
                and false_target is not None
                and int(true_target) != int(false_target)
                and len(matching_load_eas) == 1
            ):
                bypassed_register_definitions = frozenset(
                    definition
                    for _successor, definitions in successor_paths
                    for definition in (definitions or ())
                )
                target_live = set()
                if bypassed_register_definitions:
                    live_in = live_in_variables(
                        flow_graph,
                        None,
                        cut_entry_blocks=router_blocks,
                    )
                    target_live = live_in.get(int(true_target), set()) | live_in.get(
                        int(false_target), set()
                    )
                if not (bypassed_register_definitions & target_live):
                    lowerings.append(
                        LowerConditionalStateTransition(
                            source_serial=int(consumer.serial),
                            old_dispatcher_serial=int(consumer.succs[0]),
                            rewrite_from_ea=int(tail.ea),
                            condition_operand=SyntheticStackValueEqualsCondition(
                                stack_stkoff=int(
                                    carrier_vd_stkoffs[
                                        int(portable_choice.state_carrier_store_ea)
                                    ]
                                ),
                                stack_size=max(
                                    1,
                                    int(portable_choice.predicate_size or 0),
                                ),
                                value=true_state,
                            ),
                            false_target_serial=int(false_target),
                            true_target_serial=int(true_target),
                            proof_id=(
                                "stack_carried_state_selector_native:"
                                f"source_ea=0x{int(consumer.start_ea):X}:"
                                f"store_ea=0x{int(portable_choice.state_carrier_store_ea):X}:"
                                f"load_ea=0x{int(matching_load_eas[0]):X}"
                            ),
                            reason=(
                                "resolver_proven_native_stack_carried_state_selector"
                            ),
                        )
                    )
                    continue
                if logger.info_on:
                    logger.info(
                        "native stack-carried selector abstained: source=%s "
                        "store_ea=0x%X loads=%s states=(0x%X,0x%X) "
                        "targets=%s severed_live=%s",
                        _format_block_label(flow_graph, int(consumer.serial)),
                        int(portable_choice.state_carrier_store_ea),
                        [f"0x{int(ea):X}" for ea in matching_load_eas],
                        true_state,
                        false_state,
                        (true_target, false_target),
                        sorted(bypassed_register_definitions & target_live),
                    )
            elif logger.info_on:
                logger.info(
                    "native stack-carried selector abstained: source=%s "
                    "store_ea=0x%X loads=%s states=(0x%X,0x%X) targets=%s",
                    _format_block_label(flow_graph, int(consumer.serial)),
                    int(portable_choice.state_carrier_store_ea),
                    [f"0x{int(ea):X}" for ea in matching_load_eas],
                    true_state,
                    false_state,
                    (true_target, false_target),
                )
        if stack_source is None or stack_source.stkoff is None:
            continue
        stack_offset = int(stack_source.stkoff)
        stores = writes_by_stkoff.get(stack_offset, [])
        if logger.info_on:
            logger.info(
                "stack-carried selector candidate: source=%s cell=%d writes=%d",
                _format_block_label(flow_graph, int(consumer.serial)),
                stack_offset,
                len(stores),
            )
        if len(stores) != 1:
            continue
        store_block, store_instruction = stores[0]
        store_source = store_instruction.l
        if (
            store_source is None
            or store_source.kind is not OperandKind.REGISTER
            or store_source.reg is None
        ):
            continue
        carrier_register = int(store_source.reg)
        store_predecessors = tuple(int(pred) for pred in store_block.preds)
        if len(store_predecessors) != 2:
            continue

        diamond_roots = []
        for branch_serial in store_predecessors:
            other_serial = next(
                pred for pred in store_predecessors if pred != branch_serial
            )
            branch_block = flow_graph.get_block(branch_serial)
            other_block = flow_graph.get_block(other_serial)
            if branch_block is None or other_block is None:
                continue
            if (
                int(branch_block.nsucc) == 2
                and set(int(successor) for successor in branch_block.succs)
                == {int(store_block.serial), other_serial}
                and tuple(int(successor) for successor in other_block.succs)
                == (int(store_block.serial),)
            ):
                diamond_roots.append(branch_serial)
        if len(diamond_roots) != 1:
            if logger.info_on:
                logger.info(
                    "stack-carried selector abstained: source=%s cell=%d "
                    "diamond_roots=%s",
                    _format_block_label(flow_graph, int(consumer.serial)),
                    stack_offset,
                    diamond_roots,
                )
            continue

        states = {
            int(fixpoint.out_reg_maps.get(pred, {}).get(carrier_register)) & 0xFFFFFFFF
            for pred in store_predecessors
            if carrier_register in fixpoint.out_reg_maps.get(pred, {})
        }
        if len(states) != 2:
            if logger.info_on:
                logger.info(
                    "stack-carried selector abstained: source=%s cell=%d "
                    "folded_states=%s store=%s carrier_reg=%d pred_maps=%s",
                    _format_block_label(flow_graph, int(consumer.serial)),
                    stack_offset,
                    [hex(state) for state in sorted(states)],
                    _format_block_label(flow_graph, int(store_block.serial)),
                    carrier_register,
                    [
                        {
                            "pred": _format_block_label(flow_graph, pred),
                            "carrier": fixpoint.out_reg_maps.get(pred, {}).get(
                                carrier_register
                            ),
                            "insns": tuple(
                                (
                                    instruction.kind.value,
                                    hex(int(instruction.ea)),
                                    (
                                        instruction.d.kind.value
                                        if instruction.d is not None
                                        else None
                                    ),
                                    (
                                        instruction.d.reg
                                        if instruction.d is not None
                                        else None
                                    ),
                                    (
                                        instruction.l.kind.value
                                        if instruction.l is not None
                                        else None
                                    ),
                                    (
                                        instruction.l.value
                                        if instruction.l is not None
                                        else None
                                    ),
                                )
                                for instruction in (
                                    flow_graph.get_block(pred).insn_snapshots
                                    if flow_graph.get_block(pred) is not None
                                    else ()
                                )
                            ),
                        }
                        for pred in store_predecessors
                    ],
                )
            continue
        true_state, false_state = sorted(states)
        true_target = resolve_state_target(true_state)
        false_target = resolve_state_target(false_state)
        if (
            true_target is None
            or false_target is None
            or int(true_target) == int(false_target)
        ):
            if logger.info_on:
                logger.info(
                    "stack-carried selector abstained: source=%s cell=%d "
                    "states=(0x%X,0x%X) targets=(%s,%s)",
                    _format_block_label(flow_graph, int(consumer.serial)),
                    stack_offset,
                    true_state,
                    false_state,
                    true_target,
                    false_target,
                )
            continue
        bypassed_register_definitions = frozenset(
            definition
            for _successor, definitions in successor_paths
            for definition in (definitions or ())
        )
        if bypassed_register_definitions:
            live_in = live_in_variables(
                flow_graph,
                None,
                cut_entry_blocks=router_blocks,
            )
            target_live = live_in.get(int(true_target), set()) | live_in.get(
                int(false_target), set()
            )
            unsafe = bypassed_register_definitions & target_live
            if unsafe:
                if logger.info_on:
                    logger.info(
                        "stack-carried selector abstained: source=%s "
                        "targets=(%s,%s) bypassed_live_defs=%s",
                        _format_block_label(flow_graph, int(consumer.serial)),
                        _format_block_label(flow_graph, int(true_target)),
                        _format_block_label(flow_graph, int(false_target)),
                        sorted(unsafe),
                    )
                continue
        lowerings.append(
            LowerConditionalStateTransition(
                source_serial=int(consumer.serial),
                old_dispatcher_serial=int(consumer.succs[0]),
                rewrite_from_ea=int(tail.ea),
                condition_operand=SyntheticStackValueEqualsCondition(
                    stack_stkoff=stack_offset,
                    stack_size=max(1, int(stack_source.size)),
                    value=true_state,
                ),
                false_target_serial=int(false_target),
                true_target_serial=int(true_target),
                proof_id=(
                    "stack_carried_state_selector:"
                    f"source_ea=0x{int(consumer.start_ea):X}:"
                    f"store_ea=0x{int(store_instruction.ea):X}"
                ),
                reason="resolver_proven_stack_carried_state_selector",
            )
        )
    return lowerings


def _unique_materialized_state_target(
    routes: tuple[MaterializedStateRoute, ...],
    state_constant: int,
    handler_serials: frozenset[int],
) -> int | None:
    """Return one exact resolver-owned handler for a concrete state."""
    state = int(state_constant) & 0xFFFFFFFF
    handlers = frozenset(int(serial) for serial in handler_serials)
    candidates = {
        int(route.target_handler_serial)
        for route in routes
        if (int(route.state_constant) & 0xFFFFFFFF) == state
        and (not handlers or int(route.target_handler_serial) in handlers)
    }
    return next(iter(candidates)) if len(candidates) == 1 else None


@dataclass(frozen=True, slots=True)
class _FilteredIntervalStateRouteProvider:
    """Expose only interval rows that are known semantic handlers.

    ``IntervalDispatcher.default_target`` is a useful legacy fallback, but it
    is not itself handler evidence: for a total-cover table it is commonly a
    catch-all row, while for a table containing only singleton equality rows it
    can be computed to one of the real handlers.  The caller therefore filters
    rows against the authoritative handler set when one is available instead
    of treating the dispatcher's derived default as a competing exact route.
    """

    dispatcher: object
    handlers: frozenset[int]
    default_target: int | None = None

    def lookup_row(self, state: int):
        lookup_row = _provider_method(self.dispatcher, "lookup_row")
        if not callable(lookup_row):
            return None
        row = lookup_row(int(state) & 0xFFFFFFFF)
        if row is None:
            return None
        try:
            # A provider may expose the row descriptor through a property or
            # proxy.  Shape/value failures mean that route evidence is absent;
            # arbitrary failures (for example RuntimeError) remain visible.
            target = getattr(row, "target", None)
            target_i = int(target)
        except _PROVIDER_SHAPE_ERRORS:
            return None
        if (
            self.default_target is not None
            and target_i == int(self.default_target)
            and target_i not in self.handlers
            and not _explicit_singleton_route_evidence(
                self.dispatcher, int(state), target_i
            )
        ):
            return None
        if self.handlers and target_i not in self.handlers:
            return None
        return row


@dataclass(frozen=True, slots=True)
class _FixedExactStateRouteProvider:
    """Single exact route selected after provider consensus."""

    target: int

    def resolve_target(self, _state: int) -> int:
        return int(self.target)


_PROVIDER_SHAPE_ERRORS = (
    AttributeError,
    IndexError,
    KeyError,
    TypeError,
    ValueError,
    OverflowError,
)


def _provider_method(provider: object, name: str):
    """Read a provider method, treating malformed descriptors as absent."""
    try:
        candidate = getattr(provider, name, None)
    except _PROVIDER_SHAPE_ERRORS:
        return None
    return candidate if callable(candidate) else None


def _materialized_route_targets(
    routes: tuple[MaterializedStateRoute, ...],
    state: int,
    handlers: frozenset[int],
) -> set[int]:
    """Collect materialized targets without collapsing conflicts into absence."""
    try:
        normalized = int(state) & 0xFFFFFFFF
    except _PROVIDER_SHAPE_ERRORS:
        return set()
    targets: set[int] = set()
    for route in routes:
        try:
            route_state = int(route.state_constant) & 0xFFFFFFFF
            target = int(route.target_handler_serial)
        except _PROVIDER_SHAPE_ERRORS:
            continue
        if route_state != normalized:
            continue
        if handlers and target not in handlers:
            continue
        targets.add(target)
    return targets


def _dispatcher_default_target(dispatcher: object) -> int | None:
    try:
        value = getattr(dispatcher, "default_target", None)
    except _PROVIDER_SHAPE_ERRORS:
        return None
    if value is None:
        return None
    try:
        return int(value)
    except _PROVIDER_SHAPE_ERRORS:
        return None


def _explicit_singleton_route_evidence(
    dispatcher: object,
    state: int,
    target: int,
) -> bool:
    """Recognize a matching explicit exact route for one concrete state.

    A dispatcher may expose many exact rows, so table-wide cardinality is not
    evidence about the concrete state being queried.  Inspect only the
    matching row (or exact ``StateDispatcherMap`` entry) and require that it
    names the requested target.

    Interval rows are judged by :func:`is_exact_route_interval`, the single
    owner of the range-vs-singleton decision.  A width-1 row is exact as it
    always was; a wider comparison-tree (BST) leaf is exact only when the
    queried state is the sole value the function writes inside that interval
    (ticket d81-8xhg).  A leaf shared by two or more written constants, one
    carrying no written-state evidence at all, or one whose written-state
    receipt is INCOMPLETE (some write to the state slot could not be
    classified, ticket d81-pk0f) is still refused.
    """
    try:
        normalized = int(state) & 0xFFFFFFFF
        expected_target = int(target)
    except _PROVIDER_SHAPE_ERRORS:
        return False
    written_states = dispatcher_written_state_set(dispatcher)
    # ``StateDispatcherMap`` exposes exact rows rather than ``lookup_row``.
    for attribute in ("rows", "_rows"):
        try:
            rows = getattr(dispatcher, attribute, None)
        except _PROVIDER_SHAPE_ERRORS:
            return False
        if rows is None:
            continue
        try:
            for row in rows:
                state_const = getattr(row, "state_const", None)
                target_block = getattr(row, "target_block", None)
                if state_const is not None and target_block is not None:
                    if (
                        int(state_const) & 0xFFFFFFFF == normalized
                        and int(target_block) == expected_target
                        and bool(getattr(row, "is_handler_row", True))
                    ):
                        return True
                    continue
                row_target = int(getattr(row, "target"))
                lo = int(getattr(row, "lo"))
                hi = int(getattr(row, "hi"))
                if row_target == expected_target and is_exact_route_interval(
                    lo=lo,
                    hi=hi,
                    state=normalized,
                    written_states=written_states,
                    target=row_target,
                    site="route_evidence",
                ):
                    return True
        except _PROVIDER_SHAPE_ERRORS:
            return False
    return False


NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND = "native_bound"
SOURCE_CARRIER_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND = (
    "source_carrier_decision_dag"
)
SOURCE_SCOPED_TRANSITION_ENTRY_ROUTE_SOURCE_KIND = "source_scoped_transition"
INITIAL_STATE_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND = "initial_state_decision_dag"
_SOURCE_CARRIER_DAG_ORACLE = "exact_source_carrier_decision_dag_route"
_SOURCE_CARRIER_DAG_KIND = "source_carrier_decision_dag_reconciled"


@dataclass(frozen=True, slots=True)
class _ConcreteStateRouteResolution:
    route: ConcreteStateRoute | None
    conflict: bool = False


@dataclass(frozen=True, slots=True)
class _EntryStateRouteResolution:
    route: ConcreteStateRoute | None
    conflict: bool = False
    source_scoped: bool = False


def _block_has_stable_native_anchor(block: object | None) -> bool:
    if block is None:
        return False
    try:
        native_ea = getattr(block, "native_start_ea", None)
        ea = int(block.start_ea if native_ea is None else native_ea)
    except _PROVIDER_SHAPE_ERRORS:
        return False
    return 0 < ea < (1 << 64)


def _flow_graph_reachable_serials(flow_graph) -> frozenset[int]:
    """Return bounded source-graph reachability for entry-route anchoring."""
    try:
        entry = int(flow_graph.entry_serial)
        limit = max(1, len(flow_graph.blocks) + 1)
    except _PROVIDER_SHAPE_ERRORS:
        return frozenset()
    seen: set[int] = set()
    pending = [entry]
    while pending and len(seen) < limit:
        serial = pending.pop()
        if serial in seen:
            continue
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        seen.add(serial)
        try:
            pending.extend(int(successor) for successor in block.succs)
        except _PROVIDER_SHAPE_ERRORS:
            return frozenset()
    return frozenset(seen)


def _reachable_serials_from(flow_graph, starts: Iterable[int]) -> frozenset[int]:
    """Return bounded reachability from explicit source-graph roots."""
    try:
        pending = [int(serial) for serial in starts]
        limit = max(1, len(flow_graph.blocks) + 1)
    except _PROVIDER_SHAPE_ERRORS:
        return frozenset()
    seen: set[int] = set()
    while pending and len(seen) < limit:
        serial = pending.pop()
        if serial in seen:
            continue
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        seen.add(serial)
        try:
            pending.extend(int(successor) for successor in block.succs)
        except _PROVIDER_SHAPE_ERRORS:
            return frozenset()
    return frozenset(seen)


def _preserve_entry_only_bootstrap_corridor(
    flow_graph,
    modifications: tuple[object, ...],
    *,
    transitions: tuple[StateWriteTransition, ...],
    dispatcher_entry_serial: int,
    authoritative_handler_serials: frozenset[int],
    project_modifications: Callable[[tuple[object, ...]], FlowGraph],
) -> tuple[object, ...]:
    """Retain an entry-only dispatch when its shortcut would orphan handlers.

    This is a safety fallback, not dispatcher-retirement authority.  It removes
    only an exact BOOTSTRAP redirect when the remaining plan restores every
    authoritative handler and no handler can re-enter the retained dispatcher.
    Later constant cleanup may fold the resulting one-shot entry dispatch.
    """
    dispatcher = int(dispatcher_entry_serial)
    handlers = frozenset(
        int(serial)
        for serial in authoritative_handler_serials
        if flow_graph.get_block(int(serial)) is not None
    )
    if not handlers:
        return modifications
    bootstrap_subjects = {
        (
            int(transition.write_block),
            dispatcher,
            int(transition.target_handler),
        )
        for transition in transitions
        if transition.target_handler is not None
        and transition.semantic_route_fact is not None
        and transition.semantic_route_fact.kind is SemanticRouteFactKind.BOOTSTRAP
    }
    if not bootstrap_subjects:
        return modifications
    retained = tuple(
        modification
        for modification in modifications
        if not (
            isinstance(modification, (RedirectGoto, RedirectBranch))
            and (
                int(modification.from_serial),
                int(modification.old_target),
                int(modification.new_target),
            )
            in bootstrap_subjects
        )
    )
    if len(retained) == len(modifications):
        return modifications
    try:
        fully_projected = project_modifications(modifications)
        retained_projected = project_modifications(retained)
    except (TypeError, ValueError):
        return modifications
    full_reachable = _flow_graph_reachable_serials(fully_projected)
    if handlers <= full_reachable:
        return modifications
    retained_reachable = _flow_graph_reachable_serials(retained_projected)
    if not handlers <= retained_reachable or dispatcher not in retained_reachable:
        return modifications
    handler_reachable = _reachable_serials_from(retained_projected, handlers)
    if dispatcher in handler_reachable:
        return modifications
    return retained


def _delegate_entry_orphan_to_typed_authority(
    *,
    closed_typed_route_set: bool,
    entry_route_would_be_withheld: bool,
    has_live_entry_carrier: bool,
) -> bool:
    """Delegate only when retaining entry would discard uncarried semantics."""
    return bool(
        closed_typed_route_set
        and entry_route_would_be_withheld
        and not has_live_entry_carrier
    )


def _trusted_source_carrier_entry_route(
    flow_graph,
    *,
    dispatcher_entry_serial: int,
    state: int,
    state_write_transitions: tuple[StateWriteTransition, ...],
    dispatcher_region_serials: frozenset[int],
) -> _ConcreteStateRouteResolution:
    """Bind one exact prologue carrier proof to its DAG-derived semantic leaf.

    This is intentionally not a generic default-route escape hatch. Authority
    comes only from the transition reconciler's exact source-carrier proof, for
    the unique source edge that enters this dispatcher with this initial state.
    """
    if flow_graph is None:
        return _ConcreteStateRouteResolution(None)
    try:
        normalized = int(state) & 0xFFFFFFFF
        dispatcher_entry = int(dispatcher_entry_serial)
    except _PROVIDER_SHAPE_ERRORS:
        return _ConcreteStateRouteResolution(None)
    prologue_sources = frozenset(
        _dispatcher_entry_preds(flow_graph, dispatcher_entry)
    )
    if not prologue_sources:
        return _ConcreteStateRouteResolution(None)

    proof_shaped: list[StateWriteTransition] = []
    for transition in state_write_transitions:
        proof = transition.proof
        if (
            proof is None
            or not proof.trusted
            or proof.oracle_kind != _SOURCE_CARRIER_DAG_ORACLE
            or proof.kind != _SOURCE_CARRIER_DAG_KIND
            or tuple(proof.route_source_kinds)
            != ("decision_dag", "source_carrier")
        ):
            continue
        try:
            source = int(transition.write_block)
            via = (
                None
                if transition.via_block is None
                else int(transition.via_block)
            )
        except _PROVIDER_SHAPE_ERRORS:
            return _ConcreteStateRouteResolution(None, conflict=True)
        if source not in prologue_sources or via != dispatcher_entry:
            continue
        proof_shaped.append(transition)

    if not proof_shaped:
        return _ConcreteStateRouteResolution(None)
    # A multi-entry function may reach several physical dispatcher
    # predecessors before its first dispatch.  Treat those predecessors as a
    # complete source partition: every feasible source needs one agreeing
    # state/target receipt, while duplicate occurrences for the same source
    # may agree byte-for-byte.  Collapsing the whole partition to one scalar
    # row was the source of the former PHI-style abstention.
    routes_by_source: dict[int, set[tuple[int, int]]] = {}
    reachable = _flow_graph_reachable_serials(flow_graph)
    for transition in proof_shaped:
        if transition.next_state is None or transition.target_handler is None:
            return _ConcreteStateRouteResolution(None, conflict=True)
        source = int(transition.write_block)
        target = int(transition.target_handler)
        source_block = flow_graph.get_block(source)
        target_block = flow_graph.get_block(target)
        if (
            source_block is None
            or tuple(int(successor) for successor in source_block.succs)
            != (dispatcher_entry,)
            or target == dispatcher_entry
            or target in dispatcher_region_serials
            or not _block_has_stable_native_anchor(source_block)
            or not _block_has_stable_native_anchor(target_block)
            or target not in reachable
        ):
            return _ConcreteStateRouteResolution(None, conflict=True)
        routes_by_source.setdefault(source, set()).add(
            (int(transition.next_state) & 0xFFFFFFFF, target)
        )
    if set(routes_by_source) != set(prologue_sources) or any(
        len(routes) != 1 for routes in routes_by_source.values()
    ):
        return _ConcreteStateRouteResolution(None, conflict=True)
    matching_targets = {
        target
        for routes in routes_by_source.values()
        for state, target in routes
        if state == normalized
    }
    if len(matching_targets) != 1:
        return _ConcreteStateRouteResolution(None, conflict=True)
    target = next(iter(matching_targets))
    return _ConcreteStateRouteResolution(
        ConcreteStateRoute(
            normalized_state=normalized,
            target_block=target,
            source_kinds=(SOURCE_CARRIER_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,),
        )
    )


def _trusted_initial_state_decision_dag_entry_route(
    flow_graph,
    *,
    dispatcher_entry_serial: int,
    state: int,
    initial_state_write_witness: InitialStateWriteWitness | None,
    decision_dag: DecisionDag | None,
    bound_current_dag: DecisionDag | None,
    dispatcher_region_serials: frozenset[int],
) -> _ConcreteStateRouteResolution:
    """Bind one physical initial-state corridor to its exact DAG leaf.

    A range row is not entry authority by itself.  This narrowly admits it
    only after the recovery-selected write and delivery corridor rebind against
    the current graph and the exact U32 decision-DAG replay selects the same
    concrete handler.
    """
    if (
        flow_graph is None
        or initial_state_write_witness is None
        or decision_dag is None
    ):
        return _ConcreteStateRouteResolution(None)
    if bound_current_dag is None:
        return _ConcreteStateRouteResolution(None, conflict=True)
    try:
        normalized = int(state) & 0xFFFFFFFF
        dispatcher_entry = int(dispatcher_entry_serial)
        witness = bind_initial_state_write_witness(
            flow_graph, initial_state_write_witness,
        )
        if witness is None:
            return _ConcreteStateRouteResolution(None, conflict=True)
        if (
            int(witness.normalized_state) != normalized
            or int(witness.dispatcher_entry_serial) != dispatcher_entry
        ):
            return _ConcreteStateRouteResolution(None, conflict=True)
        if (
            int(bound_current_dag.root) != dispatcher_entry
            or int(decision_dag.root) != dispatcher_entry
            or dict(bound_current_dag.nodes) != dict(decision_dag.nodes)
            or dict(bound_current_dag.aliases) != dict(decision_dag.aliases)
        ):
            return _ConcreteStateRouteResolution(None, conflict=True)
        routed = route_current_u32_decision_forest(
            flow_graph,
            bound_current_dag,
            normalized,
            entry_serial=dispatcher_entry,
        )
    except _PROVIDER_SHAPE_ERRORS:
        return _ConcreteStateRouteResolution(None, conflict=True)
    if routed is None:
        return _ConcreteStateRouteResolution(None)
    target, path = routed
    target_block = flow_graph.get_block(int(target))
    if (
        not path
        or int(path[0]) != dispatcher_entry
        or int(target) == dispatcher_entry
        or int(target) in dispatcher_region_serials
        or not _block_has_stable_native_anchor(target_block)
        or int(target) not in _flow_graph_reachable_serials(flow_graph)
    ):
        return _ConcreteStateRouteResolution(None, conflict=True)
    return _ConcreteStateRouteResolution(
        ConcreteStateRoute(
            normalized_state=normalized,
            target_block=int(target),
            source_kinds=(INITIAL_STATE_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,),
        )
    )


def _trusted_source_scoped_transition_entry_route(
    flow_graph,
    *,
    dispatcher_entry_serial: int,
    state: int,
    state_write_transitions: tuple[StateWriteTransition, ...],
    dispatcher_region_serials: frozenset[int],
) -> _ConcreteStateRouteResolution:
    """Bind one reconciled transition to a shared prologue feeder partition.

    A current dispatcher entry can have a shared state feeder with both the
    first invocation and loop back-edges as predecessors.  A scalar bridge on
    the feeder would rewrite every sibling partition.  Reuse the transition
    reconciler's exact DecisionDag receipt instead: only the physical
    ``source -> feeder`` edge is authorized, and the normal back-edge builder
    emits that source-scoped redirect.
    """

    if flow_graph is None:
        return _ConcreteStateRouteResolution(None)
    try:
        normalized = int(state) & 0xFFFFFFFF
        dispatcher_entry = int(dispatcher_entry_serial)
    except _PROVIDER_SHAPE_ERRORS:
        return _ConcreteStateRouteResolution(None)
    prologue_feeders = frozenset(
        _dispatcher_entry_preds(flow_graph, dispatcher_entry)
    )
    if not prologue_feeders:
        return _ConcreteStateRouteResolution(None)

    exact_proof_kinds = {
        (
            "decision_dag_state_route_reconciliation",
            "decision_dag_reconciled",
        ),
        (
            "exact_state_transform_decision_dag_route",
            "state_transform_decision_dag_reconciled",
        ),
    }
    candidates: list[tuple[StateWriteTransition, int, int, int]] = []
    for transition in state_write_transitions:
        proof = transition.proof
        if (
            transition.next_state is None
            or transition.target_handler is None
            or transition.is_return
            or proof is None
            or not proof.trusted
            or (proof.oracle_kind, proof.kind) not in exact_proof_kinds
            or "decision_dag" not in proof.route_source_kinds
            or (int(transition.next_state) & 0xFFFFFFFF) != normalized
            or transition.via_block is None
        ):
            continue
        source = int(transition.write_block)
        feeder = int(transition.via_block)
        target = int(transition.target_handler)
        if feeder not in prologue_feeders:
            continue
        source_block = flow_graph.get_block(source)
        feeder_block = flow_graph.get_block(feeder)
        dispatcher_block = flow_graph.get_block(dispatcher_entry)
        target_block = flow_graph.get_block(target)
        if (
            source_block is None
            or feeder_block is None
            or dispatcher_block is None
            or target_block is None
            or tuple(int(successor) for successor in source_block.succs)
            != (feeder,)
            or source not in tuple(int(predecessor) for predecessor in feeder_block.preds)
            or tuple(int(successor) for successor in feeder_block.succs)
            != (dispatcher_entry,)
            or feeder
            not in tuple(int(predecessor) for predecessor in dispatcher_block.preds)
            or target == dispatcher_entry
            or target in dispatcher_region_serials
            or not _block_has_stable_native_anchor(source_block)
            or not _block_has_stable_native_anchor(feeder_block)
            or not _block_has_stable_native_anchor(target_block)
            or target not in _flow_graph_reachable_serials(flow_graph)
        ):
            return _ConcreteStateRouteResolution(None, conflict=True)
        candidates.append((transition, source, feeder, target))

    if not candidates:
        return _ConcreteStateRouteResolution(None)
    if len(candidates) != 1:
        return _ConcreteStateRouteResolution(None, conflict=True)
    target = candidates[0][3]
    return _ConcreteStateRouteResolution(
        ConcreteStateRoute(
            normalized_state=normalized,
            target_block=target,
            source_kinds=(
                "decision_dag",
                SOURCE_SCOPED_TRANSITION_ENTRY_ROUTE_SOURCE_KIND,
            ),
        )
    )




def _native_bound_route_is_non_singleton_range(
    route: NativeBoundTransitionRoute,
) -> bool:
    """Whether typed route provenance is too broad for an entry bypass.

    Native binding preserves a current source/target identity, but an interval
    range still proves only membership in a router interval.  It may support an
    internal transition; replacing the function-entry edge needs a singleton.
    Routes without typed producer-row provenance retain legacy handling until
    canonical semantic authority owns every producer.
    """
    return getattr(route, "row_kind", None) in {"interval_range", "range"}


def _native_bound_entry_targets(
    flow_graph,
    dispatcher_entry_serial: int | None,
    state: int,
    routes: tuple[NativeBoundTransitionRoute, ...],
) -> set[int]:
    """Collect native routes that describe this concrete entry edge/state."""
    if flow_graph is None or dispatcher_entry_serial is None:
        return set()
    try:
        normalized = int(state) & 0xFFFFFFFF
    except _PROVIDER_SHAPE_ERRORS:
        return set()
    dispatcher_entry_serial = int(dispatcher_entry_serial)
    entry_prefix = _entry_prefix_blocks(flow_graph, dispatcher_entry_serial)
    targets: set[int] = set()
    for route in routes:
        try:
            if _native_bound_route_is_non_singleton_range(route):
                continue
            if int(route.state_constant) & 0xFFFFFFFF != normalized:
                continue
            source = int(route.source_block_serial)
            target = int(route.target_handler_serial)
        except _PROVIDER_SHAPE_ERRORS:
            continue
        if source not in entry_prefix:
            continue
        source_block = flow_graph.get_block(source)
        if (
            source_block is None
            or source_block.nsucc != 1
            or int(source_block.succs[0]) != dispatcher_entry_serial
        ):
            continue
        targets.add(target)
    return targets


def _has_non_singleton_native_bound_entry_route(
    flow_graph,
    dispatcher_entry_serial: int | None,
    state: int,
    routes: tuple[NativeBoundTransitionRoute, ...],
) -> bool:
    """Whether this live entry edge has typed range-only native provenance."""
    if flow_graph is None or dispatcher_entry_serial is None:
        return False
    try:
        normalized = int(state) & 0xFFFFFFFF
    except _PROVIDER_SHAPE_ERRORS:
        return False
    dispatcher_entry_serial = int(dispatcher_entry_serial)
    entry_prefix = _entry_prefix_blocks(flow_graph, dispatcher_entry_serial)
    for route in routes:
        try:
            if (
                not _native_bound_route_is_non_singleton_range(route)
                or int(route.state_constant) & 0xFFFFFFFF != normalized
            ):
                continue
            source = int(route.source_block_serial)
        except _PROVIDER_SHAPE_ERRORS:
            continue
        source_block = flow_graph.get_block(source)
        if (
            source in entry_prefix
            and source_block is not None
            and source_block.nsucc == 1
            and int(source_block.succs[0]) == dispatcher_entry_serial
        ):
            return True
    return False


def _native_bound_routes_for_entry_state(
    state: int | None,
    routes: tuple[NativeBoundTransitionRoute, ...],
) -> tuple[NativeBoundTransitionRoute, ...]:
    """Restrict source-keyed entry builders to an explicit scalar state."""
    if state is None:
        return tuple(
            route
            for route in routes
            if not _native_bound_route_is_non_singleton_range(route)
        )
    try:
        normalized = int(state) & 0xFFFFFFFF
    except _PROVIDER_SHAPE_ERRORS:
        return ()
    matching: list[NativeBoundTransitionRoute] = []
    for route in routes:
        try:
            if _native_bound_route_is_non_singleton_range(route):
                continue
            if int(route.state_constant) & 0xFFFFFFFF == normalized:
                matching.append(route)
        except _PROVIDER_SHAPE_ERRORS:
            continue
    return tuple(matching)


def _resolve_unique_native_entry_route_from_modifications(
    routes: tuple[NativeBoundTransitionRoute, ...],
    modifications: tuple[object, ...] | list[object],
) -> NativeBoundTransitionRoute | None:
    """Return the one native receipt implemented by one entry redirect.

    The rebound native receipt is the authority; the source-keyed redirect
    only correlates its planned operation to that receipt's physical edge.
    This avoids inferring abstract dispatcher consensus.  Any competing
    receipt, multiple operations, or shape mismatch is ambiguous and
    therefore abstains.
    """
    if len(modifications) != 1:
        return None
    modification = modifications[0]
    if not isinstance(modification, RedirectGoto):
        return None
    try:
        source = int(modification.from_serial)
        target = int(modification.new_target)
    except _PROVIDER_SHAPE_ERRORS:
        return None
    matching = tuple(
        route
        for route in routes
        if int(route.source_block_serial) == source
        and int(route.target_handler_serial) == target
    )
    return matching[0] if len(matching) == 1 else None


def _resolve_concrete_route_resolution(
    dispatcher: object,
    state: int,
    *,
    materialized_state_routes: tuple[MaterializedStateRoute, ...],
    condition_chain_handlers: frozenset[int],
    flow_graph=None,
    dispatcher_entry_serial: int | None = None,
    native_bound_transition_routes: tuple[NativeBoundTransitionRoute, ...] = (),
    catalogued_interval_handlers: frozenset[int] = frozenset(),
    allow_interval_default: bool = False,
) -> _ConcreteStateRouteResolution:
    """Resolve one transition/entry state without provider precedence.

    Exact providers are checked independently because a wrapper that returns
    ``None`` for an exact-provider conflict would otherwise make the shared
    resolver believe that no exact evidence existed and silently accept an
    interval-only route.  A conflict therefore abstains before interval
    resolution; otherwise the one exact target and the filtered interval row
    must agree through :func:`resolve_concrete_state_route`.
    """
    exact_targets: set[int] = set()
    source_kinds: set[str] = set()
    normalized_state: int | None = None
    exact_method = _provider_method(dispatcher, "resolve_target")
    if exact_method is not None:
        route = resolve_concrete_state_route(state, exact_dispatcher_map=dispatcher)
        if route is not None:
            exact_targets.add(int(route.target_block))
            source_kinds.add("exact")
            normalized_state = route.normalized_state

    materialized_targets = _materialized_route_targets(
        tuple(materialized_state_routes),
        state,
        # Materialized routes are exact evidence.  Partial handler discovery
        # must not hide a candidate before provider consensus/conflict checks.
        frozenset(),
    )
    if len(materialized_targets) > 1:
        # Do not turn a provider conflict into "absent" and then accept an
        # unrelated interval row.  The ambiguity is itself negative evidence.
        return _ConcreteStateRouteResolution(None, conflict=True)
    if materialized_targets:
        exact_targets.update(materialized_targets)
        source_kinds.add("materialized")
        if normalized_state is None:
            try:
                normalized_state = int(state) & 0xFFFFFFFF
            except _PROVIDER_SHAPE_ERRORS:
                return _ConcreteStateRouteResolution(None)

    native_targets = _native_bound_entry_targets(
        flow_graph,
        dispatcher_entry_serial,
        state,
        tuple(native_bound_transition_routes),
    )
    if len(native_targets) > 1:
        return _ConcreteStateRouteResolution(None, conflict=True)
    if native_targets:
        exact_targets.update(native_targets)
        source_kinds.add(NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND)
        if normalized_state is None:
            try:
                normalized_state = int(state) & 0xFFFFFFFF
            except _PROVIDER_SHAPE_ERRORS:
                return _ConcreteStateRouteResolution(None)

    if len(exact_targets) > 1:
        return _ConcreteStateRouteResolution(None, conflict=True)

    exact_provider = (
        _FixedExactStateRouteProvider(next(iter(exact_targets)))
        if exact_targets
        else None
    )
    interval_provider = (
        _FilteredIntervalStateRouteProvider(
            dispatcher,
            # A source-bound replay catalogue is the sole authority which may
            # retain a normalized interval default leaf.  Without it keep the
            # historical empty view so a derived default cannot become a
            # handler merely because the interval table mentions it.
            catalogued_interval_handlers,
            None if allow_interval_default else _dispatcher_default_target(dispatcher),
        )
        if _provider_method(dispatcher, "lookup_row") is not None
        else None
    )
    route = resolve_concrete_state_route(
        state,
        exact_dispatcher_map=exact_provider,
        interval_dispatcher=interval_provider,
    )
    if route is None:
        # An exact/native candidate that disagrees with an interval row is a
        # conflict, not permission to fall back to the other provider.
        return _ConcreteStateRouteResolution(None, conflict=bool(exact_targets))
    target = int(route.target_block)
    # ``route`` may have been resolved through the synthetic fixed provider
    # assembled above.  Preserve only labels belonging to real evidence
    # providers; the fixed provider's ``exact`` label is an implementation
    # detail, not provenance.
    if interval_provider is not None and "interval" in route.source_kinds:
        source_kinds.add("interval")
    if (
        not allow_interval_default or condition_chain_handlers
    ) and target not in condition_chain_handlers and not (
        set(source_kinds)
        & {"exact", "materialized", NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND}
    ) and not _explicit_singleton_route_evidence(
        dispatcher, route.normalized_state, target
    ):
        return _ConcreteStateRouteResolution(None)
    if normalized_state is None:
        normalized_state = route.normalized_state
    return _ConcreteStateRouteResolution(
        ConcreteStateRoute(
            normalized_state=int(normalized_state),
            target_block=target,
            source_kinds=tuple(sorted(source_kinds)),
        )
    )


def _resolve_concrete_route_target(
    dispatcher: object,
    state: int,
    *,
    materialized_state_routes: tuple[MaterializedStateRoute, ...],
    condition_chain_handlers: frozenset[int],
    flow_graph=None,
    dispatcher_entry_serial: int | None = None,
    native_bound_transition_routes: tuple[NativeBoundTransitionRoute, ...] = (),
    catalogued_interval_handlers: frozenset[int] = frozenset(),
) -> ConcreteStateRoute | None:
    return _resolve_concrete_route_resolution(
        dispatcher,
        state,
        materialized_state_routes=materialized_state_routes,
        condition_chain_handlers=condition_chain_handlers,
        flow_graph=flow_graph,
        dispatcher_entry_serial=dispatcher_entry_serial,
        native_bound_transition_routes=native_bound_transition_routes,
        catalogued_interval_handlers=catalogued_interval_handlers,
    ).route


def _resolve_entry_state_route_resolution(
    dispatcher: object,
    state: int,
    *,
    materialized_state_routes: tuple[MaterializedStateRoute, ...],
    condition_chain_handlers: frozenset[int],
    dispatcher_entry_serial: int,
    flow_graph=None,
    native_bound_transition_routes: tuple[NativeBoundTransitionRoute, ...] = (),
    state_write_transitions: tuple[StateWriteTransition, ...] = (),
    dispatcher_region_serials: frozenset[int] = frozenset(),
    initial_state_write_witness: InitialStateWriteWitness | None = None,
    decision_dag: DecisionDag | None = None,
    bound_current_dag: DecisionDag | None = None,
) -> _EntryStateRouteResolution:
    """Resolve scalar entry evidence once for preflight and mutation."""
    source_carrier_resolution = _trusted_source_carrier_entry_route(
        flow_graph,
        dispatcher_entry_serial=dispatcher_entry_serial,
        state=state,
        state_write_transitions=state_write_transitions,
        dispatcher_region_serials=dispatcher_region_serials,
    )
    if source_carrier_resolution.conflict:
        logger.info(
            "entry-route reconciliation rejected: "
            "reason=source_carrier_conflict state=0x%08X",
            int(state) & 0xFFFFFFFF,
        )
        return _EntryStateRouteResolution(None, conflict=True)
    source_scoped_resolution = _trusted_source_scoped_transition_entry_route(
        flow_graph,
        dispatcher_entry_serial=dispatcher_entry_serial,
        state=state,
        state_write_transitions=state_write_transitions,
        dispatcher_region_serials=dispatcher_region_serials,
    )
    if source_scoped_resolution.conflict:
        logger.info(
            "entry-route reconciliation rejected: "
            "reason=source_scoped_transition_conflict state=0x%08X",
            int(state) & 0xFFFFFFFF,
        )
        return _EntryStateRouteResolution(None, conflict=True)
    initial_state_dag_resolution = _trusted_initial_state_decision_dag_entry_route(
        flow_graph,
        dispatcher_entry_serial=dispatcher_entry_serial,
        state=state,
        initial_state_write_witness=initial_state_write_witness,
        decision_dag=decision_dag,
        bound_current_dag=bound_current_dag,
        dispatcher_region_serials=dispatcher_region_serials,
    )
    if initial_state_dag_resolution.conflict:
        logger.info(
            "entry-route reconciliation rejected: "
            "reason=initial_state_dag_conflict state=0x%08X",
            int(state) & 0xFFFFFFFF,
        )
        return _EntryStateRouteResolution(None, conflict=True)
    resolution = _resolve_concrete_route_resolution(
        dispatcher,
        state,
        materialized_state_routes=materialized_state_routes,
        # Partial condition-chain discovery must not veto exact/native evidence;
        # interval evidence still requires membership when the set is present.
        condition_chain_handlers=(
            frozenset()
            if source_carrier_resolution.route is not None
            else condition_chain_handlers
        ),
        flow_graph=flow_graph,
        dispatcher_entry_serial=dispatcher_entry_serial,
        native_bound_transition_routes=native_bound_transition_routes,
        allow_interval_default=source_carrier_resolution.route is not None,
    )
    if resolution.conflict:
        logger.info(
            "entry-route reconciliation rejected: "
            "reason=concrete_provider_conflict state=0x%08X",
            int(state) & 0xFFFFFFFF,
        )
        return _EntryStateRouteResolution(None, conflict=True)
    route = resolution.route
    carrier_route = source_carrier_resolution.route
    source_scoped_route = source_scoped_resolution.route
    initial_state_dag_route = initial_state_dag_resolution.route
    if carrier_route is not None:
        if route is not None and int(route.target_block) != int(
            carrier_route.target_block
        ):
            logger.info(
                "entry-route reconciliation rejected: "
                "reason=source_carrier_target_conflict state=0x%08X "
                "provider_target=blk%d carrier_target=blk%d",
                int(state) & 0xFFFFFFFF,
                int(route.target_block),
                int(carrier_route.target_block),
            )
            return _EntryStateRouteResolution(None, conflict=True)
        route = ConcreteStateRoute(
            normalized_state=int(carrier_route.normalized_state),
            target_block=int(carrier_route.target_block),
            source_kinds=tuple(
                sorted(
                    {
                        SOURCE_CARRIER_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,
                        *(route.source_kinds if route is not None else ()),
                    }
                )
            ),
        )
    if source_scoped_route is not None:
        if route is not None and int(route.target_block) != int(
            source_scoped_route.target_block
        ):
            logger.info(
                "entry-route reconciliation rejected: "
                "reason=source_scoped_target_conflict state=0x%08X "
                "provider_target=blk%d source_target=blk%d",
                int(state) & 0xFFFFFFFF,
                int(route.target_block),
                int(source_scoped_route.target_block),
            )
            return _EntryStateRouteResolution(None, conflict=True)
        route = ConcreteStateRoute(
            normalized_state=int(source_scoped_route.normalized_state),
            target_block=int(source_scoped_route.target_block),
            source_kinds=tuple(
                sorted(
                    {
                        *source_scoped_route.source_kinds,
                        *(route.source_kinds if route is not None else ()),
                    }
                )
            ),
        )
    if initial_state_dag_route is not None:
        if route is not None and int(route.target_block) != int(
            initial_state_dag_route.target_block
        ):
            logger.info(
                "entry-route reconciliation rejected: "
                "reason=initial_state_dag_target_conflict state=0x%08X "
                "provider_target=blk%d dag_target=blk%d",
                int(state) & 0xFFFFFFFF,
                int(route.target_block),
                int(initial_state_dag_route.target_block),
            )
            return _EntryStateRouteResolution(None, conflict=True)
        route = ConcreteStateRoute(
            normalized_state=int(initial_state_dag_route.normalized_state),
            target_block=int(initial_state_dag_route.target_block),
            source_kinds=tuple(
                sorted(
                    {
                        INITIAL_STATE_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,
                        *(route.source_kinds if route is not None else ()),
                    }
                )
            ),
        )
    if route is None:
        return _EntryStateRouteResolution(None, conflict=resolution.conflict)
    target = int(route.target_block)
    if (
        set(route.source_kinds) == {"interval"}
        and _has_non_singleton_native_bound_entry_route(
            flow_graph,
            dispatcher_entry_serial,
            state,
            native_bound_transition_routes,
        )
        and not _explicit_singleton_route_evidence(
            dispatcher, route.normalized_state, target
        )
    ):
        # A concrete value may land inside a wide interval while the dispatcher
        # still has no singleton proof for that value.  Keep the router rather
        # than treating its range lookup as permission to replace the function
        # entry edge.  This is deliberately an entry-only abstention: internal
        # state transitions may continue to use the same range evidence.
        return _EntryStateRouteResolution(None)
    if (
        condition_chain_handlers
        and target not in condition_chain_handlers
        and not (
            set(route.source_kinds)
            & {
                "exact",
                "materialized",
                NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND,
                SOURCE_CARRIER_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,
                SOURCE_SCOPED_TRANSITION_ENTRY_ROUTE_SOURCE_KIND,
                INITIAL_STATE_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND,
            }
        )
        and not _explicit_singleton_route_evidence(
            dispatcher, route.normalized_state, target
        )
    ):
        return _EntryStateRouteResolution(None)
    default_target = _dispatcher_default_target(dispatcher)
    if (
        target == int(dispatcher_entry_serial)
        or (
            default_target is not None
            and target == default_target
            and SOURCE_CARRIER_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND
            not in route.source_kinds
            and SOURCE_SCOPED_TRANSITION_ENTRY_ROUTE_SOURCE_KIND
            not in route.source_kinds
            and NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND not in route.source_kinds
            and INITIAL_STATE_DECISION_DAG_ENTRY_ROUTE_SOURCE_KIND
            not in route.source_kinds
            and not _explicit_singleton_route_evidence(
                dispatcher, route.normalized_state, target
            )
        )
    ):
        return _EntryStateRouteResolution(None)
    return _EntryStateRouteResolution(
        route,
        conflict=resolution.conflict,
        source_scoped=source_scoped_route is not None,
    )


def _resolve_entry_state_route(
    dispatcher: object,
    state: int,
    *,
    materialized_state_routes: tuple[MaterializedStateRoute, ...],
    condition_chain_handlers: frozenset[int],
    dispatcher_entry_serial: int,
    flow_graph=None,
    native_bound_transition_routes: tuple[NativeBoundTransitionRoute, ...] = (),
) -> ConcreteStateRoute | None:
    """Resolve one scalar entry state through every active route provider.

    Exact materialized evidence and the selected interval router are peers.  A
    disagreement is an abstention, as is a default or dispatcher-self target;
    neither may be promoted into a semantic handler bridge.
    """
    return _resolve_entry_state_route_resolution(
        dispatcher,
        state,
        materialized_state_routes=materialized_state_routes,
        condition_chain_handlers=condition_chain_handlers,
        dispatcher_entry_serial=dispatcher_entry_serial,
        flow_graph=flow_graph,
        native_bound_transition_routes=native_bound_transition_routes,
    ).route


def _build_source_keyed_state_entry_bridges(
    flow_graph,
    routes: tuple[object, ...],
    *,
    dispatcher_region_serials: frozenset[int],
    authoritative_handler_serials: frozenset[int],
    peer_routes: tuple[object, ...] = (),
) -> list[object]:
    """Bypass one proven router edge from the live function-entry prefix.

    The route evidence is intentionally source-keyed: accept it only when the
    source is reachable from the function entry without crossing either the
    dispatcher region or a handler, its sole successor is a router block, and
    the target is a non-topology handler. Conflicting targets for one edge
    abstain. This is shared by materialized state routes and native-bound
    transition routes; neither path is promoted into a synthetic back-edge
    transition.
    """
    routers = frozenset(int(serial) for serial in dispatcher_region_serials)
    handlers = frozenset(int(serial) for serial in authoritative_handler_serials)
    all_routes = tuple(routes) + tuple(peer_routes)
    if not all_routes or not routers or not handlers:
        return []

    entry_prefix: set[int] = set()
    pending = [int(flow_graph.entry_serial or 0)]
    while pending:
        serial = pending.pop()
        if serial in entry_prefix or serial in routers or serial in handlers:
            continue
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        entry_prefix.add(serial)
        pending.extend(
            int(successor)
            for successor in block.succs
            if int(successor) not in entry_prefix
        )

    candidates: dict[tuple[int, int], set[int]] = {}
    for route in all_routes:
        source = int(route.source_block_serial)
        target = int(route.target_handler_serial)
        if (
            source not in entry_prefix
            or target not in handlers
            or target in routers
        ):
            continue
        block = flow_graph.get_block(source)
        if block is None or block.nsucc != 1:
            continue
        old_target = int(block.succs[0])
        if old_target not in routers:
            continue
        candidates.setdefault((source, old_target), set()).add(target)

    return [
        RedirectGoto(
            from_serial=source,
            old_target=old_target,
            new_target=next(iter(targets)),
        )
        for (source, old_target), targets in sorted(candidates.items())
        if len(targets) == 1
    ]


def build_materialized_state_entry_bridges(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
    *,
    dispatcher_region_serials: frozenset[int],
    authoritative_handler_serials: frozenset[int],
    peer_routes: tuple[object, ...] = (),
) -> list[object]:
    """Bypass a proven materialized route from the function-entry prefix."""
    return _build_source_keyed_state_entry_bridges(
        flow_graph,
        routes,
        dispatcher_region_serials=dispatcher_region_serials,
        authoritative_handler_serials=authoritative_handler_serials,
        peer_routes=peer_routes,
    )


def build_native_bound_state_entry_bridges(
    flow_graph,
    routes: tuple[NativeBoundTransitionRoute, ...],
    *,
    dispatcher_region_serials: frozenset[int],
    authoritative_handler_serials: frozenset[int],
    peer_routes: tuple[object, ...] = (),
) -> list[object]:
    """Bypass a native-bound route from the function-entry prefix."""
    return _build_source_keyed_state_entry_bridges(
        flow_graph,
        tuple(
            route
            for route in routes
            if not _native_bound_route_is_non_singleton_range(route)
        ),
        dispatcher_region_serials=dispatcher_region_serials,
        authoritative_handler_serials=authoritative_handler_serials,
        peer_routes=peer_routes,
)


def _typed_dispatcher_member_serials(
    *,
    dispatcher_entry_serial: int,
    dispatcher_region_serials: frozenset[int],
    dispatcher_removal_forecast: object | None,
    route_delivery_serials: tuple[int, ...] = (),
) -> tuple[int, ...]:
    """Close proposal membership over the producer's exact retirement forecast.

    The interval/decision-DAG region and the corridor retirement classifier are
    two views of the same source infrastructure.  In particular, a shared pure
    GOTO feeder can be absent from the comparison region while still being an
    exact ``dispatcher_feeder`` retirement candidate.  The transaction must see
    that candidate in the same member catalogue it later validates; otherwise
    route binding reconstructs a narrower authority and rejects a legitimate
    redirect through that feeder.
    """

    members = {
        int(dispatcher_entry_serial),
        *(int(serial) for serial in dispatcher_region_serials),
        *(int(serial) for serial in route_delivery_serials),
    }
    if dispatcher_removal_forecast is not None:
        for candidate in dispatcher_removal_forecast.retirement_candidates:
            members.add(int(candidate.anchor.serial))
        cycle_break = getattr(dispatcher_removal_forecast, "cycle_break", None)
        if cycle_break is not None:
            members.update(
                int(anchor.serial) for anchor in cycle_break.retired_residue
            )
    return tuple(sorted(members))


def _typed_dispatcher_region_members(
    flow_graph: FlowGraph,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    serials: frozenset[int],
) -> frozenset[int]:
    """Exclude only the instructionless synthetic STOP from physical members."""
    result: set[int] = set()
    for serial in serials:
        block = flow_graph.get_block(int(serial))
        ref = block_refs_by_serial.get(int(serial))
        if block is None or ref is None:
            # The caller's exact source catalogue will reject this foreign
            # coordinate. Do not turn it into an implicit filter.
            result.add(int(serial))
            continue
        if is_unowned_structural_logical_stop(block, ref):
            continue
        result.add(int(serial))
    return frozenset(result)


def _native_discovered_handler_serials(
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    serials: frozenset[int],
) -> frozenset[int]:
    """Keep recovered map targets in routing, never as caller authority.

    Dispatcher-map rows are discovery evidence.  They remain useful to the
    pre-proposal recovery passes only while their current source coordinate is
    native.  Logical STOPs are intentionally not routing handlers; explicit
    callers still reach the proposal binder unchanged and therefore fail
    closed there.
    """
    return frozenset(
        int(serial)
        for serial in serials
        if type(block_refs_by_serial.get(int(serial))) is NativeBlockRef
    )


def _exact_table_multi_entry_source_edges(
    flow_graph: FlowGraph,
    *,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> frozenset[tuple[int, int]]:
    """Return the exact physical writer edges admitted by a bound table."""

    if state_var_stkoff is None or state_var_reg is not None:
        return frozenset()
    table = analyze_switch_table_at_dispatcher(flow_graph, int(dispatcher_entry_serial))
    if (
        table is None
        or table.state_var_operand.space is not Space.STACK
        or int(table.state_var_operand.offset) != int(state_var_stkoff)
        or int(table.state_var_operand.size) != 4
        or int(table.state_dispatcher_map.dispatcher_entry_block)
        != int(dispatcher_entry_serial)
    ):
        return frozenset()
    # Require a real shared one-way feeder into the selected table.  The
    # recovery will independently prove each writer and its exact state.
    admitted: set[tuple[int, int]] = set()
    for feeder in sorted(flow_graph.blocks.values(), key=lambda block: int(block.serial)):
        predecessors = tuple(int(item) for item in feeder.preds)
        if len(predecessors) < 2 or len(tuple(int(item) for item in feeder.succs)) != 1:
            continue
        if (
            int(feeder.succs[0]) == int(dispatcher_entry_serial)
            and all(
                (owner := flow_graph.get_block(predecessor)) is not None
                and tuple(int(item) for item in owner.succs) == (int(feeder.serial),)
                for predecessor in predecessors
            )
        ):
            feeder_edges = {
                (int(predecessor), int(feeder.serial))
                for predecessor in predecessors
            }
            if {source for source, _feeder in admitted} & {
                source for source, _feeder in feeder_edges
            }:
                return frozenset()
            admitted.update(feeder_edges)
    return frozenset(sorted(admitted))


def _exact_dispatcher_map_state_destination(
    snapshot: InsnSnapshot,
    state_identity: StorageIdentity,
) -> bool:
    """Recognize one direct or address-form destination for a map route."""

    destination = snapshot.d
    if destination is None:
        return False
    if storage_identity_from_mop_snapshot(destination) == state_identity:
        return True
    return bool(
        snapshot.kind is InsnKind.STORE
        and destination.kind is OperandKind.ADDRESS
        and destination.sub_l is not None
        and storage_identity_from_mop_snapshot(destination.sub_l) == state_identity
    )


def _attach_dispatcher_map_route_facts(
    flow_graph: FlowGraph,
    dispatcher: object,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity,
    condition_chain_handlers: frozenset[int],
) -> tuple[StateWriteTransition, ...]:
    """Attach typed facts for exact dispatcher-map transition verdicts.

    State recovery and the dispatcher evaluator already agree on the concrete
    state and target used to build each redirect.  This adapter carries that
    verdict across the canonical-evidence boundary only when the immutable
    source snapshot also contains one exact U32 write at the physical source.
    Existing stronger facts are never replaced; ambiguous or mismatched rows
    remain factless and are rejected fragment-atomically by the caller.
    """

    enriched: list[StateWriteTransition] = []
    for transition in transitions:
        if (
            transition.semantic_route_fact is not None
            or transition.is_return
            or transition.next_state is None
            or transition.target_handler is None
        ):
            enriched.append(transition)
            continue
        route = _resolve_concrete_route_target(
            dispatcher,
            int(transition.next_state),
            materialized_state_routes=(),
            condition_chain_handlers=condition_chain_handlers,
        )
        if route is None or int(route.target_block) != int(transition.target_handler):
            enriched.append(transition)
            continue
        owner_serial = int(transition.write_block)
        owner = flow_graph.get_block(owner_serial)
        target = flow_graph.get_block(int(transition.target_handler))
        if owner is None or target is None:
            enriched.append(transition)
            continue
        candidate_sources = (owner_serial,) + (
            (int(transition.via_block),)
            if transition.via_block is not None
            and int(transition.via_block) != owner_serial
            else ()
        )
        selected = None
        for candidate_serial in candidate_sources:
            candidate_block = flow_graph.get_block(candidate_serial)
            if candidate_block is None:
                continue
            candidates = tuple(
                snapshot
                for snapshot in candidate_block.insn_snapshots
                if (
                    _exact_dispatcher_map_state_destination(snapshot, state_identity)
                    and snapshot.kind
                    in {
                        InsnKind.MOV,
                        InsnKind.VALUE,
                        InsnKind.ADD,
                        InsnKind.SUB,
                        InsnKind.STORE,
                    }
                    and (
                        (
                            snapshot.kind in {
                                InsnKind.VALUE,
                                InsnKind.ADD,
                                InsnKind.SUB,
                            }
                            and int(snapshot.d.size) == 4
                        )
                        or (
                            snapshot.kind in {InsnKind.MOV, InsnKind.STORE}
                            and snapshot.l is not None
                            and snapshot.l.kind is OperandKind.NUMBER
                            and snapshot.l.value is not None
                            and int(snapshot.l.size) == 4
                            and (int(snapshot.l.value) & 0xFFFFFFFF)
                            == (int(transition.next_state) & 0xFFFFFFFF)
                        )
                    )
                )
            )
            if len(candidates) == 1:
                selected = (candidate_serial, candidate_block, candidates[0])
                break
        if selected is None:
            enriched.append(transition)
            continue
        source_serial, source, write = selected
        if source_serial != owner_serial and (
            tuple(int(serial) for serial in owner.succs) != (source_serial,)
            or owner_serial not in tuple(int(serial) for serial in source.preds)
        ):
            enriched.append(transition)
            continue
        write_ea = int(write.native_ea or write.ea)
        owner_anchor = int(owner.native_start_ea or owner.start_ea)
        target_anchor = int(target.native_start_ea or target.start_ea)
        if not (
            0 < write_ea < 0xFFFFFFFFFFFFFFFF
            and 0 < owner_anchor < 0xFFFFFFFFFFFFFFFF
            and 0 < target_anchor < 0xFFFFFFFFFFFFFFFF
        ):
            enriched.append(transition)
            continue
        recovered = (
            SemanticRecoveredStateWriteWitness(
                _instruction_projection(write),
                state_identity,
                4,
                int(transition.next_state),
            )
            if write.kind in {InsnKind.VALUE, InsnKind.ADD, InsnKind.SUB}
            else None
        )
        fact = SemanticRouteFact(
            kind=SemanticRouteFactKind.DISPATCHER_MAP,
            owner_serial=owner_serial,
            source_serial=source_serial,
            source_instruction_ea=write_ea,
            state_constant=int(transition.next_state),
            target_serial=int(transition.target_handler),
            owner_anchor_ea=owner_anchor,
            target_anchor_ea=target_anchor,
            path_serials=(
                (owner_serial,)
                if source_serial == owner_serial
                else (owner_serial, source_serial)
            ),
            path_edges=(
                ()
                if source_serial == owner_serial
                else ((owner_serial, source_serial),)
            ),
            recovered_state_write=recovered,
        )
        enriched.append(replace(transition, semantic_route_fact=fact))
    return tuple(enriched)


def _entry_dispatcher_map_route_fact(
    flow_graph: FlowGraph,
    dispatcher: object,
    *,
    carrier: _PlannedEntryEndpointLiveness,
    final_modifications: tuple[object, ...],
    state_identity: StorageIdentity,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    replay_leaf_catalogue: IntervalHandlerLeafReplayCatalog | None = None,
    source_generation: int = 0,
    decision_dag: DecisionDag | None = None,
    exact_u32_route_receipt: ExactU32DispatcherRouteReceipt | None = None,
) -> SemanticRouteFact | None:
    """Adapt one finalized legacy entry bridge into a canonical map fact.

    The pre-authority entry bridge is only a mutation forecast.  It becomes
    authority-bearing evidence here, after final normalization, when the
    immutable source, exact dispatcher row, native identities, and submitted
    redirect all agree.  This deliberately has no fallback: any ambiguity is
    left factless and the canonical producer abstains atomically.
    """

    source_serial = int(carrier.entry_predecessor_serial)
    dispatcher_serial = int(carrier.dispatcher_serial)
    replacement_serial = int(carrier.replacement_serial)
    state = int(carrier.state) & 0xFFFFFFFF

    def _adapter_diagnostic(
        reason: str,
        *,
        write_serial: int | None = None,
        write_ea: int | None = None,
    ) -> None:
        """Emit one bounded, coordinate-only adapter decision record.

        This is deliberately diagnostic only: the adapter still returns no
        authority on every failed predicate.  Stable block labels make the
        producer boundary inspectable without threading an untyped exception
        or a second route receipt into the transaction path.
        """
        if logger.info_on:
            logger.info(
                "UNFLAT_ENTRY_CANONICAL_ADAPTER reason=%s P=%s W=%s write_ea=%s D=%s H=%s state=0x%X",
                reason,
                _format_block_label(flow_graph, source_serial),
                "none" if write_serial is None else _format_block_label(flow_graph, write_serial),
                "none" if write_ea is None else f"0x{write_ea:X}",
                _format_block_label(flow_graph, dispatcher_serial),
                _format_block_label(flow_graph, replacement_serial),
                state,
            )
    # ``P`` owns the redirect, while the initial-state store may physically
    # live in the immediately delivered dispatcher block ``W == D``.  Do not
    # collapse those coordinates: the fact's owner is the redirected edge and
    # its source is the exact native state write.
    owner = flow_graph.get_block(source_serial)
    dispatcher_block = flow_graph.get_block(dispatcher_serial)
    target = flow_graph.get_block(replacement_serial)
    owner_ref = block_refs_by_serial.get(source_serial)
    dispatcher_ref = block_refs_by_serial.get(dispatcher_serial)
    target_ref = block_refs_by_serial.get(replacement_serial)
    if (
        owner is None
        or dispatcher_block is None
        or target is None
        or type(owner_ref) is not NativeBlockRef
        or type(dispatcher_ref) is not NativeBlockRef
        or type(target_ref) is not NativeBlockRef
        or owner_ref.identity.native_key != dispatcher_ref.identity.native_key
        or owner_ref.identity.native_key != target_ref.identity.native_key
    ):
        _adapter_diagnostic("source_or_native_identity")
        return None

    owner_successors = tuple(int(serial) for serial in owner.succs)
    one_way_redirect = owner_successors == (dispatcher_serial,)
    conditional_redirect = (
        len(owner_successors) == 2
        and dispatcher_serial in owner_successors
        and source_serial in tuple(int(serial) for serial in dispatcher_block.preds)
        and _conditional_jump_target(owner) == dispatcher_serial
    )
    if not (one_way_redirect or conditional_redirect):
        _adapter_diagnostic("redirect_preimage_shape")
        return None

    source_redirects = tuple(
        modification
        for modification in final_modifications
        if (
            type(modification) is (
                RedirectGoto if one_way_redirect else RedirectBranch
            )
            and int(modification.from_serial) == source_serial
        ) or (
            one_way_redirect
            and type(modification) is EdgeRedirectViaPredSplit
            and int(modification.via_pred) == source_serial
        )
    )
    if len(source_redirects) != 1:
        _adapter_diagnostic("final_redirect_mismatch")
        return None
    selected_redirect = source_redirects[0]
    if type(selected_redirect) is EdgeRedirectViaPredSplit:
        clone_bound = bool(
            decision_dag is not None
            and int(selected_redirect.src_block) == dispatcher_serial
            and int(selected_redirect.old_target) == int(decision_dag.root)
            and int(selected_redirect.new_target) == replacement_serial
            and type(selected_redirect.clone_until) is int
            and int(selected_redirect.clone_until) == dispatcher_serial
            and selected_redirect.source_new_target is None
            and _corridor_pred_split_preserves_handler_inputs(
                flow_graph, decision_dag, selected_redirect,
                final_modifications, (),
                state_identity=state_identity,
                state_var_stkoff=(
                    state_identity.offset
                    if state_identity.kind is StorageIdentityKind.STACK else None
                ),
                state_var_reg=(
                    state_identity.offset
                    if state_identity.kind is StorageIdentityKind.REGISTER else None
                ),
                live_in_by_serial=None,
                storage_live_in_by_serial=None,
                entry_state=state,
                entry_target=replacement_serial,
            )
        )
        if not clone_bound:
            _adapter_diagnostic("final_clone_mismatch")
            return None
    elif (
        int(selected_redirect.old_target) != dispatcher_serial
        or int(selected_redirect.new_target) != replacement_serial
    ):
        _adapter_diagnostic("final_redirect_mismatch")
        return None
    replay_leaf_serials = frozenset()
    if replay_leaf_catalogue is not None:
        try:
            replay_leaf_serials = replay_leaf_catalogue.revalidated_leaf_serials(
                flow_graph,
                block_refs_by_serial={
                    int(serial): ref
                    for serial, ref in block_refs_by_serial.items()
                    if type(ref) is NativeBlockRef
                },
                generation=int(source_generation),
            )
            if replay_leaf_serials is None:
                _adapter_diagnostic("interval_leaf_catalogue_revalidation")
                return None
        except (TypeError, ValueError):
            _adapter_diagnostic("interval_leaf_catalogue_revalidation")
            return None
    # Once this entry relation has a sealed interval-leaf catalogue, the
    # catalogue is the sole owner of interval/default selection.  Replaying a
    # raw dispatcher here would create a second decision authority whose rows
    # could disagree with the source-bound evidence accepted above.
    if replay_leaf_catalogue is not None:
        sealed_target = replay_leaf_catalogue.resolve_exact_u32_target(state)
        # Exact evidence must be an explicit typed receipt.  A generic
        # ``resolve_target`` can be interval/default fallback in production
        # compatibility adapters, so treating its result as exact would let a
        # second selector veto the sealed catalogue.
        if (
            exact_u32_route_receipt is not None
            and type(exact_u32_route_receipt) is not ExactU32DispatcherRouteReceipt
        ):
            _adapter_diagnostic("exact_route_receipt_malformed")
            return None
        exact_target = (
            None
            if exact_u32_route_receipt is None
            else exact_u32_route_receipt.target_for_u32_state(state)
        )
        if (
            exact_target is not None
            and sealed_target is not None
            and exact_target != sealed_target
        ):
            _adapter_diagnostic("sealed_interval_exact_conflict")
            return None
        selected_target = (
            exact_target if exact_target is not None else sealed_target
        )
    else:
        route = _resolve_concrete_route_target(
            dispatcher,
            state,
            materialized_state_routes=(),
            condition_chain_handlers=replay_leaf_serials,
            catalogued_interval_handlers=replay_leaf_serials,
        )
        selected_target = None if route is None else int(route.target_block)
    if selected_target is None or int(selected_target) != replacement_serial:
        _adapter_diagnostic("dispatcher_map_target_mismatch")
        return None

    # The literal state-write adapter below remains deliberately strict.  An
    # entry whose value is carried through a register earns separate authority
    # only through the established exact carrier proof.  The replay catalogue
    # has already rebound the interval row and handler identity above; it is
    # therefore the only authority that may pair this carrier corridor with a
    # range-backed leaf.
    if replay_leaf_catalogue is not None and decision_dag is not None:
        state_var_stkoff = (
            int(state_identity.offset)
            if state_identity.kind is StorageIdentityKind.STACK
            else None
        )
        state_var_reg = (
            int(state_identity.offset)
            if state_identity.kind is StorageIdentityKind.REGISTER
            else None
        )
        carrier_witness = prove_exact_u32_carrier_state_write(
            flow_graph,
            source_serial,
            dispatcher_serial,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            required_comparison_serials=frozenset(
                int(serial) for serial in decision_dag.nodes
            ),
        )
        if (
            carrier_witness is not None
            and int(carrier_witness.state) == state
            and carrier_witness.state_identity == state_identity
            and int(carrier_witness.comparison_entry_serial)
            in frozenset(int(serial) for serial in decision_dag.nodes)
            and replacement_serial in replay_leaf_serials
        ):
            carrier_fact = _native_bound_route_fact(
                flow_graph,
                NativeBoundTransitionRoute(
                    # This entry adapter establishes route authority only.
                    # It is not a rebound native receipt, so it must not
                    # occupy the canonical diagnostic fact_id namespace.
                    fact_id=None,
                    source_instruction_ea=int(carrier_witness.source_instruction_ea),
                    source_block_serial=source_serial,
                    state_constant=state,
                    target_handler_serial=replacement_serial,
                ),
                state_identity=state_identity,
                decision_dag=decision_dag,
                target_ref=target_ref,
            )
            if carrier_fact is not None:
                # Interval targets are identity-bound by the replay catalogue,
                # not by a producer snapshot's physical block-start EA.  Let
                # canonical binding select the target identity's semantic
                # anchor; a stale physical entry root must not become an
                # independent target-coordinate authority.
                # ``NativeBoundTransitionRoute`` normalizes its identifier to
                # text, so passing ``None`` through the compatibility adapter
                # would otherwise create the literal diagnostic ID ``"None"``.
                # This synthetic entry fact carries route authority only; the
                # separately rebound native transition remains the sole owner
                # of receipt provenance when canonical proofs are deduplicated.
                return replace(carrier_fact, fact_id=None)

    witness = carrier.initial_state_write_witness
    if witness is None:
        # Compatibility for existing direct P/D routes: these only have a
        # physical writer when it is already local to the finalized redirect.
        candidate_blocks = ((source_serial, owner, owner_ref), (dispatcher_serial, dispatcher_block, dispatcher_ref))
    elif (
        int(witness.normalized_state) != state
        or witness.state_identity != state_identity
        or int(witness.dispatcher_entry_serial) != dispatcher_serial
        or source_serial not in witness.delivery_path_serials
    ):
        _adapter_diagnostic("initial_state_witness_mismatch")
        return None
    else:
        write_block = flow_graph.get_block(int(witness.source_block_serial))
        write_ref = block_refs_by_serial.get(int(witness.source_block_serial))
        if write_block is None or type(write_ref) is not NativeBlockRef:
            _adapter_diagnostic("initial_state_witness_identity")
            return None
        candidate_blocks = ((int(witness.source_block_serial), write_block, write_ref),)
    write_candidates: list[tuple[int, object, NativeBlockRef]] = []
    for write_serial, write_block, write_ref in candidate_blocks:
        state_writes = tuple(
            snapshot for snapshot in write_block.insn_snapshots
            if _exact_dispatcher_map_state_destination(snapshot, state_identity)
            and snapshot.kind in {InsnKind.MOV, InsnKind.STORE}
            and (witness is None or int(snapshot.native_ea or snapshot.ea) == int(witness.source_instruction.native_ea or witness.source_instruction.ea))
        )
        write_candidates.extend((int(write_serial), snapshot, write_ref) for snapshot in state_writes)
    if len(write_candidates) != 1:
        _adapter_diagnostic("state_write_cardinality")
        return None
    write_serial, write, write_ref = write_candidates[0]
    if (
        write.l is None
        or write.l.kind is not OperandKind.NUMBER
        or write.l.value is None
        or int(write.l.size) != 4
        or (int(write.l.value) & 0xFFFFFFFF) != state
    ):
        _adapter_diagnostic("state_write_value_or_width", write_serial=write_serial)
        return None
    write_ea = int(write.native_ea or write.ea)
    owner_anchor = int(owner.native_start_ea or owner.start_ea)
    target_anchor = int(target.native_start_ea or target.start_ea)
    if not (
        0 < write_ea < 0xFFFFFFFFFFFFFFFF
        and 0 < owner_anchor < 0xFFFFFFFFFFFFFFFF
        and 0 < target_anchor < 0xFFFFFFFFFFFFFFFF
        and write_ref.identity.native_ranges.contains(write_ea)
        and write_ea in write_ref.identity.exact_instruction_eas
        and owner_ref.identity.native_ranges.contains(owner_anchor)
        and dispatcher_ref.identity.native_ranges.contains(
            int(dispatcher_block.native_start_ea or dispatcher_block.start_ea)
        )
        and target_ref.identity.native_ranges.contains(target_anchor)
    ):
        _adapter_diagnostic("state_write_native_anchor", write_serial=write_serial)
        return None
    _adapter_diagnostic("accepted", write_serial=write_serial, write_ea=write_ea)
    # A preheader initialization is upstream of P; it cannot truthfully claim
    # a directed P->W corridor.  Its canonical route is owned by the physical
    # W itself, while the typed forecast separately records P as the redirect
    # owner.  Local P/D writes retain their historical owner relation.
    upstream_initialization = witness is not None and int(write_serial) != source_serial
    fact_owner_serial = int(write_serial) if upstream_initialization else source_serial
    fact_owner_anchor = (
        int(write_block.native_start_ea or write_block.start_ea)
        if upstream_initialization else owner_anchor
    )
    # A local/direct P -> W route is an actual physical delivery corridor and
    # must retain that edge in the canonical fact. The recovery-owned upstream
    # initialization case is deliberately different: W is upstream of P, so
    # representing P -> W would invent a reverse edge.
    fact_path = (
        (fact_owner_serial,)
        if upstream_initialization or fact_owner_serial == int(write_serial)
        else (fact_owner_serial, int(write_serial))
    )
    return SemanticRouteFact(
        kind=SemanticRouteFactKind.DISPATCHER_MAP,
        owner_serial=fact_owner_serial,
        source_serial=write_serial,
        source_instruction_ea=write_ea,
        state_constant=state,
        target_serial=replacement_serial,
        owner_anchor_ea=fact_owner_anchor,
        target_anchor_ea=target_anchor,
        path_serials=fact_path,
        path_edges=tuple(zip(fact_path, fact_path[1:])),
    )


@dataclass(frozen=True, slots=True)
class MissingSemanticRouteFactCoordinate:
    """Structured coordinates for one final transition missing typed evidence."""

    owner_serial: int
    write_serial: int
    via_serial: int | None
    state: int | None
    target: int | None
    candidate_fact_ids: tuple[str, ...]


def _missing_semantic_route_fact_coordinates(
    transitions: tuple[StateWriteTransition, ...],
    routes: tuple[NativeBoundTransitionRoute, ...],
) -> tuple[MissingSemanticRouteFactCoordinate, ...]:
    """Describe missing final facts without collapsing native candidates into text."""
    fact_ids_by_source: dict[int, set[str]] = {}
    for route in routes:
        try:
            source = int(route.source_block_serial)
            fact_id = str(route.fact_id)
        except (AttributeError, TypeError, ValueError):
            continue
        fact_ids_by_source.setdefault(source, set()).add(fact_id)
    coordinates: list[MissingSemanticRouteFactCoordinate] = []
    for transition in transitions:
        if transition.semantic_route_fact is not None:
            continue
        write_serial = int(transition.write_block)
        via_serial = (
            None if transition.via_block is None else int(transition.via_block)
        )
        sources = {write_serial}
        if via_serial is not None:
            sources.add(via_serial)
        candidate_fact_ids = tuple(
            sorted(
                {
                    fact_id
                    for source in sources
                    for fact_id in fact_ids_by_source.get(source, set())
                }
            )
        )
        coordinates.append(
            MissingSemanticRouteFactCoordinate(
                owner_serial=write_serial,
                write_serial=write_serial,
                via_serial=via_serial,
                state=(
                    None
                    if transition.next_state is None
                    else int(transition.next_state) & 0xFFFFFFFF
                ),
                target=(
                    None
                    if transition.target_handler is None
                    else int(transition.target_handler)
                ),
                candidate_fact_ids=candidate_fact_ids,
            )
        )
    return tuple(coordinates)


def _native_bound_route_fact(
    flow_graph,
    route: NativeBoundTransitionRoute,
    *,
    state_identity: StorageIdentity | None = None,
    decision_dag: DecisionDag | None = None,
    target_ref: NativeBlockRef | None = None,
) -> SemanticRouteFact | None:
    """Materialize one rebound native receipt into its canonical input fact."""

    source = int(route.source_block_serial)
    target = int(route.target_handler_serial)
    source_block = flow_graph.get_block(source)
    target_block = flow_graph.get_block(target)
    if (
        source_block is None
        or target_block is None
        or (target_ref is not None and type(target_ref) is not NativeBlockRef)
    ):
        return None
    source_anchor = getattr(source_block, "native_start_ea", None)
    target_anchor = getattr(target_block, "native_start_ea", None)
    source_anchor = getattr(source_block, "start_ea", None) if source_anchor is None else source_anchor
    target_anchor = getattr(target_block, "start_ea", None) if target_anchor is None else target_anchor
    if source_anchor is None or target_anchor is None:
        return None
    source_successors = tuple(int(serial) for serial in source_block.succs)
    observed_carrier_feeders = tuple(
        feeder
        for feeder in source_successors
        if observes_u32_carrier_feeder_candidate(
            flow_graph,
            source,
            feeder,
        )
    )
    if observed_carrier_feeders:
        if len(source_successors) != 1 or len(observed_carrier_feeders) != 1:
            return None
        carrier_feeder = observed_carrier_feeders[0]
        if state_identity is None or decision_dag is None or int(decision_dag.width) != 32:
            return None
        state_var_stkoff = (
            int(state_identity.offset)
            if state_identity.kind is StorageIdentityKind.STACK
            else None
        )
        state_var_reg = (
            int(state_identity.offset)
            if state_identity.kind is StorageIdentityKind.REGISTER
            else None
        )
        if state_var_stkoff is None and state_var_reg is None:
            return None
        carrier_witness = prove_exact_u32_carrier_state_write(
            flow_graph,
            source,
            carrier_feeder,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            required_comparison_serials=frozenset(
                int(serial) for serial in decision_dag.nodes
            ),
        )
        if (
            carrier_witness is None
            or int(carrier_witness.source_instruction_ea)
            != int(route.source_instruction_ea)
            or int(carrier_witness.state) != (int(route.state_constant) & 0xFFFFFFFF)
            or carrier_witness.state_identity != state_identity
        ):
            return None
        routed = route_current_u32_decision_forest(
            flow_graph,
            decision_dag,
            int(carrier_witness.state),
            entry_serial=int(carrier_witness.comparison_entry_serial),
        )
        if routed is None or int(routed[0]) != target:
            return None
        target_anchor = (
            int(target_anchor)
            if target_ref is None
            else stable_block_identity_semantic_anchor(target_ref.identity)
        )
        return SemanticRouteFact(
            kind=SemanticRouteFactKind.STATE_CARRIER,
            owner_serial=source,
            source_serial=source,
            source_instruction_ea=int(carrier_witness.source_instruction_ea),
            state_constant=int(carrier_witness.state),
            target_serial=target,
            owner_anchor_ea=int(source_anchor),
            target_anchor_ea=int(target_anchor),
            path_serials=(source,),
            path_edges=(),
            fact_id=route.fact_id,
            carrier_witness=carrier_witness,
        )
    return SemanticRouteFact(
        kind=SemanticRouteFactKind.NATIVE_BOUND,
        owner_serial=source,
        source_serial=source,
        source_instruction_ea=int(route.source_instruction_ea),
        state_constant=int(route.state_constant),
        target_serial=target,
        owner_anchor_ea=int(source_anchor),
        target_anchor_ea=int(target_anchor),
        path_serials=(source,),
        path_edges=(),
        fact_id=route.fact_id,
        physical_state_write=(
            _native_bound_physical_state_write_witness(
                flow_graph,
                source_serial=source,
                state_identity=state_identity,
                state_constant=int(route.state_constant),
            )
            if state_identity is not None
            else None
        ),
    )


def _bind_state_carrier_target_anchor(
    fact: SemanticRouteFact,
    *,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    native_key: NativePreanalysisKey,
    source_identity: StableBlockIdentity | None = None,
    target_identity: StableBlockIdentity | None = None,
) -> SemanticRouteFact | None:
    """Bind one recovery-local carrier target to the source identity catalogue.

    Recovery is intentionally portable and its target block start is only a
    snapshot-local proposal coordinate.  Canonical production instead needs
    the stable target identity selected for this generation.  This binder is
    the single handoff point: it accepts no other fact family and never treats
    a raw serial as authority.
    """

    if fact.kind is not SemanticRouteFactKind.STATE_CARRIER:
        return None
    target_ref = block_refs_by_serial.get(int(fact.target_serial))
    source_identity = (
        block_refs_by_serial.get(int(fact.source_serial)).identity
        if source_identity is None
        and type(block_refs_by_serial.get(int(fact.source_serial))) is NativeBlockRef
        else source_identity
    )
    target_identity = target_ref.identity if target_identity is None and type(target_ref) is NativeBlockRef else target_identity
    if (
        type(source_identity) is not StableBlockIdentity
        or type(target_identity) is not StableBlockIdentity
        or source_identity.native_key != native_key
        or target_identity.native_key != native_key
        or source_identity.native_key != target_identity.native_key
        or not source_identity.native_ranges.contains(
            int(fact.source_instruction_ea)
        )
        or int(fact.source_instruction_ea)
        not in source_identity.exact_instruction_eas
    ):
        return None
    return replace(
        fact,
        target_anchor_ea=stable_block_identity_semantic_anchor(
            target_identity
        ),
    )


def _strong_native_route_binding_replays_currently(
    route: NativeBoundTransitionRoute,
    *,
    flow_graph: FlowGraph,
    state_identity: StorageIdentity,
    state_constant: int,
    target_serial: int,
    physical_state_write: object,
) -> bool:
    """Replay one strong predecessor receipt against immutable current facts."""

    evidence = route.binding_evidence
    if type(evidence) is not NativeBoundRouteBindingEvidence:
        return False
    expected_identity = (
        (StorageIdentityKind.STACK, int(evidence.state_var_stkoff))
        if evidence.state_var_stkoff is not None
        else (StorageIdentityKind.REGISTER, int(evidence.state_var_reg))
    )
    if (state_identity.kind, int(state_identity.offset)) != expected_identity:
        return False
    if (
        int(route.state_constant) != (int(state_constant) & 0xFFFFFFFF)
        or int(route.target_handler_serial) != int(target_serial)
    ):
        return False
    source_instruction = getattr(physical_state_write, "source_instruction", None)
    write_ea = None if source_instruction is None else getattr(source_instruction, "native_ea", None) or getattr(source_instruction, "ea", None)
    if write_ea is None or int(route.source_instruction_ea) != int(write_ea):
        return False
    target = flow_graph.get_block(int(target_serial))
    if target is None:
        return False
    target_ea = int(evidence.target_native_ea)
    target_instruction_eas = {
        int(snapshot.native_ea or snapshot.ea)
        for snapshot in target.insn_snapshots
    }
    target_anchor = int(target.native_start_ea or target.start_ea)
    return target_ea == target_anchor or target_ea in target_instruction_eas


def _revoke_completed_dag_facts_for_exact_native_receipts(
    transitions: tuple[StateWriteTransition, ...],
    routes: tuple[NativeBoundTransitionRoute, ...],
    *,
    flow_graph: FlowGraph,
    dispatcher_region_serials: frozenset[int],
    state_identity: StorageIdentity,
) -> tuple[StateWriteTransition, ...]:
    """Let one physical native receipt supersede its matching DAG replay.

    A completed decision-DAG fact normally survives native enrichment so a
    coarse receipt cannot erase stronger route evidence.  A receipt that is
    bound to the exact current source, state, target, and physical state write
    is not coarse: it owns the same emitted operation.  Clear only that
    replayed fact so the existing native enrichment path can mint the typed
    native-bound proof.  Any missing or ambiguous binding leaves the DAG fact
    untouched.
    """

    candidates_by_source, conflicting_fact_ids = _native_bound_route_receipt_index(
        routes, dispatcher_region_serials
    )
    if conflicting_fact_ids:
        return transitions
    reconciled: list[StateWriteTransition] = []
    for transition in transitions:
        fact = transition.semantic_route_fact
        if (
            fact is None
            or fact.kind is not SemanticRouteFactKind.DECISION_DAG
            or fact.decision_dag_witness is None
            or transition.next_state is None
            or transition.target_handler is None
        ):
            reconciled.append(transition)
            continue
        source = int(fact.source_serial)
        if source not in {
            int(transition.write_block),
            *(
                (int(transition.via_block),)
                if transition.via_block is not None
                else ()
            ),
        }:
            reconciled.append(transition)
            continue
        matches = tuple(
            route
            for route in candidates_by_source.get(source, {}).get(
                (int(transition.next_state) & 0xFFFFFFFF, int(transition.target_handler)),
                (),
            )
            if int(route.source_block_serial) == source
        )
        physical_state_write = _native_bound_physical_state_write_witness(
            flow_graph,
            source_serial=source,
            state_identity=state_identity,
            state_constant=int(transition.next_state),
        )
        strong_matches = (
            frozenset(
                route
                for route in matches
                if physical_state_write is not None
                and _strong_native_route_binding_replays_currently(
                    route,
                    flow_graph=flow_graph,
                    state_identity=state_identity,
                    state_constant=int(transition.next_state),
                    target_serial=int(transition.target_handler),
                    physical_state_write=physical_state_write,
                )
            )
            if physical_state_write is not None
            else frozenset()
        )
        if len(strong_matches) != 1:
            reconciled.append(transition)
            continue
        reconciled.append(replace(transition, semantic_route_fact=None, proof=None))
    return tuple(reconciled)


def _bootstrap_fact_binds_entry_writer_transition(
    transition: StateWriteTransition,
) -> bool:
    """Whether an already-bound bootstrap fact owns this effect-corridor row.

    Bootstrap proof deliberately separates the entry state writer from the
    later one-way effect-corridor owner.  The generic native-receipt join only
    knows direct owner/via sources, so feeding this row through that join would
    erase a fact which has already replayed against the current source graph.
    Treat its witnessed entry writer as the exact source only for the completed
    bootstrap-match predicate; all other fact families keep the normal join.
    """

    fact = transition.semantic_route_fact
    if fact is None or fact.kind is not SemanticRouteFactKind.BOOTSTRAP:
        return False
    return _completed_route_fact_matches_transition(
        fact,
        replace(transition, via_block=int(fact.source_serial)),
    )


def _enrich_native_routes_preserving_bootstrap_facts(
    transitions: tuple[StateWriteTransition, ...],
    routes: tuple[NativeBoundTransitionRoute, ...],
    *,
    dispatcher_region_serials: frozenset[int] = frozenset(),
    flow_graph: FlowGraph | None = None,
    state_identity: StorageIdentity | None = None,
) -> tuple[StateWriteTransition, ...]:
    """Run the native join without reconstructing completed bootstrap proof.

    The resolver bound a bootstrap fact using its entry writer, complete effect
    corridor, and decision-DAG witness.  Native receipt enrichment remains
    useful for every other row, but it has no authority to replace that
    distinct source relation with a synthetic direct owner/source relation.
    """

    protected_indices = frozenset(
        index
        for index, transition in enumerate(transitions)
        if _bootstrap_fact_binds_entry_writer_transition(transition)
    )
    if not protected_indices:
        return enrich_native_bound_transition_routes(
            transitions,
            routes,
            dispatcher_region_serials=dispatcher_region_serials,
            flow_graph=flow_graph,
            state_identity=state_identity,
        )
    enriched = iter(
        enrich_native_bound_transition_routes(
            tuple(
                transition
                for index, transition in enumerate(transitions)
                if index not in protected_indices
            ),
            routes,
            dispatcher_region_serials=dispatcher_region_serials,
            flow_graph=flow_graph,
            state_identity=state_identity,
        )
    )
    return tuple(
        transition if index in protected_indices else next(enriched)
        for index, transition in enumerate(transitions)
    )


def _augment_supplied_canonical_evidence_with_native_entry_fact(
    evidence: CanonicalSemanticEvidence,
    entry_fact: SemanticRouteFact,
    context: CanonicalSemanticEvidenceProductionContext,
) -> CanonicalSemanticEvidence | None:
    """Mint one missing exact entry proof into the same canonical bundle.

    A native-bound entry receipt has already been rebound against the current
    source graph before the emitter reaches this point.  A supplied bundle may
    legitimately cover other route families without carrying that stack or
    register entry write.  Rebuild the receipt as a canonical proof once, then
    remint the complete immutable bundle.  A pre-existing physical write at
    the same source coordinate is a contradiction rather than an invitation to
    pick a different proof, so it remains a fail-closed abstention.
    """
    if (
        evidence.native_key != context.native_key
        or int(evidence.generation) != int(context.generation)
    ):
        return None
    produced = build_canonical_semantic_evidence((entry_fact,), context)
    if produced.evidence is None:
        return None
    entry_proofs = tuple(produced.evidence.route_proofs)
    if len(entry_proofs) != 1:
        return None
    entry_proof = entry_proofs[0]
    if entry_proof.state_write is not None:
        entry_write = entry_proof.state_write
        if any(
            proof.state_write is not None
            and int(proof.state_write.instruction_ea)
            == int(entry_write.instruction_ea)
            for proof in evidence.route_proofs
        ):
            return None
    elif entry_proof.state_carrier is not None:
        if any(
            proof.source_identity == entry_proof.source_identity
            and int(proof.source_anchor_ea) == int(entry_proof.source_anchor_ea)
            for proof in evidence.route_proofs
        ):
            return None
    else:
        return None
    return canonical_semantic_evidence_from_proofs(
        native_key=evidence.native_key,
        generation=evidence.generation,
        proofs=(*evidence.route_proofs, *entry_proofs),
    )


def _seed_native_bound_backedge_transitions(
    flow_graph,
    transitions: tuple[StateWriteTransition, ...],
    routes: tuple[NativeBoundTransitionRoute, ...],
    *,
    dispatcher_entry_serial: int,
    dispatcher_region_serials: frozenset[int],
    state_identity: StorageIdentity | None = None,
    decision_dag: DecisionDag | None = None,
) -> tuple[StateWriteTransition, ...] | None:
    """Add exact current native routes that own a direct non-entry backedge.

    Native routes have already been rebound by instruction EA and reconciled
    with the current dispatcher.  This final structural replay admits only a
    source whose sole reciprocal edge enters the current router.  Entry-prefix
    sources remain owned by the source-keyed entry-bridge path below.
    """
    if not routes:
        return transitions
    routers = frozenset(
        {
            int(dispatcher_entry_serial),
            *(int(serial) for serial in dispatcher_region_serials),
        }
    )
    entry_sources = set(
        _dispatcher_entry_preds(flow_graph, int(dispatcher_entry_serial))
    )
    existing_sources = {
        int(serial)
        for transition in transitions
        for serial in (transition.write_block, transition.via_block)
        if serial is not None
        and transition.next_state is not None
        and transition.target_handler is not None
    }
    candidates_by_source, _conflicting_fact_ids = _native_bound_route_receipt_index(
        routes, dispatcher_region_serials
    )
    if _conflicting_fact_ids:
        # A receipt ID is a fragment-wide correlation handle.  If its content
        # changes anywhere in the current batch, do not seed unrelated valid
        # sources from the same batch; the caller must reject the fragment.
        return None

    seeded = list(transitions)
    for source, route_groups in candidates_by_source.items():
        if source in existing_sources or source in entry_sources or source in routers:
            continue
        source_routes = [route for group in route_groups.values() for route in group]
        route_pairs = {
            (
                int(route.state_constant) & 0xFFFFFFFF,
                int(route.target_handler_serial),
            )
            for route in source_routes
        }
        if len(route_pairs) != 1:
            continue
        state, target = next(iter(route_pairs))
        route = _unique_native_bound_receipt(source_routes)
        if route is None:
            continue
        source_block = flow_graph.get_block(source)
        target_block = flow_graph.get_block(target)
        if (
            source_block is None
            or target_block is None
            or target in routers
            or source_block.nsucc != 1
        ):
            continue
        old_target = int(source_block.succs[0])
        router_block = flow_graph.get_block(old_target)
        if (
            old_target not in routers
            or router_block is None
            or source not in {int(pred) for pred in router_block.preds}
        ):
            continue
        semantic_fact = _native_bound_route_fact(
            flow_graph, route, state_identity=state_identity,
            decision_dag=decision_dag,
        )
        if semantic_fact is None:
            continue
        carrier_witness = (
            semantic_fact.carrier_witness
            if semantic_fact.kind is SemanticRouteFactKind.STATE_CARRIER
            else None
        )
        seeded.append(
            StateWriteTransition(
                write_block=source,
                next_state=state,
                target_handler=target,
                is_return=False,
                branch_arm=None,
                via_block=(
                    int(carrier_witness.feeder_serial)
                    if carrier_witness is not None else None
                ),
                preserve_via_block=(
                    carrier_witness is not None
                ),
                preserve_via_until=(
                    (
                        carrier_witness.clone_until_serial
                        if carrier_witness.clone_until_serial is not None
                        else carrier_witness.feeder_serial
                    )
                    if carrier_witness is not None else None
                ),
                proof=TransitionProof(
                    "native_bound_transition_route",
                    "native_bound_route",
                    True,
                    reason=(
                        f"fact_id={route.fact_id};"
                        f"native_ea=0x{int(route.source_instruction_ea):X}"
                    ),
                ),
                semantic_route_fact=semantic_fact,
            )
        )
    return tuple(seeded)


def _coalesce_identical_native_carrier_transitions(
    transitions: tuple[StateWriteTransition, ...],
) -> tuple[StateWriteTransition, ...]:
    """Keep one route when recovery and native replay mint the same carrier.

    The unresolved fixpoint row can later reconcile to the very route seeded
    from its native receipt.  Coalesce only an equal closed carrier fact and
    equal physical route; a differing witness remains a conflict for the
    fragment's normal single-owner validation.
    """
    kept: list[StateWriteTransition] = []
    for transition in transitions:
        fact = transition.semantic_route_fact
        if (
            fact is not None
            and fact.kind is SemanticRouteFactKind.STATE_CARRIER
            and fact.fact_id is not None
            and transition.proof is not None
            and transition.proof.trusted
            and any(
                prior.semantic_route_fact == fact
                and prior.write_block == transition.write_block
                and prior.via_block == transition.via_block
                and prior.next_state == transition.next_state
                and prior.target_handler == transition.target_handler
                and prior.is_return == transition.is_return
                and prior.branch_arm == transition.branch_arm
                and prior.preserve_via_block == transition.preserve_via_block
                and prior.preserve_via_until == transition.preserve_via_until
                and prior.proof is not None
                and prior.proof.trusted
                for prior in kept
            )
        ):
            continue
        kept.append(transition)
    return tuple(kept)


def build_materialized_state_route_redirects(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
    *,
    state_var_reg: int | None,
    dispatcher_region_serials: frozenset[int],
    authoritative_handler_serials: frozenset[int],
    handler_entry_eas_by_serial: Mapping[int, int] | None = None,
) -> list[object]:
    """Rebind a proven state edge from a router or external placeholder.

    Hex-Rays represents a target outside the generated MBA as an empty
    ``EXTERNAL`` block.  Importing that target's body does not automatically
    retarget an already-live predecessor of the placeholder.  Rebind only when
    the source itself performs the exact immediate state-register write and
    the old edge either enters the proven dispatcher region or names the same
    native handler entry as the authoritative imported target. A two-way
    source whose successors are both dispatcher blocks is the conditional
    boundary-port form of the same route: collapse its dispatcher-only tail
    only when native replay proves one unambiguous state and handler target.
    Dispatcher bypass additionally requires native replay to prove this write
    owns a handler exit; an equality-ownership row alone may name the handler's
    own entry state and would otherwise manufacture a self-loop. A clone-local
    row may inherit exit ownership only from one unique replay row with the
    same handler, state, and target.
    """
    handlers = frozenset(int(serial) for serial in authoritative_handler_serials)
    routers = frozenset(int(serial) for serial in dispatcher_region_serials)
    handler_entry_eas = handler_entry_eas_by_serial or {}
    if state_var_reg is None or not routes or not handlers:
        return []

    replay_exit_targets: dict[tuple[int, int], set[int]] = {}
    for route in routes:
        source_handler = route.source_handler_serial
        if not route.handler_exit_proven or source_handler is None:
            continue
        replay_exit_targets.setdefault(
            (
                int(source_handler),
                int(route.state_constant) & 0xFFFFFFFF,
            ),
            set(),
        ).add(int(route.target_handler_serial))

    candidates: dict[tuple[int, int], set[int]] = {}
    two_way_candidates: dict[int, set[tuple[int, int]]] = {}
    for route in routes:
        source = int(route.source_block_serial)
        state = int(route.state_constant) & 0xFFFFFFFF
        target = int(route.target_handler_serial)
        source_block = flow_graph.get_block(source)
        exact_deferred_handler_exit = bool(
            route.handler_exit_proven and route.source_handler_serial is not None
        )
        local_state_write = _source_local_constant_register_write(
            flow_graph,
            source,
            state_var_reg,
        )
        corroborated_targets = replay_exit_targets.get((source, state), set())
        exact_clone_local_handler_exit = bool(
            source in handlers
            and local_state_write == state
            and target != source
            and corroborated_targets == {target}
        )
        exact_handler_exit = (
            exact_deferred_handler_exit or exact_clone_local_handler_exit
        )
        if (
            source_block is not None
            and source_block.nsucc == 2
            and exact_deferred_handler_exit
        ):
            two_way_candidates.setdefault(source, set()).add((state, target))
            continue
        if target not in handlers:
            continue
        if (
            source_block is None
            or source_block.nsucc != 1
            or (not exact_deferred_handler_exit and local_state_write != state)
        ):
            continue
        old_target = int(source_block.succs[0])
        if old_target == target:
            continue
        old_block = flow_graph.get_block(old_target)
        target_entry_ea = handler_entry_eas.get(target)
        exact_external_placeholder = bool(
            old_block is not None
            and old_block.kind is BlockKind.EXTERNAL
            and target_entry_ea is not None
            and int(old_block.start_ea) == int(target_entry_ea)
        )
        if old_target in routers and not exact_handler_exit:
            continue
        if (
            old_target not in routers
            and not exact_external_placeholder
            and not exact_handler_exit
        ):
            continue
        candidates.setdefault((source, old_target), set()).add(target)

    redirects: list[object] = [
        RedirectGoto(
            from_serial=source,
            old_target=old_target,
            new_target=next(iter(targets)),
        )
        for (source, old_target), targets in sorted(candidates.items())
        if len(targets) == 1
    ]
    for source, route_keys in sorted(two_way_candidates.items()):
        if len(route_keys) != 1:
            continue
        _state, target = next(iter(route_keys))
        source_block = flow_graph.get_block(source)
        if (
            target not in handlers
            or source_block is None
            or source_block.nsucc != 2
            or any(int(successor) not in routers for successor in source_block.succs)
        ):
            continue
        redirects.append(ConvertToGoto(block_serial=source, goto_target=target))
    return redirects


def _preserve_deferred_materialized_handler_exit_paths(
    modifications: list[object],
    routes: tuple[MaterializedStateRoute, ...],
) -> list[object]:
    """Keep a handler's path to a replay-proven successor-owned exit.

    Optimization can split the state write from the handler entry. Native
    replay then keys the exact route to the successor block while the coarse
    dispatcher fold still sees the handler's entry-state constant and proposes
    ``handler -> handler``. That self-redirect would bypass the stronger exit
    proof, so preserve the existing parent edge and let the successor-owned
    redirect carry the transition.
    """
    deferred_handlers = {
        int(route.source_handler_serial)
        for route in routes
        if route.handler_exit_proven
        and route.source_handler_serial is not None
        and int(route.source_block_serial) != int(route.source_handler_serial)
    }
    if not deferred_handlers:
        return list(modifications)
    return [
        modification
        for modification in modifications
        if not (
            isinstance(modification, (RedirectGoto, RedirectBranch))
            and int(modification.from_serial) in deferred_handlers
            and int(modification.new_target) == int(modification.from_serial)
        )
    ]


def _rebind_materialized_state_route_sources(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
    *,
    legacy_handler_by_state: Mapping[int, int] | None,
    materialized_handler_by_state: Mapping[int, int] | None,
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None,
) -> tuple[MaterializedStateRoute, ...]:
    """Project handler-exit routes onto their exact PREOPT handler owner.

    Native handler replay can produce an exact exit route before equality
    evidence replaces that handler with its imported PREOPT clone.  Applying the
    route to the legacy source then rewrites a block no entry edge will reach.
    Rebind only a route owned directly by the replaced handler, and only when the
    imported owner's origin registry contains an instruction EA from that native
    handler.  Conflicting replacements and interior-block routes abstain.
    """
    legacy_handlers = legacy_handler_by_state or {}
    exact_handlers = materialized_handler_by_state or {}
    imported_origins = imported_native_eas_by_serial or {}
    if not routes or not legacy_handlers or not exact_handlers or not imported_origins:
        return routes

    owners_by_legacy_handler: dict[int, set[int]] = {}
    for state, legacy_handler in legacy_handlers.items():
        exact_handler = exact_handlers.get(int(state) & 0xFFFFFFFF)
        if exact_handler is None:
            continue
        legacy_handler = int(legacy_handler)
        exact_handler = int(exact_handler)
        if legacy_handler == exact_handler or exact_handler not in imported_origins:
            continue
        owners_by_legacy_handler.setdefault(legacy_handler, set()).add(exact_handler)

    rebound: list[MaterializedStateRoute] = []
    ownership_rows: list[tuple[int, int, tuple[int, ...]]] = []
    for route in routes:
        native_source = int(route.source_block_serial)
        source_handler = route.source_handler_serial
        if source_handler is None or native_source != int(source_handler):
            rebound.append(route)
            continue
        owner_candidates = owners_by_legacy_handler.get(native_source, set())
        if len(owner_candidates) != 1:
            rebound.append(route)
            continue
        imported_source = next(iter(owner_candidates))
        native_block = flow_graph.get_block(native_source)
        imported_block = flow_graph.get_block(imported_source)
        if native_block is None or imported_block is None:
            rebound.append(route)
            continue
        native_instruction_eas = frozenset(
            int(instruction.ea)
            for instruction in native_block.insn_snapshots
            if int(instruction.ea) > 0
        )
        if not native_instruction_eas:
            rebound.append(route)
            continue
        matched_eas = tuple(
            sorted(
                native_instruction_eas.intersection(
                    int(ea) for ea in imported_origins[imported_source]
                )
            )
        )
        if not matched_eas:
            rebound.append(route)
            continue
        rebound.append(
            replace(
                route,
                source_block_serial=imported_source,
                source_handler_serial=imported_source,
            )
        )
        ownership_rows.append((native_source, imported_source, matched_eas))

    if ownership_rows and logger.info_on:
        logger.info(
            "unflat materialized route source ownership: %s",
            [
                {
                    "native": _format_block_label(flow_graph, native_source),
                    "imported": _format_block_label(flow_graph, imported_source),
                    "native_eas": [f"0x{ea:X}" for ea in matched_eas],
                }
                for native_source, imported_source, matched_eas in ownership_rows
            ],
        )
    return tuple(dict.fromkeys(rebound))


_FRESH_LOAD_MOD_TARGET_FIELDS = (
    "new_target", "source_new_target", "goto_target", "conditional_target",
    "fallthrough_target", "target_block", "target_serial",
    "true_target_serial", "false_target_serial", "keep_target_serial",
    "header_target", "body_target", "next_phase_target", "terminal_target",
    "succ_serial", "return_block_serial", "shared_entry_serial",
)


def _semantic_branch_leaf_serials(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
) -> frozenset[int]:
    """Find routed handler entries whose own branch retains live inputs.

    The portable U32 replay may stop at a native-owned comparison before it
    visits a handler.  Even a complete replay does not label every fresh
    definition: a branch can read a stack value moved into the old carrier
    register without containing a LOAD instruction.  Use the reference DAG's
    leaf targets and current CFG shape instead of treating the replay's load
    marker as a complete inventory.
    """

    return frozenset(
        serial
        for serial in reference_dag.leaves()
        if (block := flow_graph.get_block(serial)) is not None
        and len(tuple(block.succs)) == 2
    )


_STORAGE_UNKNOWN_BYTE = -(1 << 65)


def _storage_bytes(
    operand: object | None, *, include_stack_refs: bool = False,
) -> set[tuple[str, int]]:
    """Read byte-addressed register and stack slices of a portable operand tree."""

    found: set[tuple[str, int]] = set()
    seen: set[int] = set()

    def _pure_value_stack_refs(current: object, visited: set[int]) -> set[int] | None:
        """Account for propagated refs without inventing a pointer read."""

        if id(current) in visited:
            return None
        visited.add(id(current))
        refs = {int(ref) for ref in (getattr(current, "stack_refs", ()) or ())}
        kind = getattr(current, "kind", None)
        if kind in {OperandKind.STACK, OperandKind.LVAR}:
            identity = storage_identity_from_mop_snapshot(current)
            size = getattr(current, "size", None)
            if (
                identity is None or identity.kind is not StorageIdentityKind.STACK
                or type(size) is not int or not 1 <= size <= 64
                or refs != {int(identity.offset)}
            ):
                return None
            return refs
        if kind is OperandKind.SUBINSN:
            value_op = getattr(current, "sub_value_op_kind", None)
            if (
                getattr(current, "sub_kind", None) is not InsnKind.VALUE
                or type(value_op) is not ValueOpKind
                or value_op in {ValueOpKind.LOAD, ValueOpKind.STORE, ValueOpKind.VENDOR}
            ):
                return None
        elif refs:
            return None
        covered: set[int] = set()
        for child in (
            getattr(current, "sub_l", None),
            getattr(current, "sub_r", None),
            *(getattr(current, "args", ()) or ()),
        ):
            if child is None:
                continue
            child_refs = _pure_value_stack_refs(child, visited)
            if child_refs is None:
                return None
            covered.update(child_refs)
        return covered if refs.issubset(covered) else None

    def _walk(current: object | None) -> None:
        if current is None or id(current) in seen:
            return
        seen.add(id(current))
        identity = storage_identity_from_mop_snapshot(current)
        refs = getattr(current, "stack_refs", ()) or ()
        direct_stack_ref = bool(
            identity is not None
            and identity.kind is StorageIdentityKind.STACK
            and getattr(current, "kind", None) in {
                OperandKind.STACK, OperandKind.LVAR,
            }
            and {int(ref) for ref in refs} == {int(identity.offset)}
        )
        if (
            include_stack_refs and refs and not direct_stack_ref
            and _pure_value_stack_refs(current, set()) is None
        ):
            # A frame reference inside a load/address tree is not necessarily
            # a direct stack operand. Its accessed width may be unknown, so
            # never use it to prove that an unrelated state slot is dead.
            found.add(("stk", _STORAGE_UNKNOWN_BYTE))
        if include_stack_refs and (
            getattr(current, "sub_kind", None) in {
                InsnKind.LOAD, InsnKind.CALL, InsnKind.UNKNOWN,
            }
            or getattr(current, "sub_value_op_kind", None) is ValueOpKind.LOAD
        ):
            # Fused expressions may conceal a load/call beneath an ordinary
            # MOV; the outer instruction kind alone is not an effect bound.
            found.add(("stk", _STORAGE_UNKNOWN_BYTE))
        if identity is not None and identity.kind in {
            StorageIdentityKind.REGISTER, StorageIdentityKind.STACK,
        }:
            size = getattr(current, "size", None)
            kind = "reg" if identity.kind is StorageIdentityKind.REGISTER else "stk"
            if type(size) is not int or not 1 <= size <= 64:
                # A widthless backend operand may still designate storage.
                # Treat its entire storage class as live, never as empty.
                # The sentinel is not a kill: its width is unknown.
                found.add((kind, _STORAGE_UNKNOWN_BYTE))
            else:
                found.update(
                    (kind, offset)
                    for offset in range(int(identity.offset), int(identity.offset) + size)
                )
        for child in (
            getattr(current, "sub_l", None),
            getattr(current, "sub_r", None),
            *(getattr(current, "args", ()) or ()),
        ):
            _walk(child)

    _walk(operand)
    return found


def _storage_bytes_overlap(
    left: set[tuple[str, int]], right: set[tuple[str, int]],
) -> bool:
    if left & right:
        return True
    return any(
        (kind, _STORAGE_UNKNOWN_BYTE) in left
        and any(other_kind == kind for other_kind, _ in right)
        or (kind, _STORAGE_UNKNOWN_BYTE) in right
        and any(other_kind == kind for other_kind, _ in left)
        for kind in ("reg", "stk")
    )


def _storage_live_in_bytes(flow_graph: FlowGraph) -> dict[int, set[tuple[str, int]]]:
    """Compute byte-precise stack/register liveness for skipped prefixes."""

    # An unknown read may consume any represented storage byte. Expand it
    # before transfer rather than propagating an immortal wildcard: a definite
    # write must kill the prior value of that byte even if a later CALL reads
    # the newly written value. Keep the wildcard when this graph represents
    # no bytes of that storage class, so absent evidence cannot prove death.
    tracked: dict[str, set[tuple[str, int]]] = {"stk": set(), "reg": set()}
    for block in flow_graph.blocks.values():
        for insn in block.insn_snapshots:
            for operand in (insn.l, insn.r, insn.d):
                for kind, offset in _storage_bytes(
                    operand, include_stack_refs=True,
                ):
                    if kind in tracked and offset != _STORAGE_UNKNOWN_BYTE:
                        tracked[kind].add((kind, offset))

    def expand_unknown(
        values: set[tuple[str, int]],
    ) -> set[tuple[str, int]]:
        result = set(values)
        for kind in ("stk", "reg"):
            marker = (kind, _STORAGE_UNKNOWN_BYTE)
            if marker in result and tracked[kind]:
                result.remove(marker)
                result.update(tracked[kind])
        return result

    generated: dict[int, set[tuple[str, int]]] = {}
    killed: dict[int, set[tuple[str, int]]] = {}
    for serial, block in flow_graph.blocks.items():
        gen: set[tuple[str, int]] = set()
        kill: set[tuple[str, int]] = set()
        for insn in block.insn_snapshots:
            # IDA assertion instructions are analysis facts, not executed writes.
            if insn.is_assert:
                continue
            try:
                uses = (
                    _storage_bytes(insn.l, include_stack_refs=True)
                    | _storage_bytes(insn.r, include_stack_refs=True)
                )
                if (
                    insn.kind in {InsnKind.LOAD, InsnKind.CALL, InsnKind.UNKNOWN}
                    or insn.value_op_kind is ValueOpKind.LOAD
                    or insn.is_call or insn.call_kind is not None
                ):
                    # A generic pointer read or call may access escaped frame
                    # storage even without a projected stack reference.
                    uses.add(("stk", _STORAGE_UNKNOWN_BYTE))
                uses = expand_unknown(uses)
                destination_kind = None if insn.d is None else insn.d.kind
                destination_is_input = (
                    insn.kind is InsnKind.STORE
                    or insn.value_op_kind is ValueOpKind.STORE
                    or destination_kind is OperandKind.ARG_LIST
                    or destination_kind not in {
                        None, OperandKind.REGISTER, OperandKind.STACK,
                        OperandKind.LVAR,
                    }
                )
                if destination_is_input:
                    # STORE d is an address and CALL d may be an argument list.
                    uses = expand_unknown(
                        uses | _storage_bytes(insn.d, include_stack_refs=True)
                    )
                else:
                    gen.update(uses - kill)
                    kill.update(
                        item for item in _storage_bytes(insn.d)
                        if item[1] != _STORAGE_UNKNOWN_BYTE
                    )
                    continue
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "byte liveness projection failed at "
                    f"{block_label(flow_graph, int(serial))} "
                    f"insn=0x{int(insn.native_ea or insn.ea):X}: {exc}"
                ) from exc
            gen.update(uses - kill)
        generated[int(serial)] = gen
        killed[int(serial)] = kill
    live_in: dict[int, set[tuple[str, int]]] = {
        int(serial): set() for serial in flow_graph.blocks
    }
    changed = True
    while changed:
        changed = False
        for serial, block in flow_graph.blocks.items():
            current = int(serial)
            live_out: set[tuple[str, int]] = set()
            for successor in block.succs:
                live_out.update(live_in.get(int(successor), ()))
            new_in = generated[current] | (live_out - killed[current])
            if new_in != live_in[current]:
                live_in[current] = new_in
                changed = True
    return live_in


def _selected_immediate_state_prefix(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
    *,
    feeder_serial: int,
    state: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> int | None:
    """Bind a feeder's exact one-step prefix arm to the selected DAG root."""

    feeder = flow_graph.get_block(int(feeder_serial))
    if feeder is None or len(tuple(feeder.succs)) != 1:
        return None
    prefix_serial = int(feeder.succs[0])
    observation = observe_candidate_scoped_prefix_authority(
        flow_graph, reference_dag,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    )
    authority = observation.authority
    if (
        observation.status is not CandidatePrefixStatus.VALID
        or authority is None
        or int(authority.prefix_serial) != prefix_serial
        or int(feeder_serial) not in tuple(
            int(pred) for pred in flow_graph.get_block(prefix_serial).preds
        )
        or not _revalidate_candidate_scoped_prefix_authority(
            flow_graph, authority,
            root_serial=int(reference_dag.root),
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        )
        or not _candidate_prefix_selects_root(authority, int(state))
    ):
        return None
    return prefix_serial


def _preserve_live_state_carrier_feeders(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag | None,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> tuple[StateWriteTransition, ...]:
    """Keep a source's exact feeder write when its routed leaf needs state.

    Ordinary source-carrier routes may bypass a pure feeder when that state
    write is dead. A live or unknown-width state read requires a predecessor-
    local clone of the feeder instead; the exact carrier witness supplies the
    selected value and the original MOVE remains executable.
    """

    if reference_dag is None or not reference_dag.nodes:
        return transitions
    if state_var_stkoff is not None:
        identity = StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
        kind = "stk"
    elif state_var_reg is not None:
        identity = StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
        kind = "reg"
    else:
        return transitions
    try:
        live_in = _storage_live_in_bytes(flow_graph)
    except (TypeError, ValueError, OverflowError):
        return transitions
    state_bytes = {
        (kind, offset)
        for offset in range(int(identity.offset), int(identity.offset) + 4)
    }
    promoted: list[StateWriteTransition] = []
    for transition in transitions:
        if (
            transition.preserve_via_block
            or transition.via_block is None
            or transition.next_state is None
            or transition.target_handler is None
            or transition.proof is None
            or not transition.proof.trusted
            or (
                not _storage_bytes_overlap(
                    state_bytes,
                    live_in.get(int(transition.target_handler), set()),
                )
                and not (
                    transition.semantic_route_fact is not None
                    and transition.semantic_route_fact.kind
                    is SemanticRouteFactKind.STATE_TRANSFORM
                )
            )
        ):
            promoted.append(transition)
            continue
        witness = prove_exact_u32_carrier_state_write(
            flow_graph,
            int(transition.write_block),
            int(transition.via_block),
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            required_comparison_serials=frozenset({int(reference_dag.root)}),
            allow_low_u32_projection=True,
        )
        transform_witness = None
        if witness is None:
            transform_witness = prove_exact_u32_state_transform_feeder(
                flow_graph,
                int(transition.write_block),
                int(transition.via_block),
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
                required_comparison_serials=frozenset({int(reference_dag.root)}),
                expected_state=int(transition.next_state),
            )
        if witness is None and transform_witness is None:
            prefix_serial = _selected_immediate_state_prefix(
                flow_graph, reference_dag,
                feeder_serial=int(transition.via_block),
                state=int(transition.next_state),
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
            )
            if prefix_serial is not None:
                witness = prove_exact_u32_carrier_state_write(
                    flow_graph,
                    int(transition.write_block),
                    int(transition.via_block),
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    required_comparison_serials=frozenset({prefix_serial}),
                    allow_low_u32_projection=True,
                )
                if witness is None:
                    transform_witness = prove_exact_u32_state_transform_feeder(
                        flow_graph,
                        int(transition.write_block),
                        int(transition.via_block),
                        state_var_stkoff=state_var_stkoff,
                        state_var_reg=state_var_reg,
                        required_comparison_serials=frozenset({prefix_serial}),
                        expected_state=int(transition.next_state),
                    )
        selected = witness if witness is not None else transform_witness
        try:
            initial_leaf = int(reference_dag.route(int(transition.next_state)))
            final_leaf = int(transition.target_handler)
            normalized_route = bool(
                witness is not None
                and initial_leaf != final_leaf
                and _exact_dead_normalizer_handoff(
                    flow_graph, None, reference_dag,
                    first_leaf=initial_leaf, final_leaf=final_leaf,
                    feeder_serial=int(transition.via_block),
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=None,
                    storage_live_in_by_serial=live_in,
                )
            )
            valid = (
                selected is not None
                and selected.state_identity == identity
                and int(selected.state) == (int(transition.next_state) & 0xFFFFFFFF)
                and (initial_leaf == final_leaf or normalized_route)
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            valid = False
        if not valid or selected is None:
            if logger.info_on:
                logger.info(
                    "unflat live feeder clone abstained: source=%s feeder=%s "
                    "leaf=%s state=0x%x reason=exact_witness_absent_or_mismatch",
                    block_label(flow_graph, int(transition.write_block)),
                    block_label(flow_graph, int(transition.via_block)),
                    block_label(flow_graph, int(transition.target_handler)),
                    int(transition.next_state) & 0xFFFFFFFF,
                )
            promoted.append(transition)
            continue
        proof = transition.proof
        source_kind = "preserved_feeder_clone"
        promoted.append(replace(
            transition,
            preserve_via_block=True,
            preserve_via_until=(
                witness.clone_until_serial
                if witness is not None
                else transform_witness.state_feeder_serial
                if transform_witness is not None
                else None
            ),
            proof=replace(
                proof,
                reason=(
                    f"{proof.reason};{source_kind}" if proof.reason else source_kind
                ),
                route_source_kinds=tuple(sorted({
                    *proof.route_source_kinds, source_kind,
                })),
            ),
        ))
    return tuple(promoted)


def _clone_live_entry_state_carrier_feeder(
    flow_graph: FlowGraph,
    modifications: list[object],
    transitions: tuple[StateWriteTransition, ...],
    reference_dag: DecisionDag | None,
    *,
    dispatcher_entry_serial: int,
    entry_state: int | None,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> list[object]:
    """Preserve an exact entry feeder MOVE when the handler may read state."""

    if reference_dag is None or entry_state is None:
        return modifications
    if state_var_stkoff is not None:
        state_identity = StorageIdentity(
            StorageIdentityKind.STACK, int(state_var_stkoff)
        )
        kind = "stk"
    elif state_var_reg is not None:
        state_identity = StorageIdentity(
            StorageIdentityKind.REGISTER, int(state_var_reg)
        )
        kind = "reg"
    else:
        return modifications
    try:
        live_in = _storage_live_in_bytes(flow_graph)
    except (TypeError, ValueError, OverflowError):
        return modifications
    state_bytes = {
        (kind, offset)
        for offset in range(state_identity.offset, state_identity.offset + 4)
    }
    entry_preds = set(_dispatcher_entry_preds(flow_graph, dispatcher_entry_serial))
    entry_redirects = tuple(
        (index, mod)
        for index, mod in enumerate(modifications)
        if type(mod) is RedirectGoto
        and int(mod.from_serial) in entry_preds
        and int(mod.old_target) == int(dispatcher_entry_serial)
    )
    if len(entry_redirects) != 1:
        return modifications
    index, redirect = entry_redirects[0]
    if not _storage_bytes_overlap(
        state_bytes, live_in.get(int(redirect.new_target), set())
    ):
        return modifications
    feeder = flow_graph.get_block(int(dispatcher_entry_serial))
    if feeder is None or tuple(int(succ) for succ in feeder.succs) != (
        int(reference_dag.root),
    ):
        return modifications
    split = EdgeRedirectViaPredSplit(
        src_block=int(dispatcher_entry_serial),
        old_target=int(reference_dag.root),
        new_target=int(redirect.new_target),
        via_pred=int(redirect.from_serial),
        clone_until=int(dispatcher_entry_serial),
    )
    candidate = [*modifications]
    candidate[index] = split
    if not _corridor_pred_split_preserves_handler_inputs(
        flow_graph, reference_dag, split, tuple(candidate), transitions,
        state_identity=state_identity,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=None,
        storage_live_in_by_serial=live_in,
        entry_state=entry_state,
        entry_target=int(redirect.new_target),
    ):
        return modifications
    return candidate


def _skipped_prefix_preserves_handler_live_ins(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
    *,
    old_target: int,
    leaf_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None = None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None = None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None = None,
    proven_dead_state_move_serial: int | None = None,
    proven_dead_state_xor_serial: int | None = None,
) -> bool:
    """Check the exact skipped path against live inputs at a DAG leaf.

    A handler leaf may only be a one-way wrapper for a later semantic branch.
    Its live-in set includes that downstream branch's register and stack reads.
    This therefore checks the source-specific pre-root path as well as every
    reference-DAG path to the leaf, without guessing a leaf's opcode shape.
    """

    skipped: set[int] = set()
    current = int(old_target)
    seen: set[int] = set()
    root = int(reference_dag.root)
    while current != root:
        if current in seen:
            return False
        seen.add(current)
        block = flow_graph.get_block(current)
        if block is None or len(tuple(block.succs)) != 1:
            return False
        successor = int(block.succs[0])
        target = flow_graph.get_block(successor)
        if target is None or current not in tuple(int(pred) for pred in target.preds):
            return False
        skipped.add(current)
        current = successor
    try:
        routes = tuple(
            path for path in reference_dag.resolve_paths()
            if int(path.target) == int(leaf_serial)
        )
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return False
    if not routes:
        return False
    for route in routes:
        nodes = tuple(int(serial) for serial in route.path)
        if not nodes or nodes[0] != root or len(set(nodes)) != len(nodes):
            return False
        for source_serial, target_serial in zip(
            nodes, (*nodes[1:], int(leaf_serial)), strict=True,
        ):
            source = flow_graph.get_block(source_serial)
            target = flow_graph.get_block(target_serial)
            if (
                source is None
                or target is None
                or target_serial not in tuple(int(succ) for succ in source.succs)
                or source_serial not in tuple(int(pred) for pred in target.preds)
            ):
                return False
            skipped.add(source_serial)
    if live_in_by_serial is None:
        live_in_by_serial = live_in_variables(flow_graph, state_var_stkoff)
    live_at_leaf = live_in_by_serial.get(int(leaf_serial))
    if live_at_leaf is None:
        return False
    try:
        if storage_live_in_by_serial is None:
            storage_live_in_by_serial = _storage_live_in_bytes(flow_graph)
        live_storage_bytes = storage_live_in_by_serial[int(leaf_serial)]
    except (KeyError, TypeError, ValueError):
        return False
    state_bytes: set[tuple[str, int]] = set()
    if state_var_stkoff is not None:
        state_bytes.update(
            ("stk", offset)
            for offset in range(int(state_var_stkoff), int(state_var_stkoff) + 4)
        )
    if state_var_reg is not None:
        state_bytes.update(
            ("reg", offset)
            for offset in range(int(state_var_reg), int(state_var_reg) + 4)
        )
    for serial in skipped:
        block = flow_graph.get_block(serial)
        if block is None:
            return False
        try:
            if any(
                raw.is_call or raw.call_kind is not None
                or raw.kind is InsnKind.STORE
                or raw.value_op_kind is ValueOpKind.STORE
                for raw in block.insn_snapshots
            ) or project_instruction_effect_sites(block):
                return False
        except (TypeError, ValueError, OverflowError):
            return False
        definitions = block_defined_variables(block, state_var_stkoff)
        if definitions & live_at_leaf:
            return False
        try:
            for raw in block.insn_snapshots:
                written = _storage_bytes(raw.d)
                if not _storage_bytes_overlap(
                    written, live_storage_bytes | state_bytes,
                ):
                    continue
                if not (
                    written == state_bytes
                    and not _storage_bytes_overlap(state_bytes, live_storage_bytes)
                    and (
                        (
                            serial == proven_dead_state_move_serial
                            and raw.kind is InsnKind.MOV
                            and raw.value_op_kind in {None, ValueOpKind.MOVE}
                            and raw.l is not None
                            and raw.l.kind in {
                                OperandKind.REGISTER, OperandKind.NUMBER,
                                OperandKind.STACK, OperandKind.LVAR,
                            }
                            and raw.r is None
                        )
                        or (
                            serial == proven_dead_state_xor_serial
                            and raw.kind is InsnKind.VALUE
                            and raw.value_op_kind is ValueOpKind.XOR
                            and raw.l is not None
                            and raw.r is not None
                            and raw.l.kind is OperandKind.REGISTER
                            and raw.r.kind is OperandKind.REGISTER
                            and raw.l.size == raw.r.size == 4
                        )
                    )
                ):
                    return False
        except (TypeError, ValueError):
            return False
    return True


def _one_way_path_to(
    flow_graph: FlowGraph, start: int, destination: int,
) -> tuple[int, ...] | None:
    """Return the reciprocal, one-way prefix, excluding its destination."""

    path: list[int] = []
    seen: set[int] = set()
    current = int(start)
    while current != int(destination):
        if current in seen:
            return None
        seen.add(current)
        block = flow_graph.get_block(current)
        if block is None or len(tuple(block.succs)) != 1:
            return None
        successor = int(block.succs[0])
        target = flow_graph.get_block(successor)
        if target is None or current not in tuple(int(pred) for pred in target.preds):
            return None
        path.append(current)
        current = successor
    return tuple(path)


def _source_bound_non_dag_leaf_delivery(
    flow_graph: FlowGraph,
    dispatcher: object,
    reference_dag: DecisionDag,
    modification: RedirectGoto,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity,
    candidate_prefix_authority: CandidateScopedPrefixAuthority | None,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
) -> bool:
    """Handle only two proved routes which do not have a one-way DAG entry.

    The ordinary connected prefix is deliberately not handled here.  This
    prevents a materialized-dispatch or candidate-prefix label from exempting
    an ordinary corridor from its skipped-instruction check.
    """

    old_target = int(modification.old_target)
    root = int(reference_dag.root)
    leaf = int(modification.new_target)
    if _one_way_path_to(flow_graph, old_target, root) is not None:
        return False
    source = flow_graph.get_block(int(modification.from_serial))
    old = flow_graph.get_block(old_target)
    if (
        source is None or old is None
        or tuple(int(succ) for succ in source.succs) != (old_target,)
        or int(source.serial) not in tuple(int(pred) for pred in old.preds)
    ):
        return False
    matches = tuple(
        row for row in transitions
        if int(row.write_block) == int(source.serial)
        and row.next_state is not None
        and row.target_handler == leaf
        and row.proof is not None and row.proof.trusted
        and not row.is_return
    )
    if len(matches) != 1:
        return False
    transition = matches[0]
    state = int(transition.next_state) & 0xFFFFFFFF
    try:
        if (
            int(reference_dag.route(state)) != leaf
            or _resolved_dispatcher_target(dispatcher, state) != leaf
        ):
            return False
    except (KeyError, TypeError, ValueError, OverflowError):
        return False

    if candidate_prefix_authority is None:
        # A separate materialized dispatcher can be unrelated to the typed
        # comparison DAG.  Admit only its exact, instructionless entry block,
        # with a current literal state write on the source edge.  A real
        # dispatcher body needs a separate skipped-effect proof.
        return bool(
            old_target == int(dispatcher_entry_serial)
            and not old.insn_snapshots
            and transition.via_block is None
            and _has_exact_current_direct_state_write(
                transition, flow_graph,
                state_identity=state_identity,
                entry_serial=old_target,
            )
            and _skipped_prefix_preserves_handler_live_ins(
                flow_graph, reference_dag,
                old_target=root, leaf_serial=leaf,
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
                live_in_by_serial=live_in_by_serial,
                storage_live_in_by_serial=storage_live_in_by_serial,
            )
        )

    authority = candidate_prefix_authority
    prefix = int(authority.prefix_serial)
    source_state_write = _unique_current_physical_u32_state_move(
        source, state_identity=state_identity, state_constant=state,
    )
    if (
        source_state_write is None
        or
        authority.state_identity != state_identity
        or int(authority.root_serial) != root
        or not _revalidate_candidate_scoped_prefix_authority(
            flow_graph, authority,
            root_serial=root,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        )
        or not _candidate_prefix_selects_root(authority, state)
        or not {"candidate_scoped_prefix_arm", "decision_dag"}.issubset(
            set(transition.proof.route_source_kinds)
        )
    ):
        return False
    feeder_path = _one_way_path_to(flow_graph, old_target, prefix)
    if feeder_path is None:
        return False
    # Each skipped feeder is allowed to restate only the same literal selector.
    # Any other instruction/effect or a changed selector needs its own proof.
    for serial in feeder_path:
        block = flow_graph.get_block(serial)
        if block is None:
            return False
        write = _unique_current_physical_u32_state_move(
            block, state_identity=state_identity, state_constant=state,
        )
        if write is None or any(
            insn is not write and insn.kind is not InsnKind.NOP
            for insn in block.insn_snapshots
        ):
            return False
        try:
            if project_instruction_effect_sites(block):
                return False
        except (TypeError, ValueError, OverflowError):
            return False
    if transition.via_block not in {old_target, prefix}:
        return False
    return _skipped_prefix_preserves_handler_live_ins(
        flow_graph, reference_dag,
        old_target=root, leaf_serial=leaf,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=live_in_by_serial,
        storage_live_in_by_serial=storage_live_in_by_serial,
    )


def _snapshots_have_projected_effects(
    block: BlockSnapshot,
    snapshots: tuple[InsnSnapshot, ...],
) -> bool:
    """Treat nested effects or an unprojectable suffix as unsafe to skip."""
    try:
        return bool(project_instruction_effect_sites(
            replace(block, insn_snapshots=snapshots),
        ))
    except (TypeError, ValueError, OverflowError):
        return True


def _source_bound_literal_xor_state(
    source: BlockSnapshot,
    feeder: BlockSnapshot,
    state_write: InsnSnapshot,
    *,
    expected_state: int,
    root_serial: int,
) -> bool:
    """Prove a feeder's U32 XOR from two exact source-local literal moves."""

    if (
        state_write.is_assert or state_write.is_call
        or state_write.call_kind is not None
        or state_write.kind is not InsnKind.VALUE
        or state_write.value_op_kind is not ValueOpKind.XOR
        or state_write.l is None or state_write.r is None
        or state_write.l.kind is not OperandKind.REGISTER
        or state_write.r.kind is not OperandKind.REGISTER
        or state_write.l.size != 4 or state_write.r.size != 4
        or state_write.d is None or state_write.d.size != 4
    ):
        return False
    operands = (state_write.l, state_write.r)
    operand_bytes = tuple(_storage_bytes(operand) for operand in operands)
    if (
        any(len(byte_set) != 4 for byte_set in operand_bytes)
        or not operand_bytes[0].isdisjoint(operand_bytes[1])
    ):
        return False
    literal_moves: list[InsnSnapshot] = []
    values: list[int] = []
    for byte_set in operand_bytes:
        matches = tuple(
            insn for insn in source.insn_snapshots
            if _storage_bytes(insn.d) == byte_set
        )
        if len(matches) != 1:
            return False
        move = matches[0]
        if (
            move.is_assert or move.is_call or move.call_kind is not None
            or move.kind is not InsnKind.MOV
            or move.value_op_kind not in {None, ValueOpKind.MOVE}
            or move.l is None or move.l.kind is not OperandKind.NUMBER
            or move.l.size != 4 or type(move.l.value) is not int
            or move.r is not None or move.d is None or move.d.size != 4
        ):
            return False
        literal_moves.append(move)
        values.append(int(move.l.value) & 0xFFFFFFFF)
    if (values[0] ^ values[1]) != (int(expected_state) & 0xFFFFFFFF):
        return False

    def pure_goto(insn: InsnSnapshot, target: int) -> bool:
        return bool(
            insn.kind is InsnKind.GOTO
            and insn.value_op_kind is None
            and insn.l is not None
            and insn.l.kind is OperandKind.BLOCK
            and insn.l.block_ref == target
            and insn.r is None and insn.d is None
            and not insn.is_assert and not insn.is_call
            and insn.call_kind is None
        )

    source_others = tuple(
        insn for insn in source.insn_snapshots
        if insn not in literal_moves
    )
    feeder_others = tuple(
        insn for insn in feeder.insn_snapshots
        if insn is not state_write
    )
    return bool(
        (not source_others or (
            len(source_others) == 1
            and pure_goto(source_others[0], int(feeder.serial))
        ))
        and (not feeder_others or (
            len(feeder_others) == 1
            and pure_goto(feeder_others[0], int(root_serial))
        ))
        and not _snapshots_have_projected_effects(
            source, tuple(source.insn_snapshots)
        )
        and not _snapshots_have_projected_effects(
            feeder, tuple(feeder.insn_snapshots)
        )
    )


def _source_bound_dead_state_write_leaf_delivery(
    flow_graph: FlowGraph,
    dispatcher: object,
    reference_dag: DecisionDag,
    modification: RedirectGoto | RedirectBranch,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
) -> bool:
    """Prove a source-specific route when its only skipped write is dead state."""

    source_serial = int(modification.from_serial)
    feeder_serial = int(modification.old_target)
    leaf_serial = int(modification.new_target)
    source = flow_graph.get_block(source_serial)
    feeder = flow_graph.get_block(feeder_serial)
    if (
        source is None or feeder is None
        or feeder_serial not in tuple(int(succ) for succ in source.succs)
        or (
            type(modification) is RedirectGoto
            and tuple(int(succ) for succ in source.succs) != (feeder_serial,)
        )
        or (
            type(modification) is RedirectBranch and len(tuple(source.succs)) != 2
        )
        or source_serial not in tuple(int(pred) for pred in feeder.preds)
        or _one_way_path_to(flow_graph, feeder_serial, int(reference_dag.root)) is None
    ):
        return False
    source_rows = tuple(
        row for row in transitions if int(row.write_block) == source_serial
    )
    if len(source_rows) != 1:
        return False
    row = source_rows[0]
    if (
        row.next_state is None or row.is_return
        or row.via_block != feeder_serial
        or row.target_handler != leaf_serial
        or row.proof is None or not row.proof.trusted
    ):
        return False
    state = int(row.next_state) & 0xFFFFFFFF
    if state_identity.kind not in {
        StorageIdentityKind.STACK, StorageIdentityKind.REGISTER,
    }:
        return False
    state_kind = (
        "stk" if state_identity.kind is StorageIdentityKind.STACK else "reg"
    )
    state_bytes = {
        (state_kind, offset)
        for offset in range(int(state_identity.offset), int(state_identity.offset) + 4)
    }
    state_moves = tuple(
        insn for insn in feeder.insn_snapshots
        if _storage_bytes(insn.d) == state_bytes
    )
    if len(state_moves) != 1:
        return False
    state_move = state_moves[0]
    literal_xor = _source_bound_literal_xor_state(
        source, feeder, state_move,
        expected_state=state, root_serial=int(reference_dag.root),
    )
    if not literal_xor and (
        state_move.is_assert
        or state_move.kind is not InsnKind.MOV
        or state_move.value_op_kind not in {None, ValueOpKind.MOVE}
        or state_move.l is None
        or state_move.l.kind not in {
            OperandKind.REGISTER, OperandKind.NUMBER,
            OperandKind.STACK, OperandKind.LVAR,
        }
        or state_move.r is not None
        or (
            state_move.l.kind is OperandKind.NUMBER
            and (
                type(state_move.l.value) is not int
                or int(state_move.l.value) & 0xFFFFFFFF != state
            )
        )
    ):
        return False
    if not literal_xor and state_move.l.kind in {
        OperandKind.STACK, OperandKind.LVAR, OperandKind.REGISTER,
    }:
        # A trusted route identifies the intended target, not the current
        # contents of its stack or register carrier. Prove the literal that
        # reaches this arm and reject intervening clobbers in either block.
        carrier_bytes = _storage_bytes(state_move.l)
        if len(carrier_bytes) != 4 or any(
            kind != (
                "reg" if state_move.l.kind is OperandKind.REGISTER else "stk"
            ) for kind, _ in carrier_bytes
        ):
            return False
        carrier_defs = tuple(
            (index, insn)
            for index, insn in enumerate(source.insn_snapshots)
            if _storage_bytes_overlap(_storage_bytes(insn.d), carrier_bytes)
        )
        if not carrier_defs:
            return False
        last_index, definition = carrier_defs[-1]
        definition_bytes = _storage_bytes(definition.d)
        exact_carrier_definition = definition_bytes == carrier_bytes or bool(
            state_move.l.kind is OperandKind.REGISTER
            and definition.d is not None
            and definition.d.kind is OperandKind.REGISTER
            and definition.d.size == 8
            and state_move.l.size == 4
            and definition_bytes == {
                ("reg", offset)
                for offset in range(
                    min(offset for _, offset in carrier_bytes),
                    min(offset for _, offset in carrier_bytes) + 8,
                )
            }
        )
        if (
            not exact_carrier_definition
            or definition.is_assert
            or definition.kind is not InsnKind.MOV
            or definition.value_op_kind not in {None, ValueOpKind.MOVE}
            or definition.l is None
            or definition.l.kind is not OperandKind.NUMBER
            or type(definition.l.value) is not int
            or int(definition.l.value) & 0xFFFFFFFF != state
            or definition.r is not None
            or _snapshots_have_projected_effects(
                source, tuple(source.insn_snapshots[last_index + 1:]),
            )
            or _snapshots_have_projected_effects(
                feeder, tuple(
                    insn for insn in feeder.insn_snapshots if insn is not state_move
                ),
            )
            or any(
                _storage_bytes_overlap(_storage_bytes(insn.d), carrier_bytes)
                or insn.is_call or insn.call_kind is not None
                or insn.kind in {InsnKind.LOAD, InsnKind.STORE, InsnKind.UNKNOWN}
                or insn.value_op_kind in {
                    ValueOpKind.LOAD, ValueOpKind.STORE, ValueOpKind.VENDOR,
                }
                for insn in source.insn_snapshots[last_index + 1:]
            )
            or any(
                _storage_bytes_overlap(_storage_bytes(insn.d), carrier_bytes)
                or insn.is_call or insn.call_kind is not None
                or insn.kind in {InsnKind.LOAD, InsnKind.STORE, InsnKind.UNKNOWN}
                or insn.value_op_kind in {
                    ValueOpKind.LOAD, ValueOpKind.STORE, ValueOpKind.VENDOR,
                }
                for insn in feeder.insn_snapshots
                if insn is not state_move
            )
        ):
            return False
    try:
        if (
            int(reference_dag.route(state)) != leaf_serial
            or _resolved_dispatcher_target(dispatcher, state) != leaf_serial
        ):
            return False
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    if storage_live_in_by_serial is None:
        storage_live_in_by_serial = _storage_live_in_bytes(flow_graph)
    if live_in_by_serial is None:
        live_in_by_serial = live_in_variables(flow_graph, state_var_stkoff)
    return _skipped_prefix_preserves_handler_live_ins(
        flow_graph, reference_dag,
        old_target=feeder_serial, leaf_serial=leaf_serial,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=live_in_by_serial,
        storage_live_in_by_serial=storage_live_in_by_serial,
        proven_dead_state_move_serial=(None if literal_xor else feeder_serial),
        proven_dead_state_xor_serial=(feeder_serial if literal_xor else None),
    )


def _converged_literal_predecessor_leaf_delivery(
    flow_graph: FlowGraph,
    dispatcher: object,
    reference_dag: DecisionDag,
    transition: StateWriteTransition,
    *,
    root_serial: int,
    leaf_serial: int,
    state_identity: StorageIdentity,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
) -> bool:
    """Witness a literal written just before an otherwise empty goto source.

    All incoming paths must meet at the predecessor's unconditional write.
    This is narrower than trusting a transition row whose nominal source is a
    later goto: the current graph must contain the exact literal and edge.
    """

    if (
        transition.next_state is None or transition.via_block is not None
        or transition.proof is None or not transition.proof.trusted
    ):
        return False
    source = flow_graph.get_block(int(transition.write_block))
    root = flow_graph.get_block(int(root_serial))
    if (
        source is None or root is None
        or len(source.preds) != 1
        or tuple(int(s) for s in source.succs) != (int(root_serial),)
        or int(source.serial) not in tuple(int(p) for p in root.preds)
        or len(source.insn_snapshots) != 1
    ):
        return False
    goto = source.insn_snapshots[0]
    if (
        goto.kind is not InsnKind.GOTO
        or goto.control_transfer_kind is not ControlTransferKind.GOTO
        or goto.l is None or goto.l.kind is not OperandKind.BLOCK
        or goto.l.block_ref != int(root_serial)
        or goto.r is not None or goto.d is not None
        or goto.value_op_kind is not None
        or goto.is_assert or goto.is_call or goto.call_kind is not None
    ):
        return False
    predecessor = flow_graph.get_block(int(source.preds[0]))
    if (
        predecessor is None
        or tuple(int(s) for s in predecessor.succs) != (int(source.serial),)
        or len(predecessor.insn_snapshots) != 1
        or predecessor.insn_snapshots[0].is_assert
        or not _is_exact_u32_literal_state_move(
            predecessor.insn_snapshots[0],
            state_identity=state_identity,
            state_constant=int(transition.next_state),
        )
    ):
        return False
    state = int(transition.next_state) & 0xFFFFFFFF
    try:
        if (
            int(reference_dag.route(state)) != int(leaf_serial)
            or _resolved_dispatcher_target(dispatcher, state) != int(leaf_serial)
        ):
            return False
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    if storage_live_in_by_serial is None:
        storage_live_in_by_serial = _storage_live_in_bytes(flow_graph)
    if live_in_by_serial is None:
        live_in_by_serial = live_in_variables(flow_graph, state_var_stkoff)
    return _skipped_prefix_preserves_handler_live_ins(
        flow_graph, reference_dag,
        old_target=int(root_serial), leaf_serial=int(leaf_serial),
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=live_in_by_serial,
        storage_live_in_by_serial=storage_live_in_by_serial,
    )


def _live_state_normalizer_sources(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> frozenset[int]:
    """Identify second selector epochs whose state write may reach a handler."""

    if state_var_stkoff is not None:
        identity = StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
        state_kind = "stk"
    elif state_var_reg is not None:
        identity = StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
        state_kind = "reg"
    else:
        return frozenset()
    if len(transitions) < 2 or int(reference_dag.width) != 32:
        return frozenset()

    # Region recovery can emit an unresolved scaffold and an exact carrier
    # row for the same source. Prefer only one exact row; if there is none,
    # one unresolved carrier row remains an obligation for reconciliation.
    source_rows: dict[int, list[StateWriteTransition]] = {}
    for transition in transitions:
        if transition.via_block is not None:
            source_rows.setdefault(int(transition.write_block), []).append(
                transition
            )
    by_source: dict[int, StateWriteTransition] = {}
    for serial, rows in source_rows.items():
        exact = [row for row in rows if row.next_state is not None]
        selected = exact if exact else rows
        if len(selected) == 1:
            by_source[serial] = selected[0]
    if not by_source:
        return frozenset()
    incoming_by_target: dict[int, list[StateWriteTransition]] = {}
    for transition in transitions:
        state = transition.next_state
        feeder_serial = transition.via_block
        if state is None or _is_weak_region_seeded_interval_state(
            transition, flow_graph,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        ):
            source = flow_graph.get_block(int(transition.write_block))
            successors = () if source is None else tuple(int(s) for s in source.succs)
            if len(successors) == 1:
                witness = prove_exact_u32_carrier_state_write(
                    flow_graph, int(transition.write_block), successors[0],
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    required_comparison_serials=frozenset({int(reference_dag.root)}),
                )
                if witness is not None and witness.state_identity == identity:
                    state = int(witness.state)
                    feeder_serial = int(witness.feeder_serial)
        if state is None:
            continue
        try:
            target = int(reference_dag.route(int(state)))
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        if target in by_source and target != int(transition.write_block):
            incoming_by_target.setdefault(target, []).append(
                replace(
                    transition, next_state=int(state), via_block=feeder_serial,
                )
            )
    if not incoming_by_target:
        return frozenset()

    live_storage_by_serial = _storage_live_in_bytes(flow_graph)
    state_bytes = {
        (state_kind, offset)
        for offset in range(int(identity.offset), int(identity.offset) + 4)
    }
    live_sources: set[int] = set()
    for source_serial, incoming_rows in incoming_by_target.items():
        transition = by_source[source_serial]
        step = _exact_state_normalizer_step(
            flow_graph, reference_dag, source_serial,
            expected_state_identities=frozenset({identity}),
        )
        if (
            not step.valid
            or step.state is None
            or step.feeder_serial is None
            or step.dag_entry_serial != int(reference_dag.root)
            or transition.via_block != step.feeder_serial
            or (
                transition.next_state is not None
                and int(transition.next_state) != int(step.state)
            )
        ):
            continue
        final_route = route_current_u32_decision_forest(
            flow_graph, reference_dag, int(step.state),
            entry_serial=int(reference_dag.root),
        )
        if final_route is None:
            continue
        final_leaf = int(final_route[0])
        live_storage = live_storage_by_serial.get(final_leaf)
        if live_storage is not None and not _storage_bytes_overlap(
            state_bytes, live_storage,
        ):
            continue
        if any(
            incoming.via_block == step.feeder_serial
            and (
                first_route := route_current_u32_decision_forest(
                    flow_graph, reference_dag, int(incoming.next_state),
                    entry_serial=int(reference_dag.root),
                )
            ) is not None
            and int(first_route[0]) == source_serial
            for incoming in incoming_rows
        ):
            live_sources.add(source_serial)
    return frozenset(live_sources)


def _exact_dead_normalizer_handoff(
    flow_graph: FlowGraph,
    dispatcher: object | None,
    reference_dag: DecisionDag,
    *,
    first_leaf: int,
    final_leaf: int,
    feeder_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
) -> bool:
    """Certify one pure selector reset skipped by a source-bound redirect.

    A first dispatch can land on a constant-only normalizer, which uses the
    same feeder to run a second dispatch. The direct redirect may skip that
    reset only if its route and its register definition are both dead at the
    final handler. More than one reset remains unsupported here.
    """

    if state_var_stkoff is not None:
        identity = StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
    elif state_var_reg is not None:
        identity = StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
    else:
        return False
    step = _exact_state_normalizer_step(
        flow_graph, reference_dag, first_leaf,
        expected_state_identities=frozenset({identity}),
    )
    if (
        not step.valid
        or step.state is None
        or step.feeder_serial != feeder_serial
        or step.dag_entry_serial != int(reference_dag.root)
    ):
        return False
    normalizer = flow_graph.get_block(first_leaf)
    feeder = flow_graph.get_block(feeder_serial)
    root_block = flow_graph.get_block(int(reference_dag.root))
    if (
        normalizer is None or feeder is None or root_block is None
        or len(normalizer.insn_snapshots) != 1
        or tuple(int(s) for s in normalizer.succs) != (feeder_serial,)
        or first_leaf not in tuple(int(p) for p in feeder.preds)
        or tuple(int(s) for s in feeder.succs) != (int(reference_dag.root),)
        or feeder_serial not in tuple(
            int(p) for p in root_block.preds
        )
    ):
        return False
    try:
        first_route = route_current_u32_decision_forest(
            flow_graph, reference_dag, int(step.state),
            entry_serial=int(reference_dag.root),
        )
        if (
            first_route is None
            or int(first_route[0]) != final_leaf
            or (
                dispatcher is not None
                and _resolved_dispatcher_target(dispatcher, int(step.state))
                != final_leaf
            )
        ):
            return False
        if not _skipped_prefix_preserves_handler_live_ins(
            flow_graph, reference_dag,
            old_target=int(reference_dag.root), leaf_serial=first_leaf,
            state_var_stkoff=state_var_stkoff, state_var_reg=state_var_reg,
            live_in_by_serial=live_in_by_serial,
            storage_live_in_by_serial=storage_live_in_by_serial,
        ):
            return False
        live_storage = (
            _storage_live_in_bytes(flow_graph)
            if storage_live_in_by_serial is None
            else storage_live_in_by_serial
        ).get(final_leaf)
        if live_storage is None:
            return False
        state_kind = "stk" if identity.kind is StorageIdentityKind.STACK else "reg"
        state_bytes = {
            (state_kind, offset)
            for offset in range(int(identity.offset), int(identity.offset) + 4)
        }
        # The skipped second feeder pass writes a different selector value.
        # An opaque call or an explicit state read at the final handler must
        # see that value, not the first pass's cloned state.
        if _storage_bytes_overlap(state_bytes, live_storage):
            return False
        written = _storage_bytes(normalizer.insn_snapshots[0].d)
        if not written or _storage_bytes_overlap(written, live_storage):
            return False
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return False
    return True


def _source_bound_carrier_leaf_delivery(
    flow_graph: FlowGraph,
    dispatcher: object,
    reference_dag: DecisionDag,
    modification: RedirectGoto,
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity,
    entry_state: int | None,
    entry_target: int | None,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
) -> bool:
    """Re-prove one constant-carrier feeder before bypassing its state write."""

    source_serial = int(modification.from_serial)
    feeder_serial = int(modification.old_target)
    root = int(reference_dag.root)
    leaf = int(modification.new_target)
    if _one_way_path_to(flow_graph, feeder_serial, root) is None:
        if logger.info_on:
            logger.info(
                "unflat carrier leaf veto: source=%s feeder=%s leaf=%s reason=no_root_path",
                source_serial, feeder_serial, leaf,
            )
        return False
    witness = prove_exact_u32_carrier_state_write(
        flow_graph,
        source_serial,
        feeder_serial,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        required_comparison_serials=frozenset({root}),
    )
    if (
        witness is None
        or witness.requires_feeder_clone
        or int(witness.source_serial) != source_serial
        or int(witness.feeder_serial) != feeder_serial
        or int(witness.comparison_entry_serial) != root
        or witness.state_identity != state_identity
    ):
        if logger.info_on:
            logger.info(
                "unflat carrier leaf veto: source=%s feeder=%s leaf=%s "
                "reason=witness_shape witness=%s",
                source_serial, feeder_serial, leaf, witness,
            )
        return False
    state = int(witness.state) & 0xFFFFFFFF
    try:
        first_leaf = int(reference_dag.route(state))
        if first_leaf != _resolved_dispatcher_target(dispatcher, state):
            return False
        if first_leaf != leaf and not _exact_dead_normalizer_handoff(
            flow_graph,
            dispatcher,
            reference_dag,
            first_leaf=first_leaf,
            final_leaf=leaf,
            feeder_serial=feeder_serial,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            live_in_by_serial=live_in_by_serial,
            storage_live_in_by_serial=storage_live_in_by_serial,
        ):
            if logger.info_on:
                logger.info(
                    "unflat carrier leaf veto: source=%s feeder=%s leaf=%s "
                    "reason=route state=0x%x",
                    source_serial, feeder_serial, leaf, state,
                )
            return False
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    # The feeder's exact state-cell MOVE is omitted by this redirect.  It is
    # safe to omit only when the selected handler (including downstream CFG)
    # cannot consume those four bytes as ordinary program state.
    if storage_live_in_by_serial is None:
        return False
    live_storage = storage_live_in_by_serial.get(leaf)
    if live_storage is None:
        return False
    kind = "stk" if state_identity.kind is StorageIdentityKind.STACK else "reg"
    state_bytes = {
        (kind, offset)
        for offset in range(int(state_identity.offset), int(state_identity.offset) + 4)
    }
    if _storage_bytes_overlap(state_bytes, live_storage):
        if logger.info_on:
            logger.info(
                "unflat carrier leaf veto: source=%s feeder=%s leaf=%s "
                "reason=state_live exact=%s wildcard=%s",
                source_serial, feeder_serial, leaf,
                sorted(live_storage.intersection(state_bytes)),
                (kind, _STORAGE_UNKNOWN_BYTE) in live_storage,
            )
        return False
    source_rows = tuple(
        row for row in transitions if int(row.write_block) == source_serial
    )
    if source_rows:
        if (
            len(source_rows) != 1
            or source_rows[0].next_state != state
            or source_rows[0].target_handler != leaf
            or source_rows[0].proof is None
            or not source_rows[0].proof.trusted
        ):
            if logger.info_on:
                logger.info(
                    "unflat carrier leaf veto: source=%s feeder=%s leaf=%s "
                    "reason=transition_rows count=%s",
                    source_serial, feeder_serial, leaf, len(source_rows),
                )
            return False
    else:
        entry = flow_graph.get_block(int(flow_graph.entry_serial))
        source = flow_graph.get_block(source_serial)
        if (
            entry_state != state or entry_target != leaf
            or entry is None or source is None
            or tuple(int(succ) for succ in entry.succs) != (source_serial,)
            or int(entry.serial) not in tuple(int(pred) for pred in source.preds)
            or entry.insn_snapshots
        ):
            if logger.info_on:
                logger.info(
                    "unflat carrier leaf veto: source=%s feeder=%s leaf=%s "
                    "reason=entry_authority",
                    source_serial, feeder_serial, leaf,
                )
            return False
    return _skipped_prefix_preserves_handler_live_ins(
        flow_graph, reference_dag,
        old_target=root, leaf_serial=leaf,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=live_in_by_serial,
        storage_live_in_by_serial=storage_live_in_by_serial,
    )


def _corridor_pred_split_preserves_handler_inputs(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
    modification: EdgeRedirectViaPredSplit,
    modifications: tuple[object, ...],
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    entry_state: int | None = None,
    entry_target: int | None = None,
) -> bool:
    """Admit only a source-bound cloned corridor, never an empty trampoline."""

    def _reject(reason: str) -> bool:
        if logger.info_on:
            logger.info(
                "unflat cloned-corridor delivery rejected: reason=%s via=%s "
                "source=%s until=%s old=%s leaf=%s",
                reason,
                block_label(flow_graph, modification.via_pred),
                block_label(flow_graph, modification.src_block),
                block_label(flow_graph, modification.clone_until),
                block_label(flow_graph, modification.old_target),
                block_label(flow_graph, modification.new_target),
            )
        return False

    if modification.clone_until is None or modification.source_new_target is not None:
        return _reject("not_exact_clone_shape")
    matches = tuple(
        transition for transition in transitions
        if transition.write_block == modification.via_pred
        and transition.via_block == modification.src_block
        and transition.target_handler == modification.new_target
        and transition.preserve_via_block
        and (
            transition.preserve_via_until
            if transition.preserve_via_until is not None
            else transition.via_block
        ) == modification.clone_until
        and transition.next_state is not None
        and transition.proof is not None
        and transition.proof.trusted
        and not transition.is_return
    )
    if len(matches) == 1:
        selected_state = int(matches[0].next_state)
    elif not matches and (
        type(entry_state) is int
        and type(entry_target) is int
        and int(entry_target) == int(modification.new_target)
        and int(modification.via_pred) in _dispatcher_entry_preds(
            flow_graph, int(modification.src_block)
        )
        and not any(
            int(row.write_block) == int(modification.via_pred)
            and row.next_state is not None
            and (
                int(row.next_state) != int(entry_state)
                or row.target_handler != int(entry_target)
            )
            for row in transitions
        )
    ):
        selected_state = int(entry_state)
    else:
        return _reject("transition_binding")
    try:
        first_leaf = int(reference_dag.route(selected_state))
        if (
            first_leaf != modification.new_target
            and not _exact_dead_normalizer_handoff(
                flow_graph, None, reference_dag,
                first_leaf=first_leaf,
                final_leaf=int(modification.new_target),
                feeder_serial=int(modification.src_block),
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
                live_in_by_serial=live_in_by_serial,
                storage_live_in_by_serial=storage_live_in_by_serial,
            )
        ):
            return _reject("decision_dag_target")
    except (KeyError, TypeError, ValueError, OverflowError):
        return _reject("decision_dag_route_error")
    predecessor = flow_graph.get_block(int(modification.via_pred))
    source = flow_graph.get_block(int(modification.src_block))
    if (
        predecessor is None or source is None
        or tuple(int(succ) for succ in predecessor.succs) != (modification.src_block,)
        or modification.via_pred not in tuple(int(pred) for pred in source.preds)
        or tuple(int(succ) for succ in source.succs) != (modification.old_target,)
    ):
        return _reject("physical_predecessor_edge")
    prefix_serial = _selected_immediate_state_prefix(
        flow_graph, reference_dag,
        feeder_serial=int(modification.src_block),
        state=selected_state,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    )
    comparison_entry = (
        int(reference_dag.root) if prefix_serial is None else prefix_serial
    )
    carrier_witness = prove_exact_u32_carrier_state_write(
        flow_graph,
        int(modification.via_pred),
        int(modification.src_block),
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        required_comparison_serials=frozenset({comparison_entry}),
        allow_low_u32_projection=True,
    )
    transform_witness = None
    if carrier_witness is None:
        transform_witness = prove_exact_u32_state_transform_feeder(
            flow_graph,
            int(modification.via_pred),
            int(modification.src_block),
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            required_comparison_serials=frozenset({comparison_entry}),
            expected_state=selected_state,
        )
    state_write_seen = False
    current = int(modification.src_block)
    seen: set[int] = set()
    while True:
        if current in seen:
            return _reject("corridor_cycle")
        seen.add(current)
        block = flow_graph.get_block(current)
        if block is None or len(tuple(block.succs)) != 1:
            return _reject("corridor_shape")
        try:
            if any(
                insn.is_call or insn.call_kind is not None
                or insn.kind is InsnKind.STORE
                or insn.value_op_kind is ValueOpKind.STORE
                for insn in block.insn_snapshots
            ) or project_instruction_effect_sites(block):
                return _reject("corridor_effect")
        except (TypeError, ValueError, OverflowError):
            return _reject("corridor_effect_projection")
        for insn in block.insn_snapshots:
            destination = storage_identity_from_mop_snapshot(insn.d)
            if destination is not None and destination.kind is state_identity.kind:
                size = getattr(insn.d, "size", None)
                if type(size) is not int or not 1 <= size <= 64:
                    return _reject("corridor_state_write_width")
                if (
                    int(destination.offset) < int(state_identity.offset) + 4
                    and int(state_identity.offset) < int(destination.offset) + size
                ):
                    carrier_write = bool(
                        carrier_witness is not None
                        and current == int(modification.src_block)
                        and carrier_witness.state_identity == state_identity
                        and int(carrier_witness.state)
                        == (selected_state & 0xFFFFFFFF)
                        and (
                            carrier_witness.clone_until_serial is None
                            or int(carrier_witness.clone_until_serial)
                            == int(modification.clone_until)
                        )
                    )
                    transform_write = bool(
                        transform_witness is not None
                        and current == int(
                            transform_witness.state_feeder_serial
                            if transform_witness.state_feeder_serial is not None
                            else modification.src_block
                        )
                        and transform_witness.state_identity == state_identity
                        and int(transform_witness.state)
                        == (selected_state & 0xFFFFFFFF)
                        and int(modification.clone_until) == int(
                            transform_witness.state_feeder_serial
                            if transform_witness.state_feeder_serial is not None
                            else modification.src_block
                        )
                    )
                    if state_write_seen or not (carrier_write or transform_write):
                        return _reject("corridor_state_write")
                    state_write_seen = True
        successor = int(block.succs[0])
        next_block = flow_graph.get_block(successor)
        if next_block is None or current not in tuple(int(pred) for pred in next_block.preds):
            return _reject("corridor_reciprocity")
        if current == int(modification.clone_until):
            break
        current = successor
    if not state_write_seen:
        # The setup-tail proof covers only preserved non-state instructions.
        # When the cloned body has no witnessed state write, require the
        # predecessor itself to contain the current exact U32 assignment.
        # A stale trusted transition or a matching DAG route is insufficient.
        try:
            if project_instruction_effect_sites(predecessor):
                return _reject("source_state_write_effect")
            exact_write = _unique_current_physical_u32_state_move(
                predecessor,
                state_identity=state_identity,
                state_constant=selected_state,
            )
            if exact_write is None:
                return _reject("source_state_write_missing")
            exact_index = next(
                index for index, insn in enumerate(predecessor.insn_snapshots)
                if insn is exact_write
            )
            suffix = predecessor.insn_snapshots[exact_index + 1:]
            for index, insn in enumerate(suffix):
                # A broad unconditional-jump hint is not enough: UNKNOWN
                # instructions can carry it. Only exact empty NOPs and one
                # terminal GOTO to the physical clone entry are harmless.
                no_data_or_effect = bool(
                    insn.r is None and not insn.is_call
                    and insn.call_kind is None
                    and insn.value_op_kind is None
                    and not insn.is_assert
                )
                empty_nop = bool(
                    no_data_or_effect
                    and insn.kind is InsnKind.NOP
                    and insn.control_transfer_kind is None
                    and insn.l is None
                    and insn.d is None
                )
                exact_goto = bool(
                    no_data_or_effect
                    and index == len(suffix) - 1
                    and insn.kind is InsnKind.GOTO
                    and insn.control_transfer_kind is ControlTransferKind.GOTO
                    and insn.l is not None
                    and insn.l.kind is OperandKind.BLOCK
                    and insn.l.block_ref == int(modification.src_block)
                    and insn.d is None
                )
                if not (empty_nop or exact_goto):
                    return _reject("source_state_write_clobbered")
        except (TypeError, ValueError, OverflowError):
            return _reject("source_state_write_projection")
    # The backend copies the corridor from live microcode when this edit runs.
    # A peer instruction edit can therefore invalidate the portable witness
    # even when the edge shape remains unchanged. Treat every edit whose
    # source/body coordinate touches this template as conflicting.
    protected = seen | {int(modification.via_pred)}
    for peer in modifications:
        if peer is modification:
            continue
        if type(peer) is EdgeRedirectViaPredSplit:
            # A second predecessor-local clone reads the same original
            # template without editing it. Only a rewire of our predecessor
            # or a write to the shared source can interfere with this clone.
            if (
                peer.source_new_target is None
                and peer.clone_until is not None
                and int(peer.via_pred) not in protected
            ):
                continue
            return _reject("batch_edits_clone_template")
        if (
            type(peer) is RedirectGoto
            and int(modification.clone_until) == int(modification.src_block)
            and int(peer.from_serial) == int(modification.src_block)
            and int(peer.old_target) == int(modification.old_target)
        ):
            # The native one-block clone explicitly accepts outgoing-edge
            # drift of the original shared feeder. RedirectGoto edits only
            # that edge, not the instructions copied into this private clone.
            continue
        try:
            if any(
                int(value) in protected
                for field in (
                    "block_serial", "from_serial", "src_block", "via_pred",
                    "source_serial",
                )
                if (value := getattr(peer, field, None)) is not None
            ):
                if logger.info_on:
                    logger.info(
                        "unflat cloned-corridor conflicting peer: type=%s "
                        "block=%s from=%s source=%s via=%s ea=%s",
                        type(peer).__name__,
                        getattr(peer, "block_serial", None),
                        getattr(peer, "from_serial", None),
                        getattr(peer, "src_block", getattr(peer, "source_serial", None)),
                        getattr(peer, "via_pred", None),
                        getattr(peer, "insn_ea", getattr(peer, "host_ea", None)),
                    )
                return _reject("batch_edits_clone_template")
        except (TypeError, ValueError, OverflowError):
            return _reject("batch_edit_coordinate_unknown")
    safe_suffix = _skipped_prefix_preserves_handler_live_ins(
        flow_graph,
        reference_dag,
        old_target=(
            int(reference_dag.root)
            if prefix_serial is not None and successor == prefix_serial
            else successor
        ),
        leaf_serial=int(modification.new_target),
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
        live_in_by_serial=live_in_by_serial,
        storage_live_in_by_serial=storage_live_in_by_serial,
    )
    return safe_suffix or _reject("skipped_suffix")


def _all_reference_leaf_pred_splits_preserve_handler_inputs(
    flow_graph: FlowGraph,
    reference_dag: DecisionDag,
    modifications: tuple[object, ...],
    transitions: tuple[StateWriteTransition, ...],
    *,
    state_identity: StorageIdentity | None,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None,
    entry_state: int | None = None,
    entry_target: int | None = None,
) -> bool:
    """Check cloned routes to every DAG leaf, including one-way wrappers."""

    leaves = reference_dag.leaves()
    valid = True
    for modification in modifications:
        if (
            type(modification) is not EdgeRedirectViaPredSplit
            or int(modification.new_target) not in leaves
        ):
            continue
        if state_identity is None:
            return False
        if not _corridor_pred_split_preserves_handler_inputs(
            flow_graph,
            reference_dag,
            modification,
            modifications,
            transitions,
            state_identity=state_identity,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            live_in_by_serial=live_in_by_serial,
            storage_live_in_by_serial=storage_live_in_by_serial,
            entry_state=entry_state,
            entry_target=entry_target,
        ):
            # Report every independent conflicting clone in one diagnostic
            # run; no patch is emitted unless every member passes.
            valid = False
    return valid


def _fresh_load_leaf_modifications_have_direct_delivery(
    flow_graph: FlowGraph,
    modifications: tuple[object, ...],
    transitions: tuple[StateWriteTransition, ...],
    *,
    dispatcher: object | None = None,
    candidate_prefix_authority: CandidateScopedPrefixAuthority | None = None,
    dispatcher_entry_serial: int | None = None,
    leaf_serials: frozenset[int],
    root_serial: int,
    state_identity: StorageIdentity,
    entry_state: int | None = None,
    entry_target: int | None = None,
    reference_dag: DecisionDag | None = None,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
    live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None = None,
    storage_live_in_by_serial: Mapping[int, set[tuple[str, int]]] | None = None,
) -> bool:
    """Fail closed on every emitted shortcut to a semantic branch leaf.

    Reconciliation precedes native-route enrichment, and entry bridges are
    emitted independently of back-edge transitions.  Inspect the final patch
    batch instead of assuming the earlier transition tuple is complete.  A
    pred-split or synthesized edge needs a separate source-bound prefix proof.
    """

    if not leaf_serials:
        return True
    for modification in modifications:
        targets = {
            int(value)
            for name in _FRESH_LOAD_MOD_TARGET_FIELDS
            if type(value := getattr(modification, name, None)) is int
        }
        targets.update(
            int(new_target)
            for _old_target, new_target in getattr(modification, "retarget_map", ())
            if type(new_target) is int
        )
        targets.update(
            int(target)
            for replay in getattr(modification, "per_pred_replays", ())
            if type(target := getattr(replay, "target_serial", None)) is int
        )
        if not targets.intersection(leaf_serials):
            continue
        if type(modification) is EdgeRedirectViaPredSplit:
            if (
                reference_dag is not None
                and int(modification.new_target) in leaf_serials
                and _corridor_pred_split_preserves_handler_inputs(
                    flow_graph,
                    reference_dag,
                    modification,
                    modifications,
                    transitions,
                    state_identity=state_identity,
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=live_in_by_serial,
                    storage_live_in_by_serial=storage_live_in_by_serial,
                    entry_state=entry_state,
                    entry_target=entry_target,
                )
            ):
                continue
            return False
        if (
            type(modification) in {RedirectGoto, RedirectBranch}
            and reference_dag is not None
            and dispatcher is not None
            and _source_bound_dead_state_write_leaf_delivery(
                flow_graph,
                dispatcher,
                reference_dag,
                modification,
                transitions,
                state_identity=state_identity,
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
                live_in_by_serial=live_in_by_serial,
                storage_live_in_by_serial=storage_live_in_by_serial,
            )
        ):
            continue
        if (
            type(modification) is not RedirectGoto
            or int(modification.new_target) not in leaf_serials
        ):
            if logger.info_on:
                logger.info(
                    "unflat semantic branch final-route rejected: reason=shape "
                    "mod=%s source=%s old=%s new=%s",
                    type(modification).__name__,
                    getattr(modification, "from_serial", None),
                    getattr(modification, "old_target", None),
                    getattr(modification, "new_target", None),
                )
            return False
        if int(modification.old_target) != int(root_serial):
            route_matches = tuple(
                transition for transition in transitions
                if transition.target_handler == int(modification.new_target)
                and int(transition.write_block) == int(modification.from_serial)
            )
            direct_route_proven = False
            if len(route_matches) == 1 and reference_dag is not None:
                route = route_matches[0]
                source = flow_graph.get_block(int(modification.from_serial))
                old = flow_graph.get_block(int(modification.old_target))
                if (
                    route.next_state is not None
                    and not route.is_return
                    and route.proof is not None and route.proof.trusted
                    and route.via_block in {None, int(modification.old_target)}
                    and source is not None and old is not None
                    and tuple(int(succ) for succ in source.succs)
                    == (int(modification.old_target),)
                    and int(modification.from_serial)
                    in tuple(int(pred) for pred in old.preds)
                    and _unique_current_physical_u32_state_move(
                        source,
                        state_identity=state_identity,
                        state_constant=int(route.next_state),
                    ) is not None
                ):
                    try:
                        state = int(route.next_state) & 0xFFFFFFFF
                        direct_route_proven = (
                            int(reference_dag.route(state))
                            == int(modification.new_target)
                            and (
                                dispatcher is None
                                or _resolved_dispatcher_target(dispatcher, state)
                                == int(modification.new_target)
                            )
                        )
                    except (KeyError, TypeError, ValueError, OverflowError):
                        direct_route_proven = False
            if (
                direct_route_proven
                and _skipped_prefix_preserves_handler_live_ins(
                    flow_graph,
                    reference_dag,
                    old_target=int(modification.old_target),
                    leaf_serial=int(modification.new_target),
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=live_in_by_serial,
                    storage_live_in_by_serial=storage_live_in_by_serial,
                )
            ):
                continue
            if (
                reference_dag is not None
                and dispatcher is not None
                and dispatcher_entry_serial is not None
                and _source_bound_non_dag_leaf_delivery(
                    flow_graph,
                    dispatcher,
                    reference_dag,
                    modification,
                    transitions,
                    state_identity=state_identity,
                    candidate_prefix_authority=candidate_prefix_authority,
                    dispatcher_entry_serial=dispatcher_entry_serial,
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=live_in_by_serial,
                    storage_live_in_by_serial=storage_live_in_by_serial,
                )
            ):
                continue
            if (
                reference_dag is not None
                and dispatcher is not None
                and _source_bound_carrier_leaf_delivery(
                    flow_graph,
                    dispatcher,
                    reference_dag,
                    modification,
                    transitions,
                    state_identity=state_identity,
                    entry_state=entry_state,
                    entry_target=entry_target,
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=live_in_by_serial,
                    storage_live_in_by_serial=storage_live_in_by_serial,
                )
            ):
                continue
            if logger.info_on:
                logger.info(
                    "unflat semantic branch final-route rejected: reason=skipped_prefix "
                    "source=%s old=%s new=%s matches=%d",
                    modification.from_serial,
                    modification.old_target,
                    modification.new_target,
                    len(route_matches),
                )
            return False
        def _state_routes_to_leaf(
            state: int, leaf: int, *, allow_missing_dispatcher_row: bool = False,
        ) -> bool:
            try:
                if reference_dag is not None and int(reference_dag.route(state)) != leaf:
                    return False
                if dispatcher is not None:
                    resolved = _resolved_dispatcher_target(dispatcher, state)
                    if resolved is not None:
                        return resolved == leaf
                    # The selected router can omit a value covered by the
                    # current decision DAG. Only a trusted direct-entry
                    # transition with an exact current write may use the DAG.
                    # Distinguish true absence from a conflicting or malformed
                    # provider result, which also makes the combined resolver
                    # abstain.
                    if not allow_missing_dispatcher_row or reference_dag is None:
                        return False
                    exact = getattr(dispatcher, "resolve_target", None)
                    interval = getattr(dispatcher, "lookup_row", None)
                    if not callable(exact) and not callable(interval):
                        return False
                    if callable(exact) and exact(state) is not None:
                        return False
                    if callable(interval) and interval(state) is not None:
                        return False
                    # A missing interval row can still have an explicit
                    # catch-all route. Do not replace that route with the
                    # DAG's leaf when the two targets disagree.
                    default = getattr(dispatcher, "default_target", None)
                    if default is not None and int(default) != leaf:
                        return False
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
                return False
            return True

        matches = tuple(
            transition for transition in transitions
            if transition.target_handler == int(modification.new_target)
            and int(transition.write_block) == int(modification.from_serial)
            and (
                (
                    transition.next_state is not None
                    and not transition.is_return
                    and (
                        reference_dag is None
                        or transition.proof is not None and transition.proof.trusted
                    )
                    and _state_routes_to_leaf(
                        int(transition.next_state) & 0xFFFFFFFF,
                        int(modification.new_target),
                        allow_missing_dispatcher_row=True,
                    )
                    and _fresh_load_leaf_transition_has_direct_entry(
                        transition,
                        flow_graph,
                        state_identity=state_identity,
                        entry_serial=root_serial,
                    )
                )
                or (
                    reference_dag is not None
                    and dispatcher is not None
                    and _converged_literal_predecessor_leaf_delivery(
                        flow_graph, dispatcher, reference_dag, transition,
                        root_serial=root_serial,
                        leaf_serial=int(modification.new_target),
                        state_identity=state_identity,
                        state_var_stkoff=state_var_stkoff,
                        state_var_reg=state_var_reg,
                        live_in_by_serial=live_in_by_serial,
                        storage_live_in_by_serial=storage_live_in_by_serial,
                    )
                )
            )
        )
        if len(matches) == 1:
            continue
        # The initial entry bridge is emitted outside the back-edge transition
        # list. It has the same exact direct-entry obligation, bound to the
        # independently resolved initial state and DAG destination.
        entry_matches = bool(
            not matches
            and entry_state is not None
            and entry_target == int(modification.new_target)
            and _state_routes_to_leaf(
                int(entry_state) & 0xFFFFFFFF, int(modification.new_target),
            )
            and _fresh_load_leaf_transition_has_direct_entry(
                StateWriteTransition(
                    int(modification.from_serial),
                    int(entry_state),
                    int(modification.new_target),
                    False,
                    None,
                ),
                flow_graph,
                state_identity=state_identity,
                entry_serial=root_serial,
            )
        )
        if not entry_matches:
            if logger.info_on:
                logger.info(
                    "unflat semantic branch final-route rejected: reason=delivery "
                    "source=%s root=%s leaf=%s transition_matches=%d entry_state=%s",
                    modification.from_serial,
                    root_serial,
                    modification.new_target,
                    len(matches),
                    entry_state,
                )
            return False
    return True


def build_state_write_redirects(
    flow_graph,
    dispatcher,
    transitions: tuple[StateWriteTransition, ...],
    *,
    dispatcher_entry_serial: int | None,
    pre_header_serial: int | None,
    initial_state: int | None,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
    branch_witness_map: object | None = None,
    branch_witness_emu: object | None = None,
    entry_bridge_exit_path_blocks: tuple[int, ...] = (),
    entry_bridge_requires_witness: bool = False,
    strict_pre_header_prologue: bool = False,
    allow_multi_entry_entry_bridge: bool = False,
    entry_bridge_cut_exit_path_uses: bool = False,
    entry_endpoint_liveness_carriers: list[_PlannedEntryEndpointLiveness] | None = None,
    initial_state_write_witness: InitialStateWriteWitness | None = None,
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    materialized_indirect_transfers: tuple[MaterializedIndirectTransfer, ...] = (),
    materialized_handler_by_state: Mapping[int, int] | None = None,
    condition_chain_handlers: frozenset[int] = frozenset(),
    infer_unmatched_returns: bool = True,
    entry_bridge_evidence: EntryBridgeEvidence | None = None,
    conditional_entry_bridge: ConditionalEntryBridgePlan | None = None,
    exact_entry_bridge_present: bool = False,
    entry_route_resolution: _EntryStateRouteResolution | None = None,
    protected_edges: frozenset[tuple[int, int]] = frozenset(),
    dynamic_entry_bridge_edges: frozenset[tuple[int, int]] = frozenset(),
    suppress_legacy_endpoint_bridges: bool = False,
    prefer_native_terminal_aliases: bool = False,
    decision_dag_aliases: Mapping[int, int] | None = None,
    misbound_entry_edges: list[tuple[int, int]] | None = None,
) -> list[object]:
    """Build the redirect modifications that linearize the interval-set graph.

    One redirect per dispatcher back-edge: ``P -> dispatcher`` becomes
    ``P -> route(state_written_by_P)`` (or ``-> default`` when the state routes
    to the exit).  Prologue back-edges are excluded here and handled by the
    entry bridge so the function entry is never sent to the shared-return block.

    Returns no redirects when an entry edge also carries a changed state back into
    the dispatcher.  Each such edge is reported in ``misbound_entry_edges`` with
    the block that writes the changed state.
    """
    mods: list[object] = []
    seen: set[tuple[str, int, int, int]] = set()
    seen_convert: set[tuple[int, int]] = set()
    default_target = dispatcher.default_target
    disp = int(dispatcher_entry_serial) if dispatcher_entry_serial is not None else None

    def _add(src: int, old: int, new: int | None, *, two_way: bool) -> None:
        if new is None or int(old) == int(new):
            return
        if (int(src), int(old)) in protected_edges:
            return
        key = ("B" if two_way else "G", int(src), int(old), int(new))
        if key in seen:
            return
        seen.add(key)
        if two_way:
            mods.append(
                RedirectBranch(
                    from_serial=int(src), old_target=int(old), new_target=int(new)
                )
            )
        else:
            mods.append(
                RedirectGoto(
                    from_serial=int(src), old_target=int(old), new_target=int(new)
                )
            )

    def _add_exact_witness(src: int, old: int, witness: ExactBranchWitness) -> None:
        new = int(witness.selected_successor)
        if int(old) == new:
            return
        src_block = flow_graph.get_block(int(src))
        if src_block is None:
            return
        succs = tuple(int(s) for s in getattr(src_block, "succs", ()))
        if src_block.nsucc == 2 and new in succs and int(old) in succs:
            key = ("C", int(src), int(old), new)
            if key in seen:
                return
            seen.add(key)
            mods.append(ConvertToGoto(block_serial=int(src), goto_target=new))
            return
        _add(src, old, new, two_way=(src_block.nsucc == 2))

    def _convert(src: int, target: int | None) -> None:
        if target is None:
            return
        key = (int(src), int(target))
        if key in seen_convert:
            return
        seen_convert.add(key)
        mods.append(ConvertToGoto(block_serial=int(src), goto_target=int(target)))

    def _resolve_state_target(state: int) -> int | None:
        route = _resolve_concrete_route_target(
            dispatcher,
            state,
            materialized_state_routes=materialized_state_routes,
            condition_chain_handlers=condition_chain_handlers,
        )
        if route is None:
            return None
        default_target = _dispatcher_default_target(dispatcher)
        if default_target is not None and int(route.target_block) == default_target:
            return None
        if disp is not None and int(route.target_block) == int(disp):
            return None
        return int(route.target_block)

    # Prologue dispatcher edges are bridged to route(initial_state); their own
    # state write (the initial state) would route there anyway, but routing them
    # via the bridge keeps the function-entry path explicit and avoids ever
    # redirecting the entry to the shared-return block.
    prologue_preds: set[int] = set()
    if disp is not None and conditional_entry_bridge is None:
        if strict_pre_header_prologue and pre_header_serial is not None:
            prologue_preds = {int(pre_header_serial)}
        else:
            prologue_preds = {
                int(p)
                for p in _dispatcher_entry_preds(
                    flow_graph, disp, pre_header_hint=pre_header_serial
                )
            }
    if suppress_legacy_endpoint_bridges:
        # Candidate-prefix authority has no scalar entry endpoint: every
        # accepted root/prefix cut is source-specific.  Do not classify any
        # transition source as a prologue row merely because the cyclic graph
        # makes it entry-reachable, and do not synthesize a global bridge below.
        prologue_preds = set()

    # A predecessor-partitioned ``via_block`` is normally pure state-glue: the
    # emitter bypasses it (``src -> via_block`` re-pointed onto the routed handler)
    # and lets the orphaned block DCE.  But a conditional handler whose two arms
    # write the next state in separate blocks then *converge* on one shared block
    # can carry a LIVE non-state write on that shared block (the Approov ``v4 = a1``
    # carrier).  That carrier is the function's RETURN value: it is live only on the
    # arm whose state routes to the exit (the loop-continue arm overwrites it on the
    # next handler), and bypassing the shared block drops it, so the recovered
    # function returns the wrong value.  Keep the carrier on the RETURN path by
    # redirecting the shared block ITSELF onto the exit route (control still flows
    # ``return_pred -> via_block(carrier) -> exit``), while the loop-continue
    # predecessors bypass normally (their carrier copy is dead).  ``return_via``
    # maps a carrier via_block -> the single exit route its return arm needs; an
    # ambiguous via_block (no return arm, or two distinct return routes) is left to
    # the plain bypass exactly as before.
    return_via = (
        _carrier_return_via_routes(
            flow_graph,
            transitions,
            disp=disp,
            state_var_stkoff=state_var_stkoff,
            default_target=default_target,
        )
        if disp is not None
        else {}
    )
    emitted_via_self: set[int] = set()

    # A pointer-aliased terminal state write (``reg = &state; *reg = val`` -- the
    # ``state_store_through_stack_address_alias[_terminal_guard]`` proof) is the
    # AUTHORITATIVE next-state for its source edge: it accounts for the indirect
    # store a syntactic global fold cannot see.  When a NON-guard sibling
    # transition is also recovered for the SAME ``(write_block, via_block)`` -- the
    # naive ``multi_entry_global_fold`` reading that still sees the pre-store state
    # -- its redirect contradicts the guard: it re-points the source AWAY from the
    # via block that performs the store, orphaning that block (and the terminal
    # route through it), so the whole plan is rejected ``terminal_ok=False`` and
    # the loop survives (ticket d81-u3cg).  Defer to the guard: skip the sibling.
    # Empty for every shape without a terminal stack-alias guard -> byte-identical.
    terminal_guard_source_edges = {
        (
            int(t.write_block),
            int(t.via_block) if t.via_block is not None else -1,
        )
        for t in transitions
        if transition_uses_terminal_stack_alias_guard(t)
    }

    if disp is not None:
        for transition in transitions:
            src = int(transition.write_block)
            if src in prologue_preds:
                continue  # handled by the entry bridge below
            if (
                not infer_unmatched_returns
                and transition.is_return
                and transition.next_state is None
            ):
                continue
            vb = transition.via_block
            if (
                terminal_guard_source_edges
                and not transition_uses_terminal_stack_alias_guard(transition)
                and (src, int(vb) if vb is not None else -1)
                in terminal_guard_source_edges
            ):
                continue  # the terminal stack-alias guard owns this source edge
            # ``via_block`` set => bypass a shared (pure state-glue) back-edge:
            # redirect ``src -> via_block`` onto the routed handler.  Otherwise
            # sever ``src -> dispatcher``.
            old = int(vb) if vb is not None else disp
            exact_terminal_delivery = bool(
                transition.proof is not None
                and transition.proof.kind == "computed_goto_exact_terminal_delivery"
            )
            (
                state_carrier_observed,
                state_carrier_native_target,
            ) = _exact_state_carrier_native_redirect_target(
                flow_graph,
                transition,
            )
            if state_carrier_observed and state_carrier_native_target is None:
                # A typed carrier fact is authoritative only as a complete,
                # transition-correlated native route.  Never reinterpret a
                # stale or logical-endpoint carrier as a generic return.
                continue
            native_bound_route = bool(
                transition.proof is not None
                and transition.proof.oracle_kind
                == "native_bound_transition_route"
                and transition.proof.kind == "native_bound_route"
            )
            if state_carrier_native_target is not None:
                new = state_carrier_native_target
            elif native_bound_route:
                # Native enrichment has cleared the unresolved return sentinel;
                # the accepted route supplies the exact handler edge.
                new = transition.target_handler
            elif transition.is_return and exact_terminal_delivery:
                new = _exact_native_terminal_redirect_target(
                    flow_graph,
                    transition.target_handler,
                )
            elif transition.is_return:
                new = _return_redirect_target(
                    flow_graph,
                    transition.target_handler,
                    default_target=default_target,
                )
                if prefer_native_terminal_aliases:
                    new = _native_terminal_alias_entry(
                        flow_graph,
                        new,
                        {} if decision_dag_aliases is None else decision_dag_aliases,
                    )
            else:
                new = transition.target_handler
                if new is None and transition.next_state is not None:
                    # Region/fixpoint recovery can prove the concrete next
                    # state while deliberately leaving the handler unset.
                    # Resolve that state through the same exact/interval
                    # consensus boundary used by the scalar entry bridge.
                    new = _resolve_state_target(int(transition.next_state))
            if (
                vb is not None
                and new is not None
                and transition.preserve_via_block
            ):
                vbi = int(vb)
                src_block = flow_graph.get_block(src)
                via_block = flow_graph.get_block(vbi)
                via_successors = (
                    ()
                    if via_block is None
                    else tuple(int(s) for s in via_block.succs)
                )
                if (
                    src_block is None
                    or tuple(int(s) for s in src_block.succs) != (vbi,)
                    or len(via_successors) != 1
                    or (src, vbi) in protected_edges
                ):
                    continue
                key = ("S", src, vbi, int(new))
                if key in seen:
                    continue
                seen.add(key)
                mods.append(
                    EdgeRedirectViaPredSplit(
                        src_block=vbi,
                        old_target=via_successors[0],
                        new_target=int(new),
                        via_pred=src,
                        clone_until=(
                            vbi
                            if transition.preserve_via_until is None
                            else int(transition.preserve_via_until)
                        ),
                    )
                )
                continue
            # Terminal stack-alias split: ``src -> vb`` reaches a shared block that
            # writes the non-state result carrier, writes the terminal dispatcher
            # state, then conditionally returns or re-enters the dispatcher. Keep
            # ``src -> vb`` intact so the carrier executes, and redirect only the
            # via block's dispatcher edge onto the proven terminal successor.
            if (
                vb is not None
                and new is not None
                and transition_uses_terminal_stack_alias_guard(transition)
            ):
                for (
                    parent,
                    old_sibling,
                    alias_src,
                ) in _terminal_alias_materializer_parent_redirects(
                    flow_graph,
                    transition,
                    initial_state=initial_state,
                    state_var_stkoff=state_var_stkoff,
                ):
                    _convert(parent, alias_src)
                vbi = int(vb)
                if vbi not in emitted_via_self:
                    emitted_via_self.add(vbi)
                    vb_block = flow_graph.get_block(vbi)
                    if vb_block is not None:
                        if int(getattr(vb_block, "nsucc", 0)) == 2:
                            _convert(vbi, int(new))
                        else:
                            _add(vbi, disp, int(new), two_way=False)
                continue
            # Carrier RETURN arm: the shared block ``vb`` carries the function's
            # return value (a live non-state write) and THIS arm's route reaches the
            # actual return.  Keep ``src -> vb`` intact (so the carrier executes) and
            # redirect ``vb``'s own dispatcher edge onto the return route once; the
            # other (loop-continue) arms bypass ``vb`` normally below.  Identified by
            # route equality with ``return_via`` rather than ``is_return`` (the real
            # return arm's routed handler is a work block whose is_return is False).
            if (
                vb is not None
                and int(vb) in return_via
                and new is not None
                and int(new) == int(return_via[int(vb)])
            ):
                vbi = int(vb)
                if vbi not in emitted_via_self:
                    emitted_via_self.add(vbi)
                    vb_block = flow_graph.get_block(vbi)
                    if vb_block is not None:
                        _add(
                            vbi,
                            disp,
                            int(return_via[vbi]),
                            two_way=(vb_block.nsucc == 2),
                        )
                continue  # the return_pred -> via_block edge stays intact
            src_block = flow_graph.get_block(src)
            if src_block is None:
                continue
            if vb is None:
                # A direct state-write redirect owns the current physical
                # ``src -> dispatcher`` edge.  The dispatcher coordinate can
                # become stale after a prior lowering/maturity change; never
                # serialize that logical coordinate as an old CFG target.
                old_block = flow_graph.get_block(int(old))
                if (
                    int(old) not in tuple(int(s) for s in src_block.succs)
                    or old_block is None
                    or src
                    not in tuple(int(p) for p in getattr(old_block, "preds", ()))
                ):
                    continue
            if vb is None and block_has_unresolved_indirect_state_store(
                src_block, state_var_stkoff
            ):
                witness = indirect_state_store_branch_witness(
                    flow_graph,
                    src_block,
                    src,
                    state_var_stkoff,
                    branch_witness_map,
                )
                if witness is not None:
                    _add_exact_witness(src, old, witness)
                    if logger.info_on:
                        logger.info(
                            "unflat back-edge: EXACT_WITNESS source=%s "
                            "state=0x%X target=%s rejected=%s",
                            _format_block_label(flow_graph, src),
                            int(witness.state),
                            _format_block_label(flow_graph, witness.selected_successor),
                            _format_block_labels(
                                flow_graph, witness.rejected_successors
                            ),
                        )
                    continue
                if logger.info_on:
                    logger.info(
                        "unflat back-edge: PRESERVED source=%s "
                        "reason=unresolved_indirect_state_store target=%s",
                        _format_block_label(flow_graph, src),
                        _format_block_label(flow_graph, new),
                    )
                continue
            _add(src, old, new, two_way=(src_block.nsucc == 2))

    # Entry bridge: prologue blocks that fall into the dispatcher -> route(initial).
    # When an exact branch witness map is available, projection MUST consume
    # that witness, not endpoint truth: validate the branch arms against the
    # current CFG and only shortcut when exit-path liveness is safe.  Abstain /
    # conflict / unsafe exit path preserves the original prologue -> dispatcher
    # edges.
    # Conditional entry bridge: when the prologue selects the initial
    # state CONDITIONALLY -- two-or-more prologue predecessors each writing a
    # DISTINCT leaf state to the state var, then merging into the dispatcher -- a single scalar
    # ``initial_state`` cannot express it. Bridge EACH arm past the dispatcher to
    # its own handler. Fires only when >= 2 prologue preds resolve to DISTINCT
    # handler states, so the proven single-initial-state path below is untouched
    # for every non-conditional entry.
    conditional_entry_arms: set[int] = set()
    if (
        disp is not None
        and initial_state is None
        and len(prologue_preds) >= 2
        and not exact_entry_bridge_present
        and not dynamic_entry_bridge_edges
    ):
        arm_routes: list[tuple[int, int]] = []  # (write_block, handler)
        for t in transitions:
            wb = int(t.write_block)
            if wb not in prologue_preds or t.is_return or t.next_state is None:
                continue
            handler = _resolve_state_target(int(t.next_state))
            if handler is None:
                continue
            arm_routes.append((wb, int(handler)))
        if (
            len({wb for wb, _h in arm_routes}) >= 2
            and len({h for _wb, h in arm_routes}) >= 2
        ):
            for wb, handler in arm_routes:
                wb_block = flow_graph.get_block(wb)
                if wb_block is None:
                    continue
                _add(wb, disp, handler, two_way=(wb_block.nsucc == 2))
                conditional_entry_arms.add(wb)
            if logger.info_on:
                logger.info(
                    "unflat conditional entry bridge: %d arms -> %s",
                    len(conditional_entry_arms),
                    sorted({h for _wb, h in arm_routes}),
                )

    # Register-conditional entry: the prologue's initial state may
    # live in a NON-state register while the
    # state var carries a decoy. Bridge each resolvable arm past the dispatcher to its
    # handler. Gated on the register path (``state_var_reg`` set) so the stack goldens
    # never pay the walk-back/fixpoint cost and are byte-identical.
    register_entry_arms: set[int] = set()
    if (
        disp is not None
        and initial_state is None
        and state_var_reg is not None
        and not conditional_entry_arms
        and conditional_entry_bridge is None
        and not exact_entry_bridge_present
        and not dynamic_entry_bridge_edges
    ):
        for pred, merge, handler in _recover_register_conditional_entry(
            flow_graph,
            dispatcher,
            disp,
            state_var_reg=int(state_var_reg),
            materialized_indirect_transfers=materialized_indirect_transfers,
            materialized_state_routes=materialized_state_routes,
            materialized_handler_by_state=materialized_handler_by_state,
            condition_chain_handlers=condition_chain_handlers,
            entry_bridge_evidence=entry_bridge_evidence,
        ):
            pred_block = flow_graph.get_block(pred)
            if pred_block is None:
                continue
            _add(pred, merge, handler, two_way=(pred_block.nsucc == 2))
            register_entry_arms.add(pred)
        if register_entry_arms and logger.info_on:
            logger.info(
                "unflat register-conditional entry bridge: %d arms",
                len(register_entry_arms),
            )

    if (
        initial_state is not None
        and disp is not None
        and not conditional_entry_arms
        and not register_entry_arms
        and not exact_entry_bridge_present
        and not dynamic_entry_bridge_edges
    ):
        first = (
            entry_route_resolution.route
            if entry_route_resolution is not None
            else _resolve_entry_state_route(
                dispatcher,
                int(initial_state),
                materialized_state_routes=materialized_state_routes,
                condition_chain_handlers=condition_chain_handlers,
                dispatcher_entry_serial=int(disp),
                flow_graph=flow_graph,
            )
        )
        if first is not None:
            multi_entry_entry_bridge_safe = (
                allow_multi_entry_entry_bridge
                and _has_multi_entry_forward_chain(
                    transitions, int(first.target_block)
                )
            )
            # A block hinted as the pre-header can be a handler that stores
            # another state.  That state selects its target, not the initial one.
            initial = int(initial_state) & 0xFFFFFFFF
            bridges: dict[int, set[int]] = {initial: set()}
            for entry_pred in sorted(prologue_preds):
                block = flow_graph.get_block(entry_pred)
                written = None if block is None else _written_state(
                    _last_state_write(block, state_var_stkoff, state_var_reg)
                )
                delivered = initial if written is None else written
                writer = _changed_state_reentry(
                    flow_graph,
                    entry_pred,
                    int(disp),
                    delivered,
                    planned=mods,
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                )
                if writer is not None:
                    # This is a loop edge, not the function entry, so every
                    # route recovered relative to that entry is in doubt.
                    if misbound_entry_edges is not None:
                        misbound_entry_edges.append((entry_pred, writer))
                    return []
                bridges.setdefault(delivered, set()).add(entry_pred)
            for delivered, sources in bridges.items():
                target = (
                    int(first.target_block)
                    if delivered == initial
                    else _resolve_state_target(delivered)
                )
                if target is None or (
                    suppress_legacy_endpoint_bridges and branch_witness_map is None
                ):
                    continue
                _apply_entry_bridge(
                    flow_graph,
                    dispatcher,
                    disp,
                    target,
                    delivered,
                    sources,
                    state_var_stkoff,
                    branch_witness_map,
                    branch_witness_emu,
                    entry_bridge_exit_path_blocks,
                    entry_bridge_requires_witness,
                    multi_entry_entry_bridge_safe,
                    entry_bridge_cut_exit_path_uses,
                    entry_endpoint_liveness_carriers,
                    initial_state_write_witness if delivered == initial else None,
                    _add,
                )

    return _preserve_fully_resolved_state_forks(
        flow_graph,
        mods,
        handler_entries={int(target) for target in dispatcher.all_targets()},
        excluded_fork_serials=({disp} if disp is not None else set()),
    )


def _existing_redirect_keys(mods: list[object]) -> set[tuple[int, int]]:
    """``(from_serial, old_target)`` of every redirect already planned.

    Keyed on *source edge* (not target) so the conditional-arm pass never
    re-points an edge the back-edge model already resolved -- it only fills in
    edges the back-edge model left pointing at the dispatcher.
    """
    keys: set[tuple[int, int]] = set()
    for m in mods:
        if isinstance(m, (RedirectGoto, RedirectBranch)):
            keys.add((int(m.from_serial), int(m.old_target)))
    return keys


def _graph_modification_identity(modification: object) -> tuple[object, ...]:
    """Return the stable operation identity used for plan-level deduplication."""
    if isinstance(modification, (RedirectGoto, RedirectBranch)):
        return (
            type(modification),
            int(modification.from_serial),
            int(modification.old_target),
            int(modification.new_target),
        )
    if isinstance(modification, ConvertToGoto):
        return (
            type(modification),
            int(modification.block_serial),
            int(modification.goto_target),
        )
    raise TypeError(
        "unsupported graph modification for operation identity: "
        f"{type(modification).__name__}"
    )


def _exact_live_state_edge_keys(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
) -> set[tuple[int, int]]:
    """Return exact live edges that weaker recovery must not retarget."""
    keys: set[tuple[int, int]] = set()
    for route in routes:
        if route.proof_kind != "exact_live_state_edge":
            continue
        source = int(route.source_block_serial)
        target = int(route.target_handler_serial)
        source_block = flow_graph.get_block(source)
        if source_block is None or target not in {
            int(successor) for successor in source_block.succs
        }:
            continue
        keys.add((source, target))
    return keys


def _anchor_blocks(
    flow_graph,
    anchor_eas: tuple[int, ...],
) -> set[int]:
    anchors = {int(ea) for ea in anchor_eas}
    if not anchors:
        return set()
    unique_matches: set[int] = set()
    for anchor in anchors:
        matches = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.start_ea) == anchor
            or any(
                int(instruction.ea) == anchor for instruction in block.insn_snapshots
            )
        }
        if len(matches) == 1:
            unique_matches.update(matches)
    return unique_matches


def _applied_direct_boundary_edge_keys(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetDirectBoundaryPort, ...],
) -> set[tuple[int, int]]:
    """Project applied PREOPT direct ports onto exact live graph edges."""
    keys: set[tuple[int, int]] = set()
    for evidence in evidence_rows:
        port = evidence.port
        source_candidates = _anchor_blocks(
            flow_graph,
            evidence.endpoint_anchor_eas,
        )
        target_candidates = _anchor_blocks(
            flow_graph,
            evidence.target_anchor_eas,
        )
        native_source_starts = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.start_ea) == int(port.endpoint_block_ea)
        }
        native_target_starts = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.start_ea) == int(port.target_ea)
        }
        if native_source_starts:
            source_candidates = native_source_starts
        if not target_candidates and native_target_starts:
            target_candidates = native_target_starts
        exact_edges = {
            (int(source), int(target))
            for source in source_candidates
            for target in target_candidates
            if (source_block := flow_graph.get_block(int(source))) is not None
            and int(target) in {int(successor) for successor in source_block.succs}
        }
        if len(exact_edges) == 1:
            keys.update(exact_edges)
            continue

        if (
            port.delivery_mode != "terminal_goto"
            or port.endpoint_owner.value != DetachedSnippetBoundaryPortOwner.LIVE.value
        ):
            continue
        endpoint_ea = int(port.endpoint_block_ea)
        folded_edges: set[tuple[int, int]] = set()
        for target in target_candidates:
            target_block = flow_graph.get_block(int(target))
            if target_block is None:
                continue
            for predecessor in target_block.preds:
                source_block = flow_graph.get_block(int(predecessor))
                if source_block is None or int(target) not in {
                    int(successor) for successor in source_block.succs
                }:
                    continue
                source_eas = {
                    int(source_block.start_ea),
                    *(
                        int(instruction.ea)
                        for instruction in source_block.insn_snapshots
                        if int(instruction.ea) > 0
                    ),
                }
                if source_eas and max(source_eas) <= endpoint_ea:
                    folded_edges.add((int(predecessor), int(target)))
        if len(folded_edges) == 1:
            keys.update(folded_edges)
    return keys


def _resolver_proven_dynamic_entry_edges(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetDirectBoundaryPort, ...],
    transfers: tuple[MaterializedIndirectTransfer, ...],
    *,
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None = None,
) -> frozenset[tuple[int, int]]:
    """Return live entry edges whose exact target is a dispatcher router.

    A computed-goto landing is not necessarily a semantic handler. Some BST
    dispatchers land in another routing subtree which reloads the state from a
    stack carrier before selecting the first handler. The already-applied
    PREOPT port is then the complete entry bridge: preserve it and suppress a
    scalar shortcut inferred from a transient value in the same native
    register.
    """
    router_eas = frozenset(
        int(router_ea)
        for transfer in transfers
        for router_ea in transfer.dispatcher_router_eas
    )
    if not router_eas:
        return frozenset()

    edges: set[tuple[int, int]] = set()
    for evidence in evidence_rows:
        port = evidence.port
        if (
            port.endpoint_owner.value != DetachedSnippetBoundaryPortOwner.LIVE.value
            or int(port.target_ea) not in router_eas
        ):
            continue
        exact_edges = _applied_direct_boundary_edge_keys(flow_graph, (evidence,))
        for source, target in exact_edges:
            if int(source) in _entry_prefix_blocks(flow_graph, int(target)):
                edges.add((int(source), int(target)))

    imported_origins = imported_native_eas_by_serial or {}
    imported_blocks = frozenset(int(serial) for serial in imported_origins)
    if imported_origins and logger.info_on:
        logger.info(
            "dynamic router entry candidates: %s",
            [
                {
                    "target": _format_block_label(flow_graph, int(target)),
                    "router_eas": [
                        f"0x{int(ea):X}"
                        for ea in sorted(
                            router_eas.intersection(int(ea) for ea in native_eas)
                        )
                    ],
                    "preds": [
                        {
                            "source": _format_block_label(flow_graph, int(source)),
                            "imported": int(source) in imported_blocks,
                            "entry_prefix": int(source)
                            in _entry_prefix_blocks(flow_graph, int(target)),
                        }
                        for source in (
                            ()
                            if flow_graph.get_block(int(target)) is None
                            else flow_graph.get_block(int(target)).preds
                        )
                    ],
                }
                for target, native_eas in imported_origins.items()
                if router_eas.intersection(int(ea) for ea in native_eas)
                and flow_graph.get_block(int(target)) is not None
                and flow_graph.get_block(int(target)).preds
            ],
        )
    for target, native_eas in imported_origins.items():
        target = int(target)
        if not router_eas.intersection(int(ea) for ea in native_eas):
            continue
        target_block = flow_graph.get_block(target)
        if target_block is None:
            continue
        entry_prefix = _entry_prefix_blocks(flow_graph, target)
        for source in target_block.preds:
            source = int(source)
            source_block = flow_graph.get_block(source)
            source_has_native_owner = source == int(flow_graph.entry_serial) or (
                source_block is not None
                and int(source_block.start_ea) != int(flow_graph.func_ea)
            )
            if (
                source in imported_blocks
                or source not in entry_prefix
                or source_block is None
                or not source_has_native_owner
                or target not in {int(successor) for successor in source_block.succs}
            ):
                continue
            edges.add((source, target))
    return frozenset(edges)


def _applied_conditional_boundary_edge_keys(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetConditionalBoundaryPort, ...],
) -> set[tuple[int, int]]:
    """Project applied PREOPT conditional arms onto their live corridors.

    ``LowerConditionalStateTransition`` materializes each arm through a one-way
    helper block.  The applied port owns both the predicate edge into that
    helper and the helper corridor into the proven target.  We retain an arm
    only when its predicate block and its complete one-way path are unique;
    ambiguous or pruned arms contribute no protection.
    """

    def _target_candidates(anchor_eas: tuple[int, ...], target_ea: int) -> set[int]:
        anchored = _anchor_blocks(flow_graph, anchor_eas)
        if anchored:
            return anchored
        return {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.start_ea) == int(target_ea)
        }

    def _unique_arm_path(
        source: int,
        targets: set[int],
    ) -> tuple[tuple[int, int], ...] | None:
        source_block = flow_graph.get_block(int(source))
        if source_block is None or source_block.nsucc != 2 or not targets:
            return None
        paths: set[tuple[tuple[int, int], ...]] = set()
        for successor in source_block.succs:
            current = int(successor)
            edges: list[tuple[int, int]] = [(int(source), current)]
            seen = {int(source)}
            while current not in seen:
                seen.add(current)
                if current in targets:
                    paths.add(tuple(edges))
                    break
                block = flow_graph.get_block(current)
                if block is None or block.nsucc != 1:
                    break
                next_block = int(block.succs[0])
                edges.append((current, next_block))
                current = next_block
        return next(iter(paths)) if len(paths) == 1 else None

    keys: set[tuple[int, int]] = set()
    for evidence in evidence_rows:
        port = evidence.port
        predicate_blocks = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(
                int(instruction.ea) == int(port.predicate_ea)
                for instruction in block.insn_snapshots
            )
        }
        if len(predicate_blocks) != 1:
            continue
        source = next(iter(predicate_blocks))
        arm_paths = (
            _unique_arm_path(
                source,
                _target_candidates(
                    evidence.taken_target_anchor_eas,
                    int(port.taken_target_ea),
                ),
            ),
            _unique_arm_path(
                source,
                _target_candidates(
                    evidence.fallthrough_target_anchor_eas,
                    int(port.fallthrough_target_ea),
                ),
            ),
        )
        for path in arm_paths:
            if path is not None:
                keys.update(path)
    return keys


def _existing_redirect_sources(mods: list[object]) -> set[int]:
    """``from_serial`` of every redirect already planned by the back-edge model.

    A conditional handler whose two arms reach the dispatcher through *distinct*
    per-arm glue blocks (each its own dispatcher predecessor) is already fully
    resolved by the back-edge / predecessor-partitioned model: each glue block is
    redirected ``glue -> route(arm.next_state)``.  The branch-anchored fall-through
    redirect this pass would otherwise add for the shared-EXIT case is then both
    redundant and harmful -- it retargets the selecting branch's *fall-through*
    edge, which the 2-way ``BLOCK_TARGET_CHANGE`` backend cannot express (it
    retargets only the conditional jump arm), severing the fall-through arm to the
    shared return.  Recognising the per-arm glue block as an existing redirect
    source lets the pass defer to the back-edge model that already wired it.
    """
    return {
        int(m.from_serial)
        for m in mods
        if isinstance(m, (RedirectGoto, RedirectBranch))
    } | {int(m.block_serial) for m in mods if isinstance(m, ConvertToGoto)}


def _int_or_none(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        if isinstance(value, str):
            try:
                return int(value, 0)
            except ValueError:
                return None
        return None


def _block_contains_ea(block, ea: int) -> bool:
    for insn in getattr(block, "insn_snapshots", ()) or ():
        if _int_or_none(getattr(insn, "ea", None)) == int(ea):
            return True
    return False


def _blocks_containing_ea(flow_graph, ea: int) -> set[int]:
    matches: set[int] = set()
    for serial in flow_graph.blocks:
        block = flow_graph.get_block(serial)
        if block is not None and _block_contains_ea(block, int(ea)):
            matches.add(int(serial))
    return matches


def _active_fact_observations(fact_view) -> tuple[object, ...]:
    if fact_view is None:
        return ()
    observations = getattr(fact_view, "active_observations", ())
    if callable(observations):
        observations = observations()
    return tuple(observations or ())


_LOCAL_TOKEN_RE = re.compile(r"%var_([0-9A-Fa-f]+)")


def _canonical_local_token(value: object) -> str | None:
    text = str(value or "")
    match = _LOCAL_TOKEN_RE.search(text)
    if match is None:
        return None
    try:
        return f"%var_{int(match.group(1), 16):X}"
    except ValueError:
        return None


def _stack_token_for_stkoff(stkoff: object) -> str | None:
    try:
        return f"%var_{int(stkoff):X}"
    except (TypeError, ValueError):
        return None


def _mop_stack_token(mop) -> str | None:
    token = _stack_token_for_stkoff(mop.stkoff if mop is not None else None)
    if token is not None:
        return token
    return _canonical_local_token(getattr(mop, "dstr", ""))


def _mop_display_token(mop) -> str | None:
    return _canonical_local_token(getattr(mop, "dstr", ""))


def _mop_size(mop) -> int:
    try:
        return int(getattr(mop, "size", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _mop_references_alias_load(mop, alias_token: str) -> int:
    if mop is None:
        return 0
    if getattr(mop, "sub_kind", None) is not None:
        sub_kind = getattr(mop, "sub_kind", None)
        sub_r = getattr(mop, "sub_r", None)
        if (
            str(getattr(sub_kind, "value", sub_kind)) == "load"
            and _mop_stack_token(sub_r) == alias_token
        ):
            return _mop_size(mop)
        for child in (getattr(mop, "sub_l", None), sub_r):
            size = _mop_references_alias_load(child, alias_token)
            if size > 0:
                return size
    return 0


def _insn_references_alias(insn, alias_token: str) -> bool:
    for operand in (
        getattr(insn, "l", None),
        getattr(insn, "r", None),
        getattr(insn, "d", None),
    ):
        if _mop_stack_token(operand) == alias_token:
            return True
        refs = getattr(operand, "stack_refs", ()) or ()
        for ref in refs:
            if _stack_token_for_stkoff(ref) == alias_token:
                return True
    text = str(getattr(insn, "display_text", "") or "")
    return alias_token in text


def _alias_access_value_size(insn, alias_token: str) -> int:
    kind = getattr(insn, "kind", None)
    if str(getattr(kind, "value", kind)) == "load":
        if _mop_stack_token(getattr(insn, "r", None)) == alias_token:
            return _mop_size(getattr(insn, "d", None))
    if str(getattr(kind, "value", kind)) == "store":
        if _mop_stack_token(getattr(insn, "d", None)) == alias_token:
            return _mop_size(getattr(insn, "l", None))
    for operand in (
        getattr(insn, "l", None),
        getattr(insn, "r", None),
        getattr(insn, "d", None),
    ):
        size = _mop_references_alias_load(operand, alias_token)
        if size > 0:
            return size
    text = str(getattr(insn, "display_text", "") or "")
    if alias_token not in text:
        return 0
    load_match = re.search(
        r"\[ds[^\]:]*:\s*"
        + re.escape(alias_token)
        + r"(?:\.\d+)?(?:\{[^}]*\})?\]\.(\d+)",
        text,
    )
    if load_match is not None:
        return int(load_match.group(1), 10)
    stripped = text.strip()
    if stripped.startswith("ldx"):
        dest_size = _mop_size(getattr(insn, "d", None))
        if dest_size > 0:
            return dest_size
    if stripped.startswith("stx"):
        source_size = _mop_size(getattr(insn, "l", None))
        if source_size > 0:
            return source_size
    return 0


def _instruction_text_digest(text: str) -> str | None:
    if not text:
        return None
    return hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _value_flow_fact_observations(fact_view) -> tuple[object, ...]:
    """Return canonical value-flow facts projected from active observations."""

    return tuple(project_value_flow_facts(_active_fact_observations(fact_view)))


def _facts_of_kind(fact_view, kind: str) -> tuple[object, ...]:
    return tuple(
        fact
        for fact in _value_flow_fact_observations(fact_view)
        if getattr(fact, "kind", None) == kind
    )


def _fact_payload(fact) -> dict:
    payload = getattr(fact, "payload", None)
    return payload if isinstance(payload, dict) else {}


def _fact_details(fact) -> dict:
    details = _fact_payload(fact).get("details")
    return details if isinstance(details, dict) else {}


def _fact_anchor_locator(fact) -> dict:
    anchor = _fact_payload(fact).get("anchor_locator")
    return anchor if isinstance(anchor, dict) else {}


def _fact_source_identity(fact) -> dict:
    source_identity = _fact_payload(fact).get("source_identity")
    return source_identity if isinstance(source_identity, dict) else {}


def _fact_proof_family(fact) -> str:
    return str(_fact_details(fact).get("proof_family") or "")


def _fact_storage_token(fact) -> str | None:
    payload = _fact_payload(fact)
    details = _fact_details(fact)
    anchor = _fact_anchor_locator(fact)
    for value in (
        payload.get("storage_identity"),
        details.get("carrier_token"),
        anchor.get("carrier_token"),
    ):
        token = _canonical_local_token(value)
        if token is not None:
            return token
    return None


def _fact_source_ea(fact) -> int | None:
    payload = _fact_payload(fact)
    anchor = _fact_anchor_locator(fact)
    source_identity = _fact_source_identity(fact)
    for value in (
        payload.get("instruction_ea"),
        payload.get("instruction_ea_hex"),
        payload.get("source_ea"),
        payload.get("source_ea_hex"),
        anchor.get("instruction_ea"),
        anchor.get("instruction_ea_hex"),
        source_identity.get("source_ea"),
        source_identity.get("source_ea_hex"),
        getattr(fact, "source_ea", None),
    ):
        ea = _int_or_none(value)
        if ea is not None:
            return int(ea)
    return None


def _fact_source_block(fact) -> int | None:
    payload = _fact_payload(fact)
    anchor = _fact_anchor_locator(fact)
    source_identity = _fact_source_identity(fact)
    for value in (
        payload.get("source_block"),
        anchor.get("source_block"),
        source_identity.get("source_block"),
        getattr(fact, "source_block", None),
    ):
        block = _int_or_none(value)
        if block is not None:
            return int(block)
    return None


def _fact_instruction_text(fact) -> str:
    details = _fact_details(fact)
    anchor = _fact_anchor_locator(fact)
    text = str(details.get("instruction_dstr") or anchor.get("instruction_dstr") or "")
    if text:
        return text
    evidence = tuple(getattr(fact, "evidence", ()) or ())
    return str(evidence[0]) if evidence else ""


def _fact_tokens_by_kind_and_proof(
    fact_view,
    kind: str,
    proof_families: frozenset[str],
) -> set[str]:
    tokens: set[str] = set()
    for fact in _facts_of_kind(fact_view, kind):
        if proof_families and _fact_proof_family(fact) not in proof_families:
            continue
        token = _fact_storage_token(fact)
        if token is not None:
            tokens.add(token)
    return tokens


def _semantic_expression_tokens(fact_view) -> set[str]:
    return _fact_tokens_by_kind_and_proof(
        fact_view,
        SYMBOLIC_EXPRESSION_FACT_TYPE,
        frozenset({"local_alias_expression_carrier"}),
    )


def _loop_predicate_tokens(fact_view) -> set[str]:
    return _fact_tokens_by_kind_and_proof(
        fact_view,
        LOOP_PREDICATE_VALUE_FACT_TYPE,
        frozenset({"local_loop_predicate_carrier", "loop_predicate_carrier"}),
    )


def _scalar_working_base_tokens(fact_view) -> set[str]:
    bases: set[str] = set()
    for fact in _facts_of_kind(fact_view, SCALAR_REPLACEMENT_FACT_TYPE):
        if _fact_proof_family(fact) != "local_expression_storage_scalarization":
            continue
        details = _fact_details(fact)
        overlap = _fact_payload(fact).get("storage_overlap_proof")
        if not isinstance(overlap, dict):
            overlap = {}
        for key in ("multiply_add_base_token", "local_base_token"):
            base = _canonical_local_token(details.get(key))
            if base is not None:
                bases.add(base)
        base = _canonical_local_token(overlap.get("base_token"))
        if base is not None:
            bases.add(base)
    return bases


def _local_alias_scalarization_specs(fact_view) -> dict[str, str]:
    """Return ``alias -> scalar base`` for local carrier scalarization.

    The physical ``local_base_token`` groups aliases that point into the same
    local working storage. For local-pointer facts whose physical base is also
    a semantic-expression carrier base, the safe decompiler move is to scalarize the
    memory-through-pointer access onto the alias token itself.  That preserves
    the logical carriers (index, multiplier, accumulator) as distinct locals
    instead of collapsing every access onto the shared physical base.
    """
    scalar_bases = _scalar_working_base_tokens(fact_view)
    if not scalar_bases:
        return {}
    specs: dict[str, str] = {}
    for fact in _facts_of_kind(fact_view, SCALAR_REPLACEMENT_FACT_TYPE):
        proof_family = _fact_proof_family(fact)
        if proof_family not in {
            "local_pointer_storage_scalarization",
            "local_expression_storage_scalarization",
        }:
            continue
        details = _fact_details(fact)
        alias = _fact_storage_token(fact)
        if alias is None:
            continue
        base = _canonical_local_token(
            details.get("local_base_token") or details.get("multiply_add_base_token")
        )
        if base in scalar_bases:
            specs.setdefault(alias, alias)
    return specs


def _is_local_alias_setup_move(insn, alias_specs: dict[str, str]) -> bool:
    text = str(getattr(insn, "display_text", "") or "")
    if "&(" not in text:
        return False
    dest = _mop_stack_token(getattr(insn, "d", None))
    if dest in alias_specs:
        return True
    return any(alias in text for alias in alias_specs)


def _payload_alias_scalarization_blocks(flow_graph, fact_view) -> set[int]:
    expression_tokens = _semantic_expression_tokens(fact_view)
    loop_tokens = _loop_predicate_tokens(fact_view)
    if not expression_tokens or not loop_tokens:
        return set()
    payload_blocks: set[int] = set()
    for serial in flow_graph.blocks:
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        text = "\n".join(
            str(getattr(insn, "display_text", "") or "")
            for insn in getattr(block, "insn_snapshots", ()) or ()
        )
        if "xds" not in text:
            continue
        if not any(token in text for token in expression_tokens):
            continue
        if not any(token in text for token in loop_tokens):
            continue
        payload_blocks.add(int(serial))
    return payload_blocks


def _is_loop_predicate_init(insn, alias_token: str, loop_tokens: set[str]) -> bool:
    if alias_token not in loop_tokens:
        return False
    text = str(getattr(insn, "display_text", "") or "").strip()
    if not text.startswith("stx"):
        return False
    if "#0" not in text:
        return False
    return _insn_references_alias(insn, alias_token)


def build_local_alias_scalarizations(flow_graph, fact_view) -> list[object]:
    """Emit scalarization steps for fact-backed local carrier aliases."""
    alias_specs = _local_alias_scalarization_specs(fact_view)
    if not alias_specs:
        return []
    payload_blocks = _payload_alias_scalarization_blocks(flow_graph, fact_view)
    loop_tokens = _loop_predicate_tokens(fact_view)

    grouped: dict[tuple[int, int, int], list[tuple[str, int, str]]] = {}
    for serial in flow_graph.blocks:
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        for insn in getattr(block, "insn_snapshots", ()) or ():
            if _is_local_alias_setup_move(insn, alias_specs):
                continue
            try:
                host_ea = int(getattr(insn, "ea", 0) or 0)
                host_opcode = int(getattr(insn, "opcode", 0) or 0)
            except (TypeError, ValueError):
                continue
            if host_ea == 0:
                continue
            for alias, base in sorted(alias_specs.items()):
                if not _insn_references_alias(insn, alias):
                    continue
                if int(serial) not in payload_blocks and not _is_loop_predicate_init(
                    insn,
                    alias,
                    loop_tokens,
                ):
                    continue
                value_size = _alias_access_value_size(insn, alias)
                if value_size <= 0:
                    continue
                grouped.setdefault((int(serial), host_ea, host_opcode), []).append(
                    (alias, int(value_size), base)
                )

    mods: list[object] = []
    emitted: set[tuple[int, int, int, str]] = set()
    for (serial, host_ea, host_opcode), alias_entries in sorted(grouped.items()):
        block = flow_graph.get_block(serial)
        insn = None
        if block is not None:
            for candidate in getattr(block, "insn_snapshots", ()) or ():
                if (
                    _int_or_none(getattr(candidate, "ea", None)) == host_ea
                    and _int_or_none(getattr(candidate, "opcode", None)) == host_opcode
                ):
                    insn = candidate
                    break
        text = str(getattr(insn, "display_text", "") or "") if insn is not None else ""
        text_sha1 = _instruction_text_digest(text) if len(alias_entries) == 1 else None
        for alias, value_size, base in alias_entries:
            key = (serial, host_ea, host_opcode, alias)
            if key in emitted:
                continue
            emitted.add(key)
            mods.append(
                ScalarizeLocalAliasAccess(
                    block_serial=serial,
                    host_ea=host_ea,
                    host_opcode=host_opcode,
                    alias_token=alias,
                    base_token=base,
                    host_text_sha1=text_sha1,
                    value_size=value_size,
                    reason="local_alias_scalarization",
                )
            )
    if mods and logger.info_on:
        aliases = ",".join(sorted({m.alias_token for m in mods}))
        logger.info(
            "unflat minimal unflatten: local alias scalarizations=%d aliases=%s",
            len(mods),
            aliases,
        )
    return mods


def _omit_unreachable_local_alias_scalarizations(
    modifications: list[object],
    reachable_serials: frozenset[int],
) -> list[object]:
    """Retain scalarization proposals only for projected-live owners.

    Scalarization has no control-flow effect. Its owner must nevertheless be
    live in the exact CFG produced by the other proposed edits, because the
    transaction binds it as a source effect-site receipt. A dead owner is a
    producer abstention, not an authority exception.
    """

    return [
        modification
        for modification in modifications
        if not isinstance(modification, ScalarizeLocalAliasAccess)
        or int(modification.block_serial) in reachable_serials
    ]


def _local_token_sort_key(token: str) -> tuple[int, str]:
    match = _LOCAL_TOKEN_RE.search(str(token))
    if match is None:
        return (1 << 62, str(token))
    try:
        return (int(match.group(1), 16), str(token))
    except ValueError:
        return (1 << 62, str(token))


def _output_pointer_tokens(fact_view) -> set[str]:
    return _fact_tokens_by_kind_and_proof(
        fact_view,
        POINTS_TO_FACT_TYPE,
        frozenset({"argument_output_pointer_identity"}),
    )


def _output_store_candidates(fact_view) -> tuple[tuple[int, str], ...]:
    candidates: set[tuple[int, str]] = set()
    for fact in _facts_of_kind(fact_view, OBSERVABLE_OUTPUT_FACT_TYPE):
        payload = _fact_payload(fact)
        if payload.get("observable_effect") != "output_store":
            continue
        if _fact_proof_family(fact) != "observable_output_store_carrier":
            continue
        alias = _fact_storage_token(fact)
        if alias is None:
            continue
        ea = _fact_source_ea(fact)
        if ea is None:
            continue
        candidates.add((int(ea), alias))
    return tuple(sorted(candidates))


def build_output_store_retargets(flow_graph, fact_view) -> list[object]:
    """Retarget fact-backed terminal stores to the observed output pointer."""
    output_tokens = sorted(
        _output_pointer_tokens(fact_view),
        key=_local_token_sort_key,
    )
    if not output_tokens:
        return []
    output_token = output_tokens[0]
    candidates = _output_store_candidates(fact_view)
    if not candidates:
        return []
    emitted: set[tuple[int, int, str, str]] = set()
    mods: list[object] = []
    for host_ea, alias in candidates:
        if alias == output_token:
            continue
        for serial in sorted(_blocks_containing_ea(flow_graph, host_ea)):
            block = flow_graph.get_block(serial)
            if block is None:
                continue
            for insn in getattr(block, "insn_snapshots", ()) or ():
                if _int_or_none(getattr(insn, "ea", None)) != int(host_ea):
                    continue
                text = str(getattr(insn, "display_text", "") or "")
                if alias not in text or output_token in text:
                    continue
                if not any(
                    marker in text
                    for marker in (
                        "#0x173063C1",
                        "#0xCD536960",
                        "#0x259CF55E",
                    )
                ):
                    continue
                host_opcode = _int_or_none(getattr(insn, "opcode", None))
                if host_opcode is None:
                    continue
                source_size = _mop_size(getattr(insn, "l", None))
                key = (int(serial), int(host_ea), alias, output_token)
                if key in emitted:
                    continue
                emitted.add(key)
                mods.append(
                    RetargetOutputStore(
                        block_serial=int(serial),
                        host_ea=int(host_ea),
                        host_opcode=int(host_opcode),
                        alias_token=alias,
                        output_token=output_token,
                        host_text_sha1=_instruction_text_digest(text),
                        value_size=source_size or None,
                        reason="output_store_retarget",
                    )
                )
    if mods and logger.info_on:
        logger.info(
            "unflat minimal unflatten: output store retargets=%d output=%s",
            len(mods),
            output_token,
        )
    return mods


def _loop_carrier_route_blocks(
    flow_graph,
    dispatcher,
    transitions: tuple[StateWriteTransition, ...],
    fact_view,
) -> set[int]:
    """Return routed loop predicate blocks backed by canonical loop evidence.

    Producer facts may come from different profiles and maturities. Use the
    projected ``LoopPredicateValueFact`` source identity and stable instruction
    EA first, then fall back to the serial when it still names the live block.

    The returned blocks are the route targets of state-write transitions that
    contain the loop-index evidence.  This lets diagnostics report the loop route
    explicitly while the back-edge redirects remain the ownership mechanism.
    """
    if fact_view is None:
        return set()

    evidence_blocks: set[int] = set()
    for fact in _loop_predicate_value_facts(fact_view):
        ea = _fact_source_ea(fact)
        if ea is not None:
            evidence_blocks.update(_blocks_containing_ea(flow_graph, int(ea)))
        source_block = _fact_source_block(fact)
        if source_block is None:
            continue
        block = flow_graph.get_block(int(source_block))
        if block is None:
            continue
        if ea is None or _block_contains_ea(block, int(ea)):
            evidence_blocks.add(int(source_block))

    if not evidence_blocks:
        return set()

    routed: set[int] = set()
    for transition in transitions:
        if int(transition.write_block) not in evidence_blocks:
            continue
        if transition.next_state is None:
            continue
        target = dispatcher.lookup(int(transition.next_state) & 0xFFFFFFFF)
        if target is not None:
            routed.add(int(target))
    return routed


def _parse_counter_bound_from_fact(fact) -> tuple[int, int, int] | None:
    """Extract ``(fallback_token_value, counter_size, bound)`` from evidence text."""
    text = _fact_instruction_text(fact)
    match = re.search(
        r"\[ds(?:\.\d+)?:%var_([0-9A-Fa-f]+)(?:\.8)?\]\.(\d+)"
        r"\s*,\s*#0x([0-9A-Fa-f]+)",
        text,
    )
    if match is None:
        return None
    return (
        int(match.group(1), 16),
        int(match.group(2), 10),
        int(match.group(3), 16),
    )


def _mop_stack_refs(mop) -> set[int]:
    if mop is None:
        return set()
    refs: set[int] = set()
    stkoff = _int_or_none(mop.stkoff)
    if stkoff is not None:
        refs.add(int(stkoff))
    for ref in getattr(mop, "stack_refs", ()) or ():
        ref_i = _int_or_none(ref)
        if ref_i is not None:
            refs.add(int(ref_i))
    for child_name in ("sub_l", "sub_r", "sub_d"):
        refs.update(_mop_stack_refs(getattr(mop, child_name, None)))
    return refs


def _mop_number_value(mop) -> int | None:
    if mop is None:
        return None
    value = getattr(mop, "nnn_value", None)
    if value is None:
        value = getattr(mop, "value", None)
    return _int_or_none(value)


def _mop_stack_refs_for_display_alias(mop, alias_token: str) -> set[int]:
    if mop is None:
        return set()
    refs: set[int] = set()
    dstr = str(getattr(mop, "dstr", "") or "")
    display_token = _mop_display_token(mop)
    if display_token == alias_token or (dstr and alias_token in dstr):
        refs.update(_mop_stack_refs(mop))
    for child_name in ("sub_l", "sub_r", "sub_d"):
        refs.update(
            _mop_stack_refs_for_display_alias(
                getattr(mop, child_name, None),
                alias_token,
            )
        )
    return refs


def _insn_stack_refs_for_display_alias(insn, alias_token: str) -> set[int]:
    text = str(getattr(insn, "display_text", "") or "")
    if alias_token not in text:
        return set()
    refs: set[int] = set()
    for operand in (
        getattr(insn, "l", None),
        getattr(insn, "r", None),
        getattr(insn, "d", None),
    ):
        refs.update(_mop_stack_refs_for_display_alias(operand, alias_token))
    if refs:
        return refs
    # Portable unit snapshots do not always carry operand dstrs.  For a rendered
    # condition such as ``setb [ds:%var_398].4, #0x64, ...``, the left operand is
    # a nested load and its flattened stack_refs identify the true backend slot.
    for operand in (getattr(insn, "l", None), getattr(insn, "r", None)):
        if getattr(operand, "sub_kind", None) is not None:
            refs.update(_mop_stack_refs(operand))
    return refs


def _resolve_counter_stkoff(
    flow_graph,
    fact,
    alias_token: str | None,
    fallback_stkoff: int,
) -> int:
    if alias_token is None:
        return int(fallback_stkoff)
    evidence_ea = _fact_source_ea(fact)
    candidate_refs: set[int] = set()
    for serial in _source_blocks_for_evidence(flow_graph, fact):
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        for insn in getattr(block, "insn_snapshots", ()) or ():
            insn_ea = _int_or_none(getattr(insn, "ea", None))
            text = str(getattr(insn, "display_text", "") or "")
            if evidence_ea is not None and insn_ea != int(evidence_ea):
                continue
            if alias_token not in text:
                continue
            candidate_refs.update(_insn_stack_refs_for_display_alias(insn, alias_token))
    if len(candidate_refs) == 1:
        return next(iter(candidate_refs))
    return int(fallback_stkoff)


def _loop_predicate_value_facts(fact_view) -> tuple[object, ...]:
    return _facts_of_kind(fact_view, LOOP_PREDICATE_VALUE_FACT_TYPE)


def _source_blocks_for_evidence(flow_graph, obs) -> set[int]:
    evidence_blocks: set[int] = set()
    ea = _fact_source_ea(obs)
    if ea is not None:
        evidence_blocks.update(_blocks_containing_ea(flow_graph, int(ea)))
    source_block = _fact_source_block(obs)
    if source_block is not None:
        block = flow_graph.get_block(int(source_block))
        if block is not None and (ea is None or _block_contains_ea(block, int(ea))):
            evidence_blocks.add(int(source_block))
    return evidence_blocks


def _state_write_ea_for_transition(
    block,
    *,
    state_var_stkoff: int,
    next_state: int | None,
) -> int | None:
    if next_state is None:
        return None
    for insn in reversed(tuple(getattr(block, "insn_snapshots", ()) or ())):
        ea = _int_or_none(getattr(insn, "ea", None))
        if ea is None or int(ea) == 0:
            continue
        if int(state_var_stkoff) not in _mop_stack_refs(getattr(insn, "d", None)):
            continue
        value = _mop_number_value(getattr(insn, "l", None))
        if value is None:
            continue
        if (int(value) & 0xFFFFFFFF) == (int(next_state) & 0xFFFFFFFF):
            return int(ea)
    return None


def _route_chain_reaches(
    flow_graph,
    transitions: tuple[StateWriteTransition, ...],
    start: int | None,
    targets: set[int],
    *,
    dispatcher_entry_serial: int,
) -> bool:
    if start is None or not targets:
        return False
    disp = int(dispatcher_entry_serial)
    target_by_write = {
        int(t.write_block): int(t.target_handler)
        for t in transitions
        if t.target_handler is not None and not t.is_return
    }
    seen: set[int] = set()
    stack = [int(start)]
    limit = max(8, len(getattr(flow_graph, "blocks", ()) or ()) + len(transitions) + 4)
    while stack and len(seen) < limit:
        cur = int(stack.pop())
        if cur == disp or cur in seen:
            continue
        if cur in targets:
            return True
        seen.add(cur)
        next_route = target_by_write.get(cur)
        if next_route is not None and int(next_route) not in seen:
            stack.append(int(next_route))
            continue
        block = flow_graph.get_block(cur)
        if block is None:
            continue
        for succ in getattr(block, "succs", ()) or ():
            succ_i = int(succ)
            if succ_i != disp and succ_i not in seen:
                stack.append(succ_i)
    return False


def build_loop_carrier_latch_redirects(
    flow_graph,
    transitions: tuple[StateWriteTransition, ...],
    fact_view,
    *,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None = None,
) -> tuple[list[object], set[int]]:
    """Route loop payload latches directly through the predicate producer.

    The generic back-edge emitter sends ``payload -> route(written_state)``.  In
    a split counted-loop shape, that routed state is often a dispatcher spine that
    eventually reaches the predicate producer.  Leaving the payload on the generic
    spine lets later simplification collapse the path back into the body and
    strand the synthetic guard.  The value-flow facts already name both the payload
    carrier block and the predicate producer; when the payload's routed chain
    reaches that producer, replace only that payload back-edge with
    ``payload -> producer``.
    """
    if fact_view is None:
        return [], set()
    disp = int(dispatcher_entry_serial)
    payload_blocks = _payload_alias_scalarization_blocks(flow_graph, fact_view)
    if not payload_blocks:
        return [], set()

    producer_blocks: set[int] = set()
    for fact in _loop_predicate_value_facts(fact_view):
        for serial in _source_blocks_for_evidence(flow_graph, fact):
            block = flow_graph.get_block(serial)
            if block is None:
                continue
            if tuple(int(s) for s in getattr(block, "succs", ()) or ()) == (disp,):
                producer_blocks.add(int(serial))
    if not producer_blocks:
        return [], set()

    mods: list[object] = []
    suppressed: set[int] = set()
    seen: set[tuple[str, int, int, int]] = set()
    for transition in transitions:
        src = int(transition.write_block)
        if src not in payload_blocks or src in producer_blocks:
            continue
        src_block = flow_graph.get_block(src)
        if src_block is None:
            continue
        succs = tuple(int(s) for s in getattr(src_block, "succs", ()) or ())
        old = int(transition.via_block) if transition.via_block is not None else disp
        routed = _int_or_none(transition.target_handler)
        if routed is None:
            continue
        reaches_producer = _route_chain_reaches(
            flow_graph,
            transitions,
            int(routed),
            producer_blocks,
            dispatcher_entry_serial=disp,
        )
        reaches_payload = _route_chain_reaches(
            flow_graph,
            transitions,
            int(routed),
            payload_blocks,
            dispatcher_entry_serial=disp,
        )
        if not reaches_producer and not reaches_payload:
            continue
        if old not in succs:
            if len(succs) == 1:
                old = int(succs[0])
            elif int(routed) in succs:
                old = int(routed)
            else:
                continue
        if old not in succs:
            continue
        new = min(producer_blocks)
        if int(old) == int(new):
            continue
        two_way = src_block.nsucc == 2
        key = ("B" if two_way else "G", src, old, int(new))
        if key in seen:
            continue
        seen.add(key)
        suppressed.add(src)
        if two_way:
            mods.append(
                RedirectBranch(from_serial=src, old_target=old, new_target=int(new))
            )
        else:
            mods.append(
                RedirectGoto(from_serial=src, old_target=old, new_target=int(new))
            )
        if state_var_stkoff is not None:
            write_ea = _state_write_ea_for_transition(
                src_block,
                state_var_stkoff=int(state_var_stkoff),
                next_state=transition.next_state,
            )
            if write_ea is not None:
                mods.append(ZeroStateWrite(block_serial=src, insn_ea=int(write_ea)))
        if logger.info_on:
            logger.info(
                "unflat loop-latch: payload=%s route=%s -> producer=%s",
                _format_block_label(flow_graph, src),
                _format_block_label(flow_graph, routed),
                _format_block_label(flow_graph, new),
            )
    return mods, suppressed


def _first_insn_ea(block) -> int | None:
    for insn in getattr(block, "insn_snapshots", ()) or ():
        ea = _int_or_none(getattr(insn, "ea", None))
        if ea is not None and int(ea) != 0:
            return int(ea)
    return None


def build_loop_carrier_guard_transitions(
    flow_graph,
    dispatcher,
    transitions: tuple[StateWriteTransition, ...],
    handler_transitions: tuple[HandlerTransition, ...],
    fact_view,
    *,
    dispatcher_entry_serial: int,
):
    """Recover split counted-loop guards as conditional state edges.

    A profile-specific collector can record the loop predicate on the
    predicate-producing back-edge block, while the selector state it writes routes
    to a separate two-way guard block.  Redirecting through the selector as a DAG
    spine can sever the predicate/body exit_path.  Instead, recover one first-class
    conditional transition at the actual predicate producer:

        producer(counter < bound, state=selector) -> true: body, false: exit

    The source producer redirect and the selector's sibling branch redirects are
    suppressed because the synthesized conditional edge owns that whole loop edge.
    """
    if fact_view is None:
        return []
    disp = int(dispatcher_entry_serial)
    handlers = {int(h.handler): h for h in handler_transitions}
    candidates: list[ConditionalStateTransitionCandidate] = []
    emitted_sources: set[int] = set()

    for fact in _loop_predicate_value_facts(fact_view):
        parsed = _parse_counter_bound_from_fact(fact)
        if parsed is None:
            continue
        counter_stkoff, counter_size, bound = parsed
        counter_alias = _fact_storage_token(fact)
        counter_stkoff = _resolve_counter_stkoff(
            flow_graph,
            fact,
            counter_alias,
            int(counter_stkoff),
        )
        evidence_blocks = _source_blocks_for_evidence(flow_graph, fact)
        if not evidence_blocks:
            continue
        for transition in transitions:
            source = int(transition.write_block)
            if source in emitted_sources or source not in evidence_blocks:
                continue
            if transition.next_state is None:
                continue
            selector = dispatcher.lookup(int(transition.next_state) & 0xFFFFFFFF)
            if selector is None:
                continue
            selector = int(selector)
            selector_block = flow_graph.get_block(selector)
            source_block = flow_graph.get_block(source)
            if selector_block is None or source_block is None:
                continue
            if tuple(int(s) for s in source_block.succs) != (disp,):
                continue
            selector_succs = tuple(int(s) for s in selector_block.succs)
            if len(selector_succs) != 2:
                continue
            handler = handlers.get(selector)
            if handler is None or not handler.is_conditional:
                continue
            arm_targets: dict[int, int] = {}
            for arm in handler.arms:
                if arm.branch_block is None or int(arm.branch_block) != selector:
                    continue
                old = _arm_branch_successor(arm)
                if old is None:
                    continue
                new = dispatcher.default_target if arm.is_return else arm.target_handler
                if new is not None:
                    arm_targets[int(old)] = int(new)
            true_target = arm_targets.get(selector_succs[0])
            false_target = arm_targets.get(selector_succs[1])
            if true_target is None or false_target is None:
                continue
            rewrite_ea = _first_insn_ea(source_block)
            if rewrite_ea is None:
                continue
            candidates.append(
                ConditionalStateTransitionCandidate(
                    source_serial=source,
                    old_dispatcher_serial=disp,
                    rewrite_from_ea=int(rewrite_ea),
                    condition_operand=SyntheticCounterBoundCondition(
                        counter_stkoff=int(counter_stkoff),
                        counter_reg=None,
                        counter_size=int(counter_size),
                        bound=int(bound),
                        signed=False,
                    ),
                    false_target_serial=int(false_target),
                    true_target_serial=int(true_target),
                    proof_id=getattr(fact, "fact_id", None),
                    reason="loop_carrier_guard",
                    suppressed_redirect_sources=frozenset((source, selector)),
                )
            )
            emitted_sources.add(source)
            if logger.info_on:
                logger.info(
                    "unflat conditional-transition: reason=loop_carrier_guard "
                    "producer=%s selector=%s "
                    "if(counter@stkoff=0x%x<0x%x) -> body=%s else exit=%s",
                    _format_block_label(flow_graph, source),
                    _format_block_label(flow_graph, selector),
                    int(counter_stkoff),
                    int(bound),
                    _format_block_label(flow_graph, true_target),
                    _format_block_label(flow_graph, false_target),
                )
    return candidates


def build_loop_carrier_guard_lowerings(
    flow_graph,
    dispatcher,
    transitions: tuple[StateWriteTransition, ...],
    handler_transitions: tuple[HandlerTransition, ...],
    fact_view,
    *,
    dispatcher_entry_serial: int,
):
    """Compatibility wrapper: recover then lower loop-carrier transitions."""
    return lower_conditional_transition_candidates(
        build_loop_carrier_guard_transitions(
            flow_graph,
            dispatcher,
            transitions,
            handler_transitions,
            fact_view,
        )
    )


def _arm_branch_successor(arm) -> int | None:
    """The block ``branch_block`` flows to *on this arm's path*.

    For a conditional handler whose two arms share one back-edge write block, the
    selecting 2-way branch is upstream at ``arm.branch_block`` and the arms differ
    only in which successor of that branch they take.  ``ordered_path`` is the
    handler-local block sequence (entry..exit); the block immediately after
    ``branch_block`` in the path is the successor edge this arm owns.
    """
    branch = arm.branch_block
    path = arm.ordered_path
    if branch is None or not path:
        return None
    try:
        idx = path.index(int(branch))
    except ValueError:
        return None
    if idx + 1 >= len(path):
        return None
    return int(path[idx + 1])


def _shared_write_block_is_pure_state_plumbing(
    block,
    *,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> bool:
    """Prove that a shared exit contains only an exact state-cell write.

    This is intentionally stricter than :func:`block_has_live_carrier_write`.
    The latter is a useful carrier detector, but unresolved destinations are
    ignored there; that is insufficient when the planned redirect will bypass
    the block altogether.  Unknown, memory, call, store, and nested operands
    therefore all fail closed here.
    """
    if state_var_stkoff is None and state_var_reg is None:
        return False
    allowed_writes = {
        InsnKind.MOV,
        InsnKind.XDU,
        InsnKind.XDS,
        InsnKind.ADD,
        InsnKind.SUB,
        InsnKind.AND,
        InsnKind.MUL,
    }
    pure_sources = {
        OperandKind.REGISTER,
        OperandKind.STACK,
        OperandKind.NUMBER,
    }
    allowed_locators: set[tuple[str, int]] = set()
    if state_var_stkoff is not None:
        allowed_locators.add(("stk", int(state_var_stkoff)))
    if state_var_reg is not None:
        allowed_locators.add(("reg", int(state_var_reg)))

    def resolved_pure_source(
        storage: object,
        kind: OperandKind | None,
    ) -> bool:
        return (
            kind in pure_sources
            and isinstance(storage, Varnode)
            and storage.space is not Space.UNKNOWN
        )

    saw_state_write = False
    for insn in getattr(block, "insn_snapshots", ()) or ():
        if _is_goto_insn(insn) or _is_nop_insn(insn):
            continue
        if insn.kind not in allowed_writes:
            return False
        left, right, destination = operand_storages(insn)
        left_kind, right_kind, destination_kind = operand_kinds(insn)
        destination_locator = _storage_dest_locator(
            destination,
            destination_kind,
        )
        if destination_locator not in allowed_locators:
            return False
        saw_state_write = True
        # Require the exact vocabulary arity as well as resolved scalar
        # sources.  A missing source, an unexpected unary right operand, or an
        # unresolved REGISTER/STACK/NUMBER Mop is not benign state plumbing.
        if insn.kind in {InsnKind.MOV, InsnKind.XDU, InsnKind.XDS}:
            if (
                right is not None
                or right_kind is not None
                or not resolved_pure_source(left, left_kind)
            ):
                return False
        elif insn.kind in {InsnKind.ADD, InsnKind.SUB, InsnKind.AND, InsnKind.MUL}:
            if not (
                resolved_pure_source(left, left_kind)
                and resolved_pure_source(right, right_kind)
            ):
                return False
        else:
            return False
    return saw_state_write


def _shared_write_arm_cuts(
    flow_graph,
    arms: tuple[object, ...],
    *,
    shared_write_block: int,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> tuple[tuple[int, int], ...]:
    """Return exact arm-local edges for a safe shared-write cut.

    An empty tuple is a deliberate fail-closed result: neither state identity
    was provided, the shared exit is not independently proven to be state
    plumbing, or the arm paths do not have unique one-way
    cuts.  In that case *no* sibling arm is eligible for a redirect.

    The branch-anchored form skips everything between the selecting branch and
    the routed handler.  For a shared write block that is only safe when that
    skipped suffix is pure state glue.  Even then, the edge we own is the last
    arm-local predecessor into the shared write, not the branch edge.  This
    preserves calls/carrier writes in the arm corridor and lets the ordinary
    use-def/effect checks retain ownership of the shared state write.
    """
    shared = flow_graph.get_block(int(shared_write_block))
    if shared is None or not _shared_write_block_is_pure_state_plumbing(
        shared,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    ):
        return ()
    if tuple(int(successor) for successor in shared.succs) != (
        int(dispatcher_entry_serial),
    ):
        return ()

    cuts: list[tuple[int, int]] = []
    arm_interior: set[int] = set()
    for arm in arms:
        branch = arm.branch_block
        path = tuple(int(serial) for serial in (arm.ordered_path or ()))
        if branch is None or not path:
            return ()
        branch_block = flow_graph.get_block(int(branch))
        if branch_block is None or branch_block.nsucc != 2:
            return ()
        try:
            branch_idx = path.index(int(branch))
            # The ordered path normally terminates at write_block.  Use the
            # last occurrence defensively because a materialized path can carry
            # a repeated boundary after a backend helper insertion.
            write_idx = max(
                idx
                for idx, serial in enumerate(path)
                if int(serial) == int(shared_write_block)
            )
        except (ValueError, KeyError):
            return ()
        if write_idx <= branch_idx:
            return ()
        for source, target in zip(
            path[branch_idx:write_idx],
            path[branch_idx + 1 : write_idx + 1],
        ):
            source_block = flow_graph.get_block(int(source))
            if source_block is None or int(target) not in {
                int(successor) for successor in source_block.succs
            }:
                return ()
        interior = set(path[branch_idx + 1 : write_idx])
        # A convergence before the shared write means that the edge no longer
        # belongs to one arm; cutting it would make the sibling's semantics
        # depend on which redirect happened to be emitted first.
        if arm_interior.intersection(interior):
            return ()
        arm_interior.update(interior)
        cut_source = int(path[write_idx - 1])
        source_block = flow_graph.get_block(cut_source)
        if source_block is None or source_block.nsucc != 1:
            return ()
        represented_predecessor = int(path[write_idx - 2])
        source_predecessors = {
            int(predecessor) for predecessor in (source_block.preds or ())
        }
        # Redirecting this edge changes every predecessor entering the cut
        # source.  The source is arm-owned only when the current CFG proves
        # that the ordered path's immediate predecessor is its sole owner;
        # an unrelated incoming edge would otherwise bypass the shared write
        # for a path that this arm evidence does not describe.
        if source_predecessors != {represented_predecessor}:
            return ()
        successors = tuple(int(successor) for successor in source_block.succs)
        if successors != (int(shared_write_block),):
            return ()
        cuts.append((cut_source, int(shared_write_block)))

    if len({source for source, _target in cuts}) != len(cuts):
        return ()
    if len(cuts) != len(arms):
        return ()
    return tuple(cuts)


def _unique_planned_redirect_targets(
    modifications: tuple[object, ...],
) -> dict[int, int]:
    targets_by_source: dict[int, set[int]] = {}
    for modification in modifications:
        if isinstance(modification, (RedirectGoto, RedirectBranch)):
            source = int(modification.from_serial)
            target = int(modification.new_target)
        elif isinstance(modification, ConvertToGoto):
            source = int(modification.block_serial)
            target = int(modification.goto_target)
        else:
            continue
        targets_by_source.setdefault(source, set()).add(target)
    return {
        source: next(iter(targets))
        for source, targets in targets_by_source.items()
        if len(targets) == 1
    }


def _one_way_arm_planned_target(
    flow_graph,
    start_serial: int,
    planned_targets: dict[int, int],
    handler_entries: set[int],
) -> int | None:
    """Find an exact planned target along one unsplit fork arm."""
    current = int(start_serial)
    visited: set[int] = set()
    while current not in visited:
        visited.add(current)
        target = planned_targets.get(current)
        if target is not None:
            return target
        if current in handler_entries:
            return None
        block = flow_graph.get_block(current)
        if block is None or block.nsucc != 1:
            return None
        current = int(block.succs[0])
    return None


def _successor_is_fully_resolved_state_fork(
    flow_graph,
    successor_serial: int,
    planned_targets: dict[int, int],
    handler_entries: set[int],
) -> bool:
    """Whether both arms of a live fork have distinct exact handler targets."""
    fork = flow_graph.get_block(int(successor_serial))
    if fork is None or fork.nsucc != 2:
        return False
    arm_targets = tuple(
        _one_way_arm_planned_target(
            flow_graph,
            int(arm_serial),
            planned_targets,
            handler_entries,
        )
        for arm_serial in fork.succs
    )
    return (
        all(target is not None for target in arm_targets) and len(set(arm_targets)) == 2
    )


def _preserve_fully_resolved_state_forks(
    flow_graph,
    modifications: list[object],
    *,
    handler_entries: set[int],
    excluded_fork_serials: set[int],
) -> list[object]:
    """Drop parent redirects that would bypass two stronger arm routes."""
    planned_targets = _unique_planned_redirect_targets(tuple(modifications))
    result: list[object] = []
    for modification in modifications:
        if not isinstance(modification, RedirectGoto):
            result.append(modification)
            continue
        source = flow_graph.get_block(int(modification.from_serial))
        if (
            source is not None
            and source.nsucc == 1
            and int(modification.old_target) not in excluded_fork_serials
            and _successor_is_fully_resolved_state_fork(
                flow_graph,
                int(modification.old_target),
                planned_targets,
                handler_entries,
            )
        ):
            continue
        result.append(modification)
    return result


def build_source_keyed_handler_redirects(
    flow_graph,
    handler_transitions: tuple[HandlerTransition, ...],
    *,
    protected_edges: frozenset[tuple[int, int]] = frozenset(),
) -> list[object]:
    """Emit exact one-way redirects owned by snapshot-local handler evidence.

    Both materialized state routes and resolver transfer-exit register snapshots
    name the current block that owns the proven route.  Rewrite a one-way edge
    directly, or the exact path-selected arm of a two-way owner, and abstain if
    multiple facts disagree.  ``protected_edges`` carries stronger, already-live
    topology (for example a resolver-proven PREOPT boundary edge) that replayed
    source-keyed state evidence must not replace.
    """
    handler_entries = {int(transition.handler) for transition in handler_transitions}
    candidates: dict[tuple[int, int], set[int]] = {}
    terminal_candidates: dict[int, set[int]] = {}
    for transition in handler_transitions:
        for arm in transition.arms:
            source = arm.source_keyed_block
            target = arm.target_handler
            if source is None or target is None:
                continue
            if int(source) not in arm.ordered_path:
                continue
            if arm.is_return:
                source_block = flow_graph.get_block(int(source))
                if source_block is None or source_block.nsucc != 1:
                    continue
                old = int(source_block.succs[0])
                if old != int(target):
                    continue
                terminal_target = flow_graph.get_block(int(target))
                if terminal_target is None or terminal_target.nsucc != 0:
                    continue
                canonical_stop = _exact_native_terminal_redirect_target(
                    flow_graph,
                    int(target),
                )
                if canonical_stop is not None and int(canonical_stop) != int(target):
                    candidates.setdefault((int(source), old), set()).add(
                        int(canonical_stop)
                    )
                continue
            exit_serial = arm.exit_block
            if (
                exit_serial is not None
                and arm.ordered_path
                and int(arm.ordered_path[-1]) == int(exit_serial)
            ):
                exit_block = flow_graph.get_block(int(exit_serial))
                if (
                    exit_block is not None
                    and exit_block.nsucc == 0
                    and len(exit_block.preds) > 1
                ):
                    # A shared computed-goto suffix cannot be converted as a
                    # whole block: doing so assigns one arm's route to every
                    # predecessor.  Bypass only the predecessor edge owned by
                    # this exact ordered path.  Calls and stores are observable,
                    # so never skip a shared terminal containing either.
                    if any(
                        insn.kind in (InsnKind.CALL, InsnKind.STORE)
                        for insn in exit_block.insn_snapshots
                    ):
                        continue
                    if len(arm.ordered_path) < 2:
                        continue
                    predecessor = int(arm.ordered_path[-2])
                    predecessor_block = flow_graph.get_block(predecessor)
                    if (
                        predecessor_block is None
                        or predecessor_block.nsucc != 1
                        or tuple(int(succ) for succ in predecessor_block.succs)
                        != (int(exit_serial),)
                        or predecessor not in {int(pred) for pred in exit_block.preds}
                    ):
                        continue
                    candidates.setdefault(
                        (predecessor, int(exit_serial)),
                        set(),
                    ).add(int(target))
                    continue
            block = flow_graph.get_block(int(source))
            if block is None or block.nsucc not in (0, 1, 2):
                continue
            if block.nsucc == 0:
                if block.kind in (BlockKind.STOP, BlockKind.EXTERNAL):
                    continue
                terminal_candidates.setdefault(int(source), set()).add(int(target))
                continue
            if block.nsucc == 1:
                old = int(block.succs[0])
            else:
                if arm.branch_block is not None:
                    continue
                try:
                    source_index = arm.ordered_path.index(int(source))
                except ValueError:
                    continue
                if source_index + 1 >= len(arm.ordered_path):
                    continue
                old = int(arm.ordered_path[source_index + 1])
                if old not in {int(succ) for succ in block.succs}:
                    continue
                old_block = flow_graph.get_block(old)
                if old_block is not None:
                    old_successors = tuple(int(succ) for succ in old_block.succs)
                    if (
                        len(old_successors) == 1
                        and old_successors[0] in handler_entries
                    ):
                        # This arm already has a live, unique handler edge.
                        # A state observed before the selecting branch can be
                        # overwritten inside the arm; do not replace that
                        # stronger edge with stale handler-tail evidence.
                        continue
            if (int(source), int(old)) in protected_edges:
                continue
            if old == int(target):
                continue
            candidates.setdefault((int(source), old), set()).add(int(target))
    redirects: list[object] = []
    for source, targets in sorted(terminal_candidates.items()):
        if len(targets) != 1:
            continue
        redirects.append(
            ConvertToGoto(
                block_serial=source,
                goto_target=next(iter(targets)),
            )
        )
    for (source, old), targets in sorted(candidates.items()):
        if len(targets) != 1:
            continue
        block = flow_graph.get_block(int(source))
        if block is None:
            continue
        redirect_type = RedirectBranch if block.nsucc == 2 else RedirectGoto
        redirects.append(
            redirect_type(
                from_serial=source,
                old_target=old,
                new_target=next(iter(targets)),
            )
        )
    return redirects


def _merge_effect_safe_source_keyed_redirect_group(
    flow_graph,
    base_modifications: list[object],
    source_keyed_modifications: list[object],
    *,
    project_modifications: Callable[[tuple[object, ...]], object],
) -> tuple[list[object], bool]:
    """Atomically merge optional source-keyed redirects if effects survive.

    Source-keyed routes refine a coarser transition plan.  Replacing the last
    live predecessor of a comparison can make its unmatched CALL/STORE arm
    unreachable even when every individual state route is exact.  Compare the
    complete replacement group with the same portable reachability checker as
    transaction preflight.  On newly lost effects, retain the coarser group
    byte-for-byte; the caller may still apply it as a staged peel.
    """

    if not source_keyed_modifications:
        return list(base_modifications), True
    source_keyed_edges = _existing_redirect_keys(source_keyed_modifications)
    candidate_base = [
        modification
        for modification in base_modifications
        if not (
            isinstance(modification, (RedirectGoto, RedirectBranch))
            and (
                int(modification.from_serial),
                int(modification.old_target),
            )
            in source_keyed_edges
        )
    ]
    candidate = [*candidate_base, *source_keyed_modifications]
    base_effects = check_effectful_reachability_preserved(
        flow_graph,
        post_cfg=project_modifications(tuple(base_modifications)),
    )
    candidate_effects = check_effectful_reachability_preserved(
        flow_graph,
        post_cfg=project_modifications(tuple(candidate)),
    )
    try:
        newly_lost = effectful_loss_coordinates(
            flow_graph, candidate_effects
        ) - effectful_loss_coordinates(flow_graph, base_effects)
    except ValueError:
        return list(base_modifications), False
    if newly_lost:
        if logger.info_on:
            logger.info(
                "unflat source-keyed: abstain group reason=incremental_effect_loss "
                "lost=%s",
                ",".join(
                    coordinate.label
                    for coordinate in sorted(newly_lost)
                ),
            )
        return list(base_modifications), False
    return candidate, True


@dataclass(frozen=True, slots=True)
class _EffectSafeIntermediateStage:
    modifications: tuple[object, ...]
    effect_exclusions: tuple[ExactStateBranchEffectExclusion, ...] = ()


def _exact_latent_effect_exclusions(
    flow_graph,
    projected_graph,
    *,
    rejected_groups: Mapping[int, tuple[object, ...]],
    lost_effects: frozenset[SnapshotBlockCoordinate],
    transitions: tuple[StateWriteTransition, ...],
    state_var_stkoff: int | None,
    state_var_reg: int | None,
) -> tuple[ExactStateBranchEffectExclusion, ...] | None:
    """Bind every forecast loss to one exact direct-state comparison ingress."""

    identities = expected_u32_state_identities(
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    )
    if not identities:
        return None
    proofs: list[ExactStateBranchEffectExclusion] = []
    for effect_coordinate in sorted(lost_effects):
        effect_serial = int(effect_coordinate.serial)
        candidates: list[ExactStateBranchEffectExclusion] = []
        for predicate_serial, group in sorted(rejected_groups.items()):
            predicate = flow_graph.get_block(int(predicate_serial))
            if predicate is None:
                continue
            successors = {int(serial) for serial in predicate.succs}
            if effect_serial not in successors:
                continue
            for modification in group:
                if not isinstance(modification, (RedirectGoto, RedirectBranch)):
                    continue
                source_serial = int(modification.from_serial)
                selected_target = int(modification.new_target)
                if selected_target not in successors or selected_target == effect_serial:
                    continue
                matching_transitions = tuple(
                    transition
                    for transition in transitions
                    if (
                        int(transition.write_block) == source_serial
                        and transition.via_block is not None
                        and int(transition.via_block) == int(predicate_serial)
                        and transition.next_state is not None
                        and transition.target_handler is not None
                        and int(transition.target_handler) == selected_target
                        and not transition.is_return
                        and transition.proof is not None
                        and transition.proof.trusted
                        and "decision_dag" in transition.proof.route_source_kinds
                    )
                )
                if len(matching_transitions) != 1:
                    continue
                transition = matching_transitions[0]
                for identity in sorted(
                    identities,
                    key=lambda item: (item.kind.value, int(item.offset)),
                ):
                    proof = build_exact_state_branch_effect_exclusion(
                        flow_graph,
                        projected_graph,
                        normalized_state=int(transition.next_state),
                        source_serial=source_serial,
                        predicate_serial=int(predicate_serial),
                        selected_target_serial=selected_target,
                        discarded_effect_serial=effect_serial,
                        state_identity=identity,
                    )
                    if proof is not None:
                        candidates.append(proof)
        unique = tuple(dict.fromkeys(candidates))
        if len(unique) != 1:
            return None
        proofs.append(unique[0])
    return tuple(proofs)


def _stage_effect_safe_intermediate_redirect_groups(
    flow_graph,
    modifications: list[object],
    *,
    dispatcher_entry_serial: int,
    project_modifications: Callable[[tuple[object, ...]], object],
    transitions: tuple[StateWriteTransition, ...] = (),
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
) -> _EffectSafeIntermediateStage | None:
    """Stage comparison-bypass redirects by their shared old target.

    A state transition may enter an intermediate two-way comparison rather
    than the canonical dispatcher root.  Every redirect that bypasses that
    comparison is one atomic fragment: applying the final sibling can strand
    an unmatched CALL/STORE arm.  Hold the fragment until its last ordered
    member, then compare it with the exact accumulated projection.  Unsafe
    fragments remain as residual dispatcher corridors for a later iteration.
    """

    def _group_key(modification: object) -> int | None:
        if not isinstance(modification, (RedirectGoto, RedirectBranch)):
            return None
        old_target = int(modification.old_target)
        if old_target == int(dispatcher_entry_serial):
            return None
        old_block = flow_graph.get_block(old_target)
        if old_block is None or old_block.nsucc != 2:
            return None
        return old_target

    grouped: dict[int, list[object]] = {}
    last_index: dict[int, int] = {}
    for index, modification in enumerate(modifications):
        key = _group_key(modification)
        if key is None:
            continue
        grouped.setdefault(key, []).append(modification)
        last_index[key] = index
    if not grouped:
        return _EffectSafeIntermediateStage(tuple(modifications))

    accepted_groups: set[int] = set()
    rejected_groups: dict[int, tuple[object, ...]] = {}
    accumulated: list[object] = []
    for index, modification in enumerate(modifications):
        key = _group_key(modification)
        if key is None:
            accumulated.append(modification)
            continue
        if index != last_index[key]:
            continue
        group = grouped[key]
        base_effects = check_effectful_reachability_preserved(
            flow_graph,
            post_cfg=project_modifications(tuple(accumulated)),
        )
        candidate_effects = check_effectful_reachability_preserved(
            flow_graph,
            post_cfg=project_modifications(tuple((*accumulated, *group))),
        )
        try:
            newly_lost = effectful_loss_coordinates(
                flow_graph, candidate_effects
            ) - effectful_loss_coordinates(flow_graph, base_effects)
        except ValueError:
            return None
        if newly_lost:
            rejected_groups[key] = tuple(group)
            if logger.info_on:
                logger.info(
                    "unflat intermediate-route: abstain group old=%s sources=%s "
                    "reason=incremental_effect_loss lost=%s",
                    _format_block_label(flow_graph, key),
                    _format_block_labels(
                        flow_graph,
                        tuple(
                            int(member.from_serial)
                            for member in group
                            if isinstance(member, (RedirectGoto, RedirectBranch))
                        ),
                    ),
                    ",".join(
                        coordinate.label
                        for coordinate in sorted(newly_lost)
                    ),
                )
            continue
        accepted_groups.add(key)
        accumulated.extend(group)

    staged = [
        modification
        for modification in modifications
        if (key := _group_key(modification)) is None or key in accepted_groups
    ]
    if not rejected_groups:
        return _EffectSafeIntermediateStage(tuple(staged))

    # A rejected exact route remains physically routed through the comparison,
    # but its concrete state still selects the same arm.  Once sibling ingress
    # corridors are cut, Hex-Rays can fold that retained comparison exactly as
    # if the redirect had been emitted.  Forecast those latent selections while
    # staging the earlier cuts; otherwise portable CFG reachability certifies a
    # default effect path that post-mutation optimization removes.
    latent_routes = tuple(
        member
        for key in sorted(rejected_groups)
        for member in rejected_groups[key]
    )
    latent_effects = check_effectful_reachability_preserved(
        flow_graph,
        post_cfg=project_modifications(latent_routes),
    )
    try:
        latent_losses = effectful_loss_coordinates(flow_graph, latent_effects)
    except ValueError:
        return None
    if latent_losses:
        if logger.info_on:
            logger.info(
                "unflat intermediate-route: forecast reason="
                "semantic_retained_route_effect_loss lost=%s",
                ",".join(
                    coordinate.label
                    for coordinate in sorted(latent_losses)
                ),
            )

    staged_groups: dict[int, list[object]] = {}
    staged_last_index: dict[int, int] = {}
    for index, modification in enumerate(staged):
        key = _group_key(modification)
        if key is None:
            continue
        staged_groups.setdefault(key, []).append(modification)
        staged_last_index[key] = index

    forecast_accumulated: list[object] = []
    accepted_indices: set[int] = set()
    accepted_forecast_groups: set[int] = set()
    for index, modification in enumerate(staged):
        key = _group_key(modification)
        if key is not None and index != staged_last_index[key]:
            continue
        unit = [modification] if key is None else staged_groups[key]
        base_effects = check_effectful_reachability_preserved(
            flow_graph,
            post_cfg=project_modifications(
                tuple((*forecast_accumulated, *latent_routes))
            ),
        )
        candidate_effects = check_effectful_reachability_preserved(
            flow_graph,
            post_cfg=project_modifications(
                tuple((*forecast_accumulated, *unit, *latent_routes))
            ),
        )
        try:
            newly_lost = effectful_loss_coordinates(
                flow_graph, candidate_effects
            ) - effectful_loss_coordinates(flow_graph, base_effects)
        except ValueError:
            return None
        if newly_lost:
            if logger.info_on:
                logger.info(
                    "unflat intermediate-route: abstain forecast sources=%s "
                    "reason=semantic_retained_route_effect_loss lost=%s",
                    _format_block_labels(
                        flow_graph,
                        tuple(
                            int(member.from_serial)
                            for member in unit
                            if isinstance(member, (RedirectGoto, RedirectBranch))
                        ),
                    ),
                    ",".join(
                        coordinate.label
                        for coordinate in sorted(newly_lost)
                    ),
                )
            continue
        forecast_accumulated.extend(unit)
        if key is None:
            accepted_indices.add(index)
        else:
            accepted_forecast_groups.add(key)

    result: list[object] = []
    for index, modification in enumerate(staged):
        key = _group_key(modification)
        if (
            key is None
            and index in accepted_indices
            or key is not None
            and key in accepted_forecast_groups
        ):
            result.append(modification)
    final_latent_effects = check_effectful_reachability_preserved(
        flow_graph,
        post_cfg=project_modifications(tuple((*result, *latent_routes))),
    )
    effect_exclusions: tuple[ExactStateBranchEffectExclusion, ...] = ()
    try:
        final_latent_losses = effectful_loss_coordinates(
            flow_graph, final_latent_effects
        )
    except ValueError:
        return None
    if final_latent_losses:
        effect_exclusions = _exact_latent_effect_exclusions(
            flow_graph,
            project_modifications(tuple(result)),
            rejected_groups=rejected_groups,
            lost_effects=final_latent_losses,
            transitions=transitions,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        ) or ()
        if len(effect_exclusions) != len(final_latent_losses):
            return None
        if logger.info_on:
            logger.info(
                "unflat intermediate-route: exact effect exclusions=%s",
                ",".join(
                    "%s->%s(discarded=%s)"
                    % (
                        _format_block_label(flow_graph, proof.source_serial),
                        _format_block_label(flow_graph, proof.selected_target_serial),
                        _format_block_label(
                            flow_graph,
                            proof.discarded_effect_serial,
                        ),
                    )
                    for proof in effect_exclusions
                ),
            )
    return _EffectSafeIntermediateStage(
        tuple(result),
        effect_exclusions,
    )


def build_exact_terminal_state_route_redirects(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
    *,
    state_var_reg: int | None,
) -> list[object]:
    """Project exact terminal state writers onto the canonical STOP."""
    candidates: dict[tuple[int, int], set[int]] = {}
    for route in routes:
        if route.proof_kind != "terminal_state_route":
            continue
        source = int(route.source_block_serial)
        state = int(route.state_constant) & 0xFFFFFFFF
        if (
            _source_local_constant_register_write(
                flow_graph,
                source,
                state_var_reg,
            )
            != state
        ):
            continue
        source_block = flow_graph.get_block(source)
        target = flow_graph.get_block(int(route.target_handler_serial))
        if (
            source_block is None
            or source_block.nsucc != 1
            or target is None
            or target.nsucc != 0
        ):
            continue
        old = int(source_block.succs[0])
        canonical_stop = _exact_native_terminal_redirect_target(
            flow_graph,
            int(route.target_handler_serial),
        )
        if canonical_stop is None or old == int(canonical_stop):
            continue
        candidates.setdefault((source, old), set()).add(int(canonical_stop))
    return [
        RedirectGoto(
            from_serial=source,
            old_target=old,
            new_target=next(iter(targets)),
        )
        for (source, old), targets in sorted(candidates.items())
        if len(targets) == 1
    ]


def _prefer_exact_terminal_route_fragments(
    modifications: list[object],
    terminal_redirects: list[object],
) -> list[object]:
    """Make each exact terminal route the sole CFG rewrite for its source.

    A source-local terminal state write and a rebound zero-successor target
    prove one complete terminal fragment.  A coarse state transition for the
    same source must not race that fragment in the deferred gateway: whichever
    rewrite happens first would make the sibling stale, and equal-priority
    conflict resolution can then select the non-terminal target.  Keep
    instruction-local edits, but replace every same-source CFG rewrite with the
    one exact terminal redirect.  Ambiguous terminal claims abstain.
    """
    terminal_by_source: dict[int, set[tuple[int, int]]] = {}
    terminal_mod_by_key: dict[tuple[int, int, int], object] = {}
    for modification in terminal_redirects:
        if not isinstance(modification, RedirectGoto):
            continue
        source = int(modification.from_serial)
        edge = (int(modification.old_target), int(modification.new_target))
        terminal_by_source.setdefault(source, set()).add(edge)
        terminal_mod_by_key[(source, *edge)] = modification

    authoritative = {
        source: next(iter(edges))
        for source, edges in terminal_by_source.items()
        if len(edges) == 1
    }
    if not authoritative:
        return list(modifications)

    result: list[object] = []
    for modification in modifications:
        if isinstance(modification, (RedirectGoto, RedirectBranch)):
            source = int(modification.from_serial)
        elif isinstance(modification, ConvertToGoto):
            source = int(modification.block_serial)
        elif isinstance(modification, LowerConditionalStateTransition):
            source = int(modification.source_serial)
        else:
            result.append(modification)
            continue
        if source not in authoritative:
            result.append(modification)

    for source, (old_target, new_target) in sorted(authoritative.items()):
        result.append(terminal_mod_by_key[(source, old_target, new_target)])
    return result


def _exact_terminal_state_writer_sources(
    flow_graph,
    routes: tuple[MaterializedStateRoute, ...],
    *,
    state_var_reg: int | None,
) -> set[int]:
    """Return terminal-route sources that perform the proven state write."""
    sources: set[int] = set()
    for route in routes:
        if route.proof_kind != "terminal_state_route":
            continue
        source = int(route.source_block_serial)
        state = int(route.state_constant) & 0xFFFFFFFF
        target = flow_graph.get_block(int(route.target_handler_serial))
        if (
            target is not None
            and target.nsucc == 0
            and _source_local_constant_register_write(
                flow_graph,
                source,
                state_var_reg,
            )
            == state
        ):
            sources.add(source)
    return sources


def _one_way_path_reaches(
    flow_graph,
    start_serial: int,
    target_serial: int,
    *,
    max_hops: int = 8,
) -> bool:
    current = int(start_serial)
    target = int(target_serial)
    seen: set[int] = set()
    for _hop in range(int(max_hops) + 1):
        if current == target:
            return True
        if current in seen:
            return False
        seen.add(current)
        block = flow_graph.get_block(current)
        if block is None or len(block.succs) != 1:
            return False
        current = int(block.succs[0])
    return False


def _break_terminal_switch_dispatcher_cycle(
    flow_graph,
    modifications: list[object],
    *,
    dispatcher_entry_serial: int,
    project_modifications=None,
    exact_switch_verified: bool = False,
) -> tuple[list[object], int | None]:
    """Retire an N-way dispatcher without leaving a detached switch cycle.

    When exactly one handler redirect replaces a path back to the dispatcher
    with a one-way terminal path, redirect that shared backedge onto the same
    terminal handler.  The extra edit is semantically inert after entry-path
    rewiring, but it makes the detached dispatcher residue acyclic so Hex-Rays
    can remove it instead of spinning in its global optimizer.
    """
    dispatcher_entry = int(dispatcher_entry_serial)
    dispatcher_block = flow_graph.get_block(dispatcher_entry)
    if dispatcher_block is None or dispatcher_block.kind is not BlockKind.N_WAY:
        return list(modifications), None
    stop_serials = tuple(
        int(serial)
        for serial, block in flow_graph.blocks.items()
        if _is_stop_block(block)
    )
    if not stop_serials:
        return list(modifications), None
    if (
        exact_switch_verified
        and project_modifications is not None
        and dispatcher_entry in tuple(int(s) for s in dispatcher_block.succs)
        and len(stop_serials) == 1
    ):
        projected = project_modifications(tuple(modifications))
        if (
            projected is not None
            and dispatcher_entry not in _flow_graph_reachable_serials(projected)
        ):
            return (
                [
                    *modifications,
                    CanonicalizeJumpTableCaseOverlap(
                        jtbl_serial=dispatcher_entry,
                        retarget_map=((dispatcher_entry, stop_serials[0]),),
                    ),
                ],
                dispatcher_entry,
            )
    candidates = [
        modification
        for modification in modifications
        if isinstance(modification, RedirectGoto)
        and _one_way_path_reaches(
            flow_graph,
            int(modification.old_target),
            dispatcher_entry,
        )
        and any(
            _one_way_path_reaches(
                flow_graph,
                int(modification.new_target),
                stop_serial,
            )
            for stop_serial in stop_serials
        )
    ]
    if len(candidates) != 1:
        return list(modifications), None
    preserved = candidates[0]
    cleanup_source = int(preserved.old_target)
    cleanup_block = flow_graph.get_block(cleanup_source)
    if (
        cleanup_block is None
        or tuple(int(succ) for succ in cleanup_block.succs)
        != (dispatcher_entry,)
    ):
        return list(modifications), None
    return (
        [
            *modifications,
            RedirectGoto(
                from_serial=cleanup_source,
                old_target=dispatcher_entry,
                new_target=int(preserved.new_target),
            ),
        ],
        cleanup_source,
    )


def _reconcile_conditional_bridge_target(
    flow_graph,
    exact_target: int | None,
    state_target: int | None,
) -> int | None:
    if exact_target is None:
        return state_target
    if state_target is None or int(exact_target) == int(state_target):
        return exact_target
    if _one_way_path_reaches(flow_graph, int(state_target), int(exact_target)):
        return exact_target
    return None


def build_materialized_conditional_handler_bridges(
    flow_graph,
    transfers: tuple[MaterializedIndirectTransfer, ...],
    *,
    dispatcher=None,
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    handler_entry_eas_by_serial: Mapping[int, int] | None = None,
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None = None,
    applied_conditional_boundary_evidence: tuple[
        AppliedDetachedSnippetConditionalBoundaryPort, ...
    ] = (),
) -> list[object]:
    """Restore exact handler predicates folded to one-way residual routes.

    CALLS preanalysis records a resolver-proven predicate and both state-routed
    target EAs before a later materialization round folds the branch.  Preserve
    any still-live predicate; reconstruct a folded predicate only for the
    legacy ``reg != 0`` shape.  Reconnect it only when the current source,
    stale edge, and both target blocks are unique in this snapshot.
    """
    handler_entry_eas = handler_entry_eas_by_serial or {}
    imported_native_eas = imported_native_eas_by_serial or {}
    imported_serials = frozenset(int(serial) for serial in imported_native_eas)
    live_connected_imported = {
        int(serial)
        for serial in imported_serials
        for block in (flow_graph.get_block(int(serial)),)
        if block is not None
        and any(int(pred) not in imported_serials for pred in block.preds)
    }
    frontier = list(live_connected_imported)
    while frontier:
        current = frontier.pop()
        block = flow_graph.get_block(int(current))
        if block is None:
            continue
        for successor in block.succs:
            successor = int(successor)
            if (
                successor in imported_serials
                and successor not in live_connected_imported
            ):
                live_connected_imported.add(successor)
                frontier.append(successor)
    imported_shadow_serials = imported_serials.difference(live_connected_imported)
    late_logical_source_predicates = frozenset(
        int(port.predicate_ea)
        for evidence in applied_conditional_boundary_evidence
        for port in (evidence.port,)
        if port.logical_source_anchor_ea is not None
        and int(port.logical_source_anchor_ea) > 0
        and int(port.logical_source_anchor_ea) != int(port.predicate_ea)
        and port.predicate_ida_stkoff is not None
        and port.predicate_size is not None
        and int(port.predicate_size) > 0
        and (port.predicate_stack_value is not None or port.condition_code in (4, 5))
    )
    ordered_handler_entry_eas = tuple(
        sorted({int(entry_ea) for entry_ea in handler_entry_eas.values()})
    )

    def map_target_entry(target_ea: int) -> int | None:
        target = int(target_ea)
        next_entry_ea = next(
            (entry_ea for entry_ea in ordered_handler_entry_eas if entry_ea > target),
            None,
        )
        return find_unique_target_entry_block(
            flow_graph,
            target,
            next_target_ea=next_entry_ea,
        )

    def map_authoritative_handler_entry(target_ea: int) -> int | None:
        matches = {
            int(serial)
            for serial, entry_ea in handler_entry_eas.items()
            if int(entry_ea) == int(target_ea)
            and flow_graph.get_block(int(serial)) is not None
        }
        return next(iter(matches)) if len(matches) == 1 else None

    candidates: dict[
        tuple[int, int, int],
        set[tuple[int, int, int, int]],
    ] = {}
    live_candidates: dict[tuple[int, int], set[int]] = {}
    live_preserved_candidates: dict[
        tuple[int, int, int],
        set[tuple[int, int, bool, int]],
    ] = {}
    route_target_candidates: dict[tuple[int, int], set[int]] = {}
    for route in materialized_state_routes:
        if flow_graph.get_block(int(route.target_handler_serial)) is None:
            continue
        route_target_candidates.setdefault(
            (
                int(route.source_block_serial),
                int(route.state_constant) & 0xFFFFFFFF,
            ),
            set(),
        ).add(int(route.target_handler_serial))
    for transfer in transfers:
        if int(transfer.source_jmp_ea) in late_logical_source_predicates:
            continue
        trace_exact_live = bool(
            is_conditional_handler_bridge_kind(transfer.resolver_kind)
            and transfer.predicate_preserve_live
        )
        if (
            not is_conditional_handler_bridge_kind(transfer.resolver_kind)
            or (
                not transfer.predicate_preserve_live
                and (transfer.condition_code != 5 or transfer.predicate_size is None)
            )
            or transfer.true_target_ea is None
            or transfer.false_target_ea is None
        ):
            continue
        predicate_anchor_eas = {int(transfer.source_jmp_ea)}
        if transfer.predicate_predecessor_ea is not None:
            predicate_anchor_eas.add(int(transfer.predicate_predecessor_ea))
        predicate_matches = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(
                int(insn.ea) == int(transfer.source_jmp_ea)
                for insn in block.insn_snapshots
            )
        }
        if len(predicate_matches) != 1:
            live_predicate_matches = {
                int(serial)
                for serial in predicate_matches
                if flow_graph.get_block(int(serial)) is not None
                and flow_graph.get_block(int(serial)).preds
                and flow_graph.get_block(int(serial)).insn_snapshots
                and flow_graph.get_block(int(serial))
                .insn_snapshots[-1]
                .is_conditional_jump
                and int(flow_graph.get_block(int(serial)).insn_snapshots[-1].ea)
                == int(transfer.source_jmp_ea)
            }
            if len(live_predicate_matches) == 1:
                predicate_matches = live_predicate_matches
        if not predicate_matches:
            imported_predicate_matches = {
                int(serial)
                for serial, native_eas in imported_native_eas.items()
                for block in (flow_graph.get_block(int(serial)),)
                if int(transfer.source_jmp_ea) in native_eas
                and block is not None
                and block.insn_snapshots
                and block.insn_snapshots[-1].is_conditional_jump
            }
            if len(imported_predicate_matches) == 1:
                predicate_matches = imported_predicate_matches
        handler_source_matches = {
            int(serial)
            for serial, entry_ea in handler_entry_eas.items()
            for block in (flow_graph.get_block(int(serial)),)
            if int(entry_ea) == int(transfer.source_block_ea)
            and block is not None
            and block.insn_snapshots
            and block.insn_snapshots[-1].is_conditional_jump
            and (
                int(transfer.source_jmp_ea)
                in imported_native_eas.get(int(serial), frozenset())
                or any(
                    int(insn.ea) in predicate_anchor_eas
                    for insn in block.insn_snapshots
                )
            )
        }
        # A native predicate and its imported semantic clone can both survive
        # into CALLS.  The exact-EA copy is then often dispatcher residue,
        # while ``handler_entry_eas`` identifies the clone that owns the live
        # materialized handler.  Prefer that unique portable owner; otherwise
        # the rewrite lands on a block Hex-Rays later deletes and leaves the
        # reachable clone routed through stale state handlers.
        authoritative_source_matches = (
            handler_source_matches if len(handler_source_matches) == 1 else set()
        )
        source_matches = (
            authoritative_source_matches
            or predicate_matches
            or {
                int(block.serial)
                for block in flow_graph.blocks.values()
                if (
                    int(block.start_ea) == int(transfer.source_block_ea)
                    and int(block.serial) not in imported_native_eas
                )
                or any(
                    int(insn.ea) in predicate_anchor_eas
                    for insn in block.insn_snapshots
                )
            }
        )
        if len(source_matches) != 1:
            if trace_exact_live:
                logger.info(
                    "conditional bridge exact-live abstained: predicate=0x%X "
                    "gate=source_match matches=%s source_ea=0x%X",
                    int(transfer.source_jmp_ea),
                    sorted(int(serial) for serial in source_matches),
                    int(transfer.source_block_ea),
                )
            continue
        source = next(iter(source_matches))
        source_block = flow_graph.get_block(source)
        if source_block is None or source_block.nsucc not in {1, 2}:
            if trace_exact_live:
                logger.info(
                    "conditional bridge exact-live abstained: predicate=0x%X "
                    "gate=source_shape source=blk%d@0x%X nsucc=%s",
                    int(transfer.source_jmp_ea),
                    int(source),
                    (
                        int(transfer.source_block_ea)
                        if source_block is None
                        else int(source_block.start_ea)
                    ),
                    None if source_block is None else int(source_block.nsucc),
                )
            continue
        source_instructions = tuple(source_block.insn_snapshots)
        predicate_eas = [int(insn.ea) for insn in source_instructions]
        authoritative_imported_source = bool(
            int(source) in imported_native_eas
            and int(transfer.source_jmp_ea) in imported_native_eas[int(source)]
        )
        true_target_from_ea = map_target_entry(int(transfer.true_target_ea))
        false_target_from_ea = map_target_entry(int(transfer.false_target_ea))
        true_target_from_state = (
            dispatcher.lookup(int(transfer.predicate_true_state) & 0xFFFFFFFF)
            if dispatcher is not None and transfer.predicate_true_state is not None
            else None
        )
        false_target_from_state = (
            dispatcher.lookup(int(transfer.predicate_false_state) & 0xFFFFFFFF)
            if dispatcher is not None and transfer.predicate_false_state is not None
            else None
        )
        true_target_from_route = None
        if transfer.predicate_true_state is not None:
            route_candidates = set().union(
                *(
                    route_target_candidates.get(
                        (
                            int(route_source),
                            int(transfer.predicate_true_state) & 0xFFFFFFFF,
                        ),
                        set(),
                    )
                    for route_source in {
                        int(source),
                        *(int(succ) for succ in source_block.succs),
                    }
                )
            )
            if len(route_candidates) == 1:
                true_target_from_route = next(iter(route_candidates))
        false_target_from_route = None
        if transfer.predicate_false_state is not None:
            route_candidates = set().union(
                *(
                    route_target_candidates.get(
                        (
                            int(route_source),
                            int(transfer.predicate_false_state) & 0xFFFFFFFF,
                        ),
                        set(),
                    )
                    for route_source in {
                        int(source),
                        *(int(succ) for succ in source_block.succs),
                    }
                )
            )
            if len(route_candidates) == 1:
                false_target_from_route = next(iter(route_candidates))
        if transfer.predicate_preserve_live:
            # Only a source-keyed materialized route is contradictory
            # evidence here.  A dispatcher lookup may merely be its broad
            # default interval, so it cannot veto an exact handler-entry EA.
            true_route_had_candidate = true_target_from_route is not None
            false_route_had_candidate = false_target_from_route is not None

            def route_matches_exact_target(
                route_serial: int | None,
                exact_target_ea: int,
            ) -> bool:
                if route_serial is None:
                    return False
                route = int(route_serial)
                route_block = flow_graph.get_block(route)
                if route_block is None:
                    return False
                target_ea = int(exact_target_ea)
                if int(route_block.start_ea) == target_ea:
                    return True
                later_route_eas = sorted(
                    {
                        int(instruction.ea)
                        for instruction in route_block.insn_snapshots
                        if int(instruction.ea) > target_ea
                    }
                )
                if (
                    later_route_eas
                    and int(route_block.start_ea) <= target_ea
                    and find_unique_target_entry_block(
                        flow_graph,
                        target_ea,
                        next_target_ea=int(later_route_eas[0]) + 1,
                        excluded_serials=frozenset(
                            imported_shadow_serials.difference({route})
                        ),
                    )
                    == route
                ):
                    return True
                mapped_entry_ea = handler_entry_eas.get(route)
                if mapped_entry_ea is not None:
                    if int(mapped_entry_ea) == int(exact_target_ea):
                        return True
                    exact_entry = map_target_entry(int(exact_target_ea))
                    exact_block = (
                        flow_graph.get_block(int(exact_entry))
                        if exact_entry is not None
                        else None
                    )
                    if (
                        exact_block is not None
                        and exact_block.insn_snapshots
                        and int(exact_block.start_ea)
                        <= int(mapped_entry_ea)
                        <= max(
                            int(instruction.ea)
                            for instruction in exact_block.insn_snapshots
                        )
                    ):
                        return True
                    mapped_native_entry = find_unique_target_entry_block(
                        flow_graph,
                        int(mapped_entry_ea),
                    )
                    return (
                        exact_entry is not None
                        and mapped_native_entry is not None
                        and _one_way_path_reaches(
                            flow_graph,
                            int(exact_entry),
                            int(mapped_native_entry),
                        )
                    )
                if not later_route_eas or int(route_block.start_ea) > target_ea:
                    return False
                folded_owner = find_unique_target_entry_block(
                    flow_graph,
                    target_ea,
                    next_target_ea=int(later_route_eas[0]) + 1,
                )
                return folded_owner == route

            if not route_matches_exact_target(
                true_target_from_route,
                int(transfer.true_target_ea),
            ):
                true_target_from_route = None
            if not route_matches_exact_target(
                false_target_from_route,
                int(transfer.false_target_ea),
            ):
                false_target_from_route = None
            if true_target_from_route is None and route_matches_exact_target(
                true_target_from_state,
                int(transfer.true_target_ea),
            ):
                true_target_from_route = int(true_target_from_state)
            if false_target_from_route is None and route_matches_exact_target(
                false_target_from_state,
                int(transfer.false_target_ea),
            ):
                false_target_from_route = int(false_target_from_state)
            # The portable handler-entry index is itself exact target-EA
            # authority.  It is the reference-style fallback when a rebound
            # imported predicate has no source-local state-route row.  Never
            # use it to paper over a contradictory route candidate: that case
            # remains an atomic abstention.
            if (
                true_target_from_route is None
                and not true_route_had_candidate
                and authoritative_imported_source
            ):
                true_target_from_route = map_authoritative_handler_entry(
                    int(transfer.true_target_ea)
                )
            if (
                false_target_from_route is None
                and not false_route_had_candidate
                and authoritative_imported_source
            ):
                false_target_from_route = map_authoritative_handler_entry(
                    int(transfer.false_target_ea)
                )
            if (
                true_target_from_ea is not None
                and true_target_from_route is not None
                and _one_way_path_reaches(
                    flow_graph,
                    int(true_target_from_route),
                    int(true_target_from_ea),
                )
            ):
                true_target_from_route = int(true_target_from_ea)
            if (
                false_target_from_ea is not None
                and false_target_from_route is not None
                and _one_way_path_reaches(
                    flow_graph,
                    int(false_target_from_route),
                    int(false_target_from_ea),
                )
            ):
                false_target_from_route = int(false_target_from_ea)
        true_target_without_route = _reconcile_conditional_bridge_target(
            flow_graph,
            true_target_from_ea,
            true_target_from_state,
        )
        true_target = (
            true_target_from_route
            if true_target_from_route is not None
            else true_target_without_route
        )
        false_target_without_route = _reconcile_conditional_bridge_target(
            flow_graph,
            false_target_from_ea,
            false_target_from_state,
        )
        false_target = (
            false_target_from_route
            if false_target_from_route is not None
            else false_target_without_route
        )
        if transfer.predicate_preserve_live and (
            true_target_from_route is None or false_target_from_route is None
        ):
            if trace_exact_live:
                logger.info(
                    "conditional bridge exact-live abstained: predicate=0x%X "
                    "gate=atomic_routes source=blk%d@0x%X true_route=%s "
                    "false_route=%s",
                    int(transfer.source_jmp_ea),
                    int(source),
                    int(source_block.start_ea),
                    true_target_from_route,
                    false_target_from_route,
                )
            continue
        if source_block.nsucc == 2:
            if transfer.predicate_true_is_taken is None:
                if trace_exact_live:
                    logger.info(
                        "conditional bridge exact-live abstained: predicate=0x%X "
                        "gate=arm_polarity source=blk%d@0x%X",
                        int(transfer.source_jmp_ea),
                        int(source),
                        int(source_block.start_ea),
                    )
                continue
            predicate = next(
                (
                    insn
                    for insn in reversed(source_instructions)
                    if int(insn.ea) == int(transfer.source_jmp_ea)
                ),
                None,
            )
            if (
                predicate is None
                and int(source) in imported_native_eas
                and int(transfer.source_jmp_ea) in imported_native_eas[int(source)]
                and source_instructions
                and source_instructions[-1].is_conditional_jump
            ):
                predicate = source_instructions[-1]
            taken = (
                int(predicate.d.block_ref)
                if predicate is not None
                and predicate.d is not None
                and predicate.d.block_ref is not None
                else None
            )
            successors = tuple(int(succ) for succ in source_block.succs)
            if taken is None or taken not in successors:
                if trace_exact_live:
                    logger.info(
                        "conditional bridge exact-live abstained: predicate=0x%X "
                        "gate=taken_successor source=blk%d@0x%X taken=%s successors=%s",
                        int(transfer.source_jmp_ea),
                        int(source),
                        int(source_block.start_ea),
                        taken,
                        successors,
                    )
                continue
            taken_target = (
                true_target if transfer.predicate_true_is_taken else false_target
            )
            preserve_exact_predicate = (
                transfer.predicate_preserve_live
                and true_target_from_route is not None
                and false_target_from_route is not None
            )
            if preserve_exact_predicate:
                if trace_exact_live:
                    logger.info(
                        "conditional bridge exact-live resolved: predicate=0x%X "
                        "source=blk%d@0x%X true=%s false=%s true_ea=%s "
                        "false_ea=%s true_state=%s false_state=%s "
                        "true_route=%s false_route=%s",
                        int(transfer.source_jmp_ea),
                        int(source),
                        int(source_block.start_ea),
                        true_target,
                        false_target,
                        true_target_from_ea,
                        false_target_from_ea,
                        true_target_from_state,
                        false_target_from_state,
                        true_target_from_route,
                        false_target_from_route,
                    )
                if (
                    true_target is None
                    or false_target is None
                    or int(true_target) == int(false_target)
                ):
                    continue
                if trace_exact_live:
                    logger.info(
                        "conditional bridge exact-live planned: predicate=0x%X "
                        "source=blk%d@0x%X old=blk%d@0x%X false=blk%d@0x%X "
                        "true=blk%d@0x%X mode=preserve",
                        int(transfer.source_jmp_ea),
                        int(source),
                        int(source_block.start_ea),
                        int(taken),
                        int(flow_graph.get_block(int(taken)).start_ea),
                        int(false_target),
                        int(flow_graph.get_block(int(false_target)).start_ea),
                        int(true_target),
                        int(flow_graph.get_block(int(true_target)).start_ea),
                    )
                live_preserved_candidates.setdefault(
                    (source, int(predicate.ea), int(taken)),
                    set(),
                ).add(
                    (
                        int(false_target),
                        int(true_target),
                        bool(transfer.predicate_true_is_taken),
                        int(transfer.source_jmp_ea),
                    )
                )
                continue
            if taken_target is None:
                if trace_exact_live:
                    logger.info(
                        "conditional bridge exact-live abstained: predicate=0x%X "
                        "gate=taken_target source=blk%d@0x%X true=%s false=%s "
                        "true_ea=%s false_ea=%s true_state=%s false_state=%s "
                        "true_route=%s false_route=%s",
                        int(transfer.source_jmp_ea),
                        int(source),
                        int(source_block.start_ea),
                        true_target,
                        false_target,
                        true_target_from_ea,
                        false_target_from_ea,
                        true_target_from_state,
                        false_target_from_state,
                        true_target_from_route,
                        false_target_from_route,
                    )
                continue
            if trace_exact_live:
                logger.info(
                    "conditional bridge exact-live planned: predicate=0x%X "
                    "source=blk%d@0x%X old=blk%d@0x%X target=blk%d@0x%X "
                    "mode=one_arm true=%s false=%s true_ea=%s false_ea=%s "
                    "true_state=%s false_state=%s true_route=%s false_route=%s",
                    int(transfer.source_jmp_ea),
                    int(source),
                    int(source_block.start_ea),
                    int(taken),
                    int(flow_graph.get_block(int(taken)).start_ea),
                    int(taken_target),
                    int(flow_graph.get_block(int(taken_target)).start_ea),
                    true_target,
                    false_target,
                    true_target_from_ea,
                    false_target_from_ea,
                    true_target_from_state,
                    false_target_from_state,
                    true_target_from_route,
                    false_target_from_route,
                )
            live_candidates.setdefault((source, taken), set()).add(int(taken_target))
            continue

        if (
            true_target is None
            or false_target is None
            or int(true_target) == int(false_target)
        ):
            continue

        # A folded one-way branch must be reconstructed, so unlike the live
        # two-way path above it requires an exact register identity.
        if transfer.predicate_register is None:
            continue

        # A register-vs-register comparison is safe while its original 2-way
        # branch is live (handled above), but cannot be reconstructed as the
        # legacy synthetic ``register != 0`` condition after folding.
        if (
            transfer.predicate_compare_register is not None
            or transfer.predicate_compare_constant is not None
        ):
            continue

        if int(transfer.source_jmp_ea) in predicate_eas:
            rewrite_ea = int(transfer.source_jmp_ea)
        else:
            if transfer.predicate_predecessor_ea is None:
                continue
            try:
                predecessor_index = predicate_eas.index(
                    int(transfer.predicate_predecessor_ea)
                )
            except ValueError:
                continue
            if predecessor_index + 1 >= len(source_instructions):
                continue
            rewrite_ea = int(source_instructions[predecessor_index + 1].ea)
        old = int(source_block.succs[0])
        key = (source, rewrite_ea, old)
        candidates.setdefault(key, set()).add(
            (
                int(false_target),
                int(true_target),
                int(transfer.predicate_register),
                int(transfer.predicate_size),
            )
        )

    result: list[object] = []
    for (source, predicate_ea, old), proofs in sorted(
        live_preserved_candidates.items()
    ):
        semantic_proofs = {
            (false_target, true_target, true_is_taken)
            for (
                false_target,
                true_target,
                true_is_taken,
                _native_predicate_ea,
            ) in proofs
        }
        if len(semantic_proofs) != 1:
            continue
        false_target, true_target, true_is_taken = next(iter(semantic_proofs))
        native_predicate_ea = min(
            int(proof_native_ea)
            for (
                proof_false_target,
                proof_true_target,
                proof_true_is_taken,
                proof_native_ea,
            ) in proofs
            if (
                int(proof_false_target),
                int(proof_true_target),
                bool(proof_true_is_taken),
            )
            == (
                int(false_target),
                int(true_target),
                bool(true_is_taken),
            )
        )
        predicate_proof = f"predicate_ea=0x{predicate_ea:X}"
        if int(native_predicate_ea) != int(predicate_ea):
            predicate_proof += f":native_predicate_ea=0x{native_predicate_ea:X}"
        result.append(
            LowerConditionalStateTransition(
                source_serial=int(source),
                old_dispatcher_serial=int(old),
                rewrite_from_ea=int(predicate_ea),
                condition_operand=PreserveLivePredicateCondition(
                    predicate_ea=int(predicate_ea),
                    true_is_taken=bool(true_is_taken),
                ),
                false_target_serial=int(false_target),
                true_target_serial=int(true_target),
                proof_id=(
                    "conditional_handler_bridge:"
                    f"source_ea=0x{flow_graph.get_block(source).start_ea:X}:"
                    f"{predicate_proof}"
                ),
                reason="resolver_proven_live_conditional_handler_bridge",
            )
        )
    for (source, old), targets in sorted(live_candidates.items()):
        if len(targets) != 1:
            continue
        target = next(iter(targets))
        if int(old) == int(target):
            continue
        result.append(
            RedirectBranch(
                from_serial=int(source),
                old_target=int(old),
                new_target=int(target),
            )
        )
    for (source, predicate_ea, old), proofs in sorted(candidates.items()):
        if len(proofs) != 1:
            continue
        false_target, true_target, predicate_reg, predicate_size = next(iter(proofs))
        result.append(
            LowerConditionalStateTransition(
                source_serial=source,
                old_dispatcher_serial=old,
                rewrite_from_ea=predicate_ea,
                condition_operand=SyntheticRegisterNonzeroCondition(
                    predicate_reg=predicate_reg,
                    predicate_size=predicate_size,
                ),
                false_target_serial=false_target,
                true_target_serial=true_target,
                proof_id=(
                    "conditional_handler_bridge:"
                    f"source_ea=0x{flow_graph.get_block(source).start_ea:X}:"
                    f"predicate_ea=0x{predicate_ea:X}"
                ),
                reason="resolver_proven_conditional_handler_bridge",
            )
        )
    return result


def _prove_materialized_conditional_entry_bridge(
    flow_graph,
    modifications: tuple[object, ...],
    *,
    dispatcher_entry_serial: int,
    handler_serials: frozenset[int],
) -> ConditionalEntryBridgeForecast | None:
    """Forecast one exact live entry-prefix predicate reaching two handlers.

    The conditional bridge builder already checked predicate identity,
    polarity, and exact state-to-handler arm routing. This projection accepts
    that forecast as the function's entry bridge only when its source is reachable
    before crossing either the dispatcher or any handler entry. Handler-local
    predicates therefore cannot satisfy the entry safety gate.
    """
    dispatcher_entry = int(dispatcher_entry_serial)
    handlers = frozenset(int(serial) for serial in handler_serials)
    if not handlers:
        return None

    entry_prefix: set[int] = set()
    pending = [int(flow_graph.entry_serial)]
    boundaries = set(handlers)
    boundaries.add(dispatcher_entry)
    while pending:
        serial = pending.pop()
        if serial in entry_prefix or serial in boundaries:
            continue
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        entry_prefix.add(serial)
        pending.extend(int(successor) for successor in block.succs)

    candidates: set[ConditionalEntryBridgeForecast] = set()
    for modification in modifications:
        if not isinstance(modification, LowerConditionalStateTransition):
            continue
        condition = modification.condition_operand
        if not isinstance(condition, PreserveLivePredicateCondition):
            continue
        source = int(modification.source_serial)
        false_target = int(modification.false_target_serial)
        true_target = int(modification.true_target_serial)
        if (
            source not in entry_prefix
            or false_target == true_target
            or false_target not in handlers
            or true_target not in handlers
        ):
            continue
        source_block = flow_graph.get_block(source)
        predicate_ea = int(condition.predicate_ea)
        if (
            source_block is None
            or source_block.nsucc != 2
            or dispatcher_entry in {
                int(predecessor) for predecessor in source_block.preds
            }
            or not any(
                instruction.is_conditional_jump and int(instruction.ea) == predicate_ea
                for instruction in source_block.insn_snapshots
            )
        ):
            continue
        candidates.add(
            ConditionalEntryBridgeForecast(
                source_serial=source,
                predicate_ea=predicate_ea,
                false_target_serial=false_target,
                true_target_serial=true_target,
            )
        )
    return next(iter(candidates)) if len(candidates) == 1 else None


def _prove_bound_bootstrap_entry_routes(
    flow_graph,
    evidence_rows: tuple[BootstrapRouteBindingEvidence, ...],
    *,
    dispatcher_entry_serial: int,
) -> tuple[BootstrapEntryRouteForecast, ...]:
    """Forecast exact PREOPT routes and confirm their current live entry edges.

    A bootstrap route is source-scoped; it is not a scalar initial state for
    sibling prologue arms.  The forecast therefore accepts only an already-applied
    ``source -> handler`` edge reachable before crossing the dispatcher.  It can
    satisfy the safety gate without redirecting any unresolved sibling arm.
    """
    if not evidence_rows:
        return ()
    dispatcher = int(dispatcher_entry_serial)
    entry_prefix = _entry_prefix_blocks(flow_graph, dispatcher)

    def rebind(identity) -> int | None:
        starts = {
            int(interval.start_ea) for interval in identity.native_ranges.intervals
        }
        matches = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if int(block.start_ea) in starts
        }
        return next(iter(matches)) if len(matches) == 1 else None

    candidates_by_source: dict[int, set[BootstrapEntryRouteForecast]] = {}
    for evidence in evidence_rows:
        source = rebind(evidence.source_identity)
        handler = rebind(evidence.handler_identity)
        if source is None or handler is None or handler == dispatcher:
            continue
        source_block = flow_graph.get_block(source)
        if (
            source_block is None
            or source not in entry_prefix
            or handler not in tuple(int(serial) for serial in source_block.succs)
        ):
            continue
        forecast = BootstrapEntryRouteForecast(
            source_serial=source,
            handler_serial=handler,
            state=int(evidence.route.state) & 0xFFFFFFFF,
            source_anchor_ea=int(evidence.route.source_anchor_ea),
            handler_anchor_ea=int(evidence.route.handler_anchor_ea),
        )
        candidates_by_source.setdefault(source, set()).add(forecast)
    return tuple(
        sorted(
            (
                next(iter(candidates))
                for candidates in candidates_by_source.values()
                if len(candidates) == 1
            ),
            key=lambda forecast: (
                int(forecast.source_anchor_ea),
                int(forecast.state),
                int(forecast.handler_anchor_ea),
            ),
        )
    )


def _plan_imported_conditional_entry_bridges(
    flow_graph,
    evidence_rows: tuple[AppliedDetachedSnippetConditionalBoundaryPort, ...],
    *,
    dispatcher_entry_serial: int,
    handler_serials: frozenset[int],
    state_var_reg: int | None,
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None = None,
    handler_entry_eas_by_serial: Mapping[int, int] | None = None,
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    dispatcher: object | None = None,
) -> ConditionalEntryBridgePlan | None:
    """Bind applied PREOPT conditional ports as one atomic entry forest.

    The importer records instruction anchors from each exact created arm block.
    The source predicate must still be the exact live two-way tail. When an arm
    anchor survives, its current path must agree through only acyclic one-way
    glue. When CALLS DCE removes every arm anchor, the already-applied port may
    fall back only to that exact predicate's surviving non-dispatcher arm.

    A target explicitly marked as another boundary source is an internal node,
    not a handler. Every such node must bind to exactly one other proven
    predicate in the entry prefix, and every leaf must terminate at an
    authoritative handler. The whole forest abstains on ambiguity, a missing
    internal source, or a cycle.
    """
    dispatcher_entry = int(dispatcher_entry_serial)
    if not evidence_rows or state_var_reg is None:
        return None
    imported_origins = imported_native_eas_by_serial or {}
    handler_entry_eas = handler_entry_eas_by_serial or {}
    handlers = frozenset(int(serial) for serial in handler_serials)

    def resolve_anchors(anchor_eas: tuple[int, ...]) -> int | None:
        anchors = {int(ea) for ea in anchor_eas}
        matches = {
            int(block.serial)
            for block in flow_graph.blocks.values()
            if any(int(insn.ea) in anchors for insn in block.insn_snapshots)
        }
        return next(iter(matches)) if len(matches) == 1 else None

    def resolve_target(
        target_ea: int,
        owner: DetachedSnippetBoundaryPortOwner,
        anchor_eas: tuple[int, ...],
    ) -> int | None:
        if owner == DetachedSnippetBoundaryPortOwner.IMPORTED:
            exact_matches = {
                int(serial)
                for serial, native_eas in imported_origins.items()
                if int(target_ea) in native_eas
            }
            if len(exact_matches) == 1:
                return next(iter(exact_matches))
            if not exact_matches:
                range_matches = {
                    int(serial)
                    for serial, native_eas in imported_origins.items()
                    if native_eas
                    and min(native_eas) <= int(target_ea) <= max(native_eas)
                }
                if len(range_matches) == 1:
                    return next(iter(range_matches))
        return resolve_anchors(anchor_eas)

    def resolve_source(
        port: DetachedSnippetConditionalBoundaryPort,
    ) -> tuple[int, ...]:
        logical_anchor = port.logical_source_anchor_ea
        if (
            logical_anchor is None
            or int(logical_anchor) <= 0
            or int(logical_anchor) == int(port.predicate_ea)
        ):
            return tuple(
                int(block.serial)
                for block in flow_graph.blocks.values()
                if block.insn_snapshots
                and block.insn_snapshots[-1].is_conditional_jump
                and int(block.insn_snapshots[-1].ea) == int(port.predicate_ea)
            )

        owner = port.logical_source_owner or port.source_owner
        if owner == DetachedSnippetBoundaryPortOwner.IMPORTED:
            matches = {
                int(serial)
                for serial, native_eas in imported_origins.items()
                if int(logical_anchor) in native_eas
            }
        else:
            matches = {
                int(block.serial)
                for block in flow_graph.blocks.values()
                if any(
                    int(instruction.ea) == int(logical_anchor)
                    for instruction in block.insn_snapshots
                )
            }
        return tuple(
            sorted(
                serial
                for serial in matches
                for block in (flow_graph.get_block(serial),)
                if block is not None
                and block.insn_snapshots
                and block.insn_snapshots[-1].is_conditional_jump
            )
        )

    def authoritative_state_target(state: int | None) -> int | None:
        if state is None:
            return None
        target = _unique_materialized_state_target(
            materialized_state_routes,
            int(state),
            frozenset(int(serial) for serial in handler_serials),
        )
        if target is not None:
            return int(target)
        if dispatcher is None:
            return None
        mapped = dispatcher.lookup(int(state) & 0xFFFFFFFF)
        return None if mapped is None else int(mapped)

    def canonical_handler_target(
        target_ea: int,
    ) -> tuple[int | None, bool]:
        matches = {
            int(serial)
            for serial, entry_ea in handler_entry_eas.items()
            if int(serial) in handlers
            and int(entry_ea) == int(target_ea)
            and flow_graph.get_block(int(serial)) is not None
        }
        if len(matches) > 1:
            return None, True
        return (next(iter(matches)), False) if matches else (None, False)

    resolved: list[
        tuple[
            AppliedDetachedSnippetConditionalBoundaryPort,
            int | None,
            int | None,
            bool,
            bool,
        ]
    ] = []
    for evidence in evidence_rows:
        port = evidence.port
        if (
            port.state_register is None
            or int(port.state_register) != int(state_var_reg)
            or port.taken_state is None
            or port.fallthrough_state is None
            or (
                int(port.taken_state) & 0xFFFFFFFF
                == int(port.fallthrough_state) & 0xFFFFFFFF
            )
        ):
            continue
        taken_target = resolve_target(
            int(port.taken_target_ea),
            port.taken_target_owner,
            evidence.taken_target_anchor_eas,
        )
        fallthrough_target = resolve_target(
            int(port.fallthrough_target_ea),
            port.fallthrough_target_owner,
            evidence.fallthrough_target_anchor_eas,
        )
        taken_handler_target, taken_handler_ambiguous = (
            (None, False)
            if port.taken_target_is_boundary_source
            else canonical_handler_target(int(port.taken_target_ea))
        )
        fallthrough_handler_target, fallthrough_handler_ambiguous = (
            (None, False)
            if port.fallthrough_target_is_boundary_source
            else canonical_handler_target(int(port.fallthrough_target_ea))
        )
        if taken_handler_ambiguous or fallthrough_handler_ambiguous:
            logger.info(
                "imported conditional entry abstained: predicate=0x%X "
                "gate=handler_entry_ea taken_ea=0x%X "
                "fallthrough_ea=0x%X",
                int(port.predicate_ea),
                int(port.taken_target_ea),
                int(port.fallthrough_target_ea),
            )
            continue
        taken_state_target = (
            None
            if port.taken_target_is_boundary_source
            else authoritative_state_target(port.taken_state)
        )
        fallthrough_state_target = (
            None
            if port.fallthrough_target_is_boundary_source
            else authoritative_state_target(port.fallthrough_state)
        )
        taken_authoritative = (
            taken_handler_target is not None or taken_state_target is not None
        )
        fallthrough_authoritative = (
            fallthrough_handler_target is not None
            or fallthrough_state_target is not None
        )
        if taken_handler_target is not None:
            taken_target = _reconcile_conditional_bridge_target(
                flow_graph,
                taken_handler_target,
                taken_state_target,
            )
            if taken_target is None:
                continue
        elif taken_state_target is not None:
            taken_target = taken_state_target
        if fallthrough_handler_target is not None:
            fallthrough_target = _reconcile_conditional_bridge_target(
                flow_graph,
                fallthrough_handler_target,
                fallthrough_state_target,
            )
            if fallthrough_target is None:
                continue
        elif fallthrough_state_target is not None:
            fallthrough_target = fallthrough_state_target
        if (
            taken_target is not None
            and fallthrough_target is not None
            and taken_target == fallthrough_target
        ):
            logger.info(
                "imported conditional entry abstained: predicate=0x%X "
                "gate=target_anchor taken=%s fallthrough=%s "
                "taken_anchors=%s fallthrough_anchors=%s",
                int(port.predicate_ea),
                (
                    None
                    if taken_target is None
                    else _format_block_label(flow_graph, taken_target)
                ),
                (
                    None
                    if fallthrough_target is None
                    else _format_block_label(flow_graph, fallthrough_target)
                ),
                ["0x%X" % int(ea) for ea in evidence.taken_target_anchor_eas[:4]],
                ["0x%X" % int(ea) for ea in evidence.fallthrough_target_anchor_eas[:4]],
            )
            continue
        resolved.append(
            (
                evidence,
                taken_target,
                fallthrough_target,
                taken_authoritative,
                fallthrough_authoritative,
            )
        )

    if not resolved or not handlers:
        return None

    def arm_reaches_target(start_serial: int, target_serial: int) -> bool:
        current = int(start_serial)
        target = int(target_serial)
        visited: set[int] = set()
        while current != target:
            if current in visited or current in handlers or current == dispatcher_entry:
                return False
            visited.add(current)
            block = flow_graph.get_block(current)
            if block is None or len(block.succs) != 1:
                return False
            current = int(block.succs[0])
        return True

    candidate_rows: dict[
        int,
        set[tuple[ConditionalEntryBridgeForecast, int, int, bool, bool]],
    ] = {}
    for (
        evidence,
        taken_target,
        fallthrough_target,
        taken_authoritative,
        fallthrough_authoritative,
    ) in resolved:
        port = evidence.port
        source_matches = resolve_source(port)
        if len(source_matches) != 1:
            logger.info(
                "imported conditional entry abstained: predicate=0x%X "
                "logical_source=%s gate=source_match matches=%s",
                int(port.predicate_ea),
                (
                    None
                    if port.logical_source_anchor_ea is None
                    else "0x%X" % int(port.logical_source_anchor_ea)
                ),
                [_format_block_label(flow_graph, serial) for serial in source_matches],
            )
            continue
        source = source_matches[0]
        source_block = flow_graph.get_block(source)
        if source_block is None or source_block.nsucc != 2:
            logger.info(
                "imported conditional entry abstained: predicate=0x%X "
                "source=%s gate=target_bind taken=%s fallthrough=%s",
                int(port.predicate_ea),
                _format_block_label(flow_graph, source),
                (
                    None
                    if taken_target is None
                    else _format_block_label(flow_graph, taken_target)
                ),
                (
                    None
                    if fallthrough_target is None
                    else _format_block_label(flow_graph, fallthrough_target)
                ),
            )
            continue
        predicate = source_block.insn_snapshots[-1]
        live_predicate_ea = int(predicate.ea)
        taken_start = predicate.d.block_ref
        if taken_start is None:
            continue
        source_successors = tuple(int(successor) for successor in source_block.succs)
        taken_start = int(taken_start)
        if taken_start not in source_successors:
            continue
        fallthrough_starts = tuple(
            successor for successor in source_successors if successor != taken_start
        )
        if len(fallthrough_starts) != 1:
            continue
        taken_proof_target = (
            int(taken_target) if taken_target is not None else int(taken_start)
        )
        fallthrough_proof_target = (
            int(fallthrough_target)
            if fallthrough_target is not None
            else int(fallthrough_starts[0])
        )
        taken_reaches = taken_authoritative or (
            taken_start != dispatcher_entry
            and flow_graph.get_block(taken_start) is not None
            if taken_target is None
            else arm_reaches_target(taken_start, int(taken_target))
        )
        fallthrough_reaches = fallthrough_authoritative or (
            fallthrough_starts[0] != dispatcher_entry
            and flow_graph.get_block(fallthrough_starts[0]) is not None
            if fallthrough_target is None
            else arm_reaches_target(fallthrough_starts[0], int(fallthrough_target))
        )
        if not taken_reaches or not fallthrough_reaches:
            logger.info(
                "imported conditional entry abstained: predicate=0x%X "
                "source=%s gate=arm_path taken_start=%s taken_target=%s "
                "taken_reaches=%s fallthrough_start=%s "
                "fallthrough_target=%s fallthrough_reaches=%s",
                int(port.predicate_ea),
                _format_block_label(flow_graph, source),
                _format_block_label(flow_graph, taken_start),
                (
                    "applied-arm"
                    if taken_target is None
                    else _format_block_label(flow_graph, taken_target)
                ),
                taken_reaches,
                _format_block_label(flow_graph, fallthrough_starts[0]),
                (
                    "applied-arm"
                    if fallthrough_target is None
                    else _format_block_label(flow_graph, fallthrough_target)
                ),
                fallthrough_reaches,
            )
            continue
        true_is_taken = (
            bool(port.predicate_true_is_taken)
            if port.predicate_true_is_taken in (True, False)
            else True
        )
        forecast = ConditionalEntryBridgeForecast(
            source_serial=source,
            predicate_ea=live_predicate_ea,
            false_target_serial=(
                fallthrough_proof_target if true_is_taken else taken_proof_target
            ),
            true_target_serial=(
                taken_proof_target if true_is_taken else fallthrough_proof_target
            ),
            true_is_taken=true_is_taken,
        )
        candidate_rows.setdefault(source, set()).add(
            (
                forecast,
                taken_proof_target,
                fallthrough_proof_target,
                bool(port.taken_target_is_boundary_source),
                bool(port.fallthrough_target_is_boundary_source),
            )
        )

    if not candidate_rows:
        return None
    entry_prefix: set[int] = set()
    pending = [int(flow_graph.entry_serial)]
    boundaries = {*handlers, dispatcher_entry}
    while pending:
        serial = pending.pop()
        if serial in entry_prefix or serial in boundaries:
            continue
        block = flow_graph.get_block(serial)
        if block is None:
            continue
        entry_prefix.add(serial)
        pending.extend(int(successor) for successor in block.succs)

    candidate_rows = {
        source: rows
        for source, rows in candidate_rows.items()
        if source in entry_prefix
        and (
            (source_block := flow_graph.get_block(source)) is not None
            and dispatcher_entry not in {
                int(predecessor) for predecessor in source_block.preds
            }
        )
    }
    if not candidate_rows or any(len(rows) != 1 for rows in candidate_rows.values()):
        if logger.info_on:
            logger.info(
                "imported conditional entry forest abstained: "
                "gate=prefix_candidates rows=%s",
                {
                    _format_block_label(flow_graph, source): len(rows)
                    for source, rows in sorted(candidate_rows.items())
                },
            )
        return None
    candidates = {source: next(iter(rows)) for source, rows in candidate_rows.items()}
    terminal_targets = {
        *handlers,
        *(
            target
            for _source, (
                _proof,
                taken,
                fallthrough,
                taken_is_source,
                fallthrough_is_source,
            ) in candidates.items()
            for target, is_source in (
                (taken, taken_is_source),
                (fallthrough, fallthrough_is_source),
            )
            if not is_source
        ),
    }

    internal_targets: set[int] = set()
    for source, (
        _proof,
        taken,
        fallthrough,
        taken_is_source,
        fallthrough_is_source,
    ) in candidates.items():
        for target, is_source in (
            (taken, taken_is_source),
            (fallthrough, fallthrough_is_source),
        ):
            if is_source:
                if target not in candidates:
                    logger.info(
                        "imported conditional entry forest abstained: "
                        "source=%s target=%s gate=missing_boundary_source",
                        _format_block_label(flow_graph, source),
                        _format_block_label(flow_graph, target),
                    )
                    return None
                internal_targets.add(target)
            elif target not in terminal_targets:
                return None

    roots = tuple(sorted(set(candidates).difference(internal_targets)))
    if not roots:
        if logger.info_on:
            logger.info(
                "imported conditional entry forest abstained: gate=no_roots nodes=%s",
                [
                    _format_block_label(flow_graph, source)
                    for source in sorted(candidates)
                ],
            )
        return None

    visiting: set[int] = set()
    visited: set[int] = set()

    def visit(source: int) -> bool:
        if source in visiting:
            return False
        if source in visited:
            return True
        visiting.add(source)
        (
            _proof,
            taken,
            fallthrough,
            taken_is_source,
            fallthrough_is_source,
        ) = candidates[source]
        for target, is_source in (
            (taken, taken_is_source),
            (fallthrough, fallthrough_is_source),
        ):
            if is_source and not visit(target):
                return False
        visiting.remove(source)
        visited.add(source)
        return True

    if not all(visit(root) for root in roots) or visited != set(candidates):
        if logger.info_on:
            logger.info(
                "imported conditional entry forest abstained: "
                "gate=forest_shape roots=%s visited=%s nodes=%s",
                [_format_block_label(flow_graph, source) for source in roots],
                [_format_block_label(flow_graph, source) for source in sorted(visited)],
                [
                    _format_block_label(flow_graph, source)
                    for source in sorted(candidates)
                ],
            )
        return None
    forecasts = tuple(candidates[source][0] for source in sorted(candidates))
    if logger.info_on:
        logger.info(
            "imported conditional entry forest forecast: roots=%s nodes=%d predicates=%s",
            [_format_block_label(flow_graph, source) for source in roots],
            len(forecasts),
            ["0x%X" % forecast.predicate_ea for forecast in forecasts],
        )
    return ConditionalEntryBridgePlan(
        forecasts=forecasts,
        root_source_serials=roots,
    )


def _lower_conditional_entry_bridge(
    flow_graph,
    forecast: ConditionalEntryBridgeForecast,
) -> LowerConditionalStateTransition | None:
    """Retarget both arms of one forecast entry predicate to selected handlers."""
    source = flow_graph.get_block(int(forecast.source_serial))
    predicate = None if source is None else source.insn_snapshots[-1]
    if (
        source is None
        or source.nsucc != 2
        or predicate is None
        or not predicate.is_conditional_jump
        or int(predicate.ea) != int(forecast.predicate_ea)
        or predicate.d is None
        or predicate.d.block_ref is None
    ):
        return None
    return LowerConditionalStateTransition(
        source_serial=int(forecast.source_serial),
        old_dispatcher_serial=int(predicate.d.block_ref),
        rewrite_from_ea=int(forecast.predicate_ea),
        condition_operand=PreserveLivePredicateCondition(
            predicate_ea=int(forecast.predicate_ea),
            true_is_taken=bool(forecast.true_is_taken),
        ),
        false_target_serial=int(forecast.false_target_serial),
        true_target_serial=int(forecast.true_target_serial),
        proof_id=(
            "resolver_proven_conditional_entry_bridge:"
            f"predicate_ea=0x{int(forecast.predicate_ea):X}"
        ),
        reason="resolver_proven_conditional_entry_bridge",
    )


def _lower_conditional_entry_bridge_plan(
    flow_graph,
    plan: ConditionalEntryBridgePlan,
) -> tuple[LowerConditionalStateTransition, ...]:
    """Lower every node of an entry forest, or abstain atomically."""
    lowerings: list[LowerConditionalStateTransition] = []
    for forecast in plan.forecasts:
        lowering = _lower_conditional_entry_bridge(flow_graph, forecast)
        if lowering is None:
            return ()
        lowerings.append(lowering)
    return tuple(lowerings)


def _normalize_degenerate_branch_redirects(
    flow_graph,
    modifications: list[object],
) -> list[object]:
    """Replace duplicate-successor branch rewrites with an explicit goto."""
    successors = {
        int(serial): [int(succ) for succ in block.succs]
        for serial, block in flow_graph.blocks.items()
    }
    normalized: list[object] = []
    for modification in modifications:
        if isinstance(modification, ConvertToGoto):
            successors[int(modification.block_serial)] = [int(modification.goto_target)]
            normalized.append(modification)
            continue
        if not isinstance(modification, (RedirectGoto, RedirectBranch)):
            normalized.append(modification)
            continue
        source = int(modification.from_serial)
        old = int(modification.old_target)
        new = int(modification.new_target)
        current = successors.get(source, [])
        if old not in current:
            normalized.append(modification)
            continue
        if isinstance(modification, RedirectBranch) and old != new and new in current:
            replacement = ConvertToGoto(block_serial=source, goto_target=new)
            successors[source] = [new]
            normalized.append(replacement)
            continue
        current[current.index(old)] = new
        normalized.append(modification)
    return normalized


def _conditional_arm_route_forecast(
    modification: RedirectGoto | RedirectBranch,
    arm: TransitionArm,
    flow_graph: FlowGraph,
    decision_dag: DecisionDag | None,
    *,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    partition_table_facts: tuple[SemanticRouteFact, ...] = (),
    dispatcher_serial: int | None = None,
) -> ConditionalArmRouteForecast | None:
    """Mint exact producer evidence for one direct conditional-arm redirect.

    This is deliberately pre-selection evidence only.  Slice 6A2 correlates
    these forecasts with the normalized final modification list and performs
    canonical proof selection.
    """

    if (
        type(modification) not in (RedirectGoto, RedirectBranch)
        or type(arm) is not TransitionArm
        or type(flow_graph) is not FlowGraph
        or decision_dag is not None and type(decision_dag) is not DecisionDag
        or arm.next_state is None
        or arm.target_handler is None
        or arm.is_return
        or arm.write_block is None
        or int(modification.new_target) != int(arm.target_handler)
        or not 0 <= int(arm.next_state) <= 0xFFFFFFFF
    ):
        return None
    source = flow_graph.get_block(int(arm.write_block))
    branch = flow_graph.get_block(int(arm.branch_block)) if arm.branch_block is not None else None
    exit_block = flow_graph.get_block(int(arm.exit_block)) if arm.exit_block is not None else None
    path = tuple(int(serial) for serial in arm.ordered_path)
    path_blocks = tuple(flow_graph.get_block(serial) for serial in path)
    if (
        source is None or branch is None or exit_block is None
        or not path or any(block is None for block in path_blocks) or int(arm.branch_block) not in path
        or int(arm.write_block) not in path or int(arm.exit_block) not in path
        or int(modification.from_serial) not in path
    ):
        return None
    operation_source = flow_graph.get_block(int(modification.from_serial))
    if (
        operation_source is None
        or int(modification.old_target) not in tuple(int(item) for item in operation_source.succs)
    ):
        return None
    if int(modification.from_serial) != int(arm.write_block):
        operation_index = path.index(int(modification.from_serial))
        if (
            operation_index + 1 >= len(path)
            or int(path[operation_index + 1]) != int(modification.old_target)
        ):
            return None
    branch_index = path.index(int(arm.branch_block))
    branch_tail = branch.tail
    if (
        branch_index + 1 >= len(path)
        or branch.kind is not BlockKind.TWO_WAY or branch.nsucc != 2 or branch_tail is None
        or branch_tail.kind not in (InsnKind.COND_JUMP, InsnKind.EQUALITY_JUMP)
        or not branch_tail.is_conditional_jump
        or branch_tail.d is None or branch_tail.d.kind is not OperandKind.BLOCK
        or branch_tail.d.block_ref is None
        or int(branch_tail.d.block_ref) not in tuple(int(item) for item in branch.succs)
        or int(path[branch_index + 1])
        not in tuple(int(item) for item in branch.succs)
    ):
        return None
    if state_var_stkoff is not None:
        state_identity = StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
    elif state_var_reg is not None:
        state_identity = StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
    else:
        return None
    all_writes = tuple(
        snapshot for snapshot in source.insn_snapshots
        if snapshot.d is not None
        and storage_identity_from_mop_snapshot(snapshot.d) == state_identity
    )
    if len(all_writes) != 1:
        return None
    write = all_writes[0]
    if (
        write.d is None
        or storage_identity_from_mop_snapshot(write.d) != state_identity
        or int(write.d.size) != 4
        or write.kind not in (InsnKind.MOV, InsnKind.VALUE, InsnKind.ADD, InsnKind.SUB)
    ):
        return None
    write_ea = int(write.native_ea) if write.native_ea is not None else int(write.ea)
    if not 0 < write_ea < 0xFFFFFFFFFFFFFFFF:
        return None
    if write.kind is InsnKind.MOV and (
        write.l is None
        or write.l.kind is not OperandKind.NUMBER
        or write.l.value is None
        or int(write.l.size) != 4
        or not 0 <= int(write.l.value) <= 0xFFFFFFFF
        or int(write.l.value) != int(arm.next_state)
    ):
        return None
    recovered_state_write = None
    if write.kind in (InsnKind.VALUE, InsnKind.ADD, InsnKind.SUB):
        recovered_state_write = SemanticRecoveredStateWriteWitness(
            _instruction_projection(write), state_identity, 4, int(arm.next_state),
        )
    if (
        len(set(path)) != len(path)
        or path[-1] != int(arm.exit_block) or path[-1] != int(arm.write_block)
        or path.index(int(arm.branch_block)) >= path.index(int(arm.write_block))
        or any(
            right not in tuple(int(item) for item in flow_graph.get_block(left).succs)
            for left, right in zip(path, path[1:])
        )
    ):
        return None
    target = flow_graph.get_block(int(arm.target_handler))
    if target is None:
        return None
    partition_matches = tuple(
        fact
        for fact in partition_table_facts
        if (
            fact.kind is SemanticRouteFactKind.STATE_PARTITION
            and (
                fact.partition_switch_table_witness is not None
                or fact.decision_dag_witness is not None
            )
            and int(fact.owner_serial) == int(modification.from_serial)
            and int(fact.source_serial) == int(modification.old_target)
            and int(fact.source_instruction_ea) == int(write_ea)
            and int(fact.state_constant) == int(arm.next_state)
            and int(fact.target_serial) == int(arm.target_handler)
            and tuple(int(item) for item in fact.path_serials)
            == (int(modification.from_serial), int(modification.old_target))
            and tuple((int(left), int(right)) for left, right in fact.path_edges)
            == ((int(modification.from_serial), int(modification.old_target)),)
            and int(modification.from_serial) in path
            and int(modification.old_target) in path
            and path.index(int(modification.from_serial)) + 1
            == path.index(int(modification.old_target))
            and fact.partition_witness is not None
            and fact.partition_witness.state_identity == state_identity
            and int(fact.partition_witness.feeder_serial)
            == int(modification.old_target)
            and any(
                int(member.owner_serial) == int(modification.from_serial)
                and int(member.state_constant) == int(arm.next_state)
                for member in fact.partition_witness.members
            )
        )
    )
    if len(partition_matches) == 1:
        return ConditionalArmRouteForecast(
            modification,
            int(arm.next_state),
            int(arm.target_handler),
            partition_matches[0],
        )
    if partition_matches or decision_dag is None:
        return None
    route = _route_u32_state_through_decision_dag(
        int(arm.next_state), flow_graph, decision_dag,
        state_var_stkoff=state_var_stkoff, state_var_reg=state_var_reg,
        via_block=None,
    )
    if (
        route is None or int(route.target) != int(arm.target_handler)
        or int(arm.target_handler) not in route.certified_targets
        or not route.path_serials or len(route.path_serials) != len(route.path_anchors)
    ):
        return None
    target = flow_graph.get_block(int(arm.target_handler))
    if target is None:
        return None
    source_anchor = int(source.native_start_ea or source.start_ea)
    target_anchor = int(target.native_start_ea or target.start_ea)
    fact = SemanticRouteFact(
        kind=SemanticRouteFactKind.DECISION_DAG,
        owner_serial=int(arm.write_block), source_serial=int(arm.write_block),
        source_instruction_ea=write_ea, state_constant=int(arm.next_state),
        target_serial=int(arm.target_handler), owner_anchor_ea=source_anchor,
        target_anchor_ea=target_anchor, path_serials=(int(arm.write_block),),
        path_edges=(), decision_dag_witness=DecisionDagRouteWitness(
            state_identity, int(arm.next_state), int(route.entry_serial),
            int(route.path_anchors[0]), tuple(int(item) for item in route.path_serials),
            tuple(int(item) for item in route.path_anchors), tuple(
                item if isinstance(item, DecisionDagComparisonWitness)
                else DecisionDagComparisonWitness(serial, comparison, state_identity)
                for item in route.comparisons
                for serial, comparison in ((item.serial, item.comparison),)
            ),
            tuple(route.aliases),
            tuple(route.bridges),
        ),
        recovered_state_write=recovered_state_write,
    )
    return ConditionalArmRouteForecast(
        modification, int(arm.next_state), int(arm.target_handler), fact,
    )


def _redirect_identity(modification: object) -> tuple[type, int, int, int] | None:
    if type(modification) not in (RedirectGoto, RedirectBranch):
        return None
    return (
        type(modification), int(modification.from_serial),
        int(modification.old_target), int(modification.new_target),
    )


def _final_state_route_transitions(
    transitions: tuple[StateWriteTransition, ...],
    modifications: tuple[object, ...],
) -> tuple[StateWriteTransition, ...]:
    """Correlate recovered routes with the final operation set.

    Recovery contains draft rows that later normalization deliberately removes
    (most visibly a stale handler-owned self route replaced by a conditional
    lowering).  Canonical evidence must describe only operations the planner
    actually submits to the transaction.
    """

    selected: list[StateWriteTransition] = []
    for transition in transitions:
        if transition.target_handler is None or transition.is_return:
            continue
        sources = {
            int(transition.write_block),
            *(
                (int(transition.via_block),)
                if transition.via_block is not None
                else ()
            ),
        }
        target = int(transition.target_handler)
        matched = any(
            (
                type(modification) in {RedirectGoto, RedirectBranch}
                and int(modification.from_serial) in sources
                and int(modification.new_target) == target
            )
            or (
                type(modification) is ConvertToGoto
                and int(modification.block_serial) in sources
                and int(modification.goto_target) == target
            )
            or (
                type(modification) is EdgeRedirectViaPredSplit
                and int(modification.via_pred) in sources
                and int(modification.new_target) == target
            )
            or (
                type(modification) is LowerConditionalStateTransition
                and int(modification.source_serial) in sources
                and target
                in {
                    int(modification.false_target_serial),
                    int(modification.true_target_serial),
                }
            )
            for modification in modifications
        )
        if matched:
            selected.append(transition)
    return tuple(selected)


def _omit_nonexclusive_physical_delivery_drafts(
    flow_graph: FlowGraph,
    transitions: tuple[StateWriteTransition, ...],
) -> tuple[StateWriteTransition, ...]:
    """Withhold drafts that would globally retarget a shared delivery GOTO.

    A split physical state write may reach a pure ``via_block`` before the
    dispatcher.  That delivery is redirectable only when every one of its
    predecessors is represented by the same exhaustive physical-delivery
    receipt.  Until the patch vocabulary has a typed writer-edge operation, a
    delivery with any other predecessor is a proposal abstention: it must not
    reach either redirect planning or canonical-loss classification.
    """

    eligible: list[StateWriteTransition] = []
    for transition in transitions:
        fact = transition.semantic_route_fact
        physical = (
            transition.physical_state_write
            if transition.physical_state_write is not None
            else None if fact is None else fact.physical_state_write
        )
        if (
            fact is None
            or physical is None
            or physical.source_serial is None
            or int(physical.source_serial) == int(fact.source_serial)
        ):
            eligible.append(transition)
            continue
        delivery = flow_graph.get_block(int(fact.source_serial))
        writer_serial = int(physical.source_serial)
        if delivery is None or set(int(pred) for pred in delivery.preds) != {writer_serial}:
            continue
        eligible.append(transition)
    return tuple(eligible)


def _correlate_surviving_conditional_arm_forecasts(
    arm_modifications: tuple[object, ...],
    forecasts: tuple[ConditionalArmRouteForecast, ...],
    final_modifications: tuple[object, ...],
    *,
    flow_graph: FlowGraph | None = None,
) -> tuple[ConditionalArmRouteForecast, ...] | None:
    """Retain only exact arm operations surviving every later rewrite pass."""

    def _key_label(key: tuple[type, int, int, int]) -> str:
        source = (
            _format_block_label(flow_graph, key[1])
            if flow_graph is not None
            else "source"
        )
        return "%s:%s->%d" % (key[0].__name__, source, key[3])

    def _trace(reason: str) -> None:
        if logger.info_on:
            logger.info(
                "UNFLAT_ARM_CORRELATION_ABSTAIN reason=%s arm=%s forecasts=%s "
                "final=%s",
                reason,
                tuple(_key_label(key) for key in arm_keys),
                tuple(_key_label(key) for key in by_key),
                tuple(_key_label(key) for key in final_keys),
            )

    arm_keys = tuple(
        key for mod in arm_modifications if (key := _redirect_identity(mod)) is not None
    )
    final_keys = tuple(
        key for mod in final_modifications if (key := _redirect_identity(mod)) is not None
    )
    arm_counts = {key: arm_keys.count(key) for key in arm_keys}
    final_counts = {key: final_keys.count(key) for key in final_keys}
    # A final operation at the same source but a different typed identity is a
    # normalization/replacement drift, not a suppressed arm.
    final_sources = {
        int(mod.block_serial) if type(mod) is ConvertToGoto else int(mod.from_serial)
        for mod in final_modifications
        if type(mod) is ConvertToGoto or type(mod) in (RedirectGoto, RedirectBranch)
    }
    by_key: dict[tuple[type, int, int, int], list[ConditionalArmRouteForecast]] = {}
    for forecast in forecasts:
        key = _redirect_identity(forecast.modification)
        if key is None:
            _trace("forecast_identity")
            return None
        by_key.setdefault(key, []).append(forecast)
    if any(len(candidates) != 1 for candidates in by_key.values()):
        _trace("duplicate_forecast")
        return None
    if any(key not in arm_counts for key in by_key):
        _trace("forecast_not_arm")
        return None
    selected: list[ConditionalArmRouteForecast] = []
    for key, arm_count in arm_counts.items():
        if arm_count != 1:
            _trace("duplicate_arm")
            return None
        final_count = final_counts.get(key, 0)
        if final_count == 0:
            if key[1] in final_sources:
                _trace("source_replaced")
                return None
            continue
        if final_count != 1:
            _trace("duplicate_final")
            return None
        candidates = by_key.get(key, [])
        if len(candidates) != 1:
            _trace("surviving_arm_without_forecast")
            return None
        selected.append(candidates[0])
    return tuple(selected)


def _conditional_arm_reuses_transition_route(
    flow_graph: FlowGraph,
    forecast: ConditionalArmRouteForecast,
    transitions: tuple[StateWriteTransition, ...],
) -> bool:
    """Recognize one arm forecast for an already-selected physical redirect.

    This only coalesces a one-way source's exact same edge, state and target.
    Conditional branch arms and shared feeder paths retain separate ownership.
    The caller must additionally establish that both adapters selected the
    *same canonical proof reference* from the current evidence bundle.
    """

    modification = forecast.modification
    if type(modification) is not RedirectGoto:
        return False
    source = int(modification.from_serial)
    old_target = int(modification.old_target)
    block = flow_graph.get_block(source)
    if block is None or tuple(int(succ) for succ in block.succs) != (old_target,):
        return False
    matches = tuple(
        transition
        for transition in transitions
        if int(transition.write_block) == source
        and transition.via_block is None
        and transition.branch_arm is None
        and not transition.is_return
        and transition.next_state is not None
        and int(transition.next_state) == int(forecast.state_constant)
        and transition.target_handler is not None
        and int(transition.target_handler) == int(modification.new_target)
    )
    return len(matches) == 1


def _complete_local_semantic_route_facts(
    backedge_facts: tuple[SemanticRouteFact, ...],
    entry_fact: SemanticRouteFact | None,
    arm_facts: tuple[SemanticRouteFact, ...],
) -> tuple[SemanticRouteFact, ...] | None:
    """Join final local facts, deduplicating only byte-for-byte equal facts."""

    by_id: dict[str, SemanticRouteFact] = {}
    ordered: list[SemanticRouteFact] = []
    for fact in (*backedge_facts, *((entry_fact,) if entry_fact is not None else ()), *arm_facts):
        if fact.fact_id is None:
            if fact not in ordered:
                ordered.append(fact)
            continue
        existing = by_id.get(fact.fact_id)
        if existing is not None:
            if existing != fact:
                differing = tuple(
                    name for name in existing.__dataclass_fields__
                    if getattr(existing, name) != getattr(fact, name)
                )
                logger.warning(
                    "UNFLAT_FACT_JOIN reason=duplicate_fact_id fact_id=%s "
                    "left=%s:blk%d:blk%d@0x%X right=%s:blk%d:blk%d@0x%X fields=%s",
                    fact.fact_id,
                    existing.kind.value, int(existing.owner_serial), int(existing.source_serial), int(existing.source_instruction_ea),
                    fact.kind.value, int(fact.owner_serial), int(fact.source_serial), int(fact.source_instruction_ea), differing,
                )
                return None
            continue
        by_id[fact.fact_id] = fact
        ordered.append(fact)
    return tuple(ordered)


def _propose_partition_member_replacements(
    facts: tuple[SemanticRouteFact, ...],
    *,
    partition_table_facts: tuple[SemanticRouteFact, ...] = (),
) -> tuple[SemanticRouteFact, ...]:
    """Attach a typed substitution only for an exact final selected fact.

    A ``STATE_PARTITION`` fact publishes the immutable group certificate.  A
    stronger final route family may replace one member, but only the producer
    that selected both facts may propose that substitution.  Canonical evidence
    production validates the witness against the group; this helper never
    grants an allowance to an otherwise unrelated fact.
    """

    groups_by_member: dict[
        tuple[int, int], dict[str, tuple[StatePartitionGroupWitness, StatePartitionMemberWitness]]
    ] = {}
    conflicted_group_ids: set[str] = set()
    for fact in (*partition_table_facts, *facts):
        group = fact.partition_witness
        if fact.kind is not SemanticRouteFactKind.STATE_PARTITION or group is None:
            continue
        for member in group.members:
            member_groups = groups_by_member.setdefault(
                (int(member.owner_serial), int(member.state_constant)),
                {},
            )
            existing = member_groups.get(group.group_id)
            if group.group_id in conflicted_group_ids:
                continue
            if existing is None:
                member_groups[group.group_id] = (group, member)
            elif existing != (group, member):
                # A same-id disagreement is never an authority tie-break.
                member_groups.pop(group.group_id)
                conflicted_group_ids.add(group.group_id)

    exact_families = {
        SemanticRouteFactKind.DECISION_DAG,
        SemanticRouteFactKind.DISPATCHER_MAP,
        SemanticRouteFactKind.NATIVE_BOUND,
        SemanticRouteFactKind.STATE_CARRIER,
    }
    proposed: list[SemanticRouteFact] = []
    replacement_count = 0
    for fact in facts:
        if (
            fact.kind not in exact_families
            or fact.partition_member_replacement is not None
        ):
            proposed.append(fact)
            continue
        candidates = tuple(groups_by_member.get(
            (int(fact.owner_serial), int(fact.state_constant)),
            {},
        ).values())
        # Ambiguity is intentionally left unannotated: the canonical builder
        # will retain strict partition closure rather than guessing authority.
        if len(candidates) != 1:
            proposed.append(fact)
            continue
        group, member = candidates[0]
        proposed.append(replace(
            fact,
            partition_member_replacement=SemanticPartitionMemberReplacementWitness(
                group_id=group.group_id,
                owner_serial=member.owner_serial,
                state_identity=group.state_identity,
                state_constant=member.state_constant,
                target_serial=fact.target_serial,
                group=group,
            ),
        ))
        replacement_count += 1
    if facts or partition_table_facts:
        logger.debug(
            "UNFLAT_PARTITION_REPLACEMENT final_facts=%d certificates=%d proposed=%d",
            len(facts),
            len(partition_table_facts),
            replacement_count,
        )
    return tuple(proposed)


def _route_proof_matches_local_fact_family(
    fact: SemanticRouteFact,
    proof: SemanticRouteProof,
) -> bool:
    """Keep a local proposal bound to the proof family it actually minted.

    Two independently valid proposals may describe the same physical write,
    state, and destination.  In particular, a bootstrap corridor and the
    finalized entry dispatcher-map adapter can share every structural
    coordinate.  Their typed proof kinds remain distinct authority subjects;
    structural equality must not make the selector ambiguous.
    """

    return proof.proof_kind is semantic_route_proof_kind_for_fact(fact)


def _bind_same_snapshot_local_fact_anchors(
    flow_graph: FlowGraph,
    facts: tuple[SemanticRouteFact, ...],
    *,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
) -> tuple[SemanticRouteFact, ...] | None:
    """Canonicalize selected proposal anchors against one live source catalogue.

    Recovery facts retain their local serials and typed source coordinates.
    Most facts bind one exact instruction. A state-transform fact instead binds
    the start of its exact multi-instruction transform corridor, as recorded by
    ``ExactStateTransformFeeder``; that coordinate must belong to the source
    block's immutable native range.
    Only the anchors which are otherwise snapshot-start proposals are rebound to
    the exact stable identities already validated for this source snapshot.
    Every serial participating in the selected fact and its decision-DAG witness
    must be a current native block with exactly matching instruction origins.
    """

    def native_ref(serial: int) -> NativeBlockRef | None:
        block = flow_graph.get_block(int(serial))
        ref = block_refs_by_serial.get(int(serial))
        if block is None:
            logger.warning(
                "UNFLAT_FACT_BIND reason=missing_source_block serial=blk%d",
                int(serial),
            )
            return None
        if type(ref) is not NativeBlockRef:
            logger.warning(
                "UNFLAT_FACT_BIND reason=non_native_source_identity block=%s ref_type=%s",
                _format_block_label(flow_graph, int(serial)),
                type(ref).__name__,
            )
            return None
        try:
            origins = frozenset(native_instruction_origins(block))
        except (TypeError, ValueError):
            logger.warning(
                "UNFLAT_FACT_BIND reason=invalid_instruction_origins block=%s",
                _format_block_label(flow_graph, int(serial)),
            )
            return None
        if ref.identity.exact_instruction_eas != origins:
            logger.warning(
                "UNFLAT_FACT_BIND reason=identity_origin_mismatch block=%s "
                "catalog_count=%d observed_count=%d",
                _format_block_label(flow_graph, int(serial)),
                len(ref.identity.exact_instruction_eas),
                len(origins),
            )
            return None
        return ref

    rebound: list[SemanticRouteFact] = []
    for fact in facts:
        owner_ref = native_ref(fact.owner_serial)
        source_ref = native_ref(fact.source_serial)
        target_ref = native_ref(fact.target_serial)
        exact_instruction_coordinate = bool(
            source_ref is not None
            and int(fact.source_instruction_ea)
            in source_ref.identity.exact_instruction_eas
        )
        transform = fact.transform_witness
        exact_transform_corridor_coordinate = bool(
            fact.kind is SemanticRouteFactKind.STATE_TRANSFORM
            and type(transform) is ExactStateTransformFeeder
            and int(fact.owner_serial) == int(fact.source_serial)
            and int(transform.source_serial) == int(fact.source_serial)
            and int(transform.source_ea) == int(fact.source_instruction_ea)
            and source_ref is not None
            and source_ref.identity.native_ranges.contains(
                int(fact.source_instruction_ea)
            )
        )
        if (
            owner_ref is None
            or source_ref is None
            or target_ref is None
            or not (
                exact_instruction_coordinate
                or exact_transform_corridor_coordinate
            )
        ):
            logger.warning(
                "UNFLAT_FACT_BIND reason=fact_coordinate_mismatch kind=%s "
                "owner=%s source=%s@0x%X target=%s",
                fact.kind.value,
                _format_block_label(flow_graph, int(fact.owner_serial)),
                _format_block_label(flow_graph, int(fact.source_serial)),
                int(fact.source_instruction_ea),
                _format_block_label(flow_graph, int(fact.target_serial)),
            )
            return None
        witness = fact.decision_dag_witness
        if witness is not None:
            path_refs = tuple(native_ref(serial) for serial in witness.path_serials)
            comparison_refs = tuple(
                native_ref(comparison.serial) for comparison in witness.comparisons
            )
            bridge_refs = tuple(
                native_ref(bridge.node_serial) for bridge in witness.bridges
            )
            alias_refs = tuple(
                native_ref(serial)
                for alias in witness.aliases
                for serial in alias
            )
            handoff_ref = (
                None
                if witness.handoff_dispatcher_serial is None
                else native_ref(witness.handoff_dispatcher_serial)
            )
            if (
                any(ref is None for ref in (*path_refs, *comparison_refs, *bridge_refs, *alias_refs))
                or (witness.handoff_dispatcher_serial is not None and handoff_ref is None)
            ):
                return None
            rebound_bridges = tuple(
                replace(
                    bridge,
                    node_anchor_ea=stable_block_identity_semantic_anchor(ref.identity),
                )
                for bridge, ref in zip(witness.bridges, bridge_refs, strict=True)
            )
            witness = replace(
                witness,
                entry_anchor_ea=stable_block_identity_semantic_anchor(path_refs[0].identity),
                path_anchors=tuple(
                    stable_block_identity_semantic_anchor(ref.identity)
                    for ref in path_refs
                ),
                bridges=rebound_bridges,
                handoff_dispatcher_anchor_ea=(
                    None
                    if handoff_ref is None
                    else stable_block_identity_semantic_anchor(handoff_ref.identity)
                ),
            )
        rebound.append(replace(
            fact,
            target_anchor_ea=stable_block_identity_semantic_anchor(target_ref.identity),
            decision_dag_witness=witness,
        ))
    return tuple(rebound)


def _reobserve_source_dag_comparisons(
    flow_graph,
    facts: tuple[SemanticRouteFact, ...],
    *,
    state_identity: StorageIdentity,
) -> tuple[SemanticRouteFact, ...] | None:
    """Rebind CALLS topology to the immutable GLBOPT1 source namespace.

    A recovered decision DAG may originate in an earlier maturity.  Its
    comparison rows are topology/constant proposals only; canonical evidence
    is minted solely from the exact current source comparison observations.
    """
    rebound: list[SemanticRouteFact] = []
    for fact in facts:
        def reject(reason: str, coordinate: object = None) -> None:
            logger.warning(
                "UNFLAT_REOBSERVE reason=%s kind=%s owner=blk%d source=blk%d@0x%X coordinate=%s",
                reason, fact.kind.value, int(fact.owner_serial), int(fact.source_serial),
                int(fact.source_instruction_ea), coordinate,
            )
        witness = fact.decision_dag_witness
        if witness is None:
            rebound.append(fact)
            continue
        path_indexes = {
            int(serial): index
            for index, serial in enumerate(witness.path_serials)
        }
        bridges = tuple(witness.bridges)
        if (
            any(int(bridge.node_serial) not in path_indexes for bridge in bridges)
            or tuple(sorted(bridges, key=lambda bridge: path_indexes[int(bridge.node_serial)]))
            != bridges
        ):
            reject("bridge_order", witness.path_serials)
            return None
        namespace_map = {witness.state_identity: state_identity}
        rebound_bridges = []
        for proposed_bridge in bridges:
            expected_source = namespace_map.get(proposed_bridge.source_identity)
            if expected_source is None:
                reject("bridge_namespace", proposed_bridge.node_serial)
                return None
            current_bridge = exact_u32_xdu_namespace_bridge(
                flow_graph,
                int(proposed_bridge.node_serial),
                source_identity=expected_source,
            )
            if (
                current_bridge is None
                or current_bridge.node_serial != proposed_bridge.node_serial
                or current_bridge.node_anchor_ea != proposed_bridge.node_anchor_ea
                or current_bridge.instruction_ea != proposed_bridge.instruction_ea
                or current_bridge.source_width != proposed_bridge.source_width
                or current_bridge.result_width != proposed_bridge.result_width
                or current_bridge.result_identity != proposed_bridge.result_identity
            ):
                reject("bridge_mismatch", proposed_bridge.node_serial)
                return None
            mapped_result = namespace_map.get(proposed_bridge.result_identity)
            if (
                mapped_result is not None
                and mapped_result != current_bridge.result_identity
            ):
                reject("bridge_result_conflict", proposed_bridge.node_serial)
                return None
            namespace_map[proposed_bridge.result_identity] = current_bridge.result_identity
            rebound_bridges.append(current_bridge)
        comparisons: list[DecisionDagComparisonWitness] = []
        for proposed in witness.comparisons:
            expected_identity = namespace_map.get(proposed.state_identity)
            if expected_identity is None:
                reject("comparison_namespace", proposed.serial)
                return None
            current = current_u32_route_comparison(
                flow_graph,
                int(proposed.serial),
                expected_identities=frozenset({expected_identity}),
            )
            if current is None:
                reject("comparison_missing", proposed.serial)
                return None
            comparison, current_identity, _block_ea, _branch_ea = current
            if (
                comparison.op != proposed.comparison.op
                or int(comparison.const) != int(proposed.comparison.const)
                or int(comparison.true_target) != int(proposed.comparison.true_target)
                or int(comparison.false_target) != int(proposed.comparison.false_target)
            ):
                reject("comparison_topology", proposed.serial)
                return None
            comparisons.append(DecisionDagComparisonWitness(
                int(proposed.serial), comparison, current_identity,
            ))
        rebound.append(replace(
            fact,
            decision_dag_witness=replace(
                witness,
                state_identity=state_identity,
                comparisons=tuple(comparisons),
                bridges=tuple(rebound_bridges),
            ),
        ))
    return tuple(rebound)


@dataclass(frozen=True, slots=True)
class _FinalLocalSemanticRouteFactStream:
    """The single rebound fact stream used by production and selection."""

    facts: tuple[SemanticRouteFact, ...]
    backedge_facts: tuple[SemanticRouteFact, ...]
    entry_fact: SemanticRouteFact | None
    arm_forecasts: tuple[ConditionalArmRouteForecast, ...]


def _rebind_authority_transition_facts(
    transitions: tuple[StateWriteTransition, ...],
    proposed_facts: tuple[SemanticRouteFact, ...],
    rebound_facts: tuple[SemanticRouteFact, ...],
) -> tuple[StateWriteTransition, ...] | None:
    """Replace selected transition proposals with the exact final fact stream."""

    if not (
        len(transitions) == len(proposed_facts) == len(rebound_facts)
    ):
        return None
    rebound: list[StateWriteTransition] = []
    for transition, proposed, canonical in zip(
        transitions, proposed_facts, rebound_facts, strict=True,
    ):
        if (
            transition.semantic_route_fact != proposed
            and replace(
                proposed,
                partition_member_replacement=None,
            ) != transition.semantic_route_fact
        ):
            return None
        proposed_subject = (
            proposed.kind,
            proposed.owner_serial,
            proposed.source_serial,
            proposed.source_instruction_ea,
            proposed.state_constant,
            proposed.target_serial,
            proposed.path_serials,
            proposed.path_edges,
            proposed.fact_id,
            proposed.transform_witness,
            proposed.carrier_witness,
            proposed.partition_witness,
            proposed.partition_member_replacement,
            proposed.partition_switch_table_witness,
            proposed.bootstrap_witness,
            proposed.recovered_state_write,
            proposed.physical_state_write,
        )
        canonical_subject = (
            canonical.kind,
            canonical.owner_serial,
            canonical.source_serial,
            canonical.source_instruction_ea,
            canonical.state_constant,
            canonical.target_serial,
            canonical.path_serials,
            canonical.path_edges,
            canonical.fact_id,
            canonical.transform_witness,
            canonical.carrier_witness,
            canonical.partition_witness,
            canonical.partition_member_replacement,
            canonical.partition_switch_table_witness,
            canonical.bootstrap_witness,
            canonical.recovered_state_write,
            canonical.physical_state_write,
        )
        preannotation_partition_replacement = (
            proposed.partition_member_replacement is None
            and canonical.partition_member_replacement is not None
            and replace(canonical, partition_member_replacement=None) == proposed
        )
        if (
            canonical_subject != proposed_subject
            and not preannotation_partition_replacement
        ):
            return None
        rebound.append(replace(
            transition,
            semantic_route_fact=canonical,
        ))
    return tuple(rebound)


def _final_local_semantic_route_facts(
    local_route_facts: tuple[SemanticRouteFact, ...],
    held_entry_fact: SemanticRouteFact | None,
    surviving_arm_forecasts: tuple[ConditionalArmRouteForecast, ...],
    *,
    flow_graph: FlowGraph,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    state_identity: StorageIdentity,
    partition_table_facts: tuple[SemanticRouteFact, ...] = (),
) -> _FinalLocalSemanticRouteFactStream | None:
    """Bind and join the one typed fact stream consumed by every later gate."""

    bound_backedges = _bind_same_snapshot_local_fact_anchors(
        flow_graph, local_route_facts, block_refs_by_serial=block_refs_by_serial,
    )
    bound_entry = (
        None
        if held_entry_fact is None
        else _bind_same_snapshot_local_fact_anchors(
            flow_graph, (held_entry_fact,), block_refs_by_serial=block_refs_by_serial,
        )
    )
    bound_arms = _bind_same_snapshot_local_fact_anchors(
        flow_graph,
        tuple(forecast.route_fact for forecast in surviving_arm_forecasts),
        block_refs_by_serial=block_refs_by_serial,
    )
    if (
        bound_backedges is None
        or bound_entry is None and held_entry_fact is not None
        or bound_arms is None
    ):
        logger.warning(
            "UNFLAT_FACT_BIND reason=final_stream_binding_failed "
            "backedges=%s entry=%s arms=%s",
            "rejected" if bound_backedges is None else len(bound_backedges),
            (
                "rejected"
                if bound_entry is None and held_entry_fact is not None
                else 0 if bound_entry is None else len(bound_entry)
            ),
            "rejected" if bound_arms is None else len(bound_arms),
        )
        return None

    rebound_backedges = _reobserve_source_dag_comparisons(
        flow_graph, bound_backedges, state_identity=state_identity,
    )
    rebound_entry = (
        None
        if bound_entry is None
        else _reobserve_source_dag_comparisons(
            flow_graph, bound_entry, state_identity=state_identity,
        )
    )
    rebound_arms = _reobserve_source_dag_comparisons(
        flow_graph, bound_arms, state_identity=state_identity,
    )
    if (
        rebound_backedges is None
        or rebound_entry is None and bound_entry is not None
        or rebound_arms is None
    ):
        return None

    joined = _complete_local_semantic_route_facts(
        rebound_backedges,
        None if rebound_entry is None else rebound_entry[0],
        rebound_arms,
    )
    if joined is None:
        return None
    joined = _propose_partition_member_replacements(
        joined,
        partition_table_facts=partition_table_facts,
    )

    def selected_fact_for(
        original: SemanticRouteFact,
    ) -> SemanticRouteFact | None:
        matches = tuple(
            candidate
            for candidate in joined
            if (
                candidate == original
                or replace(candidate, partition_member_replacement=None) == original
            )
        )
        return matches[0] if len(matches) == 1 else None

    selected_backedges = tuple(selected_fact_for(fact) for fact in rebound_backedges)
    selected_entry = (
        None
        if rebound_entry is None
        else selected_fact_for(rebound_entry[0])
    )
    selected_arms = tuple(selected_fact_for(fact) for fact in rebound_arms)
    if (
        any(fact is None for fact in selected_backedges)
        or rebound_entry is not None and selected_entry is None
        or any(fact is None for fact in selected_arms)
    ):
        return None
    rebound_backedges = tuple(selected_backedges)
    rebound_entry = None if selected_entry is None else (selected_entry,)
    rebound_arms = tuple(selected_arms)
    if not joined:
        logger.warning(
            "UNFLAT_FACT_JOIN reason=empty backedge=%d entry=%d arms=%d",
            len(local_route_facts), int(held_entry_fact is not None), len(surviving_arm_forecasts),
        )
    # Conditional-arm proof selection must consume the identical immutable
    # facts which canonical production used.  Keeping pre-bind proposal facts
    # here would reintroduce a second anchor namespace at the adapter boundary.
    bound_forecasts = tuple(
        replace(forecast, route_fact=fact)
        for forecast, fact in zip(surviving_arm_forecasts, rebound_arms, strict=True)
    )
    return _FinalLocalSemanticRouteFactStream(
        facts=joined,
        backedge_facts=rebound_backedges,
        entry_fact=None if rebound_entry is None else rebound_entry[0],
        arm_forecasts=bound_forecasts,
    )


def _prepare_final_local_evidence_inputs(
    local_route_facts: tuple[SemanticRouteFact, ...],
    entry_fact: SemanticRouteFact | None,
) -> tuple[tuple[SemanticRouteFact, ...], SemanticRouteFact | None]:
    """Preserve held local inputs verbatim until the sole final fact join."""

    return local_route_facts, entry_fact


def _hold_local_route_facts(
    route_facts: tuple[SemanticRouteFact | None, ...],
) -> tuple[SemanticRouteFact, ...]:
    """Hold every validated non-return fact for the final local evidence join."""

    return tuple(fact for fact in route_facts if fact is not None)


def _filter_conditional_arm_pair_for_suppressed_sources(
    arm_modifications: tuple[object, ...],
    forecasts: tuple[ConditionalArmRouteForecast, ...],
    suppressed_sources: frozenset[int],
) -> tuple[tuple[object, ...], tuple[ConditionalArmRouteForecast, ...]] | None:
    """Filter guarded arms and their forecasts as one exact-operation pair."""

    arm_keys = {_redirect_identity(modification) for modification in arm_modifications}
    if None in arm_keys:
        return None
    for forecast in forecasts:
        key = _redirect_identity(forecast.modification)
        if key is None or key not in arm_keys:
            return None
    return (
        tuple(
            modification
            for modification in arm_modifications
            if int(modification.from_serial) not in suppressed_sources
        ),
        tuple(
            forecast
            for forecast in forecasts
            if int(forecast.modification.from_serial) not in suppressed_sources
        ),
    )


def _build_conditional_arm_redirects_with_forecasts(
    flow_graph,
    dispatcher,
    handler_transitions: tuple[HandlerTransition, ...],
    *,
    dispatcher_entry_serial: int | None,
    existing: set[tuple[int, int]],
    existing_sources: set[int] | None = None,
    is_indirect: bool = False,
    carrier_via_blocks: set[int] | None = None,
    protected_feeder_blocks: set[int] | None = None,
    infer_unmatched_returns: bool = True,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
    decision_dag: DecisionDag | None = None,
    partition_table_facts: tuple[SemanticRouteFact, ...] = (),
) -> tuple[list[object], tuple[ConditionalArmRouteForecast, ...]]:
    """Emit per-arm redirects for conditional handlers, anchored on the branch.

    The back-edge model (:func:`build_state_write_redirects`) anchors on the
    dispatcher's predecessors and resolves each as a single ``write_block ->
    route(state)`` edge.  When a handler 2-way-branches to two distinct
    next-states *through a single shared back-edge write block* (the flattened
    conditional-state shape: ``state = select(cond, A, B)`` lowered as
    ``branch_block`` selecting two arms that converge on one write block), the
    global fold of that shared block collapses to the handler's OWN incoming
    state -> ``route`` is the handler itself -> a self-loop / 2-cycle, dropping
    BOTH real arms.  The recovered graph then fragments and forward reachability
    collapses (the ``5/44`` symptom).

    :func:`recover_handler_transitions` carries the full multi-arm model
    (``HandlerTransition.arms``), each arm naming the selecting ``branch_block``,
    the path it takes, and its (correctly per-path-folded) ``next_state``.  For a
    conditional handler this pass redirects the SELECTING BRANCH's two successor
    edges -- ``branch_block -> arm_succ`` re-pointed onto ``route(arm.next_state)``
    -- bypassing the shared write block entirely.  Control flow now leaves the
    handler's branch straight to each correct next handler; the dead shared state
    write is DCE'd with the dispatcher.

    When a conditional handler's arms instead live on *distinct* write blocks
    (each its own dispatcher predecessor), the back-edge model already resolves
    both correctly; two vetoes keep this pass from touching them: the ``existing``
    veto (keyed on the source edge) skips an edge already redirected, and the
    ``existing_sources`` veto skips a shared-EXIT branch redirect whose per-arm
    glue block (``_arm_branch_successor``) is already a back-edge redirect source.
    The second veto is what keeps the pass from severing a fall-through arm whose
    glue block the predecessor-partitioned model already wired (Tigress
    ``local_state & 1``).  Strictly additive: only emits edges the back-edge model
    did not.

    INDIRECT-only (ticket llr-m9r4): the ``existing_sources`` shared-EXIT veto is
    gated behind ``is_indirect``.  It recovered the Tigress INDIRECT_JUMP switch
    but skipped a legitimate redirect on equality-chain / switch profiles (hodur),
    regressing their goldens.  When ``is_indirect`` is False this pass behaves
    exactly as before the gap2 change (only the ``existing`` source-edge veto
    applies inside ``_add``).

    Carrier veto (ticket llr-mra1): when an arm's successor feeds a shared
    *carrier* via_block -- a block holding the function's live return value that
    the back-edge model keeps on the return path (see
    :func:`_carrier_return_via_routes`) -- ``_succ_reaches_carrier`` defers this
    branch-anchored redirect so the carrier is not bypassed.  ``carrier_via_blocks``
    is empty for every non-carrier shape, leaving those byte-identical.

    Materialized computed-goto dispatchers can have handler arms whose state
    target is not yet proven.  Such an unmatched arm must remain on its original
    edge: treating ``next_state is None`` as a return can redirect a live body
    arm to the function exit and make the body disappear under DCE.  Callers for
    that profile set ``infer_unmatched_returns=False``; the default preserves the
    established stack-state behavior byte-for-byte.

    """
    disp = int(dispatcher_entry_serial) if dispatcher_entry_serial is not None else None
    if disp is None:
        return [], ()
    dispatcher_block = flow_graph.get_block(disp)
    dispatcher_children = (
        {int(successor) for successor in dispatcher_block.succs}
        if dispatcher_block is not None
        else set()
    )
    default_target = dispatcher.default_target
    sources = existing_sources if existing_sources is not None else set()
    carriers = {int(b) for b in (carrier_via_blocks or ())}
    protected_feeders = {int(b) for b in (protected_feeder_blocks or ())}
    mods: list[object] = []
    candidate_order: list[tuple[str, int, int]] = []
    candidate_new_targets: dict[tuple[str, int, int], set[int]] = {}
    candidate_mods: dict[tuple[str, int, int], object] = {}
    candidate_arms: dict[tuple[str, int, int], list[TransitionArm]] = {}

    def _succ_reaches_carrier(succ: int) -> bool:
        """``True`` if the arm successor is a 1-way feeder into a carrier via_block.

        The carrier-preserving back-edge model owns the ``feeder -> via_block``
        edges of a shared carrier block: it keeps the return arm's edge intact (so
        the carrier write -- the function's return value -- executes) and bypasses
        the loop-continue feeders.  The branch-anchored redirect here would instead
        re-point the SELECTING branch straight past the feeder AND the carrier
        block, dropping the carrier on the return path -- so defer to the back-edge
        model whenever this arm's successor feeds a carrier via_block.
        """
        if not carriers:
            return False
        s_block = flow_graph.get_block(int(succ))
        if s_block is None:
            return False
        s_succs = tuple(int(x) for x in s_block.succs)
        return s_block.nsucc == 1 and s_succs and int(s_succs[0]) in carriers

    def _add(src: int, old: int, new: int | None, arm: TransitionArm) -> None:
        if new is None or int(old) == int(new):
            return
        if int(src) in protected_feeders:
            return  # predecessor-local clone owns this shared state feeder
        if (int(src), int(old)) in existing:
            return  # back-edge model owns this source edge
        src_block = flow_graph.get_block(int(src))
        if src_block is None:
            return
        two_way = src_block.nsucc == 2
        edge_key = ("B" if two_way else "G", int(src), int(old))
        new_targets = candidate_new_targets.setdefault(edge_key, set())
        if int(new) in new_targets:
            return
        if not new_targets:
            candidate_order.append(edge_key)
        new_targets.add(int(new))
        if two_way:
            mod = RedirectBranch(
                from_serial=int(src), old_target=int(old), new_target=int(new)
            )
        else:
            mod = RedirectGoto(
                from_serial=int(src), old_target=int(old), new_target=int(new)
            )
        candidate_mods[edge_key] = mod
        candidate_arms.setdefault(edge_key, []).append(arm)

    for handler in handler_transitions:
        if not handler.is_conditional:
            continue
        write_blocks = {
            int(a.write_block) for a in handler.arms if a.write_block is not None
        }
        shared_write_block = len(write_blocks) == 1
        shared_arm_cuts: tuple[tuple[int, int], ...] | None = None
        if shared_write_block:
            shared_arm_cuts = _shared_write_arm_cuts(
                flow_graph,
                tuple(handler.arms),
                shared_write_block=next(iter(write_blocks)),
                dispatcher_entry_serial=disp,
                state_var_stkoff=state_var_stkoff,
                state_var_reg=state_var_reg,
            )
            if not shared_arm_cuts:
                # The arm group is fragment-atomic: a shared suffix with an
                # unclassified effect, a converged pre-write path, or no unique
                # one-way cut means no sibling arm may be redirected.
                if logger.info_on:
                    logger.info(
                        "unflat conditional-arm: abstain shared handler=%s "
                        "write_block=%s reason=shared_suffix_or_cut_unproven",
                        _format_block_label(flow_graph, handler.handler),
                        _format_block_label(flow_graph, next(iter(write_blocks))),
                    )
                continue
        for arm_index, arm in enumerate(handler.arms):
            if not infer_unmatched_returns and arm.next_state is None:
                continue
            new = default_target if arm.is_return else arm.target_handler
            if shared_write_block and arm.branch_block is not None:
                if shared_arm_cuts is not None:
                    try:
                        cut_source, cut_target = shared_arm_cuts[arm_index]
                    except (ValueError, IndexError):
                        # This should be unreachable because the helper returns
                        # one cut per arm, but fail closed if a duck-typed caller
                        # supplies a non-stable arm sequence.
                        continue
                    new = default_target if arm.is_return else arm.target_handler
                    _add(cut_source, cut_target, new, arm)
                    continue
                # Both arms reach the dispatcher through one *shared exit* block
                # (``arm.write_block`` is the scan boundary, not the state-write
                # site).  When each arm flows through its OWN per-arm glue block
                # -- a distinct dispatcher predecessor the back-edge /
                # predecessor-partitioned model already split (``glue ->
                # route(next_state)``) -- the branch-anchored redirect is both
                # redundant and harmful: it retargets the selecting branch's
                # *fall-through* edge, which ``BLOCK_TARGET_CHANGE`` cannot express
                # (it retargets only the conditional jump arm), severing the
                # fall-through arm to the shared return and orphaning the real
                # next handler (the Tigress ``local_state & 1`` ODD-arm drop).
                # Defer to the back-edge model whenever it already wired this
                # arm's glue block.
                # INDIRECT-only (ticket llr-m9r4): the shared-EXIT ``existing_sources``
                # veto recovered the Tigress ``local_state & 1`` switch but skipped a
                # legitimate redirect for equality-chain / switch profiles (hodur),
                # regressing their goldens.  Gate the shared-EXIT skip to the indirect
                # caller; non-indirect profiles fall back to the original ``existing``
                # veto inside ``_add`` exactly as before the gap2 change.
                old = _arm_branch_successor(arm)
                if is_indirect and old is not None and int(old) in sources:
                    continue
                # Carrier-preserving back-edge split owns this arm: its successor
                # feeds a shared via_block that carries a live non-state write the
                # split clones.  A branch-anchored redirect here would bypass that
                # carrier block -- defer to the split.
                if old is not None and _succ_reaches_carrier(int(old)):
                    continue
                # Edge-specific shared-write split: the back-edge model already
                # rewired this arm successor into the arm's shared write block
                # (``old -> arm.write_block``).  A branch redirect from the
                # selector to ``old`` would be redundant, and can target the
                # fall-through edge that the backend cannot express as a branch
                # target change.  Keep the actual write-anchor route instead.
                if (
                    old is not None
                    and arm.write_block is not None
                    and (int(old), int(arm.write_block)) in existing
                ):
                    continue
                if old is not None:
                    _add(int(arm.branch_block), int(old), new, arm)
                continue
            # Distinct write blocks per arm: each is its own dispatcher
            # predecessor; only fill in arms the back-edge model left unredirected.
            # A computed-goto BST can enter one of the dispatch root's two
            # range-navigation children after a unique per-arm glue block. The
            # distant scan boundary is then shared and is not a direct root
            # predecessor. Redirect the unique glue edge instead: its semantic
            # writes still execute, while the state-dependent routing spine is
            # bypassed with the arm's proven target.
            arm_successor = _arm_branch_successor(arm)
            if arm.branch_block is not None and arm_successor is not None:
                arm_block = flow_graph.get_block(int(arm_successor))
                if arm_block is not None:
                    arm_succs = tuple(int(successor) for successor in arm_block.succs)
                    arm_preds = tuple(
                        int(predecessor) for predecessor in arm_block.preds
                    )
                    if (
                        len(arm_succs) == 1
                        and arm_succs[0] in dispatcher_children
                        and arm_preds == (int(arm.branch_block),)
                    ):
                        _add(int(arm_successor), arm_succs[0], new, arm)
                        continue
            wb = arm.write_block
            if wb is None:
                continue
            wb_block = flow_graph.get_block(int(wb))
            if wb_block is None or disp not in tuple(int(s) for s in wb_block.succs):
                continue
            path = tuple(int(serial) for serial in arm.ordered_path)
            if len(path) >= 2 and path[-1] == int(wb):
                owner = flow_graph.get_block(path[-2])
                if (
                    (path[-2], int(wb)) in existing
                    and owner is not None
                    and int(wb) in tuple(int(target) for target in owner.succs)
                    and path[-2] in tuple(int(pred) for pred in wb_block.preds)
                ):
                    # The back-edge model already owns this physical arm's
                    # writer-to-feeder edge. Retargeting the shared feeder
                    # would also change its unrelated incoming partitions.
                    continue
            _add(int(wb), disp, new, arm)
    forecasts: list[ConditionalArmRouteForecast] = []
    for edge_key in candidate_order:
        targets = candidate_new_targets.get(edge_key, set())
        if len(targets) != 1:
            kind, src, old = edge_key
            logger.debug(
                "suppressing conflicting conditional arm redirects: kind=%s src=%s old=%s targets=%s",
                kind,
                src,
                old,
                sorted(targets),
            )
            continue
        mod = candidate_mods.get(edge_key)
        if mod is not None:
            arms = candidate_arms.get(edge_key, ())
            if len(arms) == 1 and (
                decision_dag is not None or partition_table_facts
            ):
                forecast = _conditional_arm_route_forecast(
                    mod, arms[0], flow_graph, decision_dag,
                    state_var_stkoff=state_var_stkoff, state_var_reg=state_var_reg,
                    partition_table_facts=partition_table_facts,
                    dispatcher_serial=dispatcher_entry_serial,
                )
                if forecast is not None:
                    mods.append(mod)
                    forecasts.append(forecast)
                elif logger.info_on:
                    arm = arms[0]
                    logger.info(
                        "UNFLAT_ARM_FORECAST_ABSTAIN source=%s old=%s new=%s "
                        "handler=%s branch=%s write=%s exit=%s path=%s",
                        _format_block_label(flow_graph, int(mod.from_serial)),
                        _format_block_label(flow_graph, int(mod.old_target)),
                        _format_block_label(flow_graph, int(mod.new_target)),
                        "none" if not arm.ordered_path else _format_block_label(flow_graph, int(arm.ordered_path[0])),
                        "none" if arm.branch_block is None else _format_block_label(flow_graph, int(arm.branch_block)),
                        "none" if arm.write_block is None else _format_block_label(flow_graph, int(arm.write_block)),
                        "none" if arm.exit_block is None else _format_block_label(flow_graph, int(arm.exit_block)),
                        tuple(
                            _format_block_label(flow_graph, int(serial))
                            for serial in arm.ordered_path
                        ),
                    )
            elif len(arms) != 1 and (decision_dag is not None or partition_table_facts):
                if logger.info_on:
                    logger.info(
                        "UNFLAT_ARM_FORECAST_ABSTAIN source=%s old=%s new=%s "
                        "reason=arm_occurrence_count arms=%s",
                        _format_block_label(flow_graph, int(mod.from_serial)),
                        _format_block_label(flow_graph, int(mod.old_target)),
                        _format_block_label(flow_graph, int(mod.new_target)),
                        tuple(
                            (
                                "none" if not arm.ordered_path else _format_block_label(flow_graph, int(arm.ordered_path[0])),
                                "none" if arm.branch_block is None else _format_block_label(flow_graph, int(arm.branch_block)),
                                "none" if arm.write_block is None else _format_block_label(flow_graph, int(arm.write_block)),
                                "none" if arm.exit_block is None else _format_block_label(flow_graph, int(arm.exit_block)),
                                arm.next_state,
                                arm.target_handler,
                                tuple(
                                    _format_block_label(flow_graph, int(serial))
                                    for serial in arm.ordered_path
                                ),
                            )
                            for arm in arms
                        ),
                    )
            else:
                mods.append(mod)
    return mods, tuple(forecasts)


def build_conditional_arm_redirects(
    flow_graph,
    dispatcher,
    handler_transitions: tuple[HandlerTransition, ...],
    *,
    dispatcher_entry_serial: int | None,
    existing: set[tuple[int, int]],
    existing_sources: set[int] | None = None,
    is_indirect: bool = False,
    carrier_via_blocks: set[int] | None = None,
    infer_unmatched_returns: bool = True,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
) -> list[object]:
    """Compatibility projection of conditional-arm modifications only."""
    modifications, _forecasts = _build_conditional_arm_redirects_with_forecasts(
        flow_graph,
        dispatcher,
        handler_transitions,
        dispatcher_entry_serial=dispatcher_entry_serial,
        existing=existing,
        existing_sources=existing_sources,
        is_indirect=is_indirect,
        carrier_via_blocks=carrier_via_blocks,
        infer_unmatched_returns=infer_unmatched_returns,
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    )
    return modifications


def _recover_initial_state(
    flow_graph,
    transitions: tuple[StateWriteTransition, ...],
    dispatcher_entry_serial: int,
    pre_header_serial: int | None,
    *,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
) -> int | None:
    """Derive the initial dispatcher state from the prologue's state-write fold.

    The prologue (function entry -> dispatcher, no back-edge) is a dispatcher
    predecessor, so :func:`recover_state_write_transitions` already folded its
    next-state. Identify the prologue structurally (reachable from the function
    entry without passing through the dispatcher) and return its resolved,
    non-return next-state -- the state the function is in on first dispatch.
    Matches both a direct write (``write_block``) and a bypassed pure-glue
    prologue (``via_block``). Returns None when the prologue state did not fold.
    """
    prologue_preds = {
        int(p)
        for p in _dispatcher_entry_preds(
            flow_graph, dispatcher_entry_serial, pre_header_hint=pre_header_serial
        )
    }
    if not prologue_preds:
        return None
    for t in transitions:
        if t.next_state is None or t.is_return:
            continue
        wb = int(t.write_block)
        vb = int(t.via_block) if t.via_block is not None else None
        if wb in prologue_preds or (vb is not None and vb in prologue_preds):
            return int(t.next_state)

    # A materialized comparison tree can place pure routing blocks between the
    # prologue's state write and the recovered dispatcher entry.  Transition
    # recovery intentionally scans dispatcher back-edges, so that earlier entry
    # write may not appear in ``transitions``.  Walk backwards only through the
    # entry-reachable prefix (the dispatcher is a cut) and require every path's
    # first state write to prove the same constant.
    if state_var_stkoff is None and state_var_reg is None:
        return None

    entry_prefix = _entry_prefix_blocks(flow_graph, dispatcher_entry_serial)
    pending = [(serial, frozenset()) for serial in sorted(prologue_preds)]
    constants: set[int] = set()
    while pending:
        serial, path = pending.pop()
        if serial in path:
            return None
        block = flow_graph.get_block(serial)
        if block is None:
            return None
        found_write = False
        for instruction in reversed(block.insn_snapshots):
            if instruction.kind is not InsnKind.MOV:
                continue
            destination = instruction.d
            writes_register = (
                state_var_reg is not None
                and destination.kind is OperandKind.REGISTER
                and destination.reg == int(state_var_reg)
            )
            writes_stack = (
                state_var_stkoff is not None
                and destination.kind is OperandKind.STACK
                and destination.stkoff == int(state_var_stkoff)
            )
            if not writes_register and not writes_stack:
                continue
            found_write = True
            value = _mop_number_value(instruction.l)
            if value is None:
                return None
            constants.add(int(value) & 0xFFFFFFFF)
            if len(constants) != 1:
                return None
            break
        if found_write:
            continue
        predecessors = [
            int(predecessor)
            for predecessor in block.preds
            if int(predecessor) in entry_prefix
        ]
        if not predecessors:
            return None
        next_path = path | {serial}
        pending.extend((predecessor, next_path) for predecessor in predecessors)
    return next(iter(constants)) if len(constants) == 1 else None


def _entry_prefix_blocks(flow_graph, dispatcher_entry_serial: int) -> set[int]:
    """Blocks reachable from function entry without traversing the dispatcher."""
    dispatcher = int(dispatcher_entry_serial)
    seen: set[int] = set()
    pending = [int(flow_graph.entry_serial)]
    while pending:
        serial = pending.pop()
        if serial in seen or serial == dispatcher:
            continue
        seen.add(serial)
        block = flow_graph.get_block(serial)
        if block is not None:
            pending.extend(int(successor) for successor in block.succs)
    return seen


def _dispatcher_entry_preds(
    flow_graph,
    dispatcher_entry_serial: int,
    *,
    pre_header_hint: int | None = None,
) -> list[int]:
    """Dispatcher predecessors reached from the function entry *without* passing
    through the dispatcher — i.e. the prologue entry paths, not handler
    back-edges.  Computed by forward reachability from ``flow_graph.entry_serial``
    with the dispatcher removed."""
    disp = int(dispatcher_entry_serial)
    disp_block = flow_graph.get_block(disp)
    if disp_block is None:
        return [pre_header_hint] if pre_header_hint is not None else []
    disp_preds = {int(p) for p in disp_block.preds}
    if not disp_preds:
        return []

    entry = getattr(flow_graph, "entry_serial", None)
    if entry is None:
        return [pre_header_hint] if pre_header_hint is not None else []

    # BFS from the function entry, never entering the dispatcher.
    seen = _entry_prefix_blocks(flow_graph, disp)

    entries = sorted(p for p in disp_preds if p in seen)
    if not entries and pre_header_hint is not None:
        entries = [int(pre_header_hint)]
    return entries


def build_folded_loop_guard_transitions(
    flow_graph,
    dispatcher,
    transitions,
    fact_view,
    *,
    dispatcher_entry_serial: int,
    native_key: NativePreanalysisKey,
    block_serial_for_native_identity: (
        Callable[[StableBlockIdentity], int | None] | None
    ) = None,
):
    """Recover folded counted-loop guards as conditional state edges.

    Hex-Rays folds the constant-trip-count guard of a counted accumulation loop
    to a constant branch and DCEs the body arm before the unflatten recovery maturity,
    so the back-edge model recovers the guard handler as a SELF-LOOP (it writes
    its own loop-header state) and the loop renders as an empty ``while (1);``.
    The :class:`FoldedLoopGuardFact` (observed at the earlier LOCOPT maturity and
    carried forward) names the surviving counter slot, the numeric bound, and the
    body/exit state constants, so we re-materialize the explicit guard:

        guard:  if (counter < bound) -> route(body_state) else -> route(exit_state)

    Returns semantic ``CONDITIONAL_TRANSITION`` candidates.  Each candidate carries
    the guard ``from_serial`` redirect the caller must drop (the spurious self-loop
    the back-edge model emitted for the same block).  Strictly
    fact-gated -- emits nothing when no folded guard is observed, so non-loop
    indirect functions are unaffected.
    """
    if fact_view is None:
        return []
    guards = getattr(fact_view, "folded_loop_guards", None)
    if callable(guards):
        guard_facts = tuple(guards())
    else:
        # ``ctx.facts`` is the ``AnalysisManager`` view, which forwards
        # ``active_observations`` but not the typed accessor. Filter the
        # carried-forward observations for the folded-guard kind directly.
        observations = getattr(fact_view, "active_observations", ())
        guard_facts = tuple(
            obs
            for obs in observations
            if getattr(obs, "kind", None) == "FoldedLoopGuardFact"
        )
    if not guard_facts:
        return []

    if block_serial_for_native_identity is None:
        return []

    disp = int(dispatcher_entry_serial)

    # Self-loop guards the back-edge model produced (write_block routes to
    # itself) -- the folded-guard symptom we replace.
    self_loop_guards = {
        int(t.write_block)
        for t in transitions
        if t.target_handler is not None
        and int(t.target_handler) == int(t.write_block)
        and not t.is_return
    }

    candidates: list[ConditionalStateTransitionCandidate] = []
    for fact in guard_facts:
        payload = fact.payload or {}
        guard_ea = payload.get("guard_ea")
        if guard_ea is None:
            continue
        guard_ea = int(guard_ea)
        guard_identity = StableBlockIdentity.from_intervals(
            (NativeEaInterval(guard_ea, guard_ea + 1),),
            native_key=native_key,
        )
        guard_serial = block_serial_for_native_identity(guard_identity)
        if guard_serial is None or guard_serial not in self_loop_guards:
            continue
        guard_serial = int(guard_serial)
        body_state = payload.get("body_state")
        exit_state = payload.get("exit_state")
        counter_stkoff = payload.get("counter_stkoff")
        counter_reg = payload.get("counter_reg")
        bound = payload.get("bound")
        if None in (body_state, exit_state, bound):
            continue
        if counter_stkoff is None and counter_reg is None:
            continue
        body_target = dispatcher.lookup(int(body_state) & 0xFFFFFFFF)
        exit_target = dispatcher.lookup(int(exit_state) & 0xFFFFFFFF)
        if body_target is None or exit_target is None:
            continue
        guard_block = flow_graph.get_block(guard_serial)
        if guard_block is None or guard_block.nsucc != 1:
            continue
        if int(guard_block.succs[0]) != disp:
            continue  # guard must still flow only to the dispatcher
        # The backend removes instructions from ``rewrite_from_ea`` onward, so it
        # must be the EA of an actual live instruction in the guard block -- NOT
        # the block's nominal ``start_ea`` (which preserves the original handler
        # EA and may precede the first surviving instruction after folding).
        insns = getattr(guard_block, "insn_snapshots", ()) or ()
        if not insns:
            continue
        rewrite_ea = int(getattr(insns[0], "ea", 0) or 0)
        if rewrite_ea == 0:
            continue
        condition = SyntheticCounterBoundCondition(
            counter_stkoff=(
                int(counter_stkoff) if counter_stkoff is not None else None
            ),
            counter_reg=int(counter_reg) if counter_reg is not None else None,
            counter_size=int(payload.get("counter_size", 4) or 4),
            bound=int(bound),
            signed=bool(payload.get("signed", True)),
        )
        candidates.append(
            ConditionalStateTransitionCandidate(
                source_serial=int(guard_serial),
                old_dispatcher_serial=disp,
                rewrite_from_ea=rewrite_ea,
                condition_operand=condition,
                false_target_serial=int(exit_target),
                true_target_serial=int(body_target),
                proof_id=fact.fact_id,
                reason="folded_loop_guard",
                suppressed_redirect_sources=frozenset((int(guard_serial),)),
            )
        )
        if logger.info_on:
            counter_desc = (
                f"reg=0x{int(counter_reg):x}"
                if counter_reg is not None
                else f"stkoff=0x{int(counter_stkoff):x}"
            )
            logger.info(
                "unflat conditional-transition: reason=folded_loop_guard "
                "guard=%s if(counter@%s<0x%x) "
                "-> body=%s(state=0x%x) else exit=%s(state=0x%x)",
                _format_block_label(flow_graph, guard_serial),
                counter_desc,
                int(bound),
                _format_block_label(flow_graph, body_target),
                int(body_state) & 0xFFFFFFFF,
                _format_block_label(flow_graph, exit_target),
                int(exit_state) & 0xFFFFFFFF,
            )
    return candidates


def build_folded_loop_guard_lowerings(
    flow_graph,
    dispatcher,
    transitions,
    fact_view,
    *,
    dispatcher_entry_serial: int,
    native_key: NativePreanalysisKey,
    block_serial_for_native_identity: (
        Callable[[StableBlockIdentity], int | None] | None
    ) = None,
):
    """Compatibility wrapper: recover then lower folded guard transitions."""
    return lower_conditional_transition_candidates(
        build_folded_loop_guard_transitions(
            flow_graph,
            dispatcher,
            transitions,
            fact_view,
            dispatcher_entry_serial=dispatcher_entry_serial,
            native_key=native_key,
            block_serial_for_native_identity=(block_serial_for_native_identity),
        )
    )


def _block_reaches_target(
    flow_graph, start: int, target: int, *, bound: int = 128
) -> bool:
    """Bounded forward reachability: ``True`` if ``target`` is reachable from ``start``."""
    seen: set[int] = set()
    stack = [int(start)]
    steps = 0
    while stack and steps < bound:
        steps += 1
        cur = stack.pop()
        if cur == int(target):
            return True
        if cur in seen:
            continue
        seen.add(cur)
        block = flow_graph.get_block(cur)
        if block is None:
            continue
        for s in block.succs:
            if int(s) not in seen:
                stack.append(int(s))
    return False


def _loop_guard_terminal_delivery_forecast(
    flow_graph: FlowGraph,
    *,
    source_serial: int,
    old_target: int,
    new_target: int,
    state_identity: StorageIdentity,
    state_write_snapshot: object,
    state_constant: int,
) -> _LoopGuardTerminalDeliveryForecast | None:
    """Propose the complete outer-DAG -> MOV -> XDU -> logical-exit suffix.

    This is source inspection only.  The returned receipt is intentionally
    exhaustive enough that minting has no reason to rediscover a dispatcher
    route or choose a replacement target.
    """
    source = flow_graph.get_block(int(source_serial))
    exit_entry = flow_graph.get_block(int(new_target))
    if source is None or exit_entry is None:
        return None
    write = _instruction_projection(state_write_snapshot)
    if (
        write.kind is not InsnKind.MOV
        or write.l is None or write.d is None
        or write.l.kind is not OperandKind.NUMBER or write.l.value is None
        or int(write.l.size) != 4 or int(write.d.size) != 4
        or storage_identity_from_mop_snapshot(write.d) != state_identity
        or (int(write.l.value) & 0xFFFFFFFF) != int(state_constant)
    ):
        return None
    forest = build_current_u32_decision_forest(
        flow_graph, int(old_target), expected_identities=frozenset({state_identity}),
    )
    if forest is None:
        return None
    state_var_stkoff = (
        int(state_identity.offset)
        if state_identity.kind is StorageIdentityKind.STACK else None
    )
    state_var_reg = (
        int(state_identity.offset)
        if state_identity.kind is StorageIdentityKind.REGISTER else None
    )
    route = _route_u32_state_through_decision_dag(
        int(state_constant), flow_graph, forest,
        state_var_stkoff=state_var_stkoff, state_var_reg=state_var_reg,
        via_block=None, entry_serial=int(old_target),
    )
    if (
        route is None or int(route.target) != int(new_target)
        or not route.path_serials or len(route.path_serials) != len(route.path_anchors)
        or not route.comparisons or route.structural_comparisons
    ):
        return None
    try:
        raw_witness = DecisionDagRouteWitness(
            state_identity=state_identity,
            state_constant=int(state_constant),
            entry_serial=int(route.entry_serial),
            entry_anchor_ea=int(route.path_anchors[0]),
            path_serials=tuple(int(item) for item in route.path_serials),
            path_anchors=tuple(int(item) for item in route.path_anchors),
            comparisons=tuple(route.comparisons),
            aliases=tuple(route.aliases),
            bridges=tuple(route.bridges),
        )
    except (TypeError, ValueError):
        return None
    # The leaf's sole job is to carry the 32-bit return value to one carrier.
    if len(exit_entry.succs) != 1:
        return None
    carrier_serial = int(exit_entry.succs[0])
    carrier = flow_graph.get_block(carrier_serial)
    if carrier is None or int(new_target) not in tuple(int(item) for item in carrier.preds):
        return None
    moves = tuple(
        _instruction_projection(snapshot)
        for snapshot in exit_entry.insn_snapshots
        if (
            snapshot.kind is InsnKind.MOV
            and snapshot.l is not None and snapshot.d is not None
            and int(snapshot.l.size) == 4 and int(snapshot.d.size) == 4
            and storage_identity_from_mop_snapshot(snapshot.l) is not None
            and storage_identity_from_mop_snapshot(snapshot.d) is not None
        )
    )
    if len(moves) != 1:
        return None
    move = moves[0]
    assert move.l is not None and move.d is not None
    return_source = storage_identity_from_mop_snapshot(move.l)
    return_destination = storage_identity_from_mop_snapshot(move.d)
    if return_source is None or return_destination is None:
        return None
    destination_moves = tuple(
        _instruction_projection(snapshot)
        for snapshot in exit_entry.insn_snapshots
        if snapshot.kind is InsnKind.MOV
        and snapshot.d is not None
        and storage_identity_from_mop_snapshot(snapshot.d) == return_destination
    )
    if destination_moves != (move,):
        return None
    xdus = tuple(
        _instruction_projection(snapshot)
        for snapshot in carrier.insn_snapshots
        if (
            snapshot.kind is InsnKind.XDU
            and snapshot.l is not None and snapshot.d is not None
            and storage_identity_from_mop_snapshot(snapshot.l) == return_destination
            and int(snapshot.l.size) == 4 and int(snapshot.d.size) == 8
        )
    )
    if len(xdus) != 1 or len(carrier.succs) != 1:
        return None
    logical_exit_serial = int(carrier.succs[0])
    logical_exit = flow_graph.get_block(logical_exit_serial)
    if (
        logical_exit is None
        or tuple(int(item) for item in logical_exit.preds) != (carrier_serial,)
        or not is_exact_logical_function_exit_shape(logical_exit)
    ):
        return None
    return _LoopGuardTerminalDeliveryForecast(
        source_serial=int(source_serial), old_target=int(old_target),
        new_target=int(new_target), state_identity=state_identity,
        state_write=write, state_constant=int(state_constant),
        decision_dag_witness=raw_witness, exit_entry_serial=int(new_target),
        return_move=move, return_source_identity=return_source,
        return_destination_identity=return_destination,
        carrier_serial=carrier_serial, carrier_xdu=xdus[0],
        logical_exit_serial=logical_exit_serial,
    )


def build_loop_guard_exit_redirects(
    flow_graph,
    dispatcher,
    handler_transitions: tuple[HandlerTransition, ...],
    *,
    dispatcher_entry_serial: int,
    infer_unmatched_returns: bool = True,
    terminal_delivery_forecasts: list[_LoopGuardTerminalDeliveryForecast] | None = None,
) -> list[object]:
    """Redirect a loop-guard-exit dispatcher's terminal handler to the exit corridor.

    A ``while(state != K){switch(state){...}}`` flattener has NO dispatcher
    ``default_target``: the loop exit is the guard block's ``state == K`` arm -- a
    corridor OUTSIDE the state machine that reaches the function return.  The
    handler that writes the exit sentinel ``K`` leaves the loop through that
    corridor, but ``K`` spuriously routes back to a handler row (the dispatcher
    still has a ``K -> handler`` interval), so the back-edge model classifies it
    as an ordinary self-transition and never wires the exit.  Once every
    dispatcher back-edge is severed, that corridor is orphaned and the function's
    terminal becomes unreachable -- the mutation backend then correctly REJECTS
    the whole plan (``all reachable terminal routes became unreachable``) and the
    function stays flattened.

    Detect each handler whose recovered arm leaves the loop into a PURE exit
    corridor -- an ``exit_block`` that reaches a function return but can NOT reach
    the dispatcher again -- and redirect that handler's own loop-ward out-edge
    onto the exit block.  The handler body still executes; only its loop-back is
    replaced by the return corridor.

    Fires ONLY when the dispatcher has no ``default_target`` (the loop-guard
    shape); a dispatcher with an explicit default already routes its exit through
    the ``is_return`` back-edge model and is left byte-identical.
    """
    if dispatcher.default_target is not None:
        return []
    disp = int(dispatcher_entry_serial)
    mods: list[object] = []
    seen_edges: set[tuple[int, int]] = set()
    for handler in handler_transitions:
        hb = flow_graph.get_block(int(handler.handler))
        if hb is None:
            continue
        for arm in handler.arms:
            if not infer_unmatched_returns and arm.next_state is None:
                continue
            exit_block = arm.exit_block
            if exit_block is None or int(exit_block) == disp:
                continue
            # A PURE exit corridor: reaches a return but never re-enters the
            # dispatcher.  Handlers that loop back end their scan at a
            # dispatcher-predecessor (which DOES reach the dispatcher) and are
            # excluded here.
            if _block_reaches_target(flow_graph, int(exit_block), disp):
                continue
            if not _routes_to_function_return(flow_graph, int(exit_block), disp=disp):
                continue
            # Redirect the handler entry's loop-ward out-edge (the successor that
            # still reaches the dispatcher, i.e. the shared glue / back-edge tail)
            # onto the exit corridor.
            glue: int | None = None
            for s in (int(x) for x in hb.succs):
                if s == int(exit_block):
                    continue
                if _block_reaches_target(flow_graph, s, disp):
                    glue = s
                    break
            if glue is None:
                continue
            if arm.next_state is None:
                continue
            outer_routes: list[_LoopGuardTerminalDeliveryForecast] = []
            for snapshot in hb.insn_snapshots:
                if (
                    snapshot.d is None
                    or snapshot.l is None
                    or snapshot.l.kind is not OperandKind.NUMBER
                    or snapshot.l.value is None
                    or int(snapshot.d.size) != 4
                    or int(snapshot.l.size) != 4
                    or (int(snapshot.l.value) & 0xFFFFFFFF)
                    != (int(arm.next_state) & 0xFFFFFFFF)
                ):
                    continue
                identity = storage_identity_from_mop_snapshot(snapshot.d)
                if identity is None:
                    continue
                forest = build_current_u32_decision_forest(flow_graph, int(glue), expected_identities=frozenset({identity}))
                if forest is None:
                    continue
                leaf = int(forest.route_from(int(glue), int(arm.next_state)))
                leaf_block = flow_graph.get_block(leaf)
                if (
                    leaf == int(glue)
                    or leaf_block is None
                    or _block_reaches_target(flow_graph, leaf, disp)
                    or not _routes_to_function_return(flow_graph, leaf, disp=disp)
                ):
                    continue
                proposal = _loop_guard_terminal_delivery_forecast(
                    flow_graph,
                    source_serial=int(handler.handler), old_target=int(glue),
                    new_target=leaf, state_identity=identity,
                    state_write_snapshot=snapshot, state_constant=int(arm.next_state),
                )
                if proposal is not None:
                    outer_routes.append(proposal)
            if len(outer_routes) != 1:
                continue
            forecast = outer_routes[0]
            exit_target = int(forecast.new_target)
            key = (int(handler.handler), int(glue))
            if key in seen_edges:
                continue
            if hb.nsucc == 2:
                # Retargeting a 2-way handler's edge is only expressible when the
                # loop-ward edge IS the conditional JUMP arm (BLOCK_TARGET_CHANGE
                # cannot retarget a fall-through).  Bail otherwise -- leave the
                # function flattened rather than mis-wire the exit.
                if _conditional_jump_target(hb) != int(glue):
                    continue
                seen_edges.add(key)
                mods.append(
                    RedirectBranch(
                        from_serial=int(handler.handler),
                        old_target=int(glue),
                        new_target=int(exit_target),
                    )
                )
                if terminal_delivery_forecasts is not None:
                    terminal_delivery_forecasts.append(forecast)
            else:
                seen_edges.add(key)
                mods.append(
                    RedirectGoto(
                        from_serial=int(handler.handler),
                        old_target=int(glue),
                        new_target=int(exit_target),
                    )
                )
                if terminal_delivery_forecasts is not None:
                    terminal_delivery_forecasts.append(forecast)
    return mods


def _conditional_jump_target(block) -> int | None:
    """Return the taken (jump) target serial of a 2-way block's conditional tail.

    ``BLOCK_TARGET_CHANGE`` (``RedirectBranch``) retargets ONLY this arm; the
    block's other successor is the fall-through.  The target is the ``mop_b``
    operand of the tail conditional jump (historically ``insn.d.block_ref``).
    """
    insns = tuple(getattr(block, "insn_snapshots", ()) or ())
    if not insns:
        return None
    tail = insns[-1]
    if not getattr(tail, "is_conditional_jump", False):
        return None
    for mop in (
        getattr(tail, "d", None),
        getattr(tail, "r", None),
        getattr(tail, "l", None),
    ):
        ref = getattr(mop, "block_ref", None) if mop is not None else None
        if ref is not None:
            return int(ref)
    return None


def build_shared_merge_conditional_redirects(
    flow_graph,
    dispatcher,
    handler_transitions: tuple[HandlerTransition, ...],
    *,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None = None,
    state_var_reg: int | None = None,
) -> tuple[list[object], set[int]]:
    """Correctly materialize an OLLVM ``state = cond ? A : B`` conditional handler.

    The flattener lowers ``state = cond ? A : B`` as::

        branch:  <work>; reg = <state B>;  jcc(cond) @merge
        interm:  reg = <state A>                       (falls through into merge)
        merge:   state = reg; goto <loop-back>

    so both arms converge on ONE shared ``merge`` block that the recovery folds to
    a distinct next-state per incoming path.  The generic passes mishandle this:
    the back-edge model emits BOTH (conflicting) ``merge -> route`` redirects, and
    :func:`build_conditional_arm_redirects` retargets the branch's FALL-THROUGH
    arm -- which ``BLOCK_TARGET_CHANGE`` cannot express (it retargets only the
    conditional JUMP arm).  The conditional is dropped and Hex-Rays folds the
    function down to the fall-through arm alone (the ``3*(a1-5)/2`` miscompile).

    Materialize it correctly: retarget the branch's real JUMP arm with a valid
    ``BLOCK_TARGET_CHANGE`` and redirect the fall-through arm's block with a goto.
    Reads the branch's actual jump target so the arm polarity is never assumed.

    Returns ``(redirects, suppressed_sources)``.  The caller must drop every
    existing redirect whose ``from_serial`` is in ``suppressed_sources`` (the
    wrong arm redirect on the branch + both conflicting merge redirects) BEFORE
    appending ``redirects``.  Detection is strictly shape-gated; a handler that
    does not match this exact OLLVM select shape contributes nothing.
    """
    default_target = dispatcher.default_target
    redirects: list[object] = []
    suppressed: set[int] = set()

    def _route(arm) -> int | None:
        if arm.is_return:
            return default_target
        return arm.target_handler

    for handler in handler_transitions:
        if not handler.is_conditional or len(handler.arms) != 2:
            continue
        branch = handler.arms[0].branch_block
        if branch is None or any(a.branch_block != branch for a in handler.arms):
            continue
        succ0 = _arm_branch_successor(handler.arms[0])
        succ1 = _arm_branch_successor(handler.arms[1])
        if succ0 is None or succ1 is None or int(succ0) == int(succ1):
            continue
        path0 = handler.arms[0].ordered_path
        path1 = handler.arms[1].ordered_path
        # Shared merge M = the branch-successor lying on BOTH arm paths (the direct
        # arm's first hop, revisited by the indirect arm); intermediate I = the
        # other branch-successor, a 1-way alt-state assignment feeding M.
        if succ0 in path1 and succ1 not in path0:
            merge, direct_arm, inter, indirect_arm = (
                int(succ0),
                handler.arms[0],
                int(succ1),
                handler.arms[1],
            )
        elif succ1 in path0 and succ0 not in path1:
            merge, direct_arm, inter, indirect_arm = (
                int(succ1),
                handler.arms[1],
                int(succ0),
                handler.arms[0],
            )
        else:
            continue
        branch_block = flow_graph.get_block(int(branch))
        inter_block = flow_graph.get_block(int(inter))
        merge_block = flow_graph.get_block(int(merge))
        if branch_block is None or inter_block is None or merge_block is None:
            continue
        if branch_block.nsucc != 2:
            continue
        # I must be a 1-way block whose sole successor is M (the alt-state write).
        if tuple(int(s) for s in inter_block.succs) != (int(merge),):
            continue
        # The shared merge is owned only when its sole outgoing edge is the
        # current dispatcher ingress.  A STOP or another corridor is not
        # dispatcher-state plumbing, so this pass must neither rewrite nor
        # suppress the independently recovered routes.
        if tuple(int(s) for s in merge_block.succs) != (
            int(dispatcher_entry_serial),
        ):
            continue
        direct_route = _route(direct_arm)
        indirect_route = _route(indirect_arm)
        if direct_route is None or indirect_route is None:
            continue
        # Read the branch's real jump target; only one of {M, I} may be it.
        jump_target = _conditional_jump_target(branch_block)
        if jump_target is None or jump_target not in (int(merge), int(inter)):
            continue
        # This exact B/I/M shape owns the conflicting generic redirects.  If M
        # is effectful or unresolved, suppress those stale redirects but emit no
        # replacement, retaining the original B/I -> M corridor atomically.
        shared_sources = {int(branch), int(inter), int(merge)}
        if not _shared_write_block_is_pure_state_plumbing(
            merge_block,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        ):
            suppressed.update(shared_sources)
            continue
        if jump_target == int(merge):
            # M is the jump arm (OLLVM standard: `jcc @merge`); I is fall-through.
            #   B --jump--> M            ==> B --jump--> route(direct)
            #   B --fall--> I --> M      ==> I --> route(indirect)   (M orphaned)
            redirects.append(
                RedirectBranch(
                    from_serial=int(branch),
                    old_target=int(merge),
                    new_target=int(direct_route),
                )
            )
            redirects.append(
                RedirectGoto(
                    from_serial=int(inter),
                    old_target=int(merge),
                    new_target=int(indirect_route),
                )
            )
        else:
            # I is the jump arm; M is the fall-through.
            #   B --jump--> I --> M      ==> B --jump--> route(indirect)  (I orphaned)
            #   B --fall--> M            ==> M --> route(direct)
            merge_succs = tuple(int(s) for s in merge_block.succs)
            if len(merge_succs) != 1:
                continue
            redirects.append(
                RedirectBranch(
                    from_serial=int(branch),
                    old_target=int(inter),
                    new_target=int(indirect_route),
                )
            )
            redirects.append(
                RedirectGoto(
                    from_serial=int(merge),
                    old_target=int(merge_succs[0]),
                    new_target=int(direct_route),
                )
            )
        suppressed.update(shared_sources)
    return redirects, suppressed


def build_resolver_proven_indirect_call_neutralizations(
    flow_graph,
    transfers: tuple[MaterializedIndirectTransfer, ...],
    modifications: tuple[object, ...],
    *,
    handler_serials: frozenset[int],
) -> list[NopInstructions]:
    """NOP stale call lifts only when one planned handler edge replaces them."""
    handler_targets = frozenset(
        coordinate
        for target in sorted(handler_serials)
        if (
            (block := flow_graph.get_block(int(target))) is not None
            and (
                coordinate := snapshot_block_coordinate_from_snapshot(block)
            )
            is not None
        )
    )
    if len(handler_targets) != len(handler_serials):
        return []
    redirected_targets: dict[int, set[int]] = {}
    for modification in modifications:
        if not isinstance(modification, RedirectGoto):
            continue
        redirected_targets.setdefault(int(modification.from_serial), set()).add(
            int(modification.new_target)
        )
    plans = plan_resolver_proven_indirect_call_neutralizations(
        transfers,
        flow_graph,
        redirected_targets_by_source={
            source: tuple(sorted(targets))
            for source, targets in redirected_targets.items()
        },
        allowed_targets=handler_targets,
    )
    return [
        NopInstructions(
            block_serial=int(plan.source_block_serial),
            insn_eas=(int(plan.source_jmp_ea),),
        )
        for plan in plans
    ]


def _must_reject_fragment_for_use_def_audit(
    use_def_audit: object,
    *,
    legacy_bail: bool = False,
) -> bool:
    """Whether a confirmed non-state severance vetoes the whole fragment.

    Coverage reporting may describe a full or partial dispatcher retirement, but
    it never weakens this hard use-def safety boundary.  ``legacy_bail`` is the
    S1A emitter-only compatibility policy; the global redirect-filter caller
    does not pass it.
    """
    return bool(
        getattr(use_def_audit, "executed", False)
        and int(getattr(use_def_audit, "severance_count", 0)) > 0
        and (
            getattr(use_def_audit, "enforced", False)
            or bool(legacy_bail)
        )
    )


def _logical_function_exit_endpoints(
    flow_graph: FlowGraph,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
) -> tuple[tuple[int, SemanticLogicalDagEndpoint], ...]:
    """Export only exact logical function-exit references into canonical evidence."""
    endpoints: list[tuple[int, SemanticLogicalDagEndpoint]] = []
    for serial, ref in block_refs_by_serial.items():
        block = flow_graph.get_block(int(serial))
        if type(ref) is not LogicalBlockRef or not is_exact_logical_function_exit_shape(block):
            continue
        endpoints.append(
            (
                int(serial),
                SemanticLogicalDagEndpoint(
                    kind=SemanticDagEndpointKind.FUNCTION_EXIT,
                    serial=int(serial),
                    session_id=ref.session_id,
                    proxy_token=ref.proxy_token,
                    version=ref.version,
                ),
            )
        )
    return tuple(sorted(endpoints, key=lambda item: item[0]))


def _normalized_condition_chain_handler_leaves(
    flow_graph: FlowGraph,
    dispatcher: object,
    *,
    exact_handler_serials: frozenset[int],
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    source_generation: int,
) -> IntervalHandlerLeafReplayCatalog | None:
    """Bind exact and normalized interval handler leaves to this source CFG.

    The interval dispatcher is the normalized condition-chain authority: its
    target set covers both exact equality leaves and range interiors.  A
    current-DAG replay may therefore use those targets only through one
    immutable replay catalogue.  The catalogue binds each target to exact
    normalized rows, native identity, source graph fingerprint, topology epoch,
    and generation; it is not final handler authority.
    """
    if type(dispatcher) is not IntervalDispatcher:
        return None
    try:
        interval_targets = dispatcher.all_targets()
    except (AttributeError, TypeError, ValueError):
        return None
    candidates = frozenset({*exact_handler_serials, *interval_targets})
    if (
        not candidates
        or any(type(serial) is not int or serial < 0 for serial in candidates)
        or any(flow_graph.get_block(int(serial)) is None for serial in candidates)
        or not set(exact_handler_serials).issubset(interval_targets)
    ):
        return None
    native_refs = {
        int(serial): ref
        for serial, ref in block_refs_by_serial.items()
        if type(ref) is NativeBlockRef
    }
    catalogue = IntervalHandlerLeafReplayCatalog.bind(
        flow_graph,
        dispatcher,
        block_refs_by_serial=native_refs,
        generation=int(source_generation),
    )
    if catalogue is None or candidates != frozenset(
        item.serial for item in catalogue.bindings
    ):
        return None
    return catalogue


def _bind_condition_chain_route_evidence(
    flow_graph: FlowGraph,
    evidence: ConditionChainRouteEvidence,
    *,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    source_generation: int,
    native_key: NativePreanalysisKey | None,
    expected_state_identity: StorageIdentity | None,
) -> tuple[
    DecisionDag,
    IntervalDispatcher | None,
    IntervalHandlerLeafReplayCatalog | None,
] | None:
    """Bind the frozen proposal once before it can authorize DAG replay.

    Handler entries bind local coordinates to source identities only.  The
    replay catalogue reconstructed here is deliberately not returned as final
    handler authority; callers may use it solely for the current-DAG leaf
    recognizer.
    """
    if type(evidence) is not ConditionChainRouteEvidence:
        logger.info("unflat condition-chain bind: abstain invalid evidence type=%s", type(evidence).__name__)
        return None
    if int(source_generation) != evidence.source_generation:
        logger.info(
            "unflat condition-chain bind: abstain generation expected=%d evidence=%d",
            int(source_generation), evidence.source_generation,
        )
        return None
    if evidence.state_identity != expected_state_identity:
        logger.info(
            "unflat condition-chain bind: abstain state identity expected=%s evidence=%s",
            expected_state_identity, evidence.state_identity,
        )
        return None
    native_refs: dict[int, NativeBlockRef] = {}
    for endpoint in evidence.endpoints:
        block = flow_graph.get_block(endpoint.serial)
        ref = block_refs_by_serial.get(endpoint.serial)
        if block is None:
            logger.info("unflat condition-chain bind: abstain missing endpoint=blk%d", endpoint.serial)
            return None
        if endpoint.kind is ConditionChainRouteEndpointKind.NATIVE:
            if (
                type(ref) is not NativeBlockRef
                or ref.identity != endpoint.native_identity
                or (native_key is not None and ref.identity.native_key != native_key)
            ):
                logger.info(
                    "unflat condition-chain bind: abstain native endpoint=blk%d ref=%s "
                    "identity_match=%s key_match=%s",
                    endpoint.serial,
                    type(ref).__name__,
                    type(ref) is NativeBlockRef and ref.identity == endpoint.native_identity,
                    type(ref) is NativeBlockRef and (
                        native_key is None or ref.identity.native_key == native_key
                    ),
                )
                return None
            native_refs[endpoint.serial] = ref
            continue
        if (
            type(ref) is not LogicalBlockRef
            or not is_exact_logical_function_exit_shape(block)
            or ref.session_id != endpoint.logical_session_id
            or ref.proxy_token != endpoint.logical_proxy_token
            or ref.version != endpoint.logical_version
        ):
            logger.info(
                "unflat condition-chain bind: abstain logical endpoint=blk%d ref=%s shape=%s",
                endpoint.serial, type(ref).__name__, is_exact_logical_function_exit_shape(block),
            )
            return None
    for entry in evidence.handler_entries:
        ref = native_refs.get(entry.serial)
        if ref is None or ref.identity != entry.identity:
            logger.info("unflat condition-chain bind: abstain handler entry=blk%d", entry.serial)
            return None
    if not evidence.interval_rows:
        return evidence.decision_dag, None, None
    try:
        normalized = IntervalDispatcher(
            [IntervalRow(lo, hi, target) for lo, hi, target in evidence.interval_rows],
            default_target=evidence.default_target_serial,
            compute_default=False,
        )
    except (AssertionError, TypeError, ValueError):
        logger.info("unflat condition-chain bind: abstain malformed interval dispatcher")
        return None
    replay_rows = [
        IntervalRow(lo, hi, target)
        for lo, hi, target in evidence.interval_rows
        if target in native_refs
    ]
    if not replay_rows:
        return evidence.decision_dag, normalized, None
    replay_dispatcher = IntervalDispatcher(replay_rows, compute_default=False)
    catalogue = IntervalHandlerLeafReplayCatalog.bind(
        flow_graph,
        replay_dispatcher,
        block_refs_by_serial=native_refs,
        generation=int(source_generation),
    )
    if catalogue is None:
        logger.info("unflat condition-chain bind: abstain replay catalogue")
        return None
    non_replay_endpoint_serials = tuple(
        endpoint.serial
        for endpoint in evidence.endpoints
        if endpoint.kind is not ConditionChainRouteEndpointKind.NATIVE
    )
    catalogue = replace(
        catalogue,
        full_interval_rows=evidence.interval_rows,
        default_target_serial=evidence.default_target_serial,
        non_replay_endpoint_serials=non_replay_endpoint_serials,
        topology_epoch=IntervalHandlerLeafReplayCatalog._topology_epoch(
            catalogue.source_fingerprint,
            catalogue.generation,
            catalogue.bindings,
            evidence.interval_rows,
            evidence.default_target_serial,
            non_replay_endpoint_serials,
        ),
    )
    if catalogue.revalidated_leaf_serials(
        flow_graph,
        block_refs_by_serial=native_refs,
        generation=int(source_generation),
    ) != frozenset(row.target for row in replay_rows):
        logger.info("unflat condition-chain bind: abstain replay revalidation")
        return None
    return evidence.decision_dag, replay_dispatcher, catalogue


def _mint_loop_guard_terminal_delivery_proof(
    *,
    flow_graph: FlowGraph,
    modification: RedirectGoto | RedirectBranch,
    forecast: object,
    source_generation: int | None,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
) -> SemanticRouteProof | None:
    """Mint the canonical outer-DAG proof selected by one raw proposal."""
    if not isinstance(forecast, _LoopGuardTerminalDeliveryForecast):
        return None
    if (
        int(modification.from_serial) != forecast.source_serial
        or int(modification.old_target) != forecast.old_target
        or int(modification.new_target) != forecast.new_target
    ):
        return None
    source_ref = block_refs_by_serial.get(forecast.source_serial)
    entry_ref = block_refs_by_serial.get(forecast.old_target)
    exit_ref = block_refs_by_serial.get(forecast.exit_entry_serial)
    carrier_ref = block_refs_by_serial.get(forecast.carrier_serial)
    logical_ref = block_refs_by_serial.get(forecast.logical_exit_serial)
    logical_block = flow_graph.get_block(forecast.logical_exit_serial)
    if (
        type(source_ref) is not NativeBlockRef
        or type(entry_ref) is not NativeBlockRef
        or type(exit_ref) is not NativeBlockRef
        or type(carrier_ref) is not NativeBlockRef
        or type(logical_ref) is not LogicalBlockRef
        or not is_exact_logical_function_exit_shape(logical_block)
    ):
        return None
    source_anchor = int(forecast.state_write.native_ea or forecast.state_write.ea)
    entry_anchor = int(forecast.decision_dag_witness.entry_anchor_ea)
    exit_anchor = int(exit_ref.identity.native_ranges.intervals[0].start_ea)
    context = CanonicalSemanticEvidenceProductionContext(
        native_key=source_ref.identity.native_key,
        generation=0 if source_generation is None else int(source_generation),
        atomic_group_id=(
            f"terminal-delivery:{int(flow_graph.func_ea):X}:"
            f"{forecast.source_serial}:{forecast.old_target}:{forecast.new_target}"
        ),
        state_identity=forecast.state_identity,
        blocks=tuple(flow_graph.blocks.values()),
        identities_by_serial=tuple(
            (int(serial), ref.identity)
            for serial, ref in block_refs_by_serial.items()
            if type(ref) is NativeBlockRef
        ),
        logical_endpoints_by_serial=_logical_function_exit_endpoints(
            flow_graph, block_refs_by_serial,
        ),
        entry_serial=int(flow_graph.entry_serial),
    )
    try:
        fact = SemanticRouteFact(
            kind=SemanticRouteFactKind.DECISION_DAG,
            owner_serial=forecast.source_serial,
            source_serial=forecast.source_serial,
            source_instruction_ea=source_anchor,
            state_constant=forecast.state_constant,
            target_serial=forecast.exit_entry_serial,
            owner_anchor_ea=int(source_ref.identity.native_ranges.intervals[0].start_ea),
            target_anchor_ea=exit_anchor,
            path_serials=(forecast.source_serial,), path_edges=(),
            decision_dag_witness=forecast.decision_dag_witness,
        )
        produced = build_canonical_semantic_evidence((fact,), context)
    except (TypeError, ValueError):
        return None
    if produced.evidence is None or len(produced.evidence.route_proofs) != 1:
        return None
    outer = produced.evidence.route_proofs[0]
    if outer.state_dag is None or outer.state_write is None:
        return None
    logical_endpoint = next(
        (endpoint for serial, endpoint in context.logical_endpoints_by_serial
         if serial == forecast.logical_exit_serial),
        None,
    )
    if logical_endpoint is None:
        return None
    try:
        transport = SemanticReturnValueTransportProof(
            exit_entry=SemanticCorridorPoint(exit_ref.identity, exit_anchor),
            move_instruction=forecast.return_move,
            move_source_identity=forecast.return_source_identity,
            move_source_width=4,
            move_destination_identity=forecast.return_destination_identity,
            move_destination_width=4,
            carrier=SemanticCorridorPoint(
                carrier_ref.identity,
                int(carrier_ref.identity.native_ranges.intervals[0].start_ea),
            ),
            carrier_instruction=forecast.carrier_xdu,
            carrier_source_identity=forecast.return_destination_identity,
            carrier_source_width=4,
            carrier_result_width=8,
            logical_exit=logical_endpoint,
        )
        delivery = SemanticTerminalDeliveryProof(
            state_write_instruction=forecast.state_write,
            state_identity=forecast.state_identity,
            width=4,
            state_constant=forecast.state_constant,
            outer_state_dag=outer.state_dag,
            exit_entry=SemanticCorridorPoint(exit_ref.identity, exit_anchor),
            return_transport=transport,
        )
        interval = next(
            item for item in entry_ref.identity.native_ranges.intervals
            if item.start_ea <= entry_anchor < item.end_ea
        )
        return SemanticRouteProof(
            proof_id=(
                f"terminal-delivery@0x{source_anchor:X}:"
                f"{forecast.state_constant:X}"
            ),
            atomic_group_id=context.atomic_group_id,
            proof_kind=SemanticRouteProofKind.TERMINAL_DELIVERY,
            shape=SemanticRouteShape.DIRECT,
            source_identity=entry_ref.identity,
            source_anchor_ea=entry_anchor,
            source_owner_identity=source_ref.identity,
            source_owner_anchor_ea=source_anchor,
            delivery_region=NativeEaInterval(interval.start_ea, interval.end_ea),
            destinations=(SemanticRouteDestination(
                SemanticEdgeRole.DIRECT, forecast.state_constant,
                exit_ref.identity, exit_anchor, terminal=True,
            ),),
            state_write=outer.state_write,
            terminal_delivery=delivery,
        )
    except (TypeError, ValueError, StopIteration):
        return None


def _bind_exact_u32_dispatcher_route_receipt(
    flow_graph: FlowGraph,
    state_dispatcher_map: object,
    *,
    dispatcher_entry_serial: int,
    state_var_stkoff: int | None,
    state_var_reg: int | None,
    dispatcher_region_serials: frozenset[int],
) -> ExactU32DispatcherRouteReceipt | None:
    """Bind exact map rows to this state identity and current dispatcher graph."""
    def reject(reason: str, **details: object) -> None:
        if logger.info_on:
            logger.info(
                "exact U32 dispatcher receipt rejected: reason=%s details=%s",
                reason,
                details,
            )
        return None

    if type(state_dispatcher_map) is not StateDispatcherMap:
        return reject("wrong_map_type", actual=type(state_dispatcher_map).__name__)
    dispatch_map = state_dispatcher_map
    entry = int(dispatcher_entry_serial)
    if int(dispatch_map.dispatcher_entry_block) != entry:
        return reject(
            "dispatcher_entry_mismatch",
            expected=entry,
            actual=int(dispatch_map.dispatcher_entry_block),
        )
    if state_var_stkoff is not None:
        if (
            dispatch_map.state_var_stkoff != int(state_var_stkoff)
            or dispatch_map.state_var_reg is not None
        ):
            return reject(
                "stack_state_identity_mismatch",
                expected_stkoff=int(state_var_stkoff),
                actual_stkoff=dispatch_map.state_var_stkoff,
                actual_reg=dispatch_map.state_var_reg,
            )
    elif state_var_reg is not None:
        if (
            dispatch_map.state_var_stkoff is not None
            or dispatch_map.state_var_reg != int(state_var_reg)
        ):
            return reject(
                "register_state_identity_mismatch",
                expected_reg=int(state_var_reg),
                actual_stkoff=dispatch_map.state_var_stkoff,
                actual_reg=dispatch_map.state_var_reg,
            )
        # Current portable branch-witness validation binds stack selectors.
        # A register map needs an equivalently exact register-aware witness
        # before it may become this receipt capability.
        return reject("register_branch_witness_unsupported")
    else:
        return reject("missing_state_identity")

    current_serials = frozenset(int(serial) for serial in flow_graph.blocks)
    declared_dispatcher = frozenset(
        {entry, *(int(serial) for serial in dispatch_map.dispatcher_blocks)}
    )
    if not declared_dispatcher.issubset(current_serials):
        return reject(
            "declared_dispatcher_missing_from_graph",
            missing=tuple(sorted(declared_dispatcher - current_serials)),
        )
    current_region = (
        frozenset(int(serial) for serial in dispatcher_region_serials)
        if dispatcher_region_serials
        else declared_dispatcher
    )
    if entry not in current_region:
        return reject("dispatcher_entry_outside_current_region", entry=entry)
    retired_prefix_serials = declared_dispatcher - current_region
    if retired_prefix_serials and logger.info_on:
        logger.info(
            "exact U32 dispatcher receipt filtering retired prefix rows: blocks=%s",
            tuple(sorted(retired_prefix_serials)),
        )

    if (
        dispatch_map.router_kind is RouterKind.TABLE
        and dispatch_map.table_provenance is TableProvenance.SWITCH
    ):
        if state_var_stkoff is None or any(
            int(row.dispatcher_block) not in current_region
            or row.compare_block not in current_region
            or int(row.target_block) not in current_serials
            or (row.is_handler_row and int(row.target_block) in declared_dispatcher)
            or (row.is_dispatcher_self_loop and int(row.target_block) not in current_region)
            for row in dispatch_map.rows
        ):
            return reject("invalid_switch_map_row")
        routes = exact_u32_switch_case_routes(
            flow_graph,
            dispatch_map,
            dispatcher_serial=entry,
            state_var_stkoff=int(state_var_stkoff),
        )
        if routes is None:
            return reject("switch_table_witness_failed")
        try:
            return ExactU32DispatcherRouteReceipt(routes)
        except (TypeError, ValueError):
            return reject("switch_table_receipt_construction_failed")

    exact_targets_by_state: dict[int, set[int]] = {}
    filtered_rows = 0
    for row in dispatch_map.rows:
        if not (row.is_handler_row or row.is_dispatcher_self_loop):
            continue
        dispatcher_block = int(row.dispatcher_block)
        compare_block = (
            None if row.compare_block is None else int(row.compare_block)
        )
        target = int(row.target_block)
        if dispatcher_block not in current_region or (
            compare_block is not None and compare_block not in current_region
        ):
            filtered_rows += 1
            continue
        if (
            row.router_kind is not dispatch_map.router_kind
            or dispatcher_block not in declared_dispatcher
            or (compare_block is not None and compare_block not in declared_dispatcher)
            or target not in current_serials
            or (row.is_dispatcher_self_loop and target not in current_region)
            or (row.is_handler_row and target in declared_dispatcher)
        ):
            return reject(
                "invalid_map_row",
                state=f"0x{int(row.state_const) & 0xFFFFFFFF:08X}",
                dispatcher_block=dispatcher_block,
                compare_block=compare_block,
                target=target,
                row_kind=(
                    "self_loop" if row.is_dispatcher_self_loop else "handler"
                ),
            )
        state = int(row.state_const)
        if not 0 <= state <= 0xFFFFFFFF:
            return reject("state_out_of_u32_range", state=state)
        if compare_block is None:
            return reject("missing_compare_block", state=f"0x{state:08X}")
        compare = flow_graph.get_block(compare_block)
        compare_successors = (
            () if compare is None else tuple(int(serial) for serial in compare.succs)
        )
        if len(compare_successors) != 2 or target not in compare_successors:
            return reject(
                "compare_successor_mismatch",
                state=f"0x{state:08X}",
                compare_block=compare_block,
                target=target,
                successors=compare_successors,
            )
        witness = static_witness_for_state(
            flow_graph,
            BranchWitnessRow(
                state=state,
                compare_block=compare_block,
                predicate=str(row.branch_kind),
                compare_const=state,
                selected_successor=target,
                rejected_successors=tuple(
                    serial for serial in compare_successors if serial != target
                ),
                router_kind=row.router_kind,
            ),
            state,
            state_var_stkoff,
        )
        if not isinstance(witness, ExactBranchWitness) or int(witness.target_block) != target:
            return reject(
                "static_branch_witness_failed",
                state=f"0x{state:08X}",
                compare_block=compare_block,
                target=target,
                predicate=str(row.branch_kind),
                witness_type=type(witness).__name__,
                witness_reason=getattr(witness, "reason_name", None),
                witness_target=getattr(witness, "target_block", None),
            )
        exact_targets_by_state.setdefault(state, set()).add(target)
    if not exact_targets_by_state or any(
        len(targets) != 1 for targets in exact_targets_by_state.values()
    ):
        return reject(
            "non_unique_or_empty_targets",
            states=len(exact_targets_by_state),
            conflicts=tuple(
                f"0x{state:08X}" for state, targets in exact_targets_by_state.items()
                if len(targets) != 1
            ),
        )
    if filtered_rows and logger.info_on:
        logger.info(
            "exact U32 dispatcher receipt retained current suffix: rows=%d filtered=%d",
            len(exact_targets_by_state),
            filtered_rows,
        )
    try:
        return ExactU32DispatcherRouteReceipt(
            tuple(
                (state, next(iter(targets)))
                for state, targets in sorted(exact_targets_by_state.items())
            )
        )
    except (TypeError, ValueError):
        return reject("receipt_construction_failed")


def emit_minimal_unflatten(
    flow_graph,
    dispatcher,
    *,
    block_refs_by_serial: Mapping[int, NativeBlockRef | LogicalBlockRef],
    snapshot_id: str | None = None,
    source_generation: int | None = None,
    source_maturity: MaturityEnvelope | None = None,
    state_var_stkoff: int | None,
    dispatcher_entry_serial: int | None,
    pre_header_serial: int | None = None,
    initial_state: int | None = None,
    initial_state_write_witness: InitialStateWriteWitness | None = None,
    state_dispatcher_map: object | None = None,
    is_indirect: bool = False,
    fact_view=None,
    emu=None,
    live_block_for=None,
    use_def_safety=None,
    live_function=None,
    branch_witness_map: object | None = None,
    branch_witness_emu: object | None = None,
    entry_bridge_exit_path_blocks: tuple[int, ...] = (),
    entry_bridge_requires_witness: bool = False,
    exit_path_effect_recovery: bool = False,
    recover_multi_entry_back_edges: bool = False,
    state_var_reg: int | None = None,
    materialized_indirect_transfers: tuple[MaterializedIndirectTransfer, ...] = (),
    imported_direct_boundary_evidence: tuple[
        AppliedDetachedSnippetDirectBoundaryPort, ...
    ] = (),
    imported_conditional_boundary_evidence: tuple[
        AppliedDetachedSnippetConditionalBoundaryPort, ...
    ] = (),
    imported_native_eas_by_serial: Mapping[int, frozenset[int]] | None = None,
    materialized_state_routes: tuple[MaterializedStateRoute, ...] = (),
    legacy_handler_by_state: Mapping[int, int] | None = None,
    materialized_handler_by_state: Mapping[int, int] | None = None,
    handler_entry_eas_by_serial: Mapping[int, int] | None = None,
    state_carrier_vd_stkoffs_by_store_ea: Mapping[int, int] | None = None,
    native_carrier_consumer_serials_by_load_ea: Mapping[int, int] | None = None,
    materialized_computed_goto_profile: bool = False,
    condition_chain_route_evidence: ConditionChainRouteEvidence | None = None,
    authoritative_handler_serials: frozenset[int] = frozenset(),
    recovered_dispatch_map_handler_serials: frozenset[int] = frozenset(),
    missing_materialized_handler_targets: tuple[tuple[int, int], ...] = (),
    dispatcher_region_serials: frozenset[int] = frozenset(),
    entry_bridge_evidence: EntryBridgeEvidence | None = None,
    bound_bootstrap_routes: tuple[BootstrapRouteBindingEvidence, ...] = (),
    native_bound_transition_routes: tuple[NativeBoundTransitionRoute, ...] = (),
    block_serial_for_native_identity: (
        Callable[[StableBlockIdentity], int | None] | None
    ) = None,
    native_key: NativePreanalysisKey | None = None,
    native_cfg_persistence: bool = False,
    canonical_route_evidence: CanonicalSemanticEvidence | None = None,
) -> PatchPlan:
    """Recover back-edge transitions and emit the dispatcher-bypass ``PatchPlan``.

    The whole unflatten in one pass: ``recover_state_write_transitions`` over the
    dispatcher's predecessors, then :func:`build_state_write_redirects`, compiled
    to a ``PatchPlan``.  No ``StateDag``.

    ``emu`` / ``live_block_for`` (ticket llr-xauw) inject the optional reduced-product
    CONCRETE leg into the partitioned fixpoint: an ``EmulationCapability`` consulted
    only where the abstract fold left a back-edge next-state at ``⊥``, plus the
    serial->live-block resolver it steps.  Both ``None`` -> abstract-only (unchanged).

    ``use_def_safety`` / ``live_function`` (ticket llr-wlzb) inject the optional
    whole-fragment use-def audit.  Evidence for a redirect that would orphan a
    NON-state-variable use is retained in plan metadata; when
    ``D810_USE_DEF_VETO=1`` the complete fragment is rejected atomically.  The
    legacy ``D810_S1A_SEVERANCE_BAIL=1`` applies the same whole-fragment
    rejection only to this S1A emitter.  The state variable itself is
    intentionally severed (that is the unflattening) and never counted as a
    non-state violation.
    """

    # These facts are intentionally false until the *final* whole-fragment
    # audit has run. A plan cannot obtain the narrow dispatcher-retirement
    # allowance from an absent capability, an environment toggle, or a
    # per-redirect filtering pass.
    dispatcher_removal_safety: dict[str, bool] = {
        "fragment_atomic": False,
        "non_state_use_def_veto": False,
        "non_state_use_def_checked": False,
        "non_state_use_def_severances_zero": False,
    }
    dispatcher_state_plumbing_serials: frozenset[int] = frozenset()
    discovered_handler_serials = _native_discovered_handler_serials(
        block_refs_by_serial,
        frozenset({
            *(int(serial) for serial in authoritative_handler_serials),
            *(int(serial) for serial in recovered_dispatch_map_handler_serials),
        }),
    )
    caller_supplied_canonical_evidence = canonical_route_evidence is not None
    local_route_facts: tuple[SemanticRouteFact, ...] = ()
    local_production_context: CanonicalSemanticEvidenceProductionContext | None = None
    held_entry_fact: SemanticRouteFact | None = None
    concrete_entry_route_forecasts: tuple[ConcreteEntryRouteForecast, ...] = ()
    concrete_entry_native_routes: tuple[NativeBoundTransitionRoute, ...] = ()
    entry_route_source_kinds: tuple[str, ...] = ()
    exact_state_effect_exclusions: tuple[
        ExactStateBranchEffectExclusion, ...
    ] = ()
    entry_route_resolution: _EntryStateRouteResolution | None = None
    arm_forecasts: tuple[ConditionalArmRouteForecast, ...] = ()
    surviving_arm_forecasts: tuple[ConditionalArmRouteForecast, ...] = ()

    def compile_modifications(modifications) -> PatchPlan:
        authority_plan_id = None
        if canonical_route_evidence is not None:
            authority_plan_id = content_id(
                "unflatten.patch-plan.v1",
                (
                    int(flow_graph.func_ea),
                    snapshot_id,
                    source_generation,
                    tuple(sorted(int(serial) for serial in dispatcher_region_serials)),
                ),
            )
        return compile_patch_plan(
            modifications,
            flow_graph,
            plan_id=authority_plan_id,
            snapshot_id=snapshot_id,
            source_generation=source_generation,
            source_maturity=source_maturity,
            block_refs_by_serial=block_refs_by_serial,
        )

    def project_modifications(modifications: tuple[object, ...]):
        plan = compile_modifications(modifications)
        return project_patch_plan(
            flow_graph,
            plan,
            snapshot_id=plan.snapshot_id,
        ).graph

    def build_dispatcher_removal_forecast_for_plan(
        plan: PatchPlan,
        coverage,
    ):
        """Build producer retirement forecasts for the typed proposal.

        The returned coverage is evidence only; transaction binding remains
        responsible for the authoritative candidate/source verdict.
        """
        if dispatcher_entry_serial is None:
            return None
        projected = project_patch_plan(
            flow_graph,
            plan,
            snapshot_id=plan.snapshot_id,
        )
        authoritative_handlers = (
            discovered_handler_serials
            if discovered_handler_serials
            else frozenset(
                int(row.target)
                for row in getattr(dispatcher, "_rows", ())
                if getattr(row, "target", None) is not None
                and int(row.target) != int(dispatcher_entry_serial)
            )
        )
        forecast = build_dispatcher_removal_forecast(
            flow_graph,
            coverage=coverage,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
        )
        forecast = forecast_terminal_switch_cycle_break(
            flow_graph,
            post_graph=projected.graph,
            patch_plan=plan,
            coverage=forecast,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            authoritative_handler_serials=authoritative_handlers,
        )
        detached = build_detached_dead_handler_component_analysis(
            flow_graph,
            post_graph=projected.graph,
            coverage=forecast,
            authoritative_handler_serials=authoritative_handlers,
            patch_plan=plan,
        )
        forecast = replace(
            forecast,
            detached_dead_handler_component=detached,
        )
        intent = _dispatcher_removal_intent(
            projected.graph,
            forecast,
            int(dispatcher_entry_serial),
        )
        return forecast if intent.exists else None

    def log_dispatcher_coverage(coverage) -> None:
        if not logger.info_on:
            return
        residual_labels = ", ".join(
            corridor.label for corridor in coverage.residual_corridors[:16]
        )
        logger.info(
            "unflat dispatcher corridor coverage: status=%s planned_status=%s "
            "covered=%d residual=%d "
            "enumeration_complete=%s whole_function_proof=%s residual_paths=%s",
            coverage.completion_status,
            coverage.planned_completion_status,
            len(coverage.covered_corridors),
            len(coverage.residual_corridors),
            coverage.enumeration_complete,
            coverage.whole_function_proof_status,
            residual_labels or "none",
        )

    def compile_with_dispatcher_coverage(modifications) -> PatchPlan:
        return compile_modifications(modifications)

    if dispatcher_entry_serial is None:
        return compile_with_dispatcher_coverage(())
    exact_u32_route_receipt: ExactU32DispatcherRouteReceipt | None = None
    if state_dispatcher_map is not None:
        exact_u32_route_receipt = _bind_exact_u32_dispatcher_route_receipt(
            flow_graph,
            state_dispatcher_map,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
            dispatcher_region_serials=dispatcher_region_serials,
        )
        if exact_u32_route_receipt is None and logger.info_on:
            logger.info(
                "exact U32 dispatcher receipt unavailable; retaining legacy "
                "route authorities router_kind=%s",
                getattr(state_dispatcher_map, "router_kind", None),
            )
    if materialized_computed_goto_profile and missing_materialized_handler_targets:
        if logger.info_on:
            logger.info(
                "unflat materialized handler-map gate: rejected entire fragment "
                "missing=%s",
                ",".join(
                    "state=0x%08X@0x%X" % (state, target_ea)
                    for state, target_ea in missing_materialized_handler_targets
                ),
            )
        return compile_with_dispatcher_coverage(())
    condition_chain_dag: DecisionDag | None = None
    normalized_interval_dispatcher: IntervalDispatcher | None = None
    normalized_condition_chain_handlers: IntervalHandlerLeafReplayCatalog | None = None
    normalized_replay_leaf_serials = frozenset()
    if condition_chain_route_evidence is not None:
        expected_condition_chain_state_identity = (
            StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
            if state_var_stkoff is not None
            else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
            if state_var_reg is not None
            else None
        )
        bound_condition_chain = _bind_condition_chain_route_evidence(
            flow_graph,
            condition_chain_route_evidence,
            block_refs_by_serial=block_refs_by_serial,
            source_generation=0 if source_generation is None else int(source_generation),
            native_key=native_key,
            expected_state_identity=expected_condition_chain_state_identity,
        )
        if bound_condition_chain is None:
            return compile_with_dispatcher_coverage(())
        (
            condition_chain_dag,
            normalized_interval_dispatcher,
            normalized_condition_chain_handlers,
        ) = bound_condition_chain
    candidate_prefix_authority: CandidateScopedPrefixAuthority | None = None
    if condition_chain_dag is not None:
        prefix_observation = observe_candidate_scoped_prefix_authority(
            flow_graph,
            condition_chain_dag,
            state_var_stkoff=state_var_stkoff,
            state_var_reg=state_var_reg,
        )
        if logger.info_on:
            logger.info(
                "unflat candidate-prefix observation: status=%s root=blk%d@0x%X "
                "nodes=%d prefix=%s",
                prefix_observation.status.value,
                int(condition_chain_dag.root),
                int(
                    getattr(
                        flow_graph.get_block(int(condition_chain_dag.root)),
                        "native_start_ea",
                        0,
                    )
                    or getattr(
                        flow_graph.get_block(int(condition_chain_dag.root)),
                        "start_ea",
                        0,
                    )
                ),
                len(condition_chain_dag.nodes),
                (
                    "none"
                    if prefix_observation.authority is None
                    else "blk%d@0x%X"
                    % (
                        int(prefix_observation.authority.prefix_serial),
                        int(prefix_observation.authority.prefix_ea),
                    )
                ),
            )
        if prefix_observation.status is CandidatePrefixStatus.INVALID:
            return compile_with_dispatcher_coverage(())
        candidate_prefix_authority = prefix_observation.authority
    # A register-resident state variable (``state_var_reg`` set and
    # ``state_var_stkoff`` None) carries no stack
    # offset. ``_soff`` is the None-safe int form threaded into the stkoff-keyed
    # refinement helpers below; the core transition recovery reads the register
    # cell via ``state_var_reg`` (the partitioned fixpoint already tracks it in
    # ``out_reg_maps``). ``state_var_reg is None`` -> ``_soff == int(stkoff)`` and
    # every path is byte-identical to the stack behaviour.
    _soff = int(state_var_stkoff) if state_var_stkoff is not None else None
    # S4 C3 flip (ticket llr-1szn): the back-edge next-states now come from the sound
    # region-partitioned multi-cell fixpoint (run_snapshot_constant_fixpoint, the SAME
    # _transfer_snapshot_constant_block transfer) instead of the ad-hoc per-region walk
    # in _resolve_back_edge_states. Proven byte-identical by the C1/B shadow-diff
    # (diff==0 on hodur 15/15 + sub_7FFD 78/78); the cff probe still diffs the two as a
    # standing equivalence guard.  The reduced-product CONCRETE leg (llr-xauw) is
    # consulted ONLY at the residual ⊥ back-edges, so an abstract-resolved transition
    # is byte-identical with and without ``emu``.
    recovery_dispatcher_region_serials = (
        dispatcher_region_serials
        if materialized_computed_goto_profile
        and (
            state_var_reg is not None
            or imported_direct_boundary_evidence
            or imported_conditional_boundary_evidence
        )
        else frozenset()
    )
    if candidate_prefix_authority is not None:
        recovery_dispatcher_region_serials = frozenset(
            {
                *(int(serial) for serial in recovery_dispatcher_region_serials),
                int(candidate_prefix_authority.prefix_serial),
            }
    )
    state_route_resolver: Callable[[int], int | None] | None = None
    current_route_dag: DecisionDag | None = None
    # The replay catalogue is bound from the typed condition-chain bundle, not
    # from successful comparison-node reconstruction.  A direct interval entry
    # has no comparison nodes to rebuild, but its exact source-bound leaves are
    # still the only handler catalogue that may authorize its route.
    if type(normalized_condition_chain_handlers) is IntervalHandlerLeafReplayCatalog:
        normalized_replay_leaf_serials = frozenset(
            binding.serial
            for binding in normalized_condition_chain_handlers.bindings
        )
    if condition_chain_dag is not None and condition_chain_dag.nodes:
        current_route_dag = build_current_u32_decision_forest(
            flow_graph,
            int(condition_chain_dag.root),
            expected_identities=(
                frozenset({initial_state_write_witness.state_identity})
                if initial_state_write_witness is not None
                else expected_u32_state_identities(
                    state_var_stkoff=state_var_stkoff,
                    state_var_reg=state_var_reg,
                )
            ),
            reference_dag=condition_chain_dag,
            permitted_non_state_handler_leaf_catalog=(
                normalized_condition_chain_handlers
                if type(normalized_condition_chain_handlers)
                is IntervalHandlerLeafReplayCatalog
                else None
            ),
            block_refs_by_serial={
                int(serial): ref
                for serial, ref in block_refs_by_serial.items()
                if type(ref) is NativeBlockRef
            },
            dispatcher=normalized_interval_dispatcher,
            source_generation=0 if source_generation is None else int(source_generation),
        )
        if current_route_dag is not None:

            def _resolve_current_state_route(state: int) -> int | None:
                routed = route_current_u32_decision_forest(
                    flow_graph,
                    current_route_dag,
                    int(state) & 0xFFFFFFFF,
                    entry_serial=int(current_route_dag.root),
                )
                if routed is None:
                    return None
                target, _path = routed
                target = int(target)
                if target in normalized_replay_leaf_serials:
                    return target
                if _is_stop_block(flow_graph.get_block(target)):
                    return target
                # A non-handler target with a live successor is another router
                # (typically a nested dispatcher), not an authoritative leaf.
                return None

            state_route_resolver = _resolve_current_state_route
    exact_table_multi_entry_edges = _exact_table_multi_entry_source_edges(
        flow_graph,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        state_var_stkoff=state_var_stkoff,
        state_var_reg=state_var_reg,
    )
    transitions = recover_state_write_transitions_via_partitioned_fixpoint(
        flow_graph,
        dispatcher,
        state_var_stkoff,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        recover_terminal_tail=is_indirect,
        initial_state=initial_state,
        emu=emu,
        live_block_for=live_block_for,
        include_multi_entry_back_edges=(
            recover_multi_entry_back_edges
            or materialized_computed_goto_profile
            or exact_table_multi_entry_edges
        ),
        admitted_multi_entry_source_edges=(
            exact_table_multi_entry_edges or None
        ),
        state_var_reg=state_var_reg,
        dispatcher_region_serials=recovery_dispatcher_region_serials,
        candidate_prefix_authority=candidate_prefix_authority,
        include_entry_unreachable_back_edges=materialized_computed_goto_profile,
        state_route_resolver=state_route_resolver,
    )
    if exact_table_multi_entry_edges:
        physical_routes = {
            (int(row.next_state), int(row.target_handler), int(row.via_block))
            for row in transitions
            if row.via_block is not None
            and (int(row.write_block), int(row.via_block))
            in exact_table_multi_entry_edges
            and row.next_state is not None
            and row.target_handler is not None
            and row.proof is not None
            and row.proof.trusted
            and row.proof.oracle_kind == "region_partitioned_fixpoint"
            and row.proof.kind == "exact_table_predecessor_partitioned"
        }
        transitions = tuple(
            row
            for row in transitions
            if not (
                row.via_block is None
                and row.proof is not None
                and row.proof.oracle_kind == "region_partitioned_fixpoint"
                and row.proof.kind == "global_fold"
                and row.next_state is not None
                and row.target_handler is not None
                and (int(row.next_state), int(row.target_handler), int(row.write_block))
                in physical_routes
            )
        )
    seeded_transitions = _seed_native_bound_backedge_transitions(
        flow_graph,
        transitions,
        tuple(native_bound_transition_routes),
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        dispatcher_region_serials=frozenset(
            int(serial) for serial in dispatcher_region_serials
        ),
        state_identity=(
            StorageIdentity(StorageIdentityKind.STACK, int(_soff))
            if _soff is not None
            else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
            if state_var_reg is not None
            else None
        ),
        decision_dag=condition_chain_dag,
    )
    if seeded_transitions is None:
        return compile_with_dispatcher_coverage(())
    transitions = seeded_transitions
    accepted_native_bound_backedge_routes = tuple(
        route
        for route in native_bound_transition_routes
        if any(
            transition.next_state == int(route.state_constant)
            and transition.target_handler == int(route.target_handler_serial)
            and int(route.source_block_serial)
            in {
                int(transition.write_block),
                *(
                    {int(transition.via_block)}
                    if transition.via_block is not None
                    else set()
                ),
            }
            and type(transition.proof) is TransitionProof
            and transition.proof.trusted
            for transition in transitions
        )
    )
    dispatcher_state_plumbing_serials = frozenset(
        int(transition.write_block)
        for transition in transitions
        if getattr(transition, "proof", None) is not None
        and bool(getattr(transition.proof, "trusted", False))
    )
    if materialized_computed_goto_profile:
        materialized_state_routes = _rebind_materialized_state_route_sources(
            flow_graph,
            materialized_state_routes,
            legacy_handler_by_state=legacy_handler_by_state,
            materialized_handler_by_state=materialized_handler_by_state,
            imported_native_eas_by_serial=imported_native_eas_by_serial,
        )
    bootstrap_entry_routes = _prove_bound_bootstrap_entry_routes(
        flow_graph,
        bound_bootstrap_routes,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
    )
    # Portable/legacy callers have no native source catalogue to bind yet, but
    # their explicit handler set still defines the routing candidates required
    # to construct the pre-proposal graph.  A typed production call must not
    # use this fallback: its final handler authority is derived below from the
    # immutable native catalogue and selected canonical proofs.
    untyped_explicit_handler_candidates = (
        frozenset(
            int(serial)
            for serial in authoritative_handler_serials
            if flow_graph.get_block(int(serial)) is not None
        )
        if native_key is None and canonical_route_evidence is None
        else frozenset()
    )
    route_handler_serials = frozenset(
        {
            *(int(serial) for serial in discovered_handler_serials),
            *(int(proof.handler_serial) for proof in bootstrap_entry_routes),
            *untyped_explicit_handler_candidates,
        }
    )
    if materialized_computed_goto_profile:
        route_handler_serials = frozenset(
            {
                *(int(serial) for serial in route_handler_serials),
                *(int(serial) for serial in discovered_handler_serials),
                *(
                    int(route.target_handler_serial)
                    for route in materialized_state_routes
                ),
            }
        )
    proposal_recovered_handler_serials = frozenset(
        {
            *(int(serial) for serial in route_handler_serials),
            *(int(serial) for serial in recovered_dispatch_map_handler_serials),
        }
    )
    # Current-DAG replay may terminate at an interval interior that has no
    # exact-row representative.  Keep that source-bound leaf catalogue for
    # route reconciliation only; final handler obligations remain derived from
    # selected canonical proofs below.
    reconciliation_handler_serials = frozenset(
        {
            *(int(serial) for serial in normalized_replay_leaf_serials),
            *(int(proof.handler_serial) for proof in bootstrap_entry_routes),
        }
    )
    # Entry source-keyed routes are built only after authoritative initial-state
    # recovery below.  Back-edge/native evidence may be collected earlier, but
    # an entry hint must never select stale-state operations or receipts.
    materialized_entry_route_mods: list[object] = []
    native_bound_entry_route_mods: list[object] = []
    materialized_state_route_mods = (
        build_materialized_state_route_redirects(
            flow_graph,
            materialized_state_routes,
            state_var_reg=state_var_reg,
            dispatcher_region_serials=dispatcher_region_serials,
            authoritative_handler_serials=route_handler_serials,
            handler_entry_eas_by_serial=handler_entry_eas_by_serial,
        )
        if materialized_computed_goto_profile
        else []
    )
    # Resolver-target evidence is an opt-in, fail-closed refinement for the
    # false-terminal default route of a materialized computed goto. Exact
    # dispatcher rows remain authoritative; the helper returns every unrelated
    # transition byte-identically.
    pre_route_reconciliation_transitions = transitions
    candidate_prefix_alternate_corridor_proofs = ()
    if candidate_prefix_authority is not None:
        collected_alternate_proofs = (
            collect_candidate_prefix_alternate_corridor_proofs(
                flow_graph,
                pre_route_reconciliation_transitions,
                candidate_prefix_authority,
            )
        )
        if collected_alternate_proofs is None:
            return compile_with_dispatcher_coverage(())
        candidate_prefix_alternate_corridor_proofs = collected_alternate_proofs
    partition_handoff_dag = condition_chain_dag
    partition_state_identity = (
        StorageIdentity(StorageIdentityKind.STACK, int(_soff))
        if _soff is not None
        else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
        if state_var_reg is not None
        else None
    )
    if (
        partition_handoff_dag is None
        and partition_state_identity is not None
        and any(item.partition_witness is not None for item in pre_route_reconciliation_transitions)
    ):
        # A shared partition feeder may enter the physical table through the
        # current wrapper even when no imported condition-chain bundle exists.
        # Rebuild the repository's existing current-snapshot U32 forest at that
        # exact entry; this is scoped solely to replaying the partition handoff.
        rebuilt_partition_dag = build_current_u32_decision_forest(
            flow_graph,
            int(dispatcher_entry_serial),
            expected_identities=frozenset({partition_state_identity}),
        )
        if rebuilt_partition_dag is not None and rebuilt_partition_dag.nodes:
            partition_handoff_dag = rebuilt_partition_dag
    live_state_normalizer_sources = (
        _live_state_normalizer_sources(
            flow_graph,
            condition_chain_dag,
            pre_route_reconciliation_transitions,
            state_var_stkoff=_soff,
            state_var_reg=state_var_reg,
        )
        if condition_chain_dag is not None
        else frozenset()
    )
    transitions = resolve_materialized_indirect_transfer_targets(
        pre_route_reconciliation_transitions,
        flow_graph,
        dispatcher,
        materialized_indirect_transfers,
        materialized_state_routes=materialized_state_routes,
        condition_chain_dag=condition_chain_dag,
        partition_handoff_dag=partition_handoff_dag,
        # The equality-chain entry may be a pre-table wrapper.  The recovery
        # helper accepts this as a search anchor, then admits only one exact
        # current-snapshot U32 switch table when the wrapper itself is not it.
        switch_table_dispatcher_serial=dispatcher_entry_serial,
        condition_chain_handlers=reconciliation_handler_serials,
        replay_leaf_catalog=(
            normalized_condition_chain_handlers
            if type(normalized_condition_chain_handlers)
            is IntervalHandlerLeafReplayCatalog
            else None
        ),
        block_refs_by_serial={
            int(serial): ref
            for serial, ref in block_refs_by_serial.items()
            if type(ref) is NativeBlockRef
        },
        source_generation=0 if source_generation is None else int(source_generation),
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
        candidate_prefix_authority=candidate_prefix_authority,
        exact_u32_route_receipt=exact_u32_route_receipt,
        live_state_normalizer_sources=live_state_normalizer_sources,
    )
    if (
        condition_chain_dag is not None
        and pre_route_reconciliation_transitions
        and not transitions
    ):
        # Decision-DAG reconciliation is fragment-atomic.  An empty result for
        # a non-empty input means one transition contradicted the source graph;
        # no entry or back-edge modification may escape that conflict.
        return compile_with_dispatcher_coverage(())
    # Route reconciliation can replace a provisional target with the final
    # exact DAG route.  Correlate native receipts against that normalized set,
    # so canonical evidence and the later transition selectors consume the
    # same typed fact rather than snapshots taken on opposite sides of the
    # reconciliation boundary.
    state_identity_for_evidence = (
        StorageIdentity(StorageIdentityKind.STACK, int(_soff))
        if _soff is not None
        else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
        if state_var_reg is not None
        else None
    )
    if state_identity_for_evidence is not None:
        transitions = _revoke_completed_dag_facts_for_exact_native_receipts(
            transitions,
            tuple(native_bound_transition_routes),
            flow_graph=flow_graph,
            dispatcher_region_serials=_typed_dispatcher_region_members(
                flow_graph, block_refs_by_serial, dispatcher_region_serials,
            ),
            state_identity=state_identity_for_evidence,
        )
    transitions = _enrich_native_routes_preserving_bootstrap_facts(
        transitions,
        tuple(native_bound_transition_routes),
        dispatcher_region_serials=frozenset(
            int(serial) for serial in dispatcher_region_serials
        ),
        flow_graph=flow_graph,
        state_identity=state_identity_for_evidence,
    )
    transitions = _coalesce_identical_native_carrier_transitions(
        tuple(transitions),
    )
    if state_identity_for_evidence is not None:
        transitions = _attach_dispatcher_map_route_facts(
            flow_graph,
            dispatcher,
            transitions,
            state_identity=state_identity_for_evidence,
            condition_chain_handlers=reconciliation_handler_serials,
        )
    # A shared predecessor-partition delivery cannot itself be emitted as a
    # global redirect.  Retain its sealed table fact for a branch-anchored arm
    # only; the arm forecast reuses this recovery result and never reruns the
    # fixpoint or widens the proposal route closure.
    partition_table_facts = tuple(
        fact
        for transition in transitions
        if (fact := transition.semantic_route_fact) is not None
        and fact.kind is SemanticRouteFactKind.STATE_PARTITION
        and (
            fact.partition_switch_table_witness is not None
            or fact.decision_dag_witness is not None
        )
    )
    transitions = _omit_nonexclusive_physical_delivery_drafts(
        flow_graph,
        tuple(transitions),
    )
    transitions = _preserve_live_state_carrier_feeders(
        flow_graph,
        condition_chain_dag,
        tuple(transitions),
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
    )
    nonreturn_transitions = tuple(
        transition for transition in transitions if not transition.is_return
    )
    route_facts = tuple(
        transition.semantic_route_fact for transition in nonreturn_transitions
    )
    if (
        not caller_supplied_canonical_evidence
        and nonreturn_transitions
        and native_key is not None
        and state_identity_for_evidence is not None
    ):
        generation = 0 if source_generation is None else int(source_generation)
        group_token = snapshot_id or f"{int(flow_graph.func_ea):X}"
        local_production_context = CanonicalSemanticEvidenceProductionContext(
            native_key=native_key,
            generation=generation,
            atomic_group_id=f"minimal-state-routes:{group_token}",
            state_identity=state_identity_for_evidence,
            blocks=tuple(flow_graph.blocks.values()),
            identities_by_serial=tuple(
                (int(serial), ref.identity)
                for serial, ref in block_refs_by_serial.items()
                if isinstance(ref, NativeBlockRef)
            ),
            logical_endpoints_by_serial=_logical_function_exit_endpoints(
                flow_graph, block_refs_by_serial,
            ),
            entry_serial=int(flow_graph.entry_serial),
        )
        local_route_facts = _hold_local_route_facts(route_facts)
    conditional_boundary_edges = _applied_conditional_boundary_edge_keys(
        flow_graph,
        imported_conditional_boundary_evidence,
    )
    direct_boundary_edges = _applied_direct_boundary_edge_keys(
        flow_graph,
        imported_direct_boundary_evidence,
    )
    dynamic_entry_bridge_edges = _resolver_proven_dynamic_entry_edges(
        flow_graph,
        imported_direct_boundary_evidence,
        materialized_indirect_transfers,
        imported_native_eas_by_serial=imported_native_eas_by_serial,
    )
    if dynamic_entry_bridge_edges:
        # The live resolver port already enters a router that reloads the
        # dynamic state. A scalar source-keyed bridge would bypass that reload.
        materialized_entry_route_mods = []
        native_bound_entry_route_mods = []
        materialized_state_route_mods = [
            modification
            for modification in materialized_state_route_mods
            if not (
                isinstance(modification, (RedirectGoto, RedirectBranch))
                and (
                    int(modification.from_serial),
                    int(modification.old_target),
                )
                in dynamic_entry_bridge_edges
            )
        ]
    conditional_bridge_mods = build_materialized_conditional_handler_bridges(
        flow_graph,
        materialized_indirect_transfers,
        dispatcher=dispatcher,
        materialized_state_routes=materialized_state_routes,
        handler_entry_eas_by_serial=handler_entry_eas_by_serial,
        imported_native_eas_by_serial=imported_native_eas_by_serial,
        applied_conditional_boundary_evidence=(imported_conditional_boundary_evidence),
    )
    native_stack_carrier_choice_count = len(
        {
            (
                int(transfer.state_carrier_store_ea),
                tuple(int(ea) for ea in transfer.state_carrier_consumer_load_eas),
            )
            for transfer in materialized_indirect_transfers
            if transfer.resolver_kind == "static_stack_carried_state_choice"
            and transfer.state_carrier_store_ea is not None
            and transfer.state_carrier_consumer_load_eas
        }
    )
    native_stack_carrier_lowerings: list[object] = []
    if materialized_computed_goto_profile and state_var_reg is not None:
        native_stack_carrier_lowerings = build_stack_carried_state_selector_lowerings(
            flow_graph,
            dispatcher,
            state_var_reg=int(state_var_reg),
            dispatcher_region_serials=dispatcher_region_serials,
            handler_serials=route_handler_serials,
            materialized_state_routes=materialized_state_routes,
            materialized_indirect_transfers=materialized_indirect_transfers,
            imported_direct_boundary_evidence=(imported_direct_boundary_evidence),
            imported_conditional_boundary_evidence=(
                imported_conditional_boundary_evidence
            ),
            imported_native_eas_by_serial=imported_native_eas_by_serial,
            handler_entry_eas_by_serial=handler_entry_eas_by_serial,
            state_carrier_vd_stkoffs_by_store_ea=(state_carrier_vd_stkoffs_by_store_ea),
            native_carrier_consumer_serials_by_load_ea=(
                native_carrier_consumer_serials_by_load_ea
            ),
        )
        conditional_bridge_mods.extend(native_stack_carrier_lowerings)
    native_stack_carrier_lowering_count = sum(
        1
        for lowering in native_stack_carrier_lowerings
        if isinstance(lowering, LowerConditionalStateTransition)
        and lowering.reason == "resolver_proven_native_stack_carried_state_selector"
    )
    native_stack_carrier_closure = bool(native_stack_carrier_choice_count) and (
        native_stack_carrier_lowering_count == native_stack_carrier_choice_count
    )
    protected_boundary_edges = frozenset(
        {*conditional_boundary_edges, *dynamic_entry_bridge_edges}
    )
    if protected_boundary_edges:
        if logger.info_on:
            for modification in conditional_bridge_mods:
                if (
                    isinstance(modification, LowerConditionalStateTransition)
                    and (
                        int(modification.source_serial),
                        int(modification.old_dispatcher_serial),
                    )
                    in protected_boundary_edges
                ):
                    logger.info(
                        "conditional bridge suppressed: source=%s old=%s "
                        "gate=protected_boundary_edge reason=%s",
                        _format_block_label(
                            flow_graph,
                            int(modification.source_serial),
                        ),
                        _format_block_label(
                            flow_graph,
                            int(modification.old_dispatcher_serial),
                        ),
                        modification.reason,
                    )
        conditional_bridge_mods = [
            mod
            for mod in conditional_bridge_mods
            if not (
                isinstance(mod, (RedirectGoto, RedirectBranch))
                and (int(mod.from_serial), int(mod.old_target))
                in protected_boundary_edges
            )
            and not (
                isinstance(mod, LowerConditionalStateTransition)
                and (int(mod.source_serial), int(mod.old_dispatcher_serial))
                in protected_boundary_edges
            )
        ]
    materialized_conditional_entry_bridge = (
        _prove_materialized_conditional_entry_bridge(
            flow_graph,
            tuple(conditional_bridge_mods),
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            handler_serials=route_handler_serials,
        )
    )
    imported_conditional_entry_bridge = (
        None
        if native_stack_carrier_closure
        else _plan_imported_conditional_entry_bridges(
            flow_graph,
            imported_conditional_boundary_evidence,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            handler_serials=route_handler_serials,
            state_var_reg=state_var_reg,
            imported_native_eas_by_serial=imported_native_eas_by_serial,
            handler_entry_eas_by_serial=handler_entry_eas_by_serial,
            materialized_state_routes=materialized_state_routes,
            dispatcher=dispatcher,
        )
    )
    if native_stack_carrier_closure and logger.info_on:
        logger.info(
            "imported conditional entry forest superseded: native_stack_carriers=%d",
            native_stack_carrier_choice_count,
        )
    if imported_conditional_entry_bridge is not None:
        conditional_entry_bridge = (
            imported_conditional_entry_bridge
            if materialized_conditional_entry_bridge is None
            or materialized_conditional_entry_bridge
            in imported_conditional_entry_bridge.forecasts
            else None
        )
        if conditional_entry_bridge is None and logger.info_on:
            logger.info(
                "conditional entry bridge abstained: gate=evidence_conflict "
                "materialized=%s imported=%s",
                materialized_conditional_entry_bridge,
                imported_conditional_entry_bridge,
            )
    elif materialized_conditional_entry_bridge is not None:
        conditional_entry_bridge = ConditionalEntryBridgePlan(
            forecasts=(materialized_conditional_entry_bridge,),
            root_source_serials=(materialized_conditional_entry_bridge.source_serial,),
        )
    else:
        conditional_entry_bridge = None
    if conditional_entry_bridge is not None:
        # A resolver-proven two-arm entry predicate is stronger than a direct
        # bootstrap edge recovered from one of its arms.  Retarget the live
        # predicate atomically and stop treating that one arm as the complete
        # entry bridge.
        entry_lowerings = _lower_conditional_entry_bridge_plan(
            flow_graph,
            conditional_entry_bridge,
        )
        if len(entry_lowerings) == len(conditional_entry_bridge.forecasts):
            dynamic_entry_bridge_edges = frozenset()
            entry_sources = {
                int(forecast.source_serial) for forecast in conditional_entry_bridge.forecasts
            }
            if logger.info_on:
                for modification in conditional_bridge_mods:
                    if (
                        isinstance(
                            modification,
                            LowerConditionalStateTransition,
                        )
                        and int(modification.source_serial) in entry_sources
                    ):
                        logger.info(
                            "conditional bridge replaced: source=%s "
                            "gate=conditional_entry_forest reason=%s",
                            _format_block_label(
                                flow_graph,
                                int(modification.source_serial),
                            ),
                            modification.reason,
                        )
            conditional_bridge_mods = [
                modification
                for modification in conditional_bridge_mods
                if not (
                    isinstance(modification, LowerConditionalStateTransition)
                    and int(modification.source_serial) in entry_sources
                )
            ]
            conditional_bridge_mods.extend(entry_lowerings)
        else:
            conditional_entry_bridge = None
    # C3b (ticket llr-1szn / d81-t9ok): each transition carries a typed
    # ``TransitionProof`` naming the oracle and resolution shape. Observe-only --
    # the distribution surfaces how many edges resolved by global fold vs the
    # opaque-split / unresolved residual, feeding the fact/proof layer (llr-fqam)
    # without changing recovery (the diff compares states, never proof).
    if logger.info_on:
        # Preserve the ORACLE and the KIND separately (ticket llr-a93i): a bare
        # ``kind`` histogram cannot tell an abstract ``global_fold`` from a future
        # concrete one, and the whole promotion turns on seeing the concrete leg's
        # ``emulation_concrete_leg`` buckets emerge.  Key ``oracle:kind`` so the
        # distribution names the evidence source AND the resolution site.
        kinds: dict[str, int] = {}
        for t in transitions:
            if t.proof is not None:
                key = f"{t.proof.oracle_kind}:{t.proof.kind}"
            else:
                key = "unattributed"
            kinds[key] = kinds.get(key, 0) + 1
        logger.info(
            "unflat minimal unflatten: %d back-edge transitions, proof kinds=%s",
            len(transitions),
            dict(sorted(kinds.items())),
        )
        unresolved_rows = []
        for transition in transitions:
            if (
                transition.next_state is not None
                and transition.target_handler is not None
            ):
                continue
            source = _format_block_label(flow_graph, int(transition.write_block))
            via = (
                "none"
                if transition.via_block is None
                else _format_block_label(flow_graph, int(transition.via_block))
            )
            proof = (
                "unattributed"
                if transition.proof is None
                else f"{transition.proof.oracle_kind}:{transition.proof.kind}"
            )
            unresolved_rows.append(
                f"{source}(via={via},arm={transition.branch_arm},proof={proof})"
            )
        if unresolved_rows:
            logger.info(
                "unflat unresolved transition rows: %s",
                ", ".join(unresolved_rows),
            )
    # Recover the initial state from the prologue's own state-write fold when the
    # caller could not supply it. The comparison-range evidence collapses to a
    # single catch-all on a wide equality chain, so
    # ``range_evidence.initial_state`` is None -- but the prologue is a dispatcher
    # predecessor too, so its folded next-state (already in ``transitions``) IS
    # the initial state. Without it the entry bridge is skipped and removing the
    # dispatcher orphans every handler.
    recovered_initial_state = (
        None
        if dynamic_entry_bridge_edges
        else _recover_initial_state(
            flow_graph,
            transitions,
            int(dispatcher_entry_serial),
            pre_header_serial,
            state_var_stkoff=_soff,
            state_var_reg=state_var_reg,
        )
    )
    if dynamic_entry_bridge_edges:
        initial_state = None
    if recovered_initial_state is not None:
        # Entry-only reaching definitions outrank a range-walk hint.  The latter
        # can name an arbitrary mid-chain state when the dispatcher is a wide
        # comparison tree, while the former is cut at the dispatcher and proves
        # the state actually carried by the first dispatch.
        initial_state = recovered_initial_state
    entry_native_bound_routes = _native_bound_routes_for_entry_state(
        initial_state, tuple(native_bound_transition_routes)
    )
    if not dynamic_entry_bridge_edges:
        materialized_entry_route_mods = (
            build_materialized_state_entry_bridges(
                flow_graph,
                materialized_state_routes,
                dispatcher_region_serials=frozenset(
                    {
                        int(dispatcher_entry_serial),
                        *(int(serial) for serial in dispatcher_region_serials),
                    }
                ),
                authoritative_handler_serials=route_handler_serials,
                peer_routes=entry_native_bound_routes,
            )
            if materialized_computed_goto_profile
            else []
        )
        native_bound_entry_route_mods = build_native_bound_state_entry_bridges(
            flow_graph,
            entry_native_bound_routes,
            dispatcher_region_serials=frozenset(
                {
                    int(dispatcher_entry_serial),
                    *(int(serial) for serial in dispatcher_region_serials),
                }
            ),
            authoritative_handler_serials=frozenset(
                {
                    *route_handler_serials,
                    *(
                        int(route.target_handler_serial)
                        for route in entry_native_bound_routes
                    ),
                }
            ),
            peer_routes=tuple(materialized_state_routes),
        )
    # Safety: the entry bridge is REQUIRED for correctness. Removing the
    # dispatcher orphans every handler unless the function-entry path is bridged
    # to ``route(initial_state)``. When a prologue exists but that bridge cannot
    # be established -- the initial state was not recovered, or it routes nowhere
    # -- bail and leave the function intact rather than gut it. This fires when
    # state-var detection picked a current-state SHADOW slot: some flatteners write
    # the next state to one stack slot and a copy of the current state to another;
    # choosing the shadow makes every handler self-loop and hides the prologue's
    # real initial-state write. Better a flattened function than a destroyed one.
    # See ticket for the state-var disambiguation fix.
    if dispatcher_entry_serial is not None:
        prologue_preds = _dispatcher_entry_preds(
            flow_graph, int(dispatcher_entry_serial), pre_header_hint=pre_header_serial
        )
        if prologue_preds:
            entry_route_resolution = (
                _resolve_entry_state_route_resolution(
                    dispatcher,
                    int(initial_state),
                    materialized_state_routes=materialized_state_routes,
                    # Replay leaves are source-bound route-reconciliation
                    # authority.  They must participate in entry-provider
                    # conflict detection without becoming final handler
                    # authority.
                    condition_chain_handlers=reconciliation_handler_serials,
                    dispatcher_entry_serial=int(dispatcher_entry_serial),
                    flow_graph=flow_graph,
                    native_bound_transition_routes=tuple(
                        native_bound_transition_routes
                    ),
                    state_write_transitions=tuple(transitions),
                    dispatcher_region_serials=frozenset(
                        {
                            int(dispatcher_entry_serial),
                            *(int(serial) for serial in dispatcher_region_serials),
                        }
                    ),
                    initial_state_write_witness=initial_state_write_witness,
                    decision_dag=condition_chain_dag,
                    bound_current_dag=current_route_dag,
                )
                if initial_state is not None
                else _EntryStateRouteResolution(None)
            )
            entry_route = entry_route_resolution.route
            if entry_route_resolution.conflict:
                # Conflicting providers for one original entry edge invalidate
                # the whole fragment, including ordinary transition redirects
                # which could otherwise carry just one provider's target.
                return compile_with_dispatcher_coverage(())
            elif entry_route is not None:
                # Source-keyed builders intentionally do not infer scalar state
                # ownership.  Once the shared consensus is known, retain only
                # operations that implement that same target.
                target = int(entry_route.target_block)
                materialized_entry_route_mods = [
                    modification
                    for modification in materialized_entry_route_mods
                    if int(getattr(modification, "new_target", target)) == target
                ]
                native_bound_entry_route_mods = [
                    modification
                    for modification in native_bound_entry_route_mods
                    if int(getattr(modification, "new_target", target)) == target
                ]
            if entry_route is not None:
                entry_state_identity = (
                    StorageIdentity(StorageIdentityKind.STACK, int(_soff))
                    if _soff is not None
                    else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
                    if state_var_reg is not None
                    else None
                )
                native_entry_sources = {
                    int(modification.from_serial)
                    for modification in native_bound_entry_route_mods
                    if int(getattr(modification, "new_target", -1))
                    == int(entry_route.target_block)
                }
                exact_native_entry_routes = tuple(
                    route
                    for route in entry_native_bound_routes
                    if (
                        int(route.state_constant) & 0xFFFFFFFF
                        == int(entry_route.normalized_state) & 0xFFFFFFFF
                        and int(route.target_handler_serial)
                        == int(entry_route.target_block)
                        and int(route.source_block_serial) in native_entry_sources
                    )
                )
                concrete_entry_native_routes = exact_native_entry_routes
                entry_route_source_kinds = entry_route.source_kinds
            elif initial_state is None and native_bound_entry_route_mods:
                native_route = _resolve_unique_native_entry_route_from_modifications(
                    entry_native_bound_routes,
                    native_bound_entry_route_mods,
                )
                if native_route is not None:
                    concrete_entry_native_routes = (native_route,)
                    entry_route_source_kinds = (
                        NATIVE_BOUND_ENTRY_ROUTE_SOURCE_KIND,
                    )
            if concrete_entry_native_routes:
                if len(concrete_entry_native_routes) != 1:
                    return compile_with_dispatcher_coverage(())
                native_route = concrete_entry_native_routes[0]
                entry_state_identity = (
                    StorageIdentity(StorageIdentityKind.STACK, int(_soff))
                    if _soff is not None
                    else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
                    if state_var_reg is not None
                    else None
                )
                if entry_state_identity is None:
                    return compile_with_dispatcher_coverage(())
                if canonical_route_evidence is None and native_key is None:
                    # Legacy untyped emission has no proposal boundary to
                    # attach this proof to; retain its historical behavior.
                    concrete_entry_native_routes = ()
                if not concrete_entry_native_routes:
                    pass
                else:
                    entry_source_ref = block_refs_by_serial.get(
                        int(native_route.source_block_serial)
                    )
                    entry_target_ref = block_refs_by_serial.get(
                        int(native_route.target_handler_serial)
                    )
                    if (
                        type(entry_source_ref) is not NativeBlockRef
                        or type(entry_target_ref) is not NativeBlockRef
                        or entry_source_ref.identity.native_key
                        != entry_target_ref.identity.native_key
                    ):
                        return compile_with_dispatcher_coverage(())
                    entry_fact = _native_bound_route_fact(
                        flow_graph,
                        native_route,
                        state_identity=entry_state_identity,
                        decision_dag=condition_chain_dag,
                        target_ref=entry_target_ref,
                    )
                    same_fact = tuple(
                        fact for fact in route_facts
                        if fact is not None and fact.fact_id == native_route.fact_id
                    )
                    # The entry operation owns only its exact native receipt.
                    # Unselected recovery rows are not plan operations and are
                    # closed later, after redirect selection, by
                    # ``authority_transitions``.  Requiring every provisional
                    # row here incorrectly makes entry authority depend on an
                    # unrelated, non-emitted route.
                    if entry_fact is None:
                        return compile_with_dispatcher_coverage(())
                    # Multiple recovery occurrences can bind the same native
                    # receipt (e.g. global and predecessor-partitioned folds).
                    # Preserve their paths; require agreement, not one row.
                    # Full fact equality and deduplication belong to the final
                    # join after same-snapshot anchor normalization.
                    if any(
                        fact.source_serial != entry_fact.source_serial
                        or fact.source_instruction_ea != entry_fact.source_instruction_ea
                        or fact.state_constant != entry_fact.state_constant
                        or fact.target_serial != entry_fact.target_serial
                        for fact in same_fact
                    ):
                        return compile_with_dispatcher_coverage(())
                    if not caller_supplied_canonical_evidence:
                        generation = 0 if source_generation is None else int(source_generation)
                        group_token = snapshot_id or f"{int(flow_graph.func_ea):X}"
                        if local_production_context is None:
                            local_production_context = CanonicalSemanticEvidenceProductionContext(
                                native_key=native_key,
                                generation=generation,
                                atomic_group_id=f"minimal-state-routes:{group_token}",
                                state_identity=entry_state_identity,
                                blocks=tuple(flow_graph.blocks.values()),
                                identities_by_serial=tuple(
                                    (int(serial), ref.identity)
                                    for serial, ref in block_refs_by_serial.items()
                                    if isinstance(ref, NativeBlockRef)
                                ),
                                logical_endpoints_by_serial=_logical_function_exit_endpoints(
                                    flow_graph, block_refs_by_serial,
                                ),
                                entry_serial=int(flow_graph.entry_serial),
                            )
                        held_entry_fact = entry_fact
                    else:
                        try:
                            entry_catalog = build_source_identity_catalog(
                                flow_graph, block_refs_by_serial,
                                source_generation=(
                                    int(source_generation) if source_generation is not None
                                    else int(canonical_route_evidence.generation)
                                ),
                                canonical_route_evidence=canonical_route_evidence,
                            )
                            try:
                                proof = adapt_native_bound_transition_route(
                                    native_route, source=flow_graph,
                                    source_catalog=entry_catalog,
                                    block_refs_by_serial=block_refs_by_serial,
                                    canonical_evidence=canonical_route_evidence,
                                    semantic_route_fact=entry_fact,
                                )
                            except ValueError:
                                group_token = snapshot_id or f"{int(flow_graph.func_ea):X}"
                                augmentation_context = CanonicalSemanticEvidenceProductionContext(
                                    native_key=canonical_route_evidence.native_key,
                                    generation=int(canonical_route_evidence.generation),
                                    atomic_group_id=f"minimal-state-routes:{group_token}",
                                    state_identity=entry_state_identity,
                                    blocks=tuple(flow_graph.blocks.values()),
                                    identities_by_serial=tuple(
                                        (int(serial), ref.identity)
                                        for serial, ref in block_refs_by_serial.items()
                                        if isinstance(ref, NativeBlockRef)
                                    ),
                                    logical_endpoints_by_serial=_logical_function_exit_endpoints(
                                        flow_graph, block_refs_by_serial,
                                    ),
                                    entry_serial=int(flow_graph.entry_serial),
                                )
                                augmented_evidence = (
                                    _augment_supplied_canonical_evidence_with_native_entry_fact(
                                        canonical_route_evidence,
                                        entry_fact,
                                        augmentation_context,
                                    )
                                )
                                if augmented_evidence is None:
                                    raise
                                canonical_route_evidence = augmented_evidence
                                entry_catalog = build_source_identity_catalog(
                                    flow_graph, block_refs_by_serial,
                                    source_generation=int(canonical_route_evidence.generation),
                                    canonical_route_evidence=canonical_route_evidence,
                                )
                                proof = adapt_native_bound_transition_route(
                                    native_route, source=flow_graph,
                                    source_catalog=entry_catalog,
                                    block_refs_by_serial=block_refs_by_serial,
                                    canonical_evidence=canonical_route_evidence,
                                    semantic_route_fact=entry_fact,
                                )
                            source_ref = block_refs_by_serial.get(int(native_route.source_block_serial))
                            target_ref = block_refs_by_serial.get(int(native_route.target_handler_serial))
                            proof_state_identity = (
                                proof.state_write.state_variable
                                if proof.state_write is not None
                                else proof.state_carrier.state_identity
                                if proof.state_carrier is not None
                                else None
                            )
                            if (
                                type(source_ref) is not NativeBlockRef
                                or type(target_ref) is not NativeBlockRef
                                or proof_state_identity is None
                            ):
                                return compile_with_dispatcher_coverage(())
                            concrete_entry_route_forecasts = (
                                ConcreteEntryRouteForecast(
                                    normalized_state=native_route.state_constant,
                                    target_handler=native_route.target_handler_serial,
                                    source_kinds=entry_route_source_kinds,
                                    physical_fact_id=native_route.fact_id,
                                    canonical_proof_id=proof.proof_id,
                                    source_identity=source_ref.identity,
                                    source_anchor_ea=native_route.source_instruction_ea,
                                    target_identity=target_ref.identity,
                                    state_identity=proof_state_identity,
                                    proof_owner_identity=(
                                        "concrete-entry:"
                                        f"fact_id={native_route.fact_id}:"
                                        f"source_ea=0x{int(native_route.source_instruction_ea):X}"
                                    ),
                                ),
                            )
                        except (TypeError, ValueError) as exc:
                            if logger.info_on:
                                logger.info(
                                    "unflat typed entry authority abstained: reason=%s",
                                    type(exc).__name__ + ":" + str(exc),
                                )
                            return compile_with_dispatcher_coverage(())
            bridged = bool(dynamic_entry_bridge_edges) or (
                entry_route is not None
            )
            if dynamic_entry_bridge_edges and logger.info_on:
                logger.info(
                    "unflat entry bridge: EXACT_DYNAMIC_ROUTER edges=%s",
                    ",".join(
                        "%s->%s"
                        % (
                            _format_block_label(flow_graph, source),
                            _format_block_label(flow_graph, target),
                        )
                        for source, target in sorted(dynamic_entry_bridge_edges)
                    ),
                )
            if not bridged and conditional_entry_bridge is not None:
                bridged = True
                if logger.info_on:
                    forecasts_by_source = {
                        int(forecast.source_serial): forecast
                        for forecast in conditional_entry_bridge.forecasts
                    }
                    logger.info(
                        "unflat entry bridge: EXACT_CONDITIONAL_FOREST "
                        "roots=%s nodes=%d predicates=%s",
                        ",".join(
                            _format_block_label(flow_graph, source)
                            for source in conditional_entry_bridge.root_source_serials
                        ),
                        len(conditional_entry_bridge.forecasts),
                        ",".join(
                            "0x%X" % forecasts_by_source[source].predicate_ea
                            for source in conditional_entry_bridge.root_source_serials
                        ),
                    )
            if not bridged and materialized_entry_route_mods:
                bridged = True
                if logger.info_on:
                    logger.info(
                        "unflat entry bridge: EXACT_STATE_ROUTE edges=%s",
                        ",".join(
                            "%s->%s"
                            % (
                                _format_block_label(flow_graph, mod.from_serial),
                                _format_block_label(flow_graph, mod.new_target),
                            )
                            for mod in materialized_entry_route_mods
                        ),
                    )
            if not bridged and native_bound_entry_route_mods:
                bridged = True
                if logger.info_on:
                    logger.info(
                        "unflat entry bridge: EXACT_NATIVE_BOUND_STATE_ROUTE "
                        "edges=%s",
                        ",".join(
                            "%s->%s"
                            % (
                                _format_block_label(flow_graph, mod.from_serial),
                                _format_block_label(flow_graph, mod.new_target),
                            )
                            for mod in native_bound_entry_route_mods
                        ),
                    )
            if not bridged and bootstrap_entry_routes:
                bridged = True
                if logger.info_on:
                    logger.info(
                        "unflat entry bridge: EXACT_BOOTSTRAP routes=%s",
                        [
                            (
                                _format_block_label(flow_graph, proof.source_serial),
                                "0x%X" % int(proof.state),
                                _format_block_label(flow_graph, proof.handler_serial),
                            )
                            for proof in bootstrap_entry_routes
                        ],
                    )
            # d81-3rja step 1: a register-conditional prologue (the initial state is
            # carried in a scratch register while the state var holds a decoy) is
            # bridged by the register-conditional pass in build_state_write_redirects,
            # so the scalar ``initial_state`` may legitimately be absent -- do not bail.
            if not bridged and state_var_reg is not None:
                bridged = bool(
                    _recover_register_conditional_entry(
                        flow_graph,
                        dispatcher,
                        int(dispatcher_entry_serial),
                        state_var_reg=int(state_var_reg),
                        materialized_indirect_transfers=materialized_indirect_transfers,
                        materialized_state_routes=materialized_state_routes,
                        materialized_handler_by_state=materialized_handler_by_state,
                        condition_chain_handlers=route_handler_serials,
                        entry_bridge_evidence=entry_bridge_evidence,
                    )
                )
            if not bridged:
                if logger.info_on:
                    logger.info(
                        "unflat minimal unflatten: BAILED (no entry bridge: "
                        "initial_state=%s) -- leaving function intact",
                        initial_state,
                    )
                return compile_with_dispatcher_coverage(())
    entry_endpoint_liveness_carriers: list[_PlannedEntryEndpointLiveness] = []
    entry_endpoint_liveness_forecasts: list[EntryEndpointLivenessForecast] = []
    misbound_entry_edges: list[tuple[int, int]] = []
    mods = build_state_write_redirects(
        flow_graph,
        dispatcher,
        transitions,
        dispatcher_entry_serial=dispatcher_entry_serial,
        pre_header_serial=pre_header_serial,
        initial_state=initial_state,
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
        branch_witness_map=branch_witness_map,
        branch_witness_emu=branch_witness_emu,
        entry_bridge_exit_path_blocks=entry_bridge_exit_path_blocks,
        entry_bridge_requires_witness=entry_bridge_requires_witness,
        strict_pre_header_prologue=(
            recover_multi_entry_back_edges
            or any(
                isinstance(
                    transition.semantic_route_fact,
                    SemanticRouteFact,
                )
                for transition in transitions
            )
        ),
        allow_multi_entry_entry_bridge=recover_multi_entry_back_edges,
        entry_bridge_cut_exit_path_uses=(
            materialized_computed_goto_profile and state_var_reg is not None
        ),
        materialized_indirect_transfers=materialized_indirect_transfers,
        materialized_state_routes=materialized_state_routes,
        materialized_handler_by_state=materialized_handler_by_state,
        condition_chain_handlers=route_handler_serials,
        infer_unmatched_returns=not materialized_computed_goto_profile,
        entry_bridge_evidence=entry_bridge_evidence,
        conditional_entry_bridge=conditional_entry_bridge,
        entry_route_resolution=entry_route_resolution,
        exact_entry_bridge_present=bool(
            bootstrap_entry_routes
            or materialized_entry_route_mods
            or native_bound_entry_route_mods
            or (
                entry_route_resolution is not None
                and entry_route_resolution.source_scoped
            )
        ),
        protected_edges=frozenset(
            {
                *conditional_boundary_edges,
                *direct_boundary_edges,
                *dynamic_entry_bridge_edges,
            }
        ),
        dynamic_entry_bridge_edges=dynamic_entry_bridge_edges,
        suppress_legacy_endpoint_bridges=(candidate_prefix_authority is not None),
        prefer_native_terminal_aliases=native_cfg_persistence,
        decision_dag_aliases=(
            {} if condition_chain_dag is None else condition_chain_dag.aliases
        ),
        entry_endpoint_liveness_carriers=entry_endpoint_liveness_carriers,
        initial_state_write_witness=initial_state_write_witness,
        misbound_entry_edges=misbound_entry_edges,
    )
    if misbound_entry_edges:
        entry_pred, writer = misbound_entry_edges[0]
        if logger.info_on:
            logger.info(
                "unflat minimal unflatten: BAILED (entry edge %s also carries the "
                "state written by %s) -- leaving function intact",
                _format_block_label(flow_graph, entry_pred),
                _format_block_label(flow_graph, writer),
            )
        return compile_with_dispatcher_coverage(())
    mods = _clone_live_entry_state_carrier_feeder(
        flow_graph, mods, tuple(transitions), condition_chain_dag,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        entry_state=initial_state,
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
    )
    staged_mods = _stage_effect_safe_intermediate_redirect_groups(
        flow_graph,
        mods,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        project_modifications=project_modifications,
        transitions=tuple(transitions),
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
    )
    if staged_mods is None:
        return compile_with_dispatcher_coverage(())
    mods = list(staged_mods.modifications)
    exact_state_effect_exclusions = staged_mods.effect_exclusions
    entry_route_mods: list[object] = []
    entry_route_mod_identities: set[tuple[object, ...]] = set()
    for modification in (
        *materialized_entry_route_mods,
        *native_bound_entry_route_mods,
    ):
        identity = _graph_modification_identity(modification)
        if identity in entry_route_mod_identities:
            continue
        entry_route_mod_identities.add(identity)
        entry_route_mods.append(modification)
    if entry_route_mods:
        existing_entry_redirects = {
            _graph_modification_identity(mod)
            for mod in mods
            if isinstance(mod, (RedirectGoto, RedirectBranch, ConvertToGoto))
        }
        mods = list(mods) + [
            mod
            for mod in entry_route_mods
            if _graph_modification_identity(mod) not in existing_entry_redirects
        ]
    # Conditional/multi-arm transitions (ticket llr-aga1): the back-edge model
    # above emits one redirect per dispatcher predecessor and collapses a
    # 2-way-branching handler onto a single next-state, fragmenting the recovered
    # graph into disconnected cycles (the ``5/44`` reachability symptom). The
    # per-handler multi-arm model (recover_handler_transitions) recovers BOTH
    # arms; emit the missing arm redirects additively, vetoed on any source edge
    # the back-edge model already resolved so the unconditional case stays
    # byte-identical.
    # The multi-arm scanner reads either state storage form. The loop-carrier
    # refinements remain stack-only because they specifically inspect stack alias
    # plumbing, but a register-resident handler can still select distinct next
    # states on its two branch arms.
    if _soff is not None:
        handler_transitions = recover_handler_transitions(
            flow_graph,
            dispatcher,
            _soff,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            dispatcher_region_serials=dispatcher_region_serials,
            authoritative_handler_serials=route_handler_serials,
        )
        loop_carrier_route_blocks = _loop_carrier_route_blocks(
            flow_graph,
            dispatcher,
            transitions,
            fact_view,
        )
        if loop_carrier_route_blocks and logger.info_on:
            logger.info(
                "unflat minimal unflatten: loop_carrier_routes=%s",
                ",".join("blk%d" % b for b in sorted(loop_carrier_route_blocks)),
            )
        latch_redirects, latch_suppressed = build_loop_carrier_latch_redirects(
            flow_graph,
            transitions,
            fact_view,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            state_var_stkoff=_soff,
        )
    else:
        handler_transitions = recover_handler_transitions(
            flow_graph,
            dispatcher,
            None,
            state_var_reg=state_var_reg,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            dispatcher_region_serials=dispatcher_region_serials,
            authoritative_handler_serials=route_handler_serials,
        )
        latch_redirects, latch_suppressed = [], set()
    handler_transitions = resolve_materialized_handler_transition_targets(
        handler_transitions,
        materialized_state_routes,
        route_handler_serials,
        dispatcher_block_serials=dispatcher_region_serials,
    )
    handler_transitions = resolve_materialized_handler_exit_states(
        handler_transitions,
        materialized_state_routes,
        route_handler_serials,
    )
    terminal_state_writer_sources = _exact_terminal_state_writer_sources(
        flow_graph,
        materialized_state_routes,
        state_var_reg=state_var_reg,
    )
    terminal_state_route_mods = build_exact_terminal_state_route_redirects(
        flow_graph,
        materialized_state_routes,
        state_var_reg=state_var_reg,
    )
    if latch_suppressed:
        mods = [
            m
            for m in mods
            if not (
                isinstance(m, (RedirectGoto, RedirectBranch))
                and int(m.from_serial) in latch_suppressed
            )
        ]
    if latch_redirects:
        mods = list(mods) + latch_redirects
    exact_live_state_edges = _exact_live_state_edge_keys(
        flow_graph,
        materialized_state_routes,
    )
    exact_live_state_edges.update(conditional_boundary_edges)
    exact_live_state_edges.update(dynamic_entry_bridge_edges)
    exact_live_state_edges.update(
        _applied_direct_boundary_edge_keys(
            flow_graph,
            imported_direct_boundary_evidence,
        )
    )
    source_keyed_mods = build_source_keyed_handler_redirects(
        flow_graph,
        handler_transitions,
        protected_edges=frozenset(
            {
                *exact_live_state_edges,
                *_existing_redirect_keys(materialized_state_route_mods),
            }
        ),
    )
    stronger_route_edges = _existing_redirect_keys(terminal_state_route_mods)
    stronger_route_edges.update(exact_live_state_edges)
    if stronger_route_edges:
        mods = [
            mod
            for mod in mods
            if not (
                isinstance(mod, (RedirectGoto, RedirectBranch))
                and (int(mod.from_serial), int(mod.old_target))
                in stronger_route_edges
            )
        ]
    if source_keyed_mods:
        mods, source_keyed_group_accepted = (
            _merge_effect_safe_source_keyed_redirect_group(
                flow_graph,
                list(mods),
                source_keyed_mods,
                project_modifications=project_modifications,
            )
        )
        if source_keyed_group_accepted:
            # Source-keyed evidence may resolve both arms of an imported handler
            # fork after the coarse back-edge pass already planned a parent
            # redirect.  Re-run the existing fork-preservation gate now that the
            # stronger arm routes are present so the parent cannot bypass them.
            mods = _preserve_fully_resolved_state_forks(
                flow_graph,
                list(mods),
                handler_entries=set(route_handler_serials),
                excluded_fork_serials={int(dispatcher_entry_serial)},
            )
    if terminal_state_route_mods:
        existing_terminal_redirects = {
            (
                int(mod.from_serial),
                int(mod.old_target),
                int(mod.new_target),
            )
            for mod in mods
            if isinstance(mod, (RedirectGoto, RedirectBranch))
        }
        mods = list(mods) + [
            mod
            for mod in terminal_state_route_mods
            if (
                int(mod.from_serial),
                int(mod.old_target),
                int(mod.new_target),
            )
            not in existing_terminal_redirects
        ]
    if materialized_state_route_mods:
        exact_route_edges = _existing_redirect_keys(materialized_state_route_mods)
        mods = [
            mod
            for mod in mods
            if not (
                isinstance(mod, (RedirectGoto, RedirectBranch))
                and (int(mod.from_serial), int(mod.old_target)) in exact_route_edges
            )
        ]
        mods = list(mods) + materialized_state_route_mods
    if terminal_state_writer_sources:
        if logger.info_on:
            for modification in conditional_bridge_mods:
                if (
                    isinstance(modification, LowerConditionalStateTransition)
                    and int(modification.old_dispatcher_serial)
                    in terminal_state_writer_sources
                ):
                    logger.info(
                        "conditional bridge suppressed: source=%s old=%s "
                        "gate=terminal_state_writer reason=%s",
                        _format_block_label(
                            flow_graph,
                            int(modification.source_serial),
                        ),
                        _format_block_label(
                            flow_graph,
                            int(modification.old_dispatcher_serial),
                        ),
                        modification.reason,
                    )
        conditional_bridge_mods = [
            mod
            for mod in conditional_bridge_mods
            if not (
                (
                    isinstance(mod, (RedirectGoto, RedirectBranch))
                    and int(mod.old_target) in terminal_state_writer_sources
                )
                or (
                    isinstance(mod, LowerConditionalStateTransition)
                    and int(mod.old_dispatcher_serial) in terminal_state_writer_sources
                )
            )
        ]
    if conditional_bridge_mods:
        bridge_sources = {
            (
                int(mod.source_serial)
                if isinstance(mod, LowerConditionalStateTransition)
                else int(mod.from_serial)
            )
            for mod in conditional_bridge_mods
        }
        mods = [
            mod
            for mod in mods
            if not (
                isinstance(mod, (RedirectGoto, RedirectBranch))
                and int(mod.from_serial) in bridge_sources
            )
        ]
        mods = list(mods) + conditional_bridge_mods
    arm_mods, arm_forecasts = _build_conditional_arm_redirects_with_forecasts(
            flow_graph,
            dispatcher,
            handler_transitions,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        existing=_existing_redirect_keys(mods),
        existing_sources=_existing_redirect_sources(mods),
        is_indirect=is_indirect,
        carrier_via_blocks=set(
            _carrier_return_via_routes(
                flow_graph,
                transitions,
                disp=int(dispatcher_entry_serial),
                state_var_stkoff=_soff,
                default_target=dispatcher.default_target,
            )
        ),
        protected_feeder_blocks={
            int(transition.via_block)
            for transition in transitions
            if transition.preserve_via_block and transition.via_block is not None
        },
        infer_unmatched_returns=not materialized_computed_goto_profile,
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
        decision_dag=condition_chain_dag,
            partition_table_facts=partition_table_facts,
    )
    guard_candidates = build_loop_carrier_guard_transitions(
        flow_graph,
        dispatcher,
        transitions,
        handler_transitions,
        fact_view,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
    )
    guard_lowerings, guard_suppressed = lower_conditional_transition_candidates(
        guard_candidates
    )
    if guard_suppressed:
        filtered_arm_pair = _filter_conditional_arm_pair_for_suppressed_sources(
            tuple(arm_mods), arm_forecasts,
            frozenset(int(source) for source in guard_suppressed),
        )
        if filtered_arm_pair is None:
            return compile_with_dispatcher_coverage(())
        arm_mods, arm_forecasts = filtered_arm_pair
        mods = [
            m
            for m in mods
            if not (
                isinstance(m, (RedirectGoto, RedirectBranch))
                and int(m.from_serial) in guard_suppressed
            )
        ]
    if arm_mods:
        mods = list(mods) + arm_mods
    if guard_lowerings:
        mods = list(mods) + guard_lowerings
    output_store_retargets = build_output_store_retargets(
        flow_graph,
        fact_view,
    )
    if guard_suppressed:
        output_store_retargets = [
            m
            for m in output_store_retargets
            if not (
                isinstance(m, RetargetOutputStore)
                and int(m.block_serial) in guard_suppressed
            )
        ]
    if output_store_retargets:
        mods = list(mods) + output_store_retargets
    alias_scalarizations = build_local_alias_scalarizations(
        flow_graph,
        fact_view,
    )
    if guard_suppressed:
        alias_scalarizations = [
            m
            for m in alias_scalarizations
            if not (
                isinstance(m, ScalarizeLocalAliasAccess)
                and int(m.block_serial) in guard_suppressed
            )
        ]
    if alias_scalarizations:
        mods = list(mods) + alias_scalarizations
    if logger.info_on:
        n_cond = sum(1 for h in handler_transitions if h.is_conditional)
        logger.info(
            "unflat minimal unflatten: conditional_handlers=%d arm_redirects_added=%d "
            "loop_guards=%d suppressed=%d",
            n_cond,
            len(arm_mods),
            len(guard_lowerings),
            len(guard_suppressed),
        )
    # Folded counted-loop guards (ticket llr-pydd): a guard the back-edge model
    # recovered as a SELF-LOOP (write_block routes to itself) is the
    # constant-folded ``i < N`` accumulation guard whose body arm was DCE'd
    # before the recovery maturity.  Re-materialize it as an explicit 2-way edge
    # from the cross-maturity FoldedLoopGuardFact, and DROP the spurious
    # self-loop redirect the back-edge model emitted for the same source.
    # INDIRECT-only: the fact is observed for the Tigress shape; the gate keeps
    # equality-chain / switch goldens byte-identical.
    if is_indirect and native_key is not None:
        guard_candidates = build_folded_loop_guard_transitions(
            flow_graph,
            dispatcher,
            transitions,
            fact_view,
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            native_key=native_key,
            block_serial_for_native_identity=(block_serial_for_native_identity),
        )
        guard_lowerings, suppressed = lower_conditional_transition_candidates(
            guard_candidates
        )
        if suppressed:
            mods = [
                m
                for m in mods
                if not (
                    isinstance(m, (RedirectGoto, RedirectBranch))
                    and int(m.from_serial) in suppressed
                )
            ]
        if guard_lowerings:
            mods = list(mods) + guard_lowerings
    mods = _preserve_deferred_materialized_handler_exit_paths(
        list(mods),
        materialized_state_routes,
    )
    # Do not filter individual sibling redirects here.  For the exceptional
    # dispatcher-retirement allowance, use-def safety is fragment-atomic and
    # is audited only after every lowering has been assembled below.
    if exit_path_effect_recovery and _soff is not None:
        exit_path_effect_plan = plan_state_exit_path_effect_lowerings(
            flow_graph=flow_graph,
            modifications=tuple(mods),
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            state_var_stkoff=_soff,
        )
        if exit_path_effect_plan.modifications:
            terminal_anchors = {
                int(site.anchor_serial)
                for site in exit_path_effect_plan.supported_sites
            }
            mods = [
                mod
                for mod in mods
                if not (
                    isinstance(mod, RedirectGoto)
                    and int(mod.from_serial) in terminal_anchors
                    and int(mod.old_target) == int(dispatcher_entry_serial)
                )
            ]
            mods = list(mods) + list(exit_path_effect_plan.modifications)
            if logger.info_on:
                logger.info(
                    "unflat minimal unflatten: exit_path_effect_lowering sites=%d "
                    "exit_path_effect_summaries=%d anchors=%s",
                    len(exit_path_effect_plan.supported_sites),
                    len(exit_path_effect_plan.exit_path_effect_summaries),
                    ",".join(str(anchor) for anchor in sorted(terminal_anchors)),
                )
    # This is a pre-plan projection over ``mods``. Later typed steps such as
    # PatchEdgeSplitCorridor can restore paths that this projection cannot see;
    # the count must not be presented as final native handler reachability.
    try:
        reached_handlers, total_handlers, _ = _reachability(
            flow_graph, dispatcher, mods, int(dispatcher_entry_serial)
        )
        note_unflat_counters(
            int(flow_graph.func_ea),
            handlers_recovered=reached_handlers,
            handlers_total=total_handlers,
        )
    except Exception:
        logger.debug("unflatten handler counters failed", exc_info=True)
    if logger.info_on:
        n_return = sum(1 for t in transitions if t.is_return)
        n_transition_rows_unresolved = sum(
            1 for t in transitions if t.next_state is None
        )
        reached, total, unreached = _reachability(
            flow_graph, dispatcher, mods, int(dispatcher_entry_serial)
        )
        logger.info(
            "unflat minimal unflatten: back_edges=%d return_edges=%d "
            "transition_rows_unresolved=%d "
            "redirects=%d preplan_reachable_handlers=%d/%d "
            "preplan_unreached=%s",
            len(transitions),
            n_return,
            n_transition_rows_unresolved,
            len(mods),
            reached,
            total,
            ",".join("blk%d" % b for b in unreached[:20]),
        )
    # Shared-merge conditional handlers (ticket d81-c733): an OLLVM
    # ``state = cond ? A : B`` handler whose two arms converge on one shared merge
    # block is mishandled by the generic passes above -- the back-edge model emits
    # conflicting merge redirects and the conditional-arm pass retargets the
    # branch's fall-through arm (which the backend cannot express), dropping the
    # conditional entirely.  Re-materialize the diamond correctly from the branch's
    # real jump target; strictly shape-gated so non-matching handlers are
    # untouched.
    cond_redirects, cond_suppressed = build_shared_merge_conditional_redirects(
        flow_graph,
        dispatcher,
        handler_transitions,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        state_var_stkoff=_soff,
        state_var_reg=state_var_reg,
    )
    if cond_suppressed:
        filtered_arm_pair = _filter_conditional_arm_pair_for_suppressed_sources(
            tuple(arm_mods), arm_forecasts, frozenset(int(source) for source in cond_suppressed),
        )
        if filtered_arm_pair is None:
            return compile_with_dispatcher_coverage(())
        arm_mods, arm_forecasts = filtered_arm_pair
        mods = [
            m
            for m in mods
            if not (
                isinstance(m, (RedirectGoto, RedirectBranch))
                and int(m.from_serial) in cond_suppressed
            )
        ]
    if cond_redirects:
        # A handler already resolved correctly by the back-edge model (its arms
        # write to DISTINCT glue blocks, e.g. state_comparison) matches the same
        # shape; re-emitting the identical redirect is a no-op but keep the plan
        # duplicate-free so the backend never sees two edits for one edge.
        _existing = {
            (type(m).__name__, int(m.from_serial), int(m.old_target), int(m.new_target))
            for m in mods
            if isinstance(m, (RedirectGoto, RedirectBranch))
        }
        for m in cond_redirects:
            key = (
                type(m).__name__,
                int(m.from_serial),
                int(m.old_target),
                int(m.new_target),
            )
            if key not in _existing:
                mods = list(mods) + [m]
                _existing.add(key)
    # Loop-guard exit (ticket d81-c733): a ``while(state != K)`` flattener with no
    # dispatcher default routes its terminal through the guard's exit arm.  Wire
    # the sentinel-writing handler to that exit corridor so severing the
    # dispatcher back-edges does not orphan the function's return.
    terminal_delivery_forecasts: list[_LoopGuardTerminalDeliveryForecast] = []
    exit_redirects = build_loop_guard_exit_redirects(
        flow_graph,
        dispatcher,
        handler_transitions,
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        infer_unmatched_returns=not materialized_computed_goto_profile,
        terminal_delivery_forecasts=terminal_delivery_forecasts,
    )
    if exit_redirects:
        mods = list(mods) + exit_redirects
    indirect_call_neutralizations = (
        build_resolver_proven_indirect_call_neutralizations(
            flow_graph,
            materialized_indirect_transfers,
            tuple(mods),
            handler_serials=route_handler_serials,
        )
        if materialized_computed_goto_profile
        else []
    )
    if indirect_call_neutralizations:
        mods = list(mods) + indirect_call_neutralizations
    mods = _prefer_exact_terminal_route_fragments(
        list(mods),
        terminal_state_route_mods,
    )
    mods, terminal_switch_cleanup_source = _break_terminal_switch_dispatcher_cycle(
        flow_graph,
        list(mods),
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        project_modifications=project_modifications,
        exact_switch_verified=bool(
            exact_u32_route_receipt is not None
            and state_dispatcher_map is not None
            and state_dispatcher_map.router_kind is RouterKind.TABLE
            and state_dispatcher_map.table_provenance is TableProvenance.SWITCH
        ),
    )
    if terminal_switch_cleanup_source is not None and logger.info_on:
        logger.info(
            "unflat switch retirement: breaking detached dispatcher cycle "
            "cleanup_source=%s",
            _format_block_label(flow_graph, terminal_switch_cleanup_source),
        )
    preserved_entry_mods = _preserve_entry_only_bootstrap_corridor(
        flow_graph,
        tuple(mods),
        transitions=tuple(transitions),
        dispatcher_entry_serial=int(dispatcher_entry_serial),
        authoritative_handler_serials=route_handler_serials,
        project_modifications=project_modifications,
    )
    # A closed typed route set delegates dead-handler classification to the
    # proposal's detached-component binder only when the conservative fallback
    # would withhold an entry route for which no live semantic carrier remains.
    # A live carrier keeps the one-shot entry corridor available for Hex-Rays
    # to fold; without one, the typed proposal must publish the entry route.
    closed_typed_route_set = bool(
        native_key is not None
        and state_identity_for_evidence is not None
        and block_refs_by_serial
        and route_handler_serials
        and all(
            transition.is_return
            or (
                transition.next_state is not None
                and transition.target_handler is not None
                and transition.semantic_route_fact is not None
            )
            for transition in transitions
        )
    )
    delegate_bootstrap_only_to_typed_authority = (
        _delegate_entry_orphan_to_typed_authority(
            closed_typed_route_set=closed_typed_route_set,
            entry_route_would_be_withheld=(
                len(preserved_entry_mods) != len(mods)
            ),
            has_live_entry_carrier=bool(entry_endpoint_liveness_carriers),
        )
    )
    retained_entry_mods = (
        tuple(mods)
        if delegate_bootstrap_only_to_typed_authority
        else preserved_entry_mods
    )
    if len(retained_entry_mods) != len(mods):
        if logger.info_on:
            logger.info(
                "unflat entry bridge: PRESERVED_ENTRY_ONLY_DISPATCH "
                "withheld=%d handlers=%d",
                len(mods) - len(retained_entry_mods),
                len(route_handler_serials),
            )
        mods = list(retained_entry_mods)
        # The retained source edge is the original semantic carrier.  A
        # liveness forecast for the withheld shortcut must not survive into
        # canonical selection as though that physical redirect were emitted.
        entry_endpoint_liveness_carriers.clear()
        held_entry_fact = None
        concrete_entry_route_forecasts = ()
        concrete_entry_native_routes = ()
        materialized_entry_route_mods = []
        native_bound_entry_route_mods = []
        entry_route_resolution = None
        entry_route_source_kinds = ()
    # Temporary bounded diagnostic for exact system fixtures: all exits below
    # occur after the complete redirect set exists but before a typed proposal
    # can be minted.  Keep the values structural; do not render raw evidence.
    try:
        projected_alias_graph = project_modifications(tuple(mods))
    except (TypeError, ValueError) as exc:
        if logger.info_on:
            logger.info(
                "UNFLAT_PREPROPOSAL_ABSTAIN stage=project_alias "
                "mods=%d reason=%s",
                len(mods), type(exc).__name__,
            )
        return compile_with_dispatcher_coverage(())
    projected_reachable_serials = _flow_graph_reachable_serials(projected_alias_graph)
    mods = _omit_unreachable_local_alias_scalarizations(
        list(mods),
        projected_reachable_serials,
    )
    pre_normalization_arm_mods = tuple(arm_mods)
    mods = _normalize_degenerate_branch_redirects(flow_graph, list(mods))
    correlated_arm_forecasts = _correlate_surviving_conditional_arm_forecasts(
        pre_normalization_arm_mods,
        arm_forecasts,
        tuple(mods),
        flow_graph=flow_graph,
    )
    if correlated_arm_forecasts is None:
        if logger.info_on:
            logger.info(
                "UNFLAT_PREPROPOSAL_ABSTAIN stage=arm_correlation "
                "pre_arm_mods=%d forecasts=%d final_mods=%d",
                len(pre_normalization_arm_mods), len(arm_forecasts), len(mods),
            )
        return compile_with_dispatcher_coverage(())
    surviving_arm_forecasts = correlated_arm_forecasts
    if (
        not caller_supplied_canonical_evidence
        and native_key is not None
        and held_entry_fact is None
        and entry_endpoint_liveness_carriers
    ):
        # A legacy entry bridge can participate in the authority path only as
        # one finalized, source-bound DISPATCHER_MAP fact.  Do not let a raw
        # liveness carrier create its own allowance or silently pick among
        # competing entry routes.
        if (
            len(entry_endpoint_liveness_carriers) != 1
            or state_identity_for_evidence is None
        ):
            if logger.info_on:
                logger.info(
                    "UNFLAT_PREPROPOSAL_ABSTAIN stage=entry_carrier "
                    "carriers=%d state_identity=%s",
                    len(entry_endpoint_liveness_carriers),
                    state_identity_for_evidence is not None,
                )
            return compile_with_dispatcher_coverage(())
        held_entry_fact = _entry_dispatcher_map_route_fact(
            flow_graph,
            dispatcher,
            carrier=entry_endpoint_liveness_carriers[0],
            final_modifications=tuple(mods),
            state_identity=state_identity_for_evidence,
            block_refs_by_serial=block_refs_by_serial,
            replay_leaf_catalogue=(
                normalized_condition_chain_handlers
                if type(normalized_condition_chain_handlers)
                is IntervalHandlerLeafReplayCatalog
                else None
            ),
            source_generation=(
                0 if source_generation is None else int(source_generation)
            ),
            decision_dag=condition_chain_dag,
            exact_u32_route_receipt=exact_u32_route_receipt,
        )
        if held_entry_fact is None:
            if logger.info_on:
                logger.info(
                    "UNFLAT_PREPROPOSAL_ABSTAIN stage=entry_fact "
                    "mods=%d",
                    len(mods),
                )
            return compile_with_dispatcher_coverage(())
    authority_transitions = _final_state_route_transitions(
        transitions,
        tuple(mods),
    )
    authority_transitions = (*authority_transitions, *(
        transition
        for transition in transitions
        if _is_exact_return_dag_with_logical_exit(
            flow_graph, transition, block_refs_by_serial,
        )
        and transition not in authority_transitions
    ))
    # Recovery rows are proposals.  Only redirect-selected rows cross into
    # canonical production, so an unselected stale proposal cannot veto a
    # separately selected entry relation.
    local_route_facts = _hold_local_route_facts(
        tuple(transition.semantic_route_fact for transition in authority_transitions)
    )
    if not caller_supplied_canonical_evidence and native_key is not None:
        missing_authority_facts = tuple(
            transition
            for transition in authority_transitions
            if transition.semantic_route_fact is None
        )
        if missing_authority_facts:
            if logger.info_on:
                logger.info(
                    "unflat canonical route evidence rejected: missing typed route fact "
                    "coordinates=%s",
                    _missing_semantic_route_fact_coordinates(
                        missing_authority_facts,
                        tuple(native_bound_transition_routes),
                    ),
                )
            return compile_with_dispatcher_coverage(())
        local_route_facts = _hold_local_route_facts(
            tuple(
                transition.semantic_route_fact
                for transition in authority_transitions
            )
        )
        if local_production_context is None and state_identity_for_evidence is not None:
            generation = 0 if source_generation is None else int(source_generation)
            group_token = snapshot_id or f"{int(flow_graph.func_ea):X}"
            local_production_context = CanonicalSemanticEvidenceProductionContext(
                native_key=native_key,
                generation=generation,
                atomic_group_id=f"minimal-state-routes:{group_token}",
                state_identity=state_identity_for_evidence,
                blocks=tuple(flow_graph.blocks.values()),
                identities_by_serial=tuple(
                    (int(serial), ref.identity)
                    for serial, ref in block_refs_by_serial.items()
                    if isinstance(ref, NativeBlockRef)
                ),
                logical_endpoints_by_serial=_logical_function_exit_endpoints(
                    flow_graph, block_refs_by_serial,
                ),
                entry_serial=int(flow_graph.entry_serial),
            )
        if local_production_context is None and logger.info_on:
            logger.info(
                "UNFLAT_PREPROPOSAL_ABSTAIN stage=production_context "
                "native_key=%s state_identity=%s",
                native_key is not None, state_identity_for_evidence is not None,
            )
        if local_production_context is not None:
            final_local_route_facts, final_entry_fact = _prepare_final_local_evidence_inputs(
                local_route_facts, held_entry_fact,
            )
            final_local_route_facts = _propose_partition_member_replacements(
                final_local_route_facts,
                partition_table_facts=partition_table_facts,
            )
            bound_final_stream = _final_local_semantic_route_facts(
                final_local_route_facts,
                final_entry_fact,
                surviving_arm_forecasts,
                flow_graph=flow_graph,
                block_refs_by_serial=block_refs_by_serial,
                state_identity=state_identity_for_evidence,
                partition_table_facts=partition_table_facts,
            )
            if bound_final_stream is None:
                if logger.info_on:
                    logger.info(
                        "UNFLAT_PREPROPOSAL_ABSTAIN stage=final_stream "
                        "route_facts=%d entry_fact=%s arm_forecasts=%d",
                        len(final_local_route_facts), final_entry_fact is not None,
                        len(surviving_arm_forecasts),
                    )
                return compile_with_dispatcher_coverage(())
            rebound_transitions = _rebind_authority_transition_facts(
                authority_transitions,
                final_local_route_facts,
                bound_final_stream.backedge_facts,
            )
            if rebound_transitions is None:
                if logger.info_on:
                    logger.info(
                        "UNFLAT_PREPROPOSAL_ABSTAIN stage=rebind "
                        "transitions=%d route_facts=%d rebound_facts=%d",
                        len(authority_transitions), len(final_local_route_facts),
                        len(bound_final_stream.backedge_facts),
                    )
                return compile_with_dispatcher_coverage(())
            authority_transitions = rebound_transitions
            final_facts = bound_final_stream.facts
            held_entry_fact = bound_final_stream.entry_fact
            surviving_arm_forecasts = bound_final_stream.arm_forecasts
            if not final_facts:
                if logger.info_on:
                    logger.info(
                        "UNFLAT_PREPROPOSAL_ABSTAIN stage=final_facts "
                        "entry_fact=%s arms=%d",
                        held_entry_fact is not None,
                        len(surviving_arm_forecasts),
                    )
                return compile_with_dispatcher_coverage(())
            production_result = build_canonical_semantic_evidence(
                final_facts, local_production_context,
            )
            if production_result.evidence is None:
                abstention = production_result.abstention
                coordinate = None if abstention is None else abstention.coordinate
                if logger.info_on:
                    logger.info(
                        "unflat canonical route evidence abstained: reason=%s stage=%s "
                        "fact_kind=%s owner_serial=%s source_serial=%s "
                        "source_instruction_ea=%s target_serial=%s state_constant=%s "
                        "detail=%s",
                        "unknown" if abstention is None else abstention.reason.value,
                        "unknown" if abstention is None else abstention.stage.value,
                        None if coordinate is None else coordinate.fact_kind.value,
                        None if coordinate is None else coordinate.owner_serial,
                        None if coordinate is None else coordinate.source_serial,
                        None if coordinate is None else f"0x{coordinate.source_instruction_ea:X}",
                        None if coordinate is None else coordinate.target_serial,
                        None if coordinate is None else coordinate.state_constant,
                        None if abstention is None else abstention.detail,
                    )
                return compile_with_dispatcher_coverage(())
            canonical_route_evidence = production_result.evidence
            if concrete_entry_native_routes:
                if len(concrete_entry_native_routes) != 1 or entry_route_resolution is None:
                    return compile_with_dispatcher_coverage(())
                entry_route = entry_route_resolution.route
                native_route = concrete_entry_native_routes[0]
                if not entry_route_source_kinds or held_entry_fact is None:
                    return compile_with_dispatcher_coverage(())
                try:
                    entry_catalog = build_source_identity_catalog(
                        flow_graph,
                        block_refs_by_serial,
                        source_generation=(
                            int(source_generation)
                            if source_generation is not None
                            else int(canonical_route_evidence.generation)
                        ),
                        canonical_route_evidence=canonical_route_evidence,
                    )
                    proof = adapt_native_bound_transition_route(
                        native_route,
                        source=flow_graph,
                        source_catalog=entry_catalog,
                        block_refs_by_serial=block_refs_by_serial,
                        canonical_evidence=canonical_route_evidence,
                        semantic_route_fact=held_entry_fact,
                    )
                    source_ref = block_refs_by_serial.get(int(native_route.source_block_serial))
                    target_ref = block_refs_by_serial.get(int(native_route.target_handler_serial))
                    proof_state_identity = (
                        proof.state_write.state_variable
                        if proof.state_write is not None
                        else proof.state_carrier.state_identity
                        if proof.state_carrier is not None
                        else None
                    )
                    if (
                        type(source_ref) is not NativeBlockRef
                        or type(target_ref) is not NativeBlockRef
                        or proof_state_identity is None
                    ):
                        return compile_with_dispatcher_coverage(())
                    concrete_entry_route_forecasts = (
                        ConcreteEntryRouteForecast(
                            normalized_state=native_route.state_constant,
                            target_handler=native_route.target_handler_serial,
                            source_kinds=entry_route_source_kinds,
                            physical_fact_id=native_route.fact_id,
                            canonical_proof_id=proof.proof_id,
                            source_identity=source_ref.identity,
                            source_anchor_ea=native_route.source_instruction_ea,
                            target_identity=target_ref.identity,
                            state_identity=proof_state_identity,
                            proof_owner_identity=(
                                "concrete-entry:"
                                f"fact_id={native_route.fact_id}:"
                                f"source_ea=0x{int(native_route.source_instruction_ea):X}"
                            ),
                        ),
                    )
                except (TypeError, ValueError) as exc:
                    if logger.info_on:
                        logger.info(
                            "unflat typed entry authority abstained: reason=%s",
                            type(exc).__name__ + ":" + str(exc),
                        )
                    return compile_with_dispatcher_coverage(())
    reference_dag_leaves = (
        frozenset()
        if condition_chain_dag is None or not condition_chain_dag.nodes
        else condition_chain_dag.leaves()
    )
    if logger.info_on:
        logger.info(
            "UNFLAT_PREPROPOSAL_STAGE stage=route_facts_bound mods=%d leaves=%d",
            len(mods), len(reference_dag_leaves),
        )
    semantic_branch_leaves = (
        frozenset()
        if condition_chain_dag is None or not condition_chain_dag.nodes
        else _semantic_branch_leaf_serials(flow_graph, condition_chain_dag)
    )
    live_in_by_serial = (
        live_in_variables(flow_graph, _soff)
        if reference_dag_leaves else None
    )
    try:
        storage_live_in_by_serial = (
            _storage_live_in_bytes(flow_graph)
            if reference_dag_leaves else None
        )
    except (TypeError, ValueError) as exc:
        if logger.info_on:
            logger.info("unflat byte-liveness veto: %s", exc)
        return compile_with_dispatcher_coverage(())
    if logger.info_on:
        logger.info("UNFLAT_PREPROPOSAL_STAGE stage=byte_liveness_done")
    if condition_chain_dag is not None and live_in_by_serial is not None:
        for modification in mods:
            if (
                type(modification) in {RedirectGoto, RedirectBranch}
                and int(modification.new_target) in reference_dag_leaves
                and not _skipped_prefix_preserves_handler_live_ins(
                    flow_graph,
                    condition_chain_dag,
                    old_target=int(modification.old_target),
                    leaf_serial=int(modification.new_target),
                    state_var_stkoff=_soff,
                    state_var_reg=state_var_reg,
                    live_in_by_serial=live_in_by_serial,
                    storage_live_in_by_serial=storage_live_in_by_serial,
                )
                and not (
                    type(modification) is RedirectGoto
                    and state_identity_for_evidence is not None
                    and _source_bound_non_dag_leaf_delivery(
                        flow_graph,
                        dispatcher,
                        condition_chain_dag,
                        modification,
                        tuple(transitions),
                        state_identity=state_identity_for_evidence,
                        candidate_prefix_authority=candidate_prefix_authority,
                        dispatcher_entry_serial=int(dispatcher_entry_serial),
                        state_var_stkoff=_soff,
                        state_var_reg=state_var_reg,
                        live_in_by_serial=live_in_by_serial,
                        storage_live_in_by_serial=storage_live_in_by_serial,
                    )
                )
                and not (
                    type(modification) is RedirectGoto
                    and state_identity_for_evidence is not None
                    and _source_bound_carrier_leaf_delivery(
                        flow_graph,
                        dispatcher,
                        condition_chain_dag,
                        modification,
                        tuple(transitions),
                        state_identity=state_identity_for_evidence,
                        entry_state=initial_state,
                        entry_target=(
                            None if initial_state is None
                            else int(condition_chain_dag.route(int(initial_state)))
                        ),
                        state_var_stkoff=_soff,
                        state_var_reg=state_var_reg,
                        live_in_by_serial=live_in_by_serial,
                        storage_live_in_by_serial=storage_live_in_by_serial,
                    )
                )
                and not (
                    type(modification) in {RedirectGoto, RedirectBranch}
                    and state_identity_for_evidence is not None
                    and _source_bound_dead_state_write_leaf_delivery(
                        flow_graph,
                        dispatcher,
                        condition_chain_dag,
                        modification,
                        tuple(transitions),
                        state_identity=state_identity_for_evidence,
                        state_var_stkoff=_soff,
                        state_var_reg=state_var_reg,
                        live_in_by_serial=live_in_by_serial,
                        storage_live_in_by_serial=storage_live_in_by_serial,
                    )
                )
            ):
                if logger.info_on:
                    logger.info(
                        "unflat handler skipped-prefix veto: source=%s old=%s leaf=%s",
                        modification.from_serial,
                        modification.old_target,
                        modification.new_target,
                    )
                return compile_with_dispatcher_coverage(())
    if logger.info_on:
        logger.info("UNFLAT_PREPROPOSAL_STAGE stage=skipped_prefix_done")
    if (
        condition_chain_dag is not None
        and reference_dag_leaves
        and not _all_reference_leaf_pred_splits_preserve_handler_inputs(
            flow_graph,
            condition_chain_dag,
            tuple(mods),
            tuple(transitions),
            state_identity=state_identity_for_evidence,
            state_var_stkoff=_soff,
            state_var_reg=state_var_reg,
            live_in_by_serial=live_in_by_serial,
            storage_live_in_by_serial=storage_live_in_by_serial,
            entry_state=initial_state,
            entry_target=(
                None if initial_state is None
                else int(condition_chain_dag.route(int(initial_state)))
            ),
        )
    ):
        return compile_with_dispatcher_coverage(())
    if semantic_branch_leaves:
        if state_identity_for_evidence is None:
            return compile_with_dispatcher_coverage(())
        final_load_forest = _observe_current_u32_decision_forest(
            flow_graph,
            int(condition_chain_dag.root),
            expected_identities=frozenset({state_identity_for_evidence}),
            reference_dag=condition_chain_dag,
            permitted_non_state_handler_leaf_catalog=(
                normalized_condition_chain_handlers
                if type(normalized_condition_chain_handlers)
                is IntervalHandlerLeafReplayCatalog
                else None
            ),
            block_refs_by_serial={
                int(serial): ref for serial, ref in block_refs_by_serial.items()
                if type(ref) is NativeBlockRef
            },
            dispatcher=(
                dispatcher if type(dispatcher) is IntervalDispatcher else None
            ),
            source_generation=0 if source_generation is None else int(source_generation),
        )
        guarded_branch_leaves = (
            final_load_forest.fresh_load_leaf_serials
            | semantic_branch_leaves
        )
        direct_entry_target = (
            None if initial_state is None
            else int(condition_chain_dag.route(int(initial_state)))
        )
        if (
            final_load_forest.status is _CurrentU32DecisionForestStatus.INVALID
            or not _fresh_load_leaf_modifications_have_direct_delivery(
                flow_graph,
                tuple(mods),
                tuple(transitions),
                dispatcher=dispatcher,
                candidate_prefix_authority=candidate_prefix_authority,
                dispatcher_entry_serial=int(dispatcher_entry_serial),
                leaf_serials=guarded_branch_leaves,
                root_serial=int(condition_chain_dag.root),
                state_identity=state_identity_for_evidence,
                entry_state=initial_state,
                entry_target=direct_entry_target,
                reference_dag=condition_chain_dag,
                state_var_stkoff=_soff,
                state_var_reg=state_var_reg,
                live_in_by_serial=live_in_by_serial,
                storage_live_in_by_serial=storage_live_in_by_serial,
            )
        ):
            if logger.info_on:
                logger.info(
                    "unflat fresh-load final-route veto: forest=%s leaves=%s",
                    final_load_forest.status.value,
                    tuple(sorted(guarded_branch_leaves)),
                )
            return compile_with_dispatcher_coverage(())
    if logger.info_on:
        logger.info("UNFLAT_PREPROPOSAL_STAGE stage=final_leaf_delivery_done")
    legacy_severance_bail = severance_bail_enabled()
    use_def_audit = audit_use_def_severances(
        mods,
        use_def_safety=use_def_safety,
        live_function=live_function,
        pre_cfg=flow_graph,
        state_var_stkoff=_soff,
        enforce=True if legacy_severance_bail else None,
    )
    dispatcher_removal_safety = {
        # This legacy preflight flag denotes a clean removal allowance, not
        # merely that the query loop reached the end of the batch.
        "fragment_atomic": use_def_audit.clean,
        "non_state_use_def_veto": use_def_audit.clean,
        "non_state_use_def_checked": use_def_audit.executed,
        "non_state_use_def_severances_zero": (
            use_def_audit.executed and use_def_audit.severance_count == 0
        ),
    }
    coverage = analyze_dispatcher_corridor_coverage(
        flow_graph,
        modifications=tuple(mods),
        dispatcher_entry_serial=dispatcher_entry_serial,
        semantic_exclusions=candidate_prefix_alternate_corridor_proofs,
    )
    log_dispatcher_coverage(coverage)
    # Terminal-record counters (ticket d81-rhu6) come from the coverage OBJECT,
    # not from the INFO line: ``log_dispatcher_coverage`` runs only on the
    # legacy path, and it is additionally gated on ``logger.info_on``.
    try:
        note_unflat_counters(
            int(coverage.function_ea),
            coverage_covered=len(coverage.covered_corridors),
            coverage_residual=len(coverage.residual_corridors),
        )
    except Exception:
        logger.debug("unflatten coverage counters failed", exc_info=True)
    # Once canonical route evidence is supplied, this is the typed authority
    # path. Its fragment-wide witness is decisive: an unavailable audit and
    # an actionable non-state severance both reject the complete fragment,
    # regardless of environment toggles.
    typed_authority = canonical_route_evidence is not None
    if (
        typed_authority and not use_def_audit.clean
    ) or _must_reject_fragment_for_use_def_audit(
        use_def_audit,
        legacy_bail=legacy_severance_bail,
    ):
        if logger.info_on:
            logger.info(
                "unflat minimal unflatten: fragment-atomic dispatcher retirement "
                "rejected %d non-state use-def severance(s)",
                use_def_audit.severance_count,
            )
        return compile_with_dispatcher_coverage(())
    if not use_def_audit.clean and logger.info_on:
        logger.info(
            "unflat minimal unflatten: narrow dispatcher-retirement proof "
            "abstained use_def_executed=%s severances=%d reason=%s",
            use_def_audit.executed,
            use_def_audit.severance_count,
            use_def_audit.failure_reason or "none",
        )
    if typed_authority:
        # Typed proposals receive the producer's closed analysis values below.
        plan = compile_modifications(list(mods))
    else:
        plan = compile_modifications(list(mods))
        build_dispatcher_removal_forecast_for_plan(plan, coverage)
    if typed_authority:
        if not block_refs_by_serial:
            return compile_with_dispatcher_coverage(())
        dispatcher_member_serials = _typed_dispatcher_member_serials(
            dispatcher_entry_serial=int(dispatcher_entry_serial),
            dispatcher_region_serials=frozenset(
                int(serial) for serial in dispatcher_region_serials
            ),
            dispatcher_removal_forecast=None,
            route_delivery_serials=tuple(
                sorted({
                    int(transition.via_block)
                    for transition in authority_transitions
                    if transition.via_block is not None
                })
            ),
        )
        state_identity = (
            StorageIdentity(StorageIdentityKind.STACK, int(state_var_stkoff))
            if state_var_stkoff is not None
            else StorageIdentity(StorageIdentityKind.REGISTER, int(state_var_reg))
            if state_var_reg is not None
            else None
        )
        if state_identity is None:
            return compile_with_dispatcher_coverage(())
        try:
            if source_generation is not None and int(source_generation) != int(canonical_route_evidence.generation):
                raise ValueError("canonical route generation differs from source plan generation")
            # Each loop-guard exit redirect has a different semantic subject
            # from a normal dispatcher bypass.  Mint its closed terminal
            # delivery proof before the route catalog/claim selection so the
            # transaction sees it as one selected canonical route, not as an
            # untyped target admitted through structural coverage.
            terminal_delivery_redirects: tuple[RedirectGoto | RedirectBranch, ...] = ()
            if exit_redirects:
                exit_subjects = {
                    (int(item.from_serial), int(item.old_target), int(item.new_target))
                    for item in exit_redirects
                }
                terminal_delivery_redirects = tuple(
                    item for item in mods
                    if type(item) in (RedirectGoto, RedirectBranch)
                    and (int(item.from_serial), int(item.old_target), int(item.new_target)) in exit_subjects
                )
                if len(terminal_delivery_redirects) != len(exit_subjects):
                    raise ValueError("loop-guard exit redirect lost its final plan coordinate")
                forecast_by_subject = {
                    (item.source_serial, item.old_target, item.new_target): item
                    for item in terminal_delivery_forecasts
                }
                if len(forecast_by_subject) != len(exit_subjects):
                    raise ValueError("loop-guard exit redirect lost its producer forecast")
                terminal_delivery_proofs = tuple(
                    _mint_loop_guard_terminal_delivery_proof(
                        flow_graph=flow_graph,
                        modification=modification,
                        forecast=forecast_by_subject.get(
                            (
                                int(modification.from_serial), int(modification.old_target),
                                int(modification.new_target),
                            )
                        ),
                        source_generation=source_generation,
                        block_refs_by_serial=block_refs_by_serial,
                    )
                    for modification in terminal_delivery_redirects
                )
                if any(proof is None for proof in terminal_delivery_proofs):
                    raise ValueError("loop-guard exit redirect lacks exact terminal delivery proof")
                terminal_delivery_proofs = tuple(
                    proof for proof in terminal_delivery_proofs if proof is not None
                )
                if len({proof.proof_id for proof in terminal_delivery_proofs}) != len(terminal_delivery_proofs):
                    raise ValueError("loop-guard terminal delivery proofs are ambiguous")
                canonical_route_evidence = canonical_semantic_evidence_from_proofs(
                    native_key=canonical_route_evidence.native_key,
                    generation=canonical_route_evidence.generation,
                    proofs=(*canonical_route_evidence.route_proofs, *terminal_delivery_proofs),
                )
            route_catalog = build_source_identity_catalog(
                flow_graph,
                block_refs_by_serial,
                source_generation=(
                    int(source_generation)
                    if source_generation is not None
                    else int(canonical_route_evidence.generation)
                ),
                canonical_route_evidence=canonical_route_evidence,
            )
            if native_bound_entry_route_mods and not concrete_entry_route_forecasts:
                raise ValueError("native-bound concrete entry route lacks one exact proof")
            selected_route_proof_ids: list[str] = []
            # Route ownership is a runtime join: it asks which selection owns
            # this exact canonical proof.  It keys on the bundle's arena
            # reference, so a proof that is not this bundle's own record --
            # a forgery, a copy, a proof from a superseded bundle -- cannot
            # claim ownership by carrying a matching identifier string.  The
            # binding is taken here, after the last point the bundle can be
            # rebuilt, because a rebuild is a different bundle with different
            # references.
            route_binding = route_join_binding(canonical_route_evidence)
            route_owner_by_proof_ref: dict[RuntimeAuthorityRef, str] = {}
            selected_transition_proofs: list[SemanticRouteProof] = []
            selected_transition_rows: list[StateWriteTransition] = []
            entry_liveness_proof: SemanticRouteProof | None = None
            terminal_delivery_by_redirect: dict[
                tuple[int, int, int], SemanticRouteProof,
            ] = {}
            for modification in terminal_delivery_redirects:
                source_ref = block_refs_by_serial.get(int(modification.from_serial))
                old_ref = block_refs_by_serial.get(int(modification.old_target))
                new_ref = block_refs_by_serial.get(int(modification.new_target))
                candidates = tuple(
                    proof for proof in canonical_route_evidence.route_proofs
                    if (
                        proof.proof_kind is SemanticRouteProofKind.TERMINAL_DELIVERY
                        and proof.source_owner_identity
                        == getattr(source_ref, "identity", None)
                        and proof.source_identity == getattr(old_ref, "identity", None)
                        and len(proof.destinations) == 1
                        and proof.destinations[0].target_identity
                        == getattr(new_ref, "identity", None)
                    )
                )
                if len(candidates) != 1:
                    raise ValueError("loop-guard terminal delivery proof is not canonical")
                terminal_delivery_by_redirect[
                    (
                        int(modification.from_serial),
                        int(modification.old_target),
                        int(modification.new_target),
                    )
                ] = candidates[0]
            concrete_entry_sources = frozenset(
                int(route.source_block_serial) for route in concrete_entry_native_routes
            )
            entry_prefix_sources = _entry_prefix_blocks(
                flow_graph, int(dispatcher_entry_serial)
            )

            def select_route(owner: str, proof) -> None:
                ref = route_binding.ref_for(proof)
                prior_owner = route_owner_by_proof_ref.get(ref)
                if prior_owner is not None:
                    if prior_owner != owner:
                        logger.info(
                            "canonical route proof ownership conflict: proof=%s "
                            "prior_owner=%s new_owner=%s kind=%s source_ea=0x%X",
                            proof.proof_id,
                            prior_owner,
                            owner,
                            proof.proof_kind.value,
                            int(proof.source_anchor_ea),
                        )
                        raise ValueError(
                            "canonical route proof selected by multiple owners"
                        )
                    return
                route_owner_by_proof_ref[ref] = owner
                # The selection that crosses into the authority transaction
                # stays a content channel: the proposal schema carries
                # canonical identifiers, and this list is what fills it.
                selected_route_proof_ids.append(proof.proof_id)

            if held_entry_fact is not None and entry_endpoint_liveness_carriers:
                if len(entry_endpoint_liveness_carriers) != 1:
                    raise ValueError("entry liveness carrier count is ambiguous")
                carrier = entry_endpoint_liveness_carriers[0]
                owner_ref = block_refs_by_serial.get(
                    int(carrier.entry_predecessor_serial)
                )
                target_ref = block_refs_by_serial.get(
                    int(carrier.replacement_serial)
                )
                write_ref = block_refs_by_serial.get(int(held_entry_fact.source_serial))
                dispatcher_ref = block_refs_by_serial.get(
                    int(carrier.dispatcher_serial)
                )
                if (
                    type(owner_ref) is not NativeBlockRef
                    or type(write_ref) is not NativeBlockRef
                    or type(target_ref) is not NativeBlockRef
                    or type(dispatcher_ref) is not NativeBlockRef
                ):
                    raise ValueError("entry liveness carrier lacks native endpoint identities")
                source_witnesses = {
                    witness.block_ref: witness for witness in route_catalog.blocks
                }
                entry_proofs = tuple(
                    proof for proof in canonical_route_evidence.route_proofs
                    if (
                        _route_proof_matches_local_fact_family(
                            held_entry_fact, proof,
                        )
                        # Selection is a producer-side preview of the same
                        # exact authority predicate used at transaction bind.
                        # The singleton selected-id set is provisional only:
                        # select_route below seals this exact candidate into
                        # the final plan selection before attachment.
                        and _entry_liveness_route_proof_rejection_detail(
                            source_witnesses=source_witnesses,
                            replacement_ref=target_ref,
                            redirect_owner_ref=owner_ref,
                            dispatcher_old_target_ref=dispatcher_ref,
                            state_production_source_ref=write_ref,
                            state_production_instruction_ea=(
                                int(held_entry_fact.source_instruction_ea)
                            ),
                            route_proof_id=proof.proof_id,
                            selected_ids={proof.proof_id},
                            proof=proof,
                            state_identity=state_identity,
                            normalized_state=(int(carrier.state) & 0xFFFFFFFF),
                        ) is None
                    )
                )
                if len(entry_proofs) != 1:
                    if logger.info_on:
                        same_source = tuple(
                            proof for proof in canonical_route_evidence.route_proofs
                            if proof.source_identity == write_ref.identity
                        )
                        logger.info(
                            "UNFLAT_ENTRY_PROOF_SELECT reason=noncanonical count=%d "
                            "same_source=%d P=%s W=%s write_ea=0x%X H=%s state=0x%08X "
                            "candidates=%s",
                            len(entry_proofs),
                            len(same_source),
                            _format_block_label(
                                flow_graph, int(carrier.entry_predecessor_serial)
                            ),
                            _format_block_label(
                                flow_graph, int(held_entry_fact.source_serial)
                            ),
                            int(held_entry_fact.source_instruction_ea),
                            _format_block_label(
                                flow_graph, int(carrier.replacement_serial)
                            ),
                            int(carrier.state) & 0xFFFFFFFF,
                            tuple(
                                (
                                    proof.proof_id,
                                    proof.proof_kind.value,
                                    proof.source_owner_identity
                                    == getattr(owner_ref, "identity", None),
                                    int(proof.source_anchor_ea),
                                    proof.state_write is not None,
                                    tuple(
                                        (
                                            int(destination.state_constant)
                                            & 0xFFFFFFFF,
                                            destination.target_identity
                                            == target_ref.identity,
                                        )
                                        for destination in proof.destinations
                                    ),
                                )
                                for proof in same_source
                            ),
                        )
                    raise ValueError("entry liveness carrier lacks one selected canonical route proof")
                # This receipt consumes a canonical route proof but does not
                # own a second semantic route.  A recovered transition may
                # select this exact proof below; defer the entry-only fallback
                # until that sole route owner is known.
                entry_liveness_proof = entry_proofs[0]
                exit_refs = tuple(
                    block_refs_by_serial.get(int(serial))
                    for serial in carrier.exit_path_serials
                )
                if (
                    type(write_ref) is not NativeBlockRef
                    or type(dispatcher_ref) is not NativeBlockRef
                    or any(ref is None for ref in exit_refs)
                ):
                    raise ValueError("entry liveness canonical write lacks native identity")
                witness_path_refs = (
                    tuple(block_refs_by_serial.get(int(serial)) for serial in carrier.initial_state_write_witness.delivery_path_serials)
                    if carrier.initial_state_write_witness is not None else ()
                )
                if witness_path_refs and any(ref is None for ref in witness_path_refs):
                    raise ValueError("entry liveness witness corridor lacks native identity")
                # A predecessor-local split retains the state-producing
                # dispatcher instruction.  The endpoint allowance describes
                # only a direct redirect which *skips* that instruction; it
                # must not be attached to a preserving clone.
                entry_carrier_is_cloned = any(
                    type(modification) is EdgeRedirectViaPredSplit
                    and int(modification.via_pred)
                    == int(carrier.entry_predecessor_serial)
                    and int(modification.src_block)
                    == int(carrier.dispatcher_serial)
                    and int(modification.new_target)
                    == int(carrier.replacement_serial)
                    for modification in mods
                )
                if not entry_carrier_is_cloned:
                    entry_endpoint_liveness_forecasts.append(
                        EntryEndpointLivenessForecast(
                            EntryEndpointLivenessReason.NO_PROVIDER_EXIT_PATH_LIVE_SAFE_ENDPOINT,
                            int(carrier.state) & 0xFFFFFFFF,
                            entry_proofs[0].proof_id,
                            owner_ref,
                            write_ref,
                            int(held_entry_fact.source_instruction_ea),
                            dispatcher_ref,
                            target_ref,
                            canonical_cfg_ref_order(exit_refs, "exit_path_refs"),
                            tuple(witness_path_refs),
                            tuple((index, index + 1) for index in range(len(witness_path_refs) - 1)),
                            bool(carrier.cut_exit_path_uses),
                        )
                    )

            # Transition proofs are the sole owners of state-route authority.
            # Entry consensus is a view over this exact index and must never
            # create a second owner for the same physical route proof.
            for transition in authority_transitions:
                if (
                    transition.next_state is None
                    or transition.target_handler is None
                ):
                    continue
                if transition.is_return:
                    (
                        state_carrier_observed,
                        state_carrier_native_target,
                    ) = _exact_state_carrier_native_redirect_target(
                        flow_graph,
                        transition,
                    )
                    if (
                        not _is_exact_return_dag_with_logical_exit(
                            flow_graph, transition, block_refs_by_serial,
                        )
                        and (
                            not state_carrier_observed
                            or state_carrier_native_target is None
                        )
                    ):
                        continue
                # The exact source-keyed entry operation owns a prefix route;
                # it is not a back-edge operation.  Do not suppress any
                # non-prefix transition: a competing emitted route must reach
                # the normal proof-owner collision and reject atomically.
                if (
                    int(transition.write_block) in concrete_entry_sources
                    and int(transition.write_block) in entry_prefix_sources
                ):
                    continue
                try:
                    proof = adapt_state_transition_route(
                        (
                            replace(transition, is_return=False)
                            if transition.is_return
                            else transition
                        ),
                        source=flow_graph,
                        source_catalog=route_catalog,
                        block_refs_by_serial=block_refs_by_serial,
                        canonical_evidence=canonical_route_evidence,
                        state_identity=state_identity,
                    )
                except (TypeError, ValueError) as exc:
                    fact = transition.semantic_route_fact
                    if logger.info_on:
                        fact_source_ref = (
                            None
                            if fact is None
                            else block_refs_by_serial.get(int(fact.source_serial))
                        )
                        route_owner_ref = block_refs_by_serial.get(
                            int(transition.write_block)
                        )
                        route_target_ref = block_refs_by_serial.get(
                            int(transition.target_handler)
                        )
                        nearby_proofs = tuple(
                            proof
                            for proof in canonical_route_evidence.route_proofs
                            if fact is not None
                            and (
                                proof.source_identity
                                == getattr(fact_source_ref, "identity", None)
                                or int(proof.source_anchor_ea)
                                == int(fact.source_instruction_ea)
                            )
                        )
                        logger.info(
                            "UNFLAT_TRANSITION_PROOF_SELECT reason=%s "
                            "W=%s via=%s H=%s state=0x%08X fact_kind=%s "
                            "fact_source=%s fact_ea=%s fact_id=%s nearby=%s",
                            type(exc).__name__ + ":" + str(exc),
                            _format_block_label(
                                flow_graph, int(transition.write_block)
                            ),
                            (
                                "none"
                                if transition.via_block is None
                                else _format_block_label(
                                    flow_graph, int(transition.via_block)
                                )
                            ),
                            _format_block_label(
                                flow_graph, int(transition.target_handler)
                            ),
                            int(transition.next_state) & 0xFFFFFFFF,
                            "none" if fact is None else fact.kind.value,
                            (
                                "none"
                                if fact is None
                                else _format_block_label(
                                    flow_graph, int(fact.source_serial)
                                )
                            ),
                            (
                                "none"
                                if fact is None
                                else f"0x{int(fact.source_instruction_ea):X}"
                            ),
                            None if fact is None else fact.fact_id,
                            tuple(
                                (
                                    proof.proof_id,
                                    proof.proof_kind.value,
                                    proof.source_owner_identity
                                    == getattr(route_owner_ref, "identity", None),
                                    int(proof.source_anchor_ea),
                                    tuple(
                                        (
                                            int(destination.state_constant)
                                            & 0xFFFFFFFF,
                                            destination.target_identity
                                            == getattr(route_target_ref, "identity", None),
                                        )
                                        for destination in proof.destinations
                                    ),
                                    (
                                        None
                                        if proof.state_write is None
                                        else (
                                            int(proof.state_write.instruction_ea),
                                            proof.state_write.identity
                                            == getattr(fact_source_ref, "identity", None),
                                        )
                                    ),
                                    proof.state_dag is not None,
                                )
                                for proof in nearby_proofs
                            ),
                        )
                    raise
                if logger.info_on:
                    logger.info(
                        "UNFLAT_TRANSITION_PROOF_SELECTED proof=%s W=%s via=%s "
                        "H=%s state=0x%08X fact_kind=%s fact_source=%s",
                        proof.proof_id,
                        _format_block_label(flow_graph, int(transition.write_block)),
                        (
                            "none"
                            if transition.via_block is None
                            else _format_block_label(
                                flow_graph, int(transition.via_block)
                            )
                        ),
                        _format_block_label(
                            flow_graph, int(transition.target_handler)
                        ),
                        int(transition.next_state) & 0xFFFFFFFF,
                        transition.semantic_route_fact.kind.value,
                        _format_block_label(
                            flow_graph,
                            int(transition.semantic_route_fact.source_serial),
                        ),
                    )
                if route_binding.ref_for(proof) not in route_owner_by_proof_ref:
                    selected_transition_proofs.append(proof)
                select_route("state_write_transition", proof)
                selected_transition_rows.append(transition)

            if (
                entry_liveness_proof is not None
                and route_binding.ref_for(entry_liveness_proof)
                not in route_owner_by_proof_ref
            ):
                select_route("entry_endpoint_liveness", entry_liveness_proof)

            selected_transition_index = TransitionRouteSelectionIndex.from_proofs(
                tuple(selected_transition_proofs)
            )

            for route in concrete_entry_route_forecasts:
                proof = resolve_concrete_entry_route(
                    route,
                    source=flow_graph,
                    source_catalog=route_catalog,
                    block_refs_by_serial=block_refs_by_serial,
                    canonical_evidence=canonical_route_evidence,
                    selected_transitions=selected_transition_index,
                    proof_owners=route_owner_by_proof_ref,
                )
                selected_route_proof_ids.append(proof.proof_id)
            for route in bootstrap_entry_routes:
                resolve_bootstrap_entry_route(
                    route, source=flow_graph, source_catalog=route_catalog,
                    block_refs_by_serial=block_refs_by_serial,
                    selected_transitions=selected_transition_index,
                )
            selected_arm_proofs: list[SemanticRouteProof] = []
            for forecast in surviving_arm_forecasts:
                modification = forecast.modification
                owner = (
                    "conditional_arm:"
                    f"{type(modification).__name__}:"
                    f"from={int(modification.from_serial)}:"
                    f"old={int(modification.old_target)}:"
                    f"new={int(modification.new_target)}:"
                    f"state=0x{int(forecast.state_constant):08X}"
                )
                proof = adapt_conditional_arm_route(
                    forecast,
                    source=flow_graph,
                    source_catalog=route_catalog,
                    block_refs_by_serial=block_refs_by_serial,
                    canonical_evidence=canonical_route_evidence,
                    state_identity=state_identity,
                )
                prior_owner = route_owner_by_proof_ref.get(
                    route_binding.ref_for(proof)
                )
                if (
                    prior_owner == "state_write_transition"
                    and _conditional_arm_reuses_transition_route(
                        flow_graph, forecast, tuple(selected_transition_rows)
                    )
                ):
                    # The arm pass observed the same final RedirectGoto as
                    # transition recovery. It does not own a second route.
                    logger.info(
                        "conditional arm reuses selected transition proof: "
                        "proof=%s source=%s target=%s",
                        proof.proof_id,
                        _format_block_label(flow_graph, int(modification.from_serial)),
                        _format_block_label(flow_graph, int(modification.new_target)),
                    )
                else:
                    select_route(owner, proof)
                selected_arm_proofs.append(proof)
            if (
                len(selected_arm_proofs) != len(surviving_arm_forecasts)
                or len({proof.proof_id for proof in selected_arm_proofs})
                != len(selected_arm_proofs)
            ):
                raise ValueError("conditional arm proof selection is not one-to-one")
            if conditional_entry_bridge is not None:
                conditional_proofs = tuple(
                    adapt_conditional_entry_route(
                        route,
                        source=flow_graph,
                        source_catalog=route_catalog,
                        block_refs_by_serial=block_refs_by_serial,
                        canonical_evidence=canonical_route_evidence,
                    )
                    for route in conditional_entry_bridge.forecasts
                )
                if len({proof.proof_id for proof in conditional_proofs}) != len(
                    conditional_entry_bridge.forecasts
                ):
                    raise ValueError("conditional entry bridge proof selection is ambiguous")
                for proof in conditional_proofs:
                    select_route("conditional_entry", proof)
            for modification in terminal_delivery_redirects:
                proof = terminal_delivery_by_redirect.get((
                    int(modification.from_serial),
                    int(modification.old_target),
                    int(modification.new_target),
                ))
                if proof is None:
                    raise ValueError("loop-guard redirect lost its terminal delivery proof")
                select_route(
                    "terminal_delivery:"
                    f"from={int(modification.from_serial)}:"
                    f"old={int(modification.old_target)}:"
                    f"new={int(modification.new_target)}",
                    proof,
                )
        except (TypeError, ValueError) as exc:
            if logger.info_on:
                logger.info(
                    "unflat typed route authority abstained: reason=%s",
                    type(exc).__name__ + ":" + str(exc),
                )
            return compile_with_dispatcher_coverage(())
        try:
            manifest = canonical_redirect_manifest(plan)
            fragment_id = content_id(
                "unflatten.use-def.fragment.v1",
                (plan.plan_id, state_identity, manifest.digest),
            )
            use_def_witness = build_use_def_fragment_witness(
                use_def_audit,
                fragment_id=fragment_id,
                state_identity=state_identity,
                redirect_owner_refs=manifest.owner_refs,
                redirect_digest=manifest.digest,
            )
        except (TypeError, ValueError) as exc:
            if logger.info_on:
                logger.info(
                    "unflat typed use-def authority abstained: reason=%s",
                    type(exc).__name__ + ":" + str(exc),
                )
            use_def_witness = None
        if use_def_witness is None:
            if logger.info_on:
                logger.info(
                    "unflat typed use-def authority abstained: reason=missing_witness"
                )
            return compile_with_dispatcher_coverage(())
        try:
            dispatcher_removal_forecast = build_dispatcher_removal_forecast_for_plan(
                plan, coverage
            )
            dispatcher_member_serials = _typed_dispatcher_member_serials(
                dispatcher_entry_serial=int(dispatcher_entry_serial),
                dispatcher_region_serials=_typed_dispatcher_region_members(
                    flow_graph, block_refs_by_serial, dispatcher_region_serials,
                ),
                dispatcher_removal_forecast=dispatcher_removal_forecast,
                route_delivery_serials=tuple(
                    sorted({
                        int(transition.via_block)
                        for transition in authority_transitions
                        if transition.via_block is not None
                    })
                ),
            )
            proposal_handler_serials = (
                derive_authoritative_handler_serials(
                    source=flow_graph,
                    source_catalog=route_catalog,
                    block_refs_by_serial=block_refs_by_serial,
                    recovered_handler_serials=proposal_recovered_handler_serials,
                    caller_handler_serials=authoritative_handler_serials,
                    canonical_route_evidence=canonical_route_evidence,
                    state_identity=state_identity,
                    selected_route_proofs=tuple(
                        proof
                        for proof in canonical_route_evidence.route_proofs
                        if route_binding.ref_for(proof) in route_owner_by_proof_ref
                    ),
                )
            )
            plan = attach_typed_proposal(
                plan,
                source=flow_graph,
                block_refs_by_serial=block_refs_by_serial,
                canonical_route_evidence=canonical_route_evidence,
                selected_route_proof_ids=tuple(selected_route_proof_ids),
                exact_state_effect_exclusions=exact_state_effect_exclusions,
                dispatcher_entry_serial=int(dispatcher_entry_serial),
                dispatcher_member_serials=dispatcher_member_serials,
                authoritative_handler_serials=proposal_handler_serials,
                state_identity=state_identity,
                use_def_witness=use_def_witness,
                corridor_coverage=coverage,
                dispatcher_removal_forecast=dispatcher_removal_forecast,
                condition_chain_route_evidence=condition_chain_route_evidence,
                entry_endpoint_liveness_forecasts=tuple(entry_endpoint_liveness_forecasts),
            )
        except (TypeError, ValueError) as exc:
            if logger.info_on:
                logger.info(
                    "unflat typed proposal abstained: reason=%s",
                    type(exc).__name__ + ":" + str(exc),
                )
            return compile_with_dispatcher_coverage(())
    return plan


def _reachability(flow_graph, dispatcher, mods, dispatcher_entry_serial):
    """Pre-plan reachability over preliminary redirects, excluding dispatcher.

    This projection does not model later typed transaction steps such as
    ``PatchEdgeSplitCorridor``, nor Hex-Rays' final native graph. An unreached
    target here is a lead for investigation, not proof that DCE will drop the
    handler. Returns ``(reached_count, total_count, sorted_unreached_serials)``.
    """
    rewired: dict[int, list[int]] = {}
    for serial in flow_graph.blocks:
        blk = flow_graph.get_block(serial)
        rewired[int(serial)] = [int(s) for s in (blk.succs if blk is not None else ())]
    for m in mods:
        # A folded-loop-guard lowering re-points the guard's sole dispatcher edge
        # onto a 2-way ``false``/``true`` split; model both targets as reachable.
        if isinstance(m, LowerConditionalStateTransition):
            succ = rewired.get(int(m.source_serial))
            if succ is not None:
                rewired[int(m.source_serial)] = [
                    int(m.false_target_serial),
                    int(m.true_target_serial),
                ]
            continue
        if isinstance(m, ConvertToGoto):
            rewired[int(m.block_serial)] = [int(m.goto_target)]
            continue
        if not isinstance(m, (RedirectGoto, RedirectBranch)):
            continue
        src = int(m.from_serial)
        old = int(m.old_target)
        new = int(m.new_target)
        succ = rewired.get(src)
        if succ and old in succ:
            succ[succ.index(old)] = new

    disp = int(dispatcher_entry_serial)
    entry = int(getattr(flow_graph, "entry_serial", 0) or 0)
    seen: set[int] = set()
    stack = [entry]
    while stack:
        b = stack.pop()
        if b in seen or b == disp:
            continue
        seen.add(b)
        for s in rewired.get(b, ()):
            if s not in seen and s != disp:
                stack.append(s)

    handlers = {
        int(row.target)
        for row in getattr(dispatcher, "_rows", ())
        if row.target is not None
    }
    handlers.discard(disp)
    reached = sorted(h for h in handlers if h in seen)
    unreached = sorted(h for h in handlers if h not in seen)
    return len(reached), len(handlers), unreached
