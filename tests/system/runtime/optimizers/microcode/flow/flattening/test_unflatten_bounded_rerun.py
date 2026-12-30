"""Bounded re-run gate for StateMachineCffUnflattener (ticket llr-3gn4).

A single spine-redirect pass can leave the dispatcher's comparison ENTRY block
reachable; the equality-chain / switch profile re-runs (bounded) so a later round
recovers + redirects that residual dispatcher and IDA's optimize_global converges
to the clean dispatcher-free graph (approov_real_pattern needs the 2nd round). The
TABLE/indirect_jump_table profile keeps the historical one-shot contract.

These exercise the pure gate (``_should_run_unflatten_round`` / ``_mark_ea_converged``)
— no live ``mba`` — but the rule's module imports ``ida_hexrays`` at top level, so the
test lives under ``tests/system`` where the conftest boots IDA headlessly (Test
Placement Rule: never mock IDA in unit tests).
"""

from __future__ import annotations

from types import SimpleNamespace

import ida_hexrays
import pytest
import d810.optimizers.microcode.flow.flattening.state_machine_cff_unflattener as unflattener

from d810.optimizers.microcode.flow.flattening.state_machine_cff_unflattener import (
    StateMachineCffUnflattener,
    _bind_materialized_dispatcher_identity,
    _bind_materialized_handler_targets,
    _instruction_backed_portable_handler_overrides,
    _materialized_identity_evidence_ready,
    _portable_materialized_state_route_evidence,
    _postvalidated_canonical_terminal_state_targets,
    _rebind_current_instruction_owner,
    _rebind_current_native_ea,
    _rebind_portable_materialized_state_routes,
    _request_materialized_recovery_generated_restart,
    _resolver_native_state_register,
    _should_defer_incomplete_materialized_identity,
    _should_defer_unbound_materialized_preopt,
    _unflatten_recovery_epoch_generation,
    _unique_materialized_handler_entry_route_source_eas,
    _unique_materialized_handler_region_identities,
    _validated_materialized_target_eas,
)
from d810.ir.block_identity import NativeEaInterval, StableBlockIdentity
from d810.ir.flowgraph import BlockKind
from d810.ir.maturity import IRMaturity
from d810.analyses.control_flow.native_preanalysis_session import (
    ComputedGotoPatchPlan,
    ComputedGotoResolution,
    NativePreanalysisSessionState,
)
from d810.analyses.control_flow.materialized_indirect_transfer import (
    MaterializedIndirectTransfer,
)
from d810.analyses.control_flow.dispatcher_resolution import (
    DispatcherCandidateIdentity,
)
from d810.analyses.control_flow.dispatcher_recovery import DispatcherRecovery
from d810.capabilities.dispatcher import RouterKind
from d810.passes.unflatten.dispatcher_progress import (
    DispatcherProgressLedger,
    UnchangedRoundMemo,
)
from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
from d810.hexrays.mutation.semantic_fragment_backend import (
    SemanticFragmentBackendRejected,
)
from d810.optimizers.microcode.flow.jumps.resolver_session_state import (
    ResolverSessionState,
)
from d810.passes.unflatten.state_machine import LOWER_STATE_MACHINE_PLAN_METADATA
from d810.transforms.canonical_semantic_fragment import (
    CanonicalSemanticFragmentRejected,
)
from d810.transforms.minimal_unflatten_emit import (
    TERMINAL_CARRIER_CONVERGENCE_METADATA,
)
from tests.native_preanalysis import make_native_key

NATIVE_KEY = make_native_key()


_EA = 0x1800017F0
#: Two distinct recovery maturities -- the gate now budgets re-runs per-(ea,maturity)
#: (ticket llr-a93i), so a cap at one maturity must leave the other's budget intact.
_MAT = ida_hexrays.MMAT_GLBOPT1
_MAT2 = ida_hexrays.MMAT_CALLS
_IR_MAT = IRMaturity.GLOBAL_ANALYZED


@pytest.mark.parametrize(
    ("seeds", "expected"),
    (
        (
            {
                "materialized_state_var_reg": 28,
                "materialized_dispatcher_entry_serial": 37,
                "materialized_handler_by_state": {0x699BC698: 40},
                "portable_materialized_handler_identity_misses": (),
                "unmapped_materialized_handler_targets": (),
            },
            True,
        ),
        (
            {
                "materialized_state_var_reg": None,
                "materialized_dispatcher_entry_serial": 37,
                "materialized_handler_by_state": {0x699BC698: 40},
                "portable_materialized_handler_identity_misses": (),
                "unmapped_materialized_handler_targets": (),
            },
            False,
        ),
        (
            {
                "materialized_state_var_reg": 28,
                "materialized_dispatcher_entry_serial": None,
                "materialized_handler_by_state": {0x699BC698: 40},
                "portable_materialized_handler_identity_misses": (),
                "unmapped_materialized_handler_targets": (),
            },
            False,
        ),
        (
            {
                "materialized_state_var_reg": 28,
                "materialized_dispatcher_entry_serial": 37,
                "materialized_handler_by_state": {},
                "portable_materialized_handler_identity_misses": (),
                "unmapped_materialized_handler_targets": (),
            },
            False,
        ),
        (
            {
                "materialized_state_var_reg": 28,
                "materialized_dispatcher_entry_serial": 37,
                "materialized_handler_by_state": {0x699BC698: 40},
                "portable_materialized_handler_identity_misses": (),
                "unmapped_materialized_handler_targets": ((0x12345678, 0x40E242),),
            },
            False,
        ),
        (
            {
                "materialized_state_var_reg": 28,
                "materialized_dispatcher_entry_serial": 37,
                "materialized_handler_by_state": {0x699BC698: 40},
                # The first native-EA binding pass may miss a target that the
                # later exact imported-root or terminal-route reconciliation
                # resolves.  Only the final inventory is mutation-time truth.
                "portable_materialized_handler_identity_misses": (
                    (0x12345678, 0x40E242),
                ),
                "unmapped_materialized_handler_targets": (),
            },
            True,
        ),
    ),
)
def test_materialized_identity_evidence_requires_a_complete_portable_binding(
    seeds,
    expected,
) -> None:
    assert _materialized_identity_evidence_ready(seeds) is expected


def test_incomplete_materialized_identity_defers_only_non_tigress_profiles() -> None:
    assert _should_defer_incomplete_materialized_identity(
        materialized_computed_goto_profile=True,
        materialized_evidence_ready=False,
        uses_tigress_indirect_materialization=False,
    )
    assert not _should_defer_incomplete_materialized_identity(
        materialized_computed_goto_profile=True,
        materialized_evidence_ready=True,
        uses_tigress_indirect_materialization=False,
    )
    assert not _should_defer_incomplete_materialized_identity(
        materialized_computed_goto_profile=False,
        materialized_evidence_ready=False,
        uses_tigress_indirect_materialization=False,
    )
    assert not _should_defer_incomplete_materialized_identity(
        materialized_computed_goto_profile=True,
        materialized_evidence_ready=False,
        uses_tigress_indirect_materialization=True,
    )
    assert not _should_defer_incomplete_materialized_identity(
        materialized_computed_goto_profile=True,
        materialized_evidence_ready=False,
        uses_tigress_indirect_materialization=False,
        canonical_composition_ready=True,
    )


def test_materialized_mutation_waits_for_current_preopt_evidence_generation(
    monkeypatch,
) -> None:
    native = NativePreanalysisSessionState(evidence_generation=1)
    state = ResolverSessionState(
        native_preanalysis=native, materialized=True, native_key=NATIVE_KEY
    )

    assert _should_defer_unbound_materialized_preopt(state)

    monkeypatch.setattr(
        unflattener,
        "_partial_canonical_composition_ready",
        lambda candidate: candidate is state,
        raising=False,
    )
    assert not _should_defer_unbound_materialized_preopt(state)

    native.normalization_published_postvalidated_generation = 1
    assert not _should_defer_unbound_materialized_preopt(state)

    native.normalization_published_postvalidated_generation = None
    state.materialized = False
    assert not _should_defer_unbound_materialized_preopt(state)


def test_materialized_recovery_requests_restart_for_newer_evidence() -> None:
    native = NativePreanalysisSessionState(evidence_generation=6)
    native.normalization_published_postvalidated_generation = 3
    state = ResolverSessionState(
        native_preanalysis=native,
        materialized=True,
        native_key=NATIVE_KEY,
    )

    assert _request_materialized_recovery_generated_restart(state)

    assert native.has_pending_generated_restart
    assert native.pending_generated_restart_generation == 6
    assert native.pending_generated_restart_family == "dispatcher_recovery_evidence"


def test_materialized_recovery_does_not_restart_bound_evidence() -> None:
    native = NativePreanalysisSessionState(evidence_generation=6)
    native.normalization_published_postvalidated_generation = 6
    state = ResolverSessionState(
        native_preanalysis=native,
        materialized=True,
        native_key=NATIVE_KEY,
    )

    assert not _request_materialized_recovery_generated_restart(state)

    assert not native.has_pending_generated_restart


def test_terminal_completeness_uses_current_postvalidated_canonical_proof(
    monkeypatch,
) -> None:
    native = NativePreanalysisSessionState(evidence_generation=3)
    state = ResolverSessionState(
        native_preanalysis=native,
        materialized=True,
        native_key=NATIVE_KEY,
    )
    canonical_evidence = object()
    observed: dict[str, object] = {}

    monkeypatch.setattr(
        NativePreanalysisSessionState,
        "canonical_semantic_evidence_for",
        lambda self, key: canonical_evidence,
    )

    def project_terminal_targets(evidence, *, state_variable):
        observed["evidence"] = evidence
        observed["state_variable"] = state_variable
        return ((0x19A7218A, 0x40C898),)

    monkeypatch.setattr(
        unflattener,
        "canonical_terminal_state_targets",
        project_terminal_targets,
    )

    assert _postvalidated_canonical_terminal_state_targets(
        state,
        state_var_reg=20,
    ) == ((0x19A7218A, 0x40C898),)
    assert observed["evidence"] is canonical_evidence
    state_variable = observed["state_variable"]
    assert state_variable.kind.name == "REGISTER"
    assert state_variable.offset == 20


def test_materialized_state_route_round_trips_through_portable_identity() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x699BC698
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAC0, 0x40EAD0),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAA7, 0x40EAB7),), native_key=NATIVE_KEY
    )
    native_index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 3), (target_identity, 7)),
        native_key=NATIVE_KEY,
    )
    evidence = _portable_materialized_state_route_evidence(
        (
            MaterializedStateRoute(
                source_block_serial=3,
                state_constant=state,
                target_handler_serial=7,
                handler_exit_proven=True,
                proof_kind="state_route",
            ),
        ),
        native_index,
    )

    assert len(evidence) == 1
    assert evidence[0].source_identity == source_identity
    assert evidence[0].target_identity == target_identity

    regenerated_index = MbaBlockIdentityIndex.from_bindings(
        generation=2,
        bindings=((source_identity, 41), (target_identity, 58)),
        native_key=NATIVE_KEY,
    )
    blocks = {
        41: SimpleNamespace(serial=41),
        58: SimpleNamespace(serial=58),
    }
    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        regenerated_index,
        handler_by_state={state: 58},
        flow_graph=SimpleNamespace(get_block=blocks.get),
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 41
    assert rebound[0].target_handler_serial == 58
    assert rebound[0].state_constant == state
    assert rebound[0].handler_exit_proven


def test_portable_state_route_same_mba_round_trip_preserves_route_identity() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x699BC698
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAC0, 0x40EAD0),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAA7, 0x40EAB7),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 3), (target_identity, 7)),
        native_key=NATIVE_KEY,
    )
    route = MaterializedStateRoute(
        source_block_serial=3,
        state_constant=state,
        target_handler_serial=7,
        handler_exit_proven=True,
    )
    evidence = _portable_materialized_state_route_evidence((route,), index)

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 7},
        flow_graph=SimpleNamespace(
            get_block=lambda serial: SimpleNamespace(serial=serial)
        ),
    )

    assert rebound == (route,)


def test_portable_terminal_route_round_trip_preserves_native_source_anchor() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x81F82C5E
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D350, 0x40D351),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40F821, 0x40F822),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 369), (target_identity, 395)),
        native_key=NATIVE_KEY,
    )
    route = MaterializedStateRoute(
        source_block_serial=369,
        state_constant=state,
        target_handler_serial=395,
        proof_kind="terminal_state_route",
        source_native_ea=0x40D350,
        target_native_ea=0x40F821,
    )
    evidence = _portable_materialized_state_route_evidence((route,), index)

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        # The equality-chain handler map names the terminal selector leaf, not
        # the exact native return endpoint carried by the portable route.
        handler_by_state={state: 369},
        flow_graph=SimpleNamespace(
            get_block=lambda serial: (
                SimpleNamespace(serial=serial) if serial in {369, 395} else None
            )
        ),
    )

    assert rebound == (route,)


def test_portable_terminal_route_projects_external_identity_to_unique_stop() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )

    state = 0x19A7218A
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40C7E5, 0x40C7FC),), native_key=NATIVE_KEY
    )
    terminal_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40C898, 0x40C8A2),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=2,
        bindings=((source_identity, 263), (terminal_identity, 272)),
        native_key=NATIVE_KEY,
    )
    blocks = {
        263: SimpleNamespace(serial=263, kind=BlockKind.ONE_WAY),
        272: SimpleNamespace(serial=272, kind=BlockKind.EXTERNAL),
        274: SimpleNamespace(serial=274, kind=BlockKind.STOP),
    }
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=source_identity,
            state_constant=state,
            target_identity=terminal_identity,
            proof_kind="terminal_state_route",
            target_native_ea=0x40C898,
        ),
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 272},
        flow_graph=SimpleNamespace(blocks=blocks, get_block=blocks.get),
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 263
    assert rebound[0].target_handler_serial == 274
    assert rebound[0].target_native_ea == 0x40C898


def test_portable_terminal_route_abstains_without_unique_stop() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )

    state = 0x19A7218A
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40C7E5, 0x40C7FC),), native_key=NATIVE_KEY
    )
    terminal_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40C898, 0x40C8A2),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=2,
        bindings=((source_identity, 263), (terminal_identity, 272)),
        native_key=NATIVE_KEY,
    )
    blocks = {
        263: SimpleNamespace(serial=263, kind=BlockKind.ONE_WAY),
        272: SimpleNamespace(serial=272, kind=BlockKind.EXTERNAL),
        273: SimpleNamespace(serial=273, kind=BlockKind.STOP),
        274: SimpleNamespace(serial=274, kind=BlockKind.STOP),
    }
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=source_identity,
            state_constant=state,
            target_identity=terminal_identity,
            proof_kind="terminal_state_route",
            target_native_ea=0x40C898,
        ),
    )

    assert not _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 272},
        flow_graph=SimpleNamespace(blocks=blocks, get_block=blocks.get),
    )


def test_validated_materialized_targets_retain_preopt_union_seed_ownership() -> None:
    preparation = SimpleNamespace(seed_eas=(0x40B9A6, 0x40C26D))
    resolver_state = SimpleNamespace(
        portable_evidence=SimpleNamespace(preopt_union_preparation=preparation)
    )

    assert _validated_materialized_target_eas(
        (0x40B9A6,),
        resolver_state,
    ) == frozenset({0x40B9A6, 0x40C26D})


def test_portable_state_route_rebind_uses_current_authoritative_handler_map() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x699BC698
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAC0, 0x40EAD0),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAA7, 0x40EAB7),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 3), (target_identity, 7)),
        native_key=NATIVE_KEY,
    )
    evidence = _portable_materialized_state_route_evidence(
        (
            MaterializedStateRoute(
                source_block_serial=3,
                state_constant=state,
                target_handler_serial=7,
            ),
        ),
        index,
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 8},
        flow_graph=SimpleNamespace(
            get_block=lambda serial: SimpleNamespace(serial=serial)
        ),
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 3
    assert rebound[0].target_handler_serial == 8


def test_portable_state_route_rebinds_missing_exit_through_handler_region() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.ir.flowgraph import BlockSnapshot, FlowGraph

    state = 0x699BC698
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E27F, 0x40E280),), native_key=NATIVE_KEY
    )
    source_region = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E242, 0x40E280),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAA7, 0x40EAB7),), native_key=NATIVE_KEY
    )
    blocks = {
        serial: BlockSnapshot(
            serial=serial,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0xFFFFFFFFFFFFFFFF,
            insn_snapshots=(),
        )
        for serial in (41, 42, 43, 58)
    }
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=2,
        flow_graph=FlowGraph(
            blocks=blocks,
            entry_serial=41,
            func_ea=_EA,
        ),
        imported_native_eas_by_serial={
            41: (0x40E245,),
            42: (0x40E260,),
            43: (0x40E27A,),
            58: (0x40EAA7,),
        },
        native_key=NATIVE_KEY,
    )
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=source_identity,
            source_handler_region_identity=source_region,
            state_constant=state,
            target_identity=target_identity,
            handler_exit_proven=True,
        ),
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 58},
        flow_graph=FlowGraph(
            blocks=blocks,
            entry_serial=41,
            func_ea=_EA,
        ),
        imported_direct_boundary_evidence=(
            SimpleNamespace(
                port=SimpleNamespace(
                    state_constant=state,
                    source_block_ea=0x40E242,
                    source_instruction_ea=0x40E27F,
                    endpoint_block_ea=0x40E260,
                ),
                endpoint_anchor_eas=(0x40E260,),
            ),
        ),
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 42
    assert rebound[0].source_handler_serial == 41
    assert rebound[0].target_handler_serial == 58


def test_portable_handler_exit_prefers_region_boundaries_over_stale_splits() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.ir.flowgraph import BlockSnapshot, FlowGraph

    state = 0x6EA4D36E
    source_region = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D524, 0x40D5F9),), native_key=NATIVE_KEY
    )
    stale_source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D560, 0x40D561),), native_key=NATIVE_KEY
    )
    stale_handler_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D550, 0x40D551),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40F4D4, 0x40F4D5),), native_key=NATIVE_KEY
    )
    blocks = {
        serial: BlockSnapshot(
            serial=serial,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0xFFFFFFFFFFFFFFFF,
            insn_snapshots=(),
        )
        for serial in (41, 42, 43, 44, 58)
    }
    graph = FlowGraph(blocks=blocks, entry_serial=41, func_ea=_EA)
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=2,
        flow_graph=graph,
        imported_native_eas_by_serial={
            41: (0x40D524,),
            42: (0x40D560,),
            43: (0x40D5F7,),
            44: (0x40D550,),
            58: (0x40F4D4,),
        },
        native_key=NATIVE_KEY,
    )
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=stale_source_identity,
            source_handler_identity=stale_handler_identity,
            source_handler_region_identity=source_region,
            state_constant=state,
            target_identity=target_identity,
            handler_exit_proven=True,
        ),
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 58},
        flow_graph=graph,
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 43
    assert rebound[0].source_handler_serial == 41
    assert rebound[0].target_handler_serial == 58
    assert rebound[0].source_native_ea == 0x40D560


def test_portable_state_route_infers_unique_enclosing_handler_region() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x4A67CB8A
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D72C, 0x40D72D),), native_key=NATIVE_KEY
    )
    source_region = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D700, 0x40D74E),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E700, 0x40E701),), native_key=NATIVE_KEY
    )
    native_index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 17), (target_identity, 33)),
        native_key=NATIVE_KEY,
    )

    evidence = _portable_materialized_state_route_evidence(
        (
            MaterializedStateRoute(
                source_block_serial=17,
                state_constant=state,
                target_handler_serial=33,
            ),
        ),
        native_index,
        source_handler_regions_by_serial={12: source_region},
    )

    assert len(evidence) == 1
    assert evidence[0].source_handler_identity is None
    assert evidence[0].source_handler_region_identity == source_region


def test_portable_state_route_does_not_guess_between_enclosing_regions() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        MaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    state = 0x4A67CB8A
    source_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D72C, 0x40D72D),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E700, 0x40E701),), native_key=NATIVE_KEY
    )
    native_index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((source_identity, 17), (target_identity, 33)),
        native_key=NATIVE_KEY,
    )

    evidence = _portable_materialized_state_route_evidence(
        (
            MaterializedStateRoute(
                source_block_serial=17,
                state_constant=state,
                target_handler_serial=33,
            ),
        ),
        native_index,
        source_handler_regions_by_serial={
            12: StableBlockIdentity.from_intervals(
                (NativeEaInterval(0x40D700, 0x40D74E),), native_key=NATIVE_KEY
            ),
            13: StableBlockIdentity.from_intervals(
                (NativeEaInterval(0x40D720, 0x40D760),), native_key=NATIVE_KEY
            ),
        },
    )

    assert len(evidence) == 1
    assert evidence[0].source_handler_region_identity is None


def test_portable_state_route_uses_unique_region_exit_when_receipts_are_ambiguous() -> (
    None
):
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.ir.flowgraph import BlockSnapshot, FlowGraph

    state = 0x4A67CB8A
    missing_source = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D72C, 0x40D72D),), native_key=NATIVE_KEY
    )
    source_region = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D700, 0x40D74E),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E700, 0x40E701),), native_key=NATIVE_KEY
    )
    blocks = {
        serial: BlockSnapshot(
            serial=serial,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0xFFFFFFFFFFFFFFFF,
            insn_snapshots=(),
        )
        for serial in (41, 42, 58)
    }
    graph = FlowGraph(blocks=blocks, entry_serial=41, func_ea=_EA)
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=2,
        flow_graph=graph,
        imported_native_eas_by_serial={
            41: (0x40D701,),
            42: (0x40D740,),
            58: (0x40E700,),
        },
        native_key=NATIVE_KEY,
    )
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=missing_source,
            source_handler_region_identity=source_region,
            state_constant=state,
            target_identity=target_identity,
        ),
    )
    receipts = tuple(
        SimpleNamespace(
            port=SimpleNamespace(
                state_constant=state,
                source_block_ea=source_ea,
                source_instruction_ea=source_ea,
                endpoint_block_ea=source_ea,
            ),
            endpoint_anchor_eas=(endpoint_ea,),
        )
        for source_ea, endpoint_ea in (
            (0x40D710, 0x40D701),
            (0x40D730, 0x40D740),
        )
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 58},
        flow_graph=graph,
        imported_direct_boundary_evidence=receipts,
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 42
    assert rebound[0].target_handler_serial == 58


def test_handlerless_portable_route_rebinds_through_unique_state_target_receipt() -> (
    None
):
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.ir.flowgraph import BlockSnapshot, FlowGraph

    state = 0x244AC7CD
    missing_source = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D482, 0x40D483),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D48E, 0x40D48F),), native_key=NATIVE_KEY
    )
    blocks = {
        serial: BlockSnapshot(
            serial=serial,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0xFFFFFFFFFFFFFFFF,
            insn_snapshots=(),
        )
        for serial in (41, 58)
    }
    graph = FlowGraph(blocks=blocks, entry_serial=41, func_ea=_EA)
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=2,
        flow_graph=graph,
        imported_native_eas_by_serial={
            41: (0x40D4A2,),
            58: (0x40D48E,),
        },
        native_key=NATIVE_KEY,
    )
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=missing_source,
            state_constant=state,
            target_identity=target_identity,
        ),
    )
    receipt = SimpleNamespace(
        port=SimpleNamespace(
            state_constant=state,
            source_block_ea=0x40D48E,
            source_instruction_ea=0x40D4A2,
            endpoint_block_ea=0x40D48E,
            target_ea=0x40D48E,
        ),
        endpoint_anchor_eas=(0x40D4A2,),
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 58},
        flow_graph=graph,
        imported_direct_boundary_evidence=(receipt,),
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 41
    assert rebound[0].target_handler_serial == 58


def test_handlerless_portable_route_receipt_join_requires_exact_native_target() -> None:
    from d810.analyses.control_flow.materialized_indirect_transfer import (
        PortableMaterializedStateRoute,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.ir.flowgraph import BlockSnapshot, FlowGraph

    state = 0x244AC7CD
    missing_source = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D482, 0x40D483),), native_key=NATIVE_KEY
    )
    target_identity = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40D48E, 0x40D48F),), native_key=NATIVE_KEY
    )
    blocks = {
        serial: BlockSnapshot(
            serial=serial,
            block_type=0,
            succs=(),
            preds=(),
            flags=0,
            start_ea=0xFFFFFFFFFFFFFFFF,
            insn_snapshots=(),
        )
        for serial in (41, 42, 58)
    }
    graph = FlowGraph(blocks=blocks, entry_serial=41, func_ea=_EA)
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=2,
        flow_graph=graph,
        imported_native_eas_by_serial={
            41: (0x40D4A2,),
            42: (0x40F000,),
            58: (0x40D48E,),
        },
        native_key=NATIVE_KEY,
    )
    evidence = (
        PortableMaterializedStateRoute(
            source_identity=missing_source,
            state_constant=state,
            target_identity=target_identity,
        ),
    )
    receipts = (
        SimpleNamespace(
            port=SimpleNamespace(
                state_constant=state,
                source_block_ea=0x40D48E,
                source_instruction_ea=0x40D4A2,
                endpoint_block_ea=0x40D48E,
                target_ea=0x40D48E,
            ),
            endpoint_anchor_eas=(0x40D4A2,),
        ),
        SimpleNamespace(
            port=SimpleNamespace(
                state_constant=state,
                source_block_ea=0x40F000,
                source_instruction_ea=0x40F000,
                endpoint_block_ea=0x40F000,
                target_ea=0x40F100,
            ),
            endpoint_anchor_eas=(0x40F000,),
        ),
    )

    rebound = _rebind_portable_materialized_state_routes(
        evidence,
        index,
        handler_by_state={state: 58},
        flow_graph=graph,
        imported_direct_boundary_evidence=receipts,
    )

    assert len(rebound) == 1
    assert rebound[0].source_block_serial == 41


def test_portable_dispatcher_region_rebinds_every_split_imported_descendant() -> None:
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex

    first_router = StableBlockIdentity.from_intervals(
        (
            NativeEaInterval(0x40EAA7, 0x40EAA8),
            NativeEaInterval(0x40EAB1, 0x40EAB2),
        ),
        native_key=NATIVE_KEY,
    )
    second_router = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40EAB7, 0x40EAB8),), native_key=NATIVE_KEY
    )
    index = MbaBlockIdentityIndex.from_bindings(
        generation=1,
        bindings=((first_router, 20), (second_router, 21)),
        native_key=NATIVE_KEY,
    )

    portable_region = unflattener._portable_materialized_dispatcher_region_identity(
        frozenset({20, 21}),
        index,
    )
    rebound = unflattener._rebind_portable_materialized_dispatcher_region(
        portable_region,
        imported_native_eas_by_serial={
            70: frozenset({0x40EAA7}),
            71: frozenset({0x40EAB1}),
            72: frozenset({0x40EAB7}),
            73: frozenset({0x40EAA7}),
            90: frozenset({0x40F000}),
        },
        excluded_serials=frozenset({73}),
    )

    assert portable_region == StableBlockIdentity.from_intervals(
        (
            NativeEaInterval(0x40EAA7, 0x40EAA8),
            NativeEaInterval(0x40EAB1, 0x40EAB2),
            NativeEaInterval(0x40EAB7, 0x40EAB8),
        ),
        native_key=NATIVE_KEY,
    )
    assert rebound == frozenset({70, 71, 72})


def test_stack_homed_state_can_join_one_portable_native_selector() -> None:
    prelim = SimpleNamespace(state_var_stkoff=0x9C, state_var_reg=None)
    transfers = (
        SimpleNamespace(selector_state_var_reg=28),
        SimpleNamespace(selector_state_var_reg=28),
        SimpleNamespace(selector_state_var_reg=None),
    )

    assert (
        _resolver_native_state_register(
            prelim,
            transfers,
            materialized_computed_goto_profile=True,
        )
        == 28
    )
    assert prelim.state_var_reg is None


def test_native_selector_join_abstains_outside_profile_or_on_conflict() -> None:
    prelim = SimpleNamespace(state_var_stkoff=0x9C, state_var_reg=None)

    assert (
        _resolver_native_state_register(
            prelim,
            (SimpleNamespace(selector_state_var_reg=28),),
            materialized_computed_goto_profile=False,
        )
        is None
    )
    assert (
        _resolver_native_state_register(
            prelim,
            (
                SimpleNamespace(selector_state_var_reg=28),
                SimpleNamespace(selector_state_var_reg=36),
            ),
            materialized_computed_goto_profile=True,
        )
        is None
    )


def test_exact_materialized_selector_survives_without_legacy_recovery() -> None:
    transfers = (
        SimpleNamespace(
            resolver_kind="residual_state_route",
            selector_state_var_reg=28,
            selector_state_constant=0x699BC698,
        ),
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_var_reg=28,
            selector_state_constant=0x12345678,
        ),
    )

    assert (
        _resolver_native_state_register(
            None,
            transfers,
            materialized_computed_goto_profile=True,
        )
        == 28
    )
    assert (
        _resolver_native_state_register(
            SimpleNamespace(
                dispatcher_block_serial=None,
                dispatch_map=None,
                state_var_reg=None,
                state_var_stkoff=None,
            ),
            transfers,
            materialized_computed_goto_profile=True,
        )
        == 28
    )
    assert (
        _resolver_native_state_register(
            None,
            transfers,
            materialized_computed_goto_profile=False,
        )
        is None
    )


def test_materialized_handler_targets_rebind_to_current_mba_blocks() -> None:
    blocks = {
        40: SimpleNamespace(insn_snapshots=(object(),)),
        41: SimpleNamespace(insn_snapshots=(object(),)),
    }
    flow_graph = SimpleNamespace(get_block=blocks.get)
    live_by_ea = {
        0x40EAA7: SimpleNamespace(serial=40),
        0x40F12D: SimpleNamespace(serial=41),
        0x40DC04: SimpleNamespace(serial=41),
    }

    targets, entries, missing = _bind_materialized_handler_targets(
        flow_graph,
        {
            0x699BC698: 0x40EAA7,
            0x11111111: 0x40F12D,
            0x22222222: 0x40DC04,
            0x33333333: 0x40DEAD,
        },
        live_block_for_ea=live_by_ea.get,
    )

    assert targets == {
        0x699BC698: 40,
        0x11111111: 41,
        0x22222222: 41,
    }
    assert entries == {40: 0x40EAA7}
    assert missing == ((0x33333333, 0x40DEAD),)


def test_materialized_handler_rebind_uses_receipted_current_native_identity() -> None:
    block = SimpleNamespace(serial=40)
    observed = []

    def rebind(identity):
        observed.append(identity)
        return SimpleNamespace(block=block)

    index = SimpleNamespace(native_key=NATIVE_KEY, rebind_identity=rebind)

    assert _rebind_current_native_ea(index, 0x40EAA7) is block
    assert len(observed) == 1
    assert observed[0].native_ranges.intervals == (
        NativeEaInterval(0x40EAA7, 0x40EAA8),
    )
    assert _rebind_current_native_ea(None, 0x40EAA7) is None


def test_materialized_state_write_rebinds_through_imported_instruction_origin() -> None:
    block = SimpleNamespace(serial=40)
    observed = []

    def rebind(identity):
        observed.append(identity)
        return SimpleNamespace(block=block)

    index = SimpleNamespace(native_key=NATIVE_KEY, rebind_identity=rebind)

    assert (
        _rebind_current_instruction_owner(
            index,
            {0xF1C0000000000060: 0x40EAAF},
            0xF1C0000000000060,
        )
        is block
    )
    assert observed[0].native_ranges.intervals == (
        NativeEaInterval(0x40EAAF, 0x40EAB0),
    )


def test_materialized_handler_target_rebinds_through_exact_entry_route_source() -> None:
    blocks = {44: SimpleNamespace(insn_snapshots=(object(),))}
    flow_graph = SimpleNamespace(get_block=blocks.get)
    live_by_ea = {0x40E228: SimpleNamespace(serial=44)}

    targets, entries, missing = _bind_materialized_handler_targets(
        flow_graph,
        {0x08DF7433: 0x40E242},
        live_block_for_ea=live_by_ea.get,
        entry_route_source_eas={0x08DF7433: 0x40E228},
    )

    assert targets == {0x08DF7433: 44}
    assert entries == {44: 0x40E242}
    assert missing == ()


def test_materialized_handler_entry_route_rejects_shared_bootstrap_source() -> None:
    state_a = 0x08DF7433
    state_b = 0x3AF41FBE
    transfers = (
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state_a,
            source_block_ea=0x40D348,
            target_eas=(0x40E242,),
        ),
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state_b,
            source_block_ea=0x40D348,
            target_eas=(0x40F12D,),
        ),
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state_a,
            source_block_ea=0x40E228,
            target_eas=(0x40E242,),
        ),
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state_b,
            source_block_ea=0x40F113,
            target_eas=(0x40F12D,),
        ),
    )

    assert _unique_materialized_handler_entry_route_source_eas(
        transfers,
        {state_a: 0x40E242, state_b: 0x40F12D},
    ) == {
        state_a: 0x40E228,
        state_b: 0x40F113,
    }


def test_materialized_recovery_builds_portable_entry_route_evidence(
    monkeypatch,
) -> None:
    """The identity migration must not pass identity-only args to EA helpers."""
    transfer = MaterializedIndirectTransfer(
        source_jmp_ea=0x40D348,
        source_block_ea=0x40D348,
        materialized_anchor_eas=(0x40D348,),
        target_eas=(0x40EAA7,),
        selector_state_constant=0x699BC698,
        selector_state_var_reg=28,
        resolver_kind="static_handler_entry_route",
    )
    native_preanalysis = NativePreanalysisSessionState()
    resolver_state = ResolverSessionState(
        native_preanalysis=native_preanalysis,
        native_key=NATIVE_KEY,
        identity_index=MbaBlockIdentityIndex.from_bindings(
            generation=0,
            native_key=NATIVE_KEY,
            bindings=(),
        ),
    )
    resolver_state.native_preanalysis.merge_native_facts(
        resolver_state.native_key, transfers=(transfer,)
    )

    monkeypatch.setattr(unflattener, "recover_dispatcher", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        unflattener,
        "_resolver_native_state_register",
        lambda *_a, **_kw: 28,
    )
    monkeypatch.setattr(
        unflattener,
        "materialized_state_register_candidates",
        lambda _transfers: frozenset({28}),
    )
    monkeypatch.setattr(
        unflattener,
        "unique_materialized_state_register",
        lambda _transfers: 28,
    )
    monkeypatch.setattr(
        unflattener,
        "unique_materialized_equality_target_eas",
        lambda *_a, **_kw: {},
    )
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_target_eas",
        lambda _mba: (),
    )
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_direct_boundary_evidence",
        lambda _mba: (),
    )
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_conditional_boundary_evidence",
        lambda _mba: (),
    )
    monkeypatch.setattr(
        unflattener,
        "recognize_residual_entry_bridge",
        lambda _mba: None,
    )

    rule = StateMachineCffUnflattener.__new__(StateMachineCffUnflattener)
    rule.config = {}
    rule.flow_context = None
    rule.current_resolver_session_state = lambda: resolver_state
    rule._pass_manager = SimpleNamespace(facts_for=lambda *_a, **_kw: SimpleNamespace())
    flow_graph = SimpleNamespace(blocks={}, get_block=lambda _serial: None)
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_CALLS)

    _fact_view, _prelim, _range, seeds, _facts = rule._build_recovery_evidence(
        mba,
        SimpleNamespace(flow_graph=flow_graph),
        materialized_computed_goto_profile=True,
    )

    assert seeds["materialized_state_var_reg"] == 28
    assert seeds["materialized_handler_by_state"] == {}


def test_materialized_recovery_defers_after_current_mba_binding_is_invalidated(
    monkeypatch,
) -> None:
    """A materialized transfer cannot lower through an absent identity index."""
    transfer = MaterializedIndirectTransfer(
        source_jmp_ea=0x40D348,
        source_block_ea=0x40D348,
        materialized_anchor_eas=(0x40D348,),
        target_eas=(0x40EAA7,),
        selector_state_constant=0x699BC698,
        selector_state_var_reg=28,
        resolver_kind="static_handler_entry_route",
    )
    native_preanalysis = NativePreanalysisSessionState()
    resolver_state = ResolverSessionState(
        native_preanalysis=native_preanalysis,
        native_key=NATIVE_KEY,
        identity_index=None,
    )
    resolver_state.native_preanalysis.merge_native_facts(
        resolver_state.native_key, transfers=(transfer,)
    )

    monkeypatch.setattr(unflattener, "recover_dispatcher", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        unflattener,
        "_resolver_native_state_register",
        lambda *_a, **_kw: 28,
    )
    monkeypatch.setattr(
        unflattener,
        "materialized_state_register_candidates",
        lambda _transfers: frozenset({28}),
    )
    monkeypatch.setattr(
        unflattener,
        "unique_materialized_state_register",
        lambda _transfers: 28,
    )
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_direct_boundary_evidence",
        lambda _mba: (),
    )
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_conditional_boundary_evidence",
        lambda _mba: (),
    )
    monkeypatch.setattr(
        unflattener,
        "recognize_residual_entry_bridge",
        lambda _mba: None,
    )

    rule = StateMachineCffUnflattener.__new__(StateMachineCffUnflattener)
    rule.config = {}
    rule.flow_context = None
    rule.current_resolver_session_state = lambda: resolver_state
    rule._pass_manager = SimpleNamespace(facts_for=lambda *_a, **_kw: SimpleNamespace())
    flow_graph = SimpleNamespace(blocks={}, get_block=lambda _serial: None)
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_CALLS)

    _fact_view, _prelim, _range, seeds, _facts = rule._build_recovery_evidence(
        mba,
        SimpleNamespace(flow_graph=flow_graph),
        materialized_computed_goto_profile=True,
    )

    assert seeds["current_block_identity_index"] is None
    assert seeds["materialized_state_routes"] == ()
    assert seeds["materialized_handler_by_state"] == {}


def test_materialized_handler_region_identity_survives_missing_entry_ea() -> None:
    state = 0x08DF7433
    transfers = (
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state,
            target_eas=(0x40E242,),
            owned_native_ranges=((0x40E242, 0x40E280), (0x40E290, 0x40E2A0)),
        ),
    )

    assert _unique_materialized_handler_region_identities(
        transfers,
        {state: 0x40E242},
        native_key=NATIVE_KEY,
    ) == {
        state: StableBlockIdentity.from_intervals(
            (
                NativeEaInterval(0x40E242, 0x40E280),
                NativeEaInterval(0x40E290, 0x40E2A0),
            ),
            native_key=NATIVE_KEY,
        )
    }


def test_materialized_handler_region_identity_rejects_conflicting_ranges() -> None:
    state = 0x08DF7433
    transfers = (
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state,
            target_eas=(0x40E242,),
            owned_native_ranges=((0x40E242, 0x40E280),),
        ),
        SimpleNamespace(
            resolver_kind="static_handler_entry_route",
            selector_state_constant=state,
            target_eas=(0x40E242,),
            owned_native_ranges=((0x40E242, 0x40E290),),
        ),
    )

    assert (
        _unique_materialized_handler_region_identities(
            transfers,
            {state: 0x40E242},
            native_key=NATIVE_KEY,
        )
        == {}
    )


def test_materialized_handler_target_rebinds_through_owned_native_region() -> None:
    state = 0x08DF7433
    region = StableBlockIdentity.from_intervals(
        (NativeEaInterval(0x40E242, 0x40E280),), native_key=NATIVE_KEY
    )
    blocks = {44: SimpleNamespace(insn_snapshots=(object(),))}
    flow_graph = SimpleNamespace(get_block=blocks.get)

    targets, entries, missing = _bind_materialized_handler_targets(
        flow_graph,
        {state: 0x40E242},
        live_block_for_ea=lambda _ea: None,
        entry_route_region_identities={state: region},
        live_block_for_region_identity=lambda identity: (
            SimpleNamespace(serial=44) if identity == region else None
        ),
    )

    assert targets == {state: 44}
    assert entries == {44: 0x40E242}
    assert missing == ()


def test_materialized_handler_target_rebinds_through_applied_exit_receipt() -> None:
    """A fully folded entry may use its mutation-attached live exit block."""
    state = 0xEDDB30C6
    blocks = {44: SimpleNamespace(insn_snapshots=(object(),))}
    flow_graph = SimpleNamespace(get_block=blocks.get)

    targets, entries, missing = _bind_materialized_handler_targets(
        flow_graph,
        {state: 0x40CB95},
        live_block_for_ea=lambda _ea: None,
        live_block_for_applied_exit_receipt=lambda target_ea: (
            SimpleNamespace(serial=44) if target_ea == 0x40CB95 else None
        ),
    )

    assert targets == {state: 44}
    assert entries == {44: 0x40CB95}
    assert missing == ()


def test_portable_handler_binding_survives_live_dispatch_map_recovery() -> None:
    state = 0xEDDB30C6
    blocks = {44: SimpleNamespace(insn_snapshots=(object(),))}

    assert _instruction_backed_portable_handler_overrides(
        SimpleNamespace(get_block=blocks.get),
        {state: 0x40CB95},
        {state: 44},
    ) == {state: 44}


def test_complete_materialized_identity_evidence_reopens_the_family_gate(
    monkeypatch,
) -> None:
    from d810.optimizers.microcode.flow.flattening import (
        state_machine_cff_unflattener as unflat_mod,
    )

    registered_family = SimpleNamespace(name="registered_standard_family")
    monkeypatch.setattr(
        unflat_mod,
        "select_family",
        lambda *_args, **_kwargs: registered_family,
    )
    rule = StateMachineCffUnflattener.__new__(StateMachineCffUnflattener)
    backend = SimpleNamespace(capabilities=lambda: frozenset())
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_CALLS)
    source = SimpleNamespace(flow_graph=object())

    family = rule._select_family(
        mba,
        source,
        {},
        backend,
        materialized_evidence_ready=True,
    )

    assert family is not None
    assert family.name == "materialized_computed_goto_continuation"
    assert family.pipeline_for(family, {}) == tuple(
        unflat_mod.semantic_evidence_state_machine_passes()
    )
    assert (
        family.pipeline_for(family, {})[-1].backend_route.value
        == "fragment_publication"
    )
    assert (
        rule._select_family(
            mba,
            source,
            {},
            backend,
            materialized_evidence_ready=False,
        )
        is registered_family
    )
    composition_family = rule._select_family(
        mba,
        source,
        {},
        backend,
        materialized_evidence_ready=False,
        canonical_composition_ready=True,
    )
    assert composition_family is not None
    assert composition_family.name == "canonical_computed_goto_composition"
    assert composition_family.pipeline_for(composition_family, {}) == tuple(
        unflat_mod.semantic_evidence_state_machine_passes()
    )
    assert (
        composition_family.pipeline_for(composition_family, {})[-1].backend_route.value
        == "fragment_publication"
    )
    assert (
        rule._select_family(
            mba,
            source,
            {"profile": "tigress_indirect"},
            backend,
            materialized_evidence_ready=True,
        )
        is registered_family
    )


def test_materialized_continuation_admits_bound_global_maturity_with_receipt() -> None:
    from d810.optimizers.microcode.flow.flattening import (
        state_machine_cff_unflattener as unflat_mod,
    )

    reported = []
    rule = _fresh_rule()
    rule.config = {}
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    family = unflat_mod._MaterializedComputedGotoContinuationFamily()
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_GLBOPT1)

    assert rule._family_defers(mba, family, is_indirect=False) is False

    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "family_maturity_admission"
    assert record.fact_id == "family:materialized_computed_goto_continuation"
    assert record.maturity == "MMAT_GLBOPT1"
    assert record.decision == "accepted"
    assert record.reason == "family_maturity_admitted"
    assert record.payload == {
        "configured_override": False,
        "current_maturity": ida_hexrays.MMAT_GLBOPT1,
        "family_name": "materialized_computed_goto_continuation",
        "indirect_bypass": False,
        "target_maturities": [
            ida_hexrays.MMAT_CALLS,
            ida_hexrays.MMAT_GLBOPT1,
        ],
    }


def test_materialized_dispatcher_identity_rebinds_without_serial_persistence() -> None:
    transfers = (
        SimpleNamespace(
            dispatcher_entry_ea=0x40D370,
            dispatcher_router_eas=(0x40D370, 0x40D381),
        ),
        SimpleNamespace(
            dispatcher_entry_ea=0x40D370,
            dispatcher_router_eas=(0x40D381, 0x40D391),
        ),
    )
    origins = {
        31: frozenset({0x40D370}),
        32: frozenset({0x40D381}),
        33: frozenset({0x40D391}),
        40: frozenset({0x40EAA7}),
    }

    assert _bind_materialized_dispatcher_identity(
        origins,
        transfers,
        handler_serials=frozenset({40}),
    ) == (31, frozenset({31, 32, 33}))
    assert _bind_materialized_dispatcher_identity(
        {**origins, 34: frozenset({0x40D370})},
        transfers,
        handler_serials=frozenset({40}),
    ) == (None, frozenset({31, 32, 33, 34}))


def _fresh_rule() -> StateMachineCffUnflattener:
    rule = StateMachineCffUnflattener.__new__(StateMachineCffUnflattener)
    # Initialise only the re-run bookkeeping (skip the heavy ComposedUnflatteningRule
    # __init__ / IDA lifecycle — the gate is pure and reads nothing else).
    rule._unflat_round_count = {}
    rule._unflat_done_eas = set()
    rule._dispatcher_progress = DispatcherProgressLedger()
    rule._unchanged_rounds = UnchangedRoundMemo()
    return rule


def _outer_dispatcher_identity() -> DispatcherCandidateIdentity:
    return DispatcherCandidateIdentity(
        resolver_name="equality_chain",
        router_kind=RouterKind.EQUALITY_CHAIN,
        table_provenance=None,
        dispatcher_entry_ea=0x7FF856533AF0,
        state_location_kind="stack",
        state_location_value=0xC,
    )


def test_committed_dispatcher_mutation_is_not_mistaken_for_convergence() -> None:
    """Invalidated post-pass analyses cannot hide a dispatcher that just mutated."""
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    prelim = SimpleNamespace(
        dispatcher_block_serial=3,
        candidate_identity=identity,
    )
    backend = SimpleNamespace(
        last_patch_execution=SimpleNamespace(applied_count=35),
        last_patch_failure=None,
        committed_fragment_operation_count=0,
    )

    rule._finalize_dispatcher_round(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-a",
        prelim=prelim,
        excluded_identities=frozenset(),
        family=SimpleNamespace(name="hodur"),
        backend=backend,
    )

    assert _EA not in rule._unflat_done_eas
    assert (
        rule._dispatcher_progress.excluded_identities(_EA, _IR_MAT, "graph-a")
        == frozenset()
    )


def test_repeated_identical_noop_dispatcher_round_becomes_exact_exclusion() -> None:
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    prelim = SimpleNamespace(
        dispatcher_block_serial=7,
        candidate_identity=identity,
    )
    backend = SimpleNamespace(
        last_patch_execution=None,
        last_patch_failure=None,
        committed_fragment_operation_count=0,
    )

    for _ in range(2):
        rule._finalize_dispatcher_round(
            func_ea=_EA,
            maturity=_IR_MAT,
            graph_fingerprint="graph-residual",
            prelim=prelim,
            excluded_identities=frozenset(),
            family=SimpleNamespace(name="hodur"),
            backend=backend,
        )

    assert rule._dispatcher_progress.excluded_identities(
        _EA, _IR_MAT, "graph-residual"
    ) == frozenset({identity})
    assert _EA not in rule._unflat_done_eas


def test_repeated_rejected_dispatcher_round_exhausts_only_exact_attempt(monkeypatch) -> None:
    """A rejected attempt fence does not become a candidate exclusion."""
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    prelim = SimpleNamespace(
        dispatcher_block_serial=7,
        candidate_identity=identity,
    )
    backend = SimpleNamespace(
        last_patch_execution=None,
        last_patch_failure=SimpleNamespace(unflatten_verdict=None),
        last_patch_plan=object(),
        last_patch_attempt_skipped=False,
        committed_fragment_operation_count=0,
    )
    monkeypatch.setattr(
        unflattener,
        "_canonical_patch_attempt_digest",
        lambda _plan: "attempt-a",
    )

    for _ in range(2):
        rule._finalize_dispatcher_round(
            func_ea=_EA,
            maturity=_IR_MAT,
            graph_fingerprint="graph-rejected",
            prelim=prelim,
            excluded_identities=frozenset(),
            family=SimpleNamespace(name="hodur"),
            backend=backend,
        )

    assert rule._dispatcher_progress.is_rejected_plan_exhausted(
        _EA, _IR_MAT, identity, "attempt-a"
    )
    assert not rule._dispatcher_progress.is_rejected_plan_exhausted(
        _EA, _IR_MAT, identity, "attempt-b"
    )
    assert rule._dispatcher_progress.excluded_identities(
        _EA, _IR_MAT, "graph-rejected"
    ) == frozenset()
    assert _EA not in rule._unflat_done_eas


def test_rejected_plan_defers_candidate_for_exactly_one_resolver_callback(
    monkeypatch,
) -> None:
    rule = _fresh_rule()
    primary = _outer_dispatcher_identity()
    alternate = DispatcherCandidateIdentity(
        resolver_name="condition_chain",
        router_kind=RouterKind.CONDITION_CHAIN,
        table_provenance=None,
        dispatcher_entry_ea=0x7FF856533B40,
        state_location_kind="stack",
        state_location_value=0xC,
    )
    prelim = SimpleNamespace(
        dispatcher_block_serial=7,
        candidate_identity=primary,
    )
    backend = SimpleNamespace(
        last_patch_execution=None,
        last_patch_failure=SimpleNamespace(unflatten_verdict=None),
        last_patch_plan=object(),
        committed_fragment_operation_count=0,
    )
    monkeypatch.setattr(
        unflattener,
        "_canonical_patch_attempt_digest",
        lambda _plan: "attempt-a",
    )

    for _ in range(2):
        rule._finalize_dispatcher_round(
            func_ea=_EA,
            maturity=_IR_MAT,
            graph_fingerprint="graph-rejected",
            prelim=prelim,
            excluded_identities=frozenset(),
            family=SimpleNamespace(name="hodur"),
            backend=backend,
        )

    ordinary, transient, combined = rule._take_dispatcher_candidate_exclusions(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-rejected",
        rejected_plan_deferral_enabled=True,
    )
    candidates = (primary, alternate)
    selected = next(candidate for candidate in candidates if candidate not in combined)

    assert ordinary == frozenset()
    assert transient == frozenset({primary})
    assert selected == alternate

    ordinary, transient, combined = rule._take_dispatcher_candidate_exclusions(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-rejected",
        rejected_plan_deferral_enabled=True,
    )
    selected = next(candidate for candidate in candidates if candidate not in combined)

    assert ordinary == frozenset()
    assert transient == frozenset()
    assert selected == primary


def test_disabled_fallback_callback_discards_pending_rejected_plan_deferral() -> None:
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    for _ in range(2):
        rule._dispatcher_progress.record_rejected_plan(
            _EA,
            _IR_MAT,
            identity,
            "attempt-a",
            "failure-a",
        )

    _ordinary, transient, combined = rule._take_dispatcher_candidate_exclusions(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-disabled",
        rejected_plan_deferral_enabled=False,
    )
    assert transient == frozenset()
    assert combined == frozenset()

    _ordinary, transient, combined = rule._take_dispatcher_candidate_exclusions(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-enabled-later",
        rejected_plan_deferral_enabled=True,
    )
    assert transient == frozenset()
    assert combined == frozenset()


def test_committed_round_clears_prior_clean_noop_candidate_fence() -> None:
    """A later complete plan reopens and clears an exact clean-noop fence."""
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    prelim = SimpleNamespace(
        dispatcher_block_serial=7,
        candidate_identity=identity,
    )
    noop_backend = SimpleNamespace(
        last_patch_execution=None,
        last_patch_failure=None,
        committed_fragment_operation_count=0,
    )
    for _ in range(2):
        rule._finalize_dispatcher_round(
            func_ea=_EA,
            maturity=_IR_MAT,
            graph_fingerprint="graph-progress",
            prelim=prelim,
            excluded_identities=frozenset(),
            family=SimpleNamespace(name="hodur"),
            backend=noop_backend,
        )
    assert rule._dispatcher_progress.excluded_identities(
        _EA, _IR_MAT, "graph-progress"
    ) == frozenset({identity})

    committed_backend = SimpleNamespace(
        last_patch_execution=SimpleNamespace(applied_count=1),
        last_patch_failure=None,
        committed_fragment_operation_count=0,
    )
    rule._finalize_dispatcher_round(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-progress",
        prelim=prelim,
        excluded_identities=frozenset(),
        family=SimpleNamespace(name="hodur"),
        backend=committed_backend,
    )

    assert rule._dispatcher_progress.excluded_identities(
        _EA, _IR_MAT, "graph-progress"
    ) == frozenset()


def test_all_excluded_candidates_exhaust_only_the_exact_graph() -> None:
    rule = _fresh_rule()
    identity = _outer_dispatcher_identity()
    backend = SimpleNamespace(
        last_patch_execution=None,
        last_patch_failure=None,
        committed_fragment_operation_count=0,
    )

    rule._finalize_dispatcher_round(
        func_ea=_EA,
        maturity=_IR_MAT,
        graph_fingerprint="graph-residual",
        prelim=DispatcherRecovery(),
        excluded_identities=frozenset({identity}),
        family=None,
        backend=backend,
    )

    assert rule._dispatcher_progress.is_exhausted(_EA, _IR_MAT, "graph-residual")
    assert not rule._dispatcher_progress.is_exhausted(_EA, _IR_MAT, "graph-changed")
    assert _EA not in rule._unflat_done_eas


def test_committed_fragment_reports_one_hexrays_callback_change() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)

    assert (
        rule._fragment_publication_callback_change_count(
            mba,
            SimpleNamespace(committed_fragment_operation_count=406),
        )
        == 1
    )

    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "hexrays_callback_change_accounting"
    assert record.fact_id == "fragment_publication_callback:0x1800017F0"
    assert record.maturity == "MMAT_CALLS"
    assert record.decision == "applied"
    assert record.reason == "committed_fragment_reported_to_hexrays"
    assert record.payload == {
        "committed_fragment_operation_count": 406,
        "reported_callback_change_count": 1,
    }

    assert (
        rule._fragment_publication_callback_change_count(
            mba,
            SimpleNamespace(committed_fragment_operation_count=0),
        )
        == 0
    )
    assert len(reported) == 1


def test_recovery_gate_reports_session_profile_and_identity_phase() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    native = NativePreanalysisSessionState(evidence_generation=7)
    native.normalization_published_postvalidated_generation = 7
    resolver_state = ResolverSessionState(
        native_preanalysis=native,
        native_key=NATIVE_KEY,
        materialized=True,
        indirect_dispatcher_materialized=True,
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)

    rule._report_recovery_gate_decision(
        mba,
        resolver_state=resolver_state,
        decision="accepted",
        reason="recovery_round_granted",
        imported_identity_ready=True,
        recovery_epoch_phase=2,
        rounds_before=0,
    )

    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "recovery_gate"
    assert record.fact_id == "resolver_session:indirect_dispatcher_materialized"
    assert record.maturity == "MMAT_CALLS"
    assert record.decision == "accepted"
    assert record.reason == "recovery_round_granted"
    assert record.payload == {
        "normalization_published_postvalidated_generation": 7,
        "evidence_generation": 7,
        "imported_identity_ready": True,
        "indirect_dispatcher_materialized": True,
        "recovery_epoch_phase": 2,
        "resolver_session_present": True,
        "rounds_before": 0,
    }


def test_partial_canonical_composition_owns_calls_maturity_admission(
    monkeypatch,
) -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    rule.config = {}
    rule._pass_manager = SimpleNamespace(reset_func=lambda _func_ea: None)
    rule._pass_manager_session_by_func = {}
    rule._union_maturities_cache = frozenset({ida_hexrays.MMAT_GLBOPT1})
    resolver_state = ResolverSessionState(
        native_preanalysis=NativePreanalysisSessionState(evidence_generation=1),
        native_key=NATIVE_KEY,
        materialized=True,
        indirect_dispatcher_materialized=False,
    )
    rule.current_resolver_session_state = lambda: resolver_state
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_target_eas",
        lambda _mba: (),
    )

    calls = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_CALLS)
    assert rule._should_recover(
        calls,
        canonical_composition_ready=True,
    ) == (True, False)
    assert reported[-1].decision == "accepted"
    assert reported[-1].reason == "recovery_round_granted"

    assert rule._should_recover(
        calls,
        canonical_composition_ready=True,
    ) == (False, False)
    assert reported[-1].decision == "declined"
    assert reported[-1].reason == "canonical_composition_already_attempted"

    glbopt1 = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_GLBOPT1)
    assert rule._should_recover(
        glbopt1,
        canonical_composition_ready=True,
    ) == (False, False)
    assert reported[-1].decision == "declined"
    assert reported[-1].reason == "canonical_composition_requires_calls"

    assert rule._should_recover(
        calls,
        canonical_composition_ready=False,
    ) == (False, False)
    assert reported[-1].reason == "maturity_not_registered"

    rule._unflat_round_count.clear()
    resolver_state.indirect_dispatcher_materialized = True
    assert rule._should_recover(
        calls,
        canonical_composition_ready=True,
    ) == (True, True)
    assert reported[-1].reason == "recovery_round_granted"


def test_materialized_computed_goto_recovery_runs_once_per_evidence_epoch(
    monkeypatch,
) -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    rule.config = {}
    rule._pass_manager = SimpleNamespace(reset_func=lambda _func_ea: None)
    rule._pass_manager_session_by_func = {}
    rule._union_maturities_cache = frozenset({ida_hexrays.MMAT_GLBOPT1})
    native = NativePreanalysisSessionState(evidence_generation=7)
    native.normalization_published_postvalidated_generation = 7
    resolver_state = ResolverSessionState(
        native_preanalysis=native,
        native_key=NATIVE_KEY,
        materialized=True,
        indirect_dispatcher_materialized=False,
    )
    rule.current_resolver_session_state = lambda: resolver_state
    monkeypatch.setattr(
        unflattener,
        "imported_detached_snippet_target_eas",
        lambda _mba: (),
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_GLBOPT1)

    assert rule._should_recover(mba) == (True, False)
    assert reported[-1].reason == "recovery_round_granted"

    assert rule._should_recover(mba) == (False, False)
    assert reported[-1].reason == "materialized_profile_already_attempted"


def test_canonical_composition_rejection_reports_stable_route_obligation() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)
    rejection = CanonicalSemanticFragmentRejected(
        "delivery 0x40BECC requires one current-graph owner, observed 0",
        reason_code="current_graph_owner_missing",
        anchor_ea=0x40BECC,
        payload={
            "description": "delivery",
            "owner_count": 0,
        },
    )

    rule._report_canonical_composition_rejection(mba, rejection)

    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "canonical_semantic_composition"
    assert record.fact_id == "canonical_route:0x40BECC"
    assert record.maturity == "MMAT_CALLS"
    assert record.decision == "declined"
    assert record.reason == "current_graph_owner_missing"
    assert record.payload == {
        "anchor_ea": "0x40BECC",
        "description": "delivery",
        "detail": ("delivery 0x40BECC requires one current-graph owner, observed 0"),
        "owner_count": 0,
    }


def test_canonical_composition_rejection_reports_each_attempt() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)
    route_attempt = {
        "kind": "route",
        "outcome": "rejected",
        "route_proof_ids": ("state_assignment@0x40B4BA:0xBD9A2C2A",),
        "route_source_anchor_eas": ("0x40B4BA",),
        "reason_code": "published_imported_boundary_topology_unresolved",
        "rejection_anchor_ea": "0x40B6C0",
        "detail": "published imported boundary retains unresolved topology",
        "rejection_payload": {
            "incoming_source_anchor_ea": "0x40B4A4",
        },
    }
    boundary_attempt = {
        "kind": "semantic_predecessor_boundary",
        "outcome": "accepted",
        "boundary_anchor_ea": "0x40B3FF",
        "plan_id": "canonical:0x40A560:g2:root@0x40B3FF",
        "atomic_group_id": "canonical:0x40A560:g2",
        "block_count": 2,
        "operation_count": 2,
        "native_body_count": 1,
        "root_block_ids": ("native[0x40B3FF-0x40B4A4]",),
    }
    rejection = CanonicalSemanticFragmentRejected(
        "published canonical boundary owns no semantic route",
        reason_code="published_boundary_semantic_route_missing",
        anchor_ea=0x40B6C0,
        payload={
            "boundary_block_id": "native[0x40B6C0-0x40B6CA]",
            "composition_attempts": (route_attempt, boundary_attempt),
        },
    )

    rule._report_canonical_composition_rejection(mba, rejection)

    assert len(reported) == 3
    route_record, boundary_record, summary_record = reported
    assert route_record.strategy == "canonical_semantic_composition_attempt"
    assert route_record.fact_id == (
        "canonical_composition_attempt:route:state_assignment@0x40B4BA:0xBD9A2C2A"
    )
    assert route_record.decision == "rejected"
    assert route_record.reason == ("published_imported_boundary_topology_unresolved")
    assert route_record.payload == {"attempt_index": 0, **route_attempt}
    assert boundary_record.strategy == "canonical_semantic_composition_attempt"
    assert boundary_record.fact_id == (
        "canonical_composition_attempt:semantic_predecessor_boundary:0x40B3FF"
    )
    assert boundary_record.decision == "accepted"
    assert boundary_record.reason == "composition_plan_available"
    assert boundary_record.payload == {"attempt_index": 1, **boundary_attempt}
    assert summary_record.strategy == "canonical_semantic_composition"
    assert summary_record.reason == "published_boundary_semantic_route_missing"
    assert summary_record.payload == {
        "anchor_ea": "0x40B6C0",
        "boundary_block_id": "native[0x40B6C0-0x40B6CA]",
        "detail": "published canonical boundary owns no semantic route",
    }


def test_unresolved_published_boundary_promotes_contextual_plan_and_restarts() -> None:
    generic_plan = ComputedGotoPatchPlan(
        jmp_ea=0x40B6D4,
        block_entry=0x40B6CA,
        patch_start=0x40B6D0,
        patch_bytes=b"",
        region_end=0x40B6D6,
        insn_heads=(0x40B6D0, 0x40B6D4),
        new_block_eas=(0x40B6D0,),
        target_eas=(0x40B790,),
    )
    contextual_plan = ComputedGotoPatchPlan(
        jmp_ea=0x40B6D4,
        block_entry=0x40B6C0,
        patch_start=0x40B6C8,
        patch_bytes=b"",
        region_end=0x40B6D6,
        insn_heads=(0x40B6C8, 0x40B6D4),
        new_block_eas=(0x40B6C8, 0x40B6D4),
        target_eas=(0x40B6D6, 0x40B790),
        condition_code=12,
        true_target_ea=0x40B6D6,
        false_target_ea=0x40B790,
        condition_producer_ea=0x40B6C2,
    )
    native = NativePreanalysisSessionState()
    assert native.set_computed_goto_resolution(
        NATIVE_KEY,
        ComputedGotoResolution(
            function_ea=0x40A560,
            jmp_targets={generic_plan.jmp_ea: generic_plan.target_eas},
            reachable_eas=(),
            arch="x86",
            executed_insns=17,
            seeds_run=0,
            patch_plans=(generic_plan,),
            contextual_patch_plans=(contextual_plan,),
        ),
    )
    assert native._fragment_publication_mark_normalization_staged()
    assert native._fragment_publication_mark_normalization_validated()
    assert not native._fragment_publication_commit_normalization_work_item(
        work_item_id="frontend-normalization:g1:root@0x40A5F0",
        published_operation_ids=("native-body-edge@0x40B6C0",),
        selected_obligation_ids=("native-body-edge@0x40B6C0",),
        remaining_obligation_ids=("native-body-edge@0x40C4B4",),
        unreachable_obligation_ids=(),
    )
    resolver_state = ResolverSessionState(
        native_preanalysis=native,
        native_key=NATIVE_KEY,
        materialized=True,
    )
    reported = []
    rule = _fresh_rule()
    rule.current_resolver_session_state = lambda: resolver_state
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=0x40A560, maturity=_MAT2)
    rejection = CanonicalSemanticFragmentRejected(
        "published imported boundary retains unresolved semantic topology",
        reason_code="published_imported_boundary_topology_unresolved",
        anchor_ea=contextual_plan.block_entry,
        payload={"operation_id": "native-body-edge@0x40B6C0"},
    )

    assert not rule._run_pipeline_with_canonical_diagnostics(
        mba,
        canonical_composition_ready=True,
        run_pipeline=lambda: (_ for _ in ()).throw(rejection),
    )

    assert reported[-1].reason == ("published_imported_boundary_topology_unresolved")
    assert native.evidence_generation == 2
    assert native.resolver_evidence is not None
    assert native.resolver_evidence.promoted_contextual_patch_plans == (
        contextual_plan,
    )
    assert native.has_pending_generated_restart


def test_unexpected_canonical_pipeline_exception_is_reported_and_reraised() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)
    failure = RuntimeError("canonical composition exploded")

    def run_pipeline() -> None:
        raise failure

    with pytest.raises(RuntimeError) as caught:
        rule._run_pipeline_with_canonical_diagnostics(
            mba,
            canonical_composition_ready=True,
            run_pipeline=run_pipeline,
        )

    assert caught.value is failure
    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "canonical_semantic_composition"
    assert record.fact_id == f"canonical_pipeline:0x{_EA:X}"
    assert record.maturity == "MMAT_CALLS"
    assert record.decision == "declined"
    assert record.reason == "canonical_pipeline_exception"
    assert record.payload == {
        "anchor_ea": f"0x{_EA:X}",
        "exception_detail": "canonical composition exploded",
        "exception_type": "builtins.RuntimeError",
    }


def test_materialized_pipeline_exception_is_reported_before_reraise() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=ida_hexrays.MMAT_GLBOPT1)
    failure = ValueError("materialized semantic lower failed")

    with pytest.raises(ValueError) as caught:
        rule._run_pipeline_with_canonical_diagnostics(
            mba,
            canonical_composition_ready=False,
            materialized_evidence_ready=True,
            run_pipeline=lambda: (_ for _ in ()).throw(failure),
        )

    assert caught.value is failure
    assert len(reported) == 1
    record = reported[0]
    assert record.strategy == "canonical_semantic_composition"
    assert record.maturity == "MMAT_GLBOPT1"
    assert record.decision == "declined"
    assert record.reason == "canonical_pipeline_exception"
    assert record.payload == {
        "anchor_ea": f"0x{_EA:X}",
        "exception_detail": "materialized semantic lower failed",
        "exception_type": "builtins.ValueError",
    }


def test_structured_backend_rejection_is_reported_and_reraised() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT2)
    failure = SemanticFragmentBackendRejected(
        "two logical blocks share one physical version",
        reason_code="root_inventory_physical_version_alias",
        anchor_ea=0x40A5F0,
        payload={
            "existing_block_id": "original@0x40A5F0",
            "colliding_block_id": "predicate@0x40A5F6",
            "physical_block": "blk4@0x40A5F0",
        },
    )

    def run_pipeline() -> None:
        raise failure

    with pytest.raises(SemanticFragmentBackendRejected) as caught:
        rule._run_pipeline_with_canonical_diagnostics(
            mba,
            canonical_composition_ready=True,
            run_pipeline=run_pipeline,
        )

    assert caught.value is failure
    assert len(reported) == 1
    record = reported[0]
    assert record.fact_id == "canonical_pipeline:0x40A5F0"
    assert record.reason == "root_inventory_physical_version_alias"
    assert record.payload == {
        "anchor_ea": "0x40A5F0",
        "colliding_block_id": "predicate@0x40A5F6",
        "exception_detail": "two logical blocks share one physical version",
        "exception_type": (
            "d810.hexrays.mutation.semantic_fragment_backend."
            "SemanticFragmentBackendRejected"
        ),
        "existing_block_id": "original@0x40A5F0",
        "physical_block": "blk4@0x40A5F0",
    }


def test_materialized_handler_completeness_reports_final_native_ea_inventory() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT)

    rule._report_materialized_handler_completeness(
        mba,
        state_var_reg=20,
        resolver_target_count=66,
        live_handler_owner_count=53,
        terminal_state_targets=((0x19A7218A, 0x40C898),),
        missing_handler_targets=(
            (0x22C02855, 0x40B1EA),
            (0x23B8E806, 0x40AA2C),
        ),
    )

    assert len(reported) == 1
    record = reported[0]
    assert record.consumer == "state_machine_cff_unflattener"
    assert record.strategy == "materialized_handler_completeness"
    assert record.fact_id == "resolver_session:materialized_handler_identity"
    assert record.maturity == "MMAT_GLBOPT1"
    assert record.decision == "declined"
    assert record.reason == "missing_materialized_handler_targets"
    assert record.payload == {
        "first_missing_handler_target": {
            "state": "0x22C02855",
            "target_ea": "0x40B1EA",
        },
        "live_handler_owner_count": 53,
        "materialized_state_var_reg": 20,
        "missing_handler_targets": [
            {"state": "0x22C02855", "target_ea": "0x40B1EA"},
            {"state": "0x23B8E806", "target_ea": "0x40AA2C"},
        ],
        "resolver_target_count": 66,
        "terminal_state_targets": [
            {"state": "0x19A7218A", "target_ea": "0x40C898"},
        ],
    }


def test_unbound_materialized_preopt_deferral_is_persisted() -> None:
    reported = []
    rule = _fresh_rule()
    rule.flow_context = SimpleNamespace(
        report_fact_consumers=lambda records: reported.extend(records) or len(records)
    )
    native = NativePreanalysisSessionState(evidence_generation=9)
    resolver_state = ResolverSessionState(
        native_preanalysis=native,
        native_key=NATIVE_KEY,
        materialized=True,
        indirect_dispatcher_materialized=True,
    )
    rule.current_resolver_session_state = lambda: resolver_state
    mba = SimpleNamespace(entry_ea=_EA, maturity=_MAT)

    assert rule.run_state_machine_unflatten(mba) == 0

    assert len(reported) == 1
    record = reported[0]
    assert record.decision == "declined"
    assert record.reason == "preopt_evidence_generation_unbound"
    assert record.payload["evidence_generation"] == 9
    assert record.payload["normalization_published_postvalidated_generation"] is None
    assert record.payload["recovery_epoch_phase"] == 0


def test_regenerated_mba_resets_only_its_function_round_budget() -> None:
    class RecordingPassManager:
        def __init__(self) -> None:
            self.reset_eas: list[int] = []

        def reset_func(self, func_ea: int) -> None:
            self.reset_eas.append(int(func_ea))

    rule = _fresh_rule()
    other_ea = _EA + 0x1000
    rule._pass_manager = RecordingPassManager()
    rule._pass_manager_session_by_func = {}
    rule._unflat_round_count = {
        (_EA, _MAT): 1,
        (other_ea, _MAT): 2,
    }
    rule._unflat_done_eas = {_EA, other_ea}

    first_wrapper = SimpleNamespace(entry_ea=_EA, this=0x1111)
    same_mba_wrapper = SimpleNamespace(entry_ea=_EA, this=0x1111)
    regenerated_mba = SimpleNamespace(entry_ea=_EA, this=0x2222)

    rule._reset_pass_manager_if_new_session(first_wrapper)
    assert rule._pass_manager.reset_eas == [_EA]
    assert (_EA, _MAT) not in rule._unflat_round_count
    assert _EA not in rule._unflat_done_eas
    assert rule._unflat_round_count[(other_ea, _MAT)] == 2
    assert other_ea in rule._unflat_done_eas

    rule._unflat_round_count[(_EA, _MAT)] = 1
    rule._unflat_done_eas.add(_EA)
    rule._reset_pass_manager_if_new_session(same_mba_wrapper)
    assert rule._pass_manager.reset_eas == [_EA]
    assert rule._unflat_round_count[(_EA, _MAT)] == 1
    assert _EA in rule._unflat_done_eas

    rule._reset_pass_manager_if_new_session(regenerated_mba)
    assert rule._pass_manager.reset_eas == [_EA, _EA]
    assert (_EA, _MAT) not in rule._unflat_round_count
    assert _EA not in rule._unflat_done_eas


def test_import_epoch_resets_round_budget_when_mba_pointer_is_reused() -> None:
    class RecordingPassManager:
        def __init__(self) -> None:
            self.reset_eas: list[int] = []

        def reset_func(self, func_ea: int) -> None:
            self.reset_eas.append(int(func_ea))

    rule = _fresh_rule()
    rule._pass_manager = RecordingPassManager()
    rule._pass_manager_session_by_func = {}
    reused_mba = SimpleNamespace(entry_ea=_EA, this=0x1111)

    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=7,
        stable_preopt_epoch=False,
    )
    rule._unflat_round_count[(_EA, _MAT)] = 1

    # Re-entering the same pre-import epoch must preserve the one-shot budget.
    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=7,
        stable_preopt_epoch=False,
    )
    assert rule._pass_manager.reset_eas == [_EA]
    assert rule._unflat_round_count[(_EA, _MAT)] == 1

    # Hex-Rays may reuse the same mba_t address across PREOPT regeneration.  The
    # appearance of imported portable identities is nevertheless a new live epoch
    # and must grant the indirect profile its one recovery attempt.
    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=7,
        stable_preopt_epoch=True,
    )
    assert rule._pass_manager.reset_eas == [_EA, _EA]
    assert (_EA, _MAT) not in rule._unflat_round_count

    rule._unflat_round_count[(_EA, _MAT)] = 1
    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=8,
        stable_preopt_epoch=True,
    )
    assert rule._pass_manager.reset_eas == [_EA, _EA, _EA]
    assert (_EA, _MAT) not in rule._unflat_round_count


def test_normalized_epoch_ignores_mba_address_churn_from_own_mutations() -> None:
    class RecordingPassManager:
        def __init__(self) -> None:
            self.reset_eas: list[int] = []

        def reset_func(self, func_ea: int) -> None:
            self.reset_eas.append(int(func_ea))

    rule = _fresh_rule()
    rule._pass_manager = RecordingPassManager()
    rule._pass_manager_session_by_func = {}
    first_wrapper = SimpleNamespace(entry_ea=_EA, this=0x1111)
    relocated_wrapper = SimpleNamespace(entry_ea=_EA, this=0x2222)

    rule._reset_pass_manager_if_new_session(
        first_wrapper,
        evidence_generation=7,
        stable_preopt_epoch=True,
    )
    rule._unflat_round_count[(_EA, _MAT)] = 1

    # Structural edits can relocate the live mba_t.  That is not a new
    # imported evidence epoch and must not reopen the one-shot recovery gate.
    rule._reset_pass_manager_if_new_session(
        relocated_wrapper,
        evidence_generation=7,
        stable_preopt_epoch=True,
    )
    assert rule._pass_manager.reset_eas == [_EA]
    assert rule._unflat_round_count[(_EA, _MAT)] == 1

    # A genuinely newer evidence generation still earns one new attempt.
    rule._reset_pass_manager_if_new_session(
        relocated_wrapper,
        evidence_generation=8,
        stable_preopt_epoch=True,
    )
    assert rule._pass_manager.reset_eas == [_EA, _EA]
    assert (_EA, _MAT) not in rule._unflat_round_count


def test_imported_union_epoch_reopens_call_recovery_after_narrow_preopt_bind() -> None:
    class RecordingPassManager:
        def __init__(self) -> None:
            self.reset_eas: list[int] = []

        def reset_func(self, func_ea: int) -> None:
            self.reset_eas.append(int(func_ea))

    rule = _fresh_rule()
    rule._pass_manager = RecordingPassManager()
    rule._pass_manager_session_by_func = {}
    reused_mba = SimpleNamespace(entry_ea=_EA, this=0x1111)

    # A narrow bootstrap bind stabilizes the evidence generation before the
    # detached union has been imported.  The indirect CALLS profile can spend
    # its one-shot attempt on that incomplete graph.
    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=7,
        stable_preopt_epoch=True,
        imported_identity_ready=False,
    )
    rule._unflat_round_count[(_EA, _MAT2)] = 1

    # Importing the complete union at the same evidence generation is a new
    # live recovery epoch even if Hex-Rays reuses the mba_t address.  It must
    # grant CALLS one fresh attempt without treating later MBA address churn as
    # another epoch.
    rule._reset_pass_manager_if_new_session(
        reused_mba,
        evidence_generation=7,
        stable_preopt_epoch=True,
        imported_identity_ready=True,
    )

    assert rule._pass_manager.reset_eas == [_EA, _EA]
    assert (_EA, _MAT2) not in rule._unflat_round_count


def test_recovery_epoch_uses_generation_bound_into_preopt_without_import() -> None:
    assert (
        _unflatten_recovery_epoch_generation(
            current_evidence_generation=7,
            normalized_evidence_generation=3,
        )
        == 3
    )
    assert (
        _unflatten_recovery_epoch_generation(
            current_evidence_generation=7,
            normalized_evidence_generation=None,
        )
        == 7
    )


class TestUnflattenBoundedRerunGate:
    def test_non_indirect_reruns_until_converged(self) -> None:
        """The equality-chain profile re-runs across rounds until recovery converges."""
        rule = _fresh_rule()
        # First two rounds proceed (each emits the spine then the residual-dispatcher
        # redirect on the re-lifted graph).
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is True
        )
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is True
        )
        # Recovery finds no dispatcher -> converged -> terminal (every maturity).
        rule._mark_ea_converged(_EA)
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is False
        )

    def test_indirect_is_one_shot(self) -> None:
        """The TABLE/indirect_jump_table profile runs exactly once (no re-run, no body drop)."""
        rule = _fresh_rule()
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=True, maturity=_MAT)
            is True
        )
        # Second invocation is refused even though the ea was never marked converged.
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=True, maturity=_MAT)
            is False
        )

    def test_non_indirect_round_cap_stops_only_that_maturity(self) -> None:
        """The hard round cap stops a single (ea, maturity) -- not the whole function.

        Per-(ea,maturity) budgeting (ticket llr-a93i): a maturity that loops to the cap
        without converging must NOT mark the ea globally done, or a later maturity would
        never get to recover a dispatcher this one could not (the folded equality-chain
        recovers early; a 36-back-edge machine recovers later).
        """
        rule = _fresh_rule()
        cap = StateMachineCffUnflattener._MAX_UNFLATTEN_ROUNDS
        for _ in range(cap):
            assert (
                rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
                is True
            )
        # Cap reached for _MAT -> refused there, but the ea is NOT globally terminal.
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is False
        )
        assert _EA not in rule._unflat_done_eas
        # A DIFFERENT maturity still gets its own full budget.
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT2)
            is True
        )

    def test_converged_ea_stays_terminal_across_maturities(self) -> None:
        """Once marked converged, an ea never runs again at ANY maturity (idempotent)."""
        rule = _fresh_rule()
        rule._mark_ea_converged(_EA)
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is False
        )
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT2)
            is False
        )
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=True, maturity=_MAT)
            is False
        )

    def test_distinct_eas_are_independent(self) -> None:
        """Re-run bookkeeping is per function ea, not global."""
        rule = _fresh_rule()
        other = _EA + 0x1000
        rule._mark_ea_converged(_EA)
        # The converged ea is terminal but a different function still runs.
        assert (
            rule._should_run_unflatten_round(_EA, is_indirect=False, maturity=_MAT)
            is False
        )
        assert (
            rule._should_run_unflatten_round(other, is_indirect=False, maturity=_MAT)
            is True
        )

    def test_terminal_carrier_plan_metadata_requests_convergence(self) -> None:
        """A terminal stack-alias guard split is a scoped early-convergence signal."""
        rule = _fresh_rule()
        facts = SimpleNamespace(
            get_analysis=lambda name, default=None: (
                {TERMINAL_CARRIER_CONVERGENCE_METADATA: True}
                if name == LOWER_STATE_MACHINE_PLAN_METADATA
                else default
            )
        )

        assert rule._lower_plan_requested_terminal_convergence(facts) is True

    @pytest.mark.parametrize("materializer", (None, object()))
    def test_live_pipeline_receives_ir_maturity_and_input_facts(
        self, monkeypatch, materializer
    ) -> None:
        """The live optimizer adapter must route through FunctionPassManager."""
        from d810.hexrays.preanalysis import indirect_jump_labels
        from d810.optimizers.microcode.flow.flattening import (
            state_machine_cff_unflattener as unflat_mod,
        )

        class _Family:
            name = "fake"
            recovery_maturities = (IRMaturity.GLOBAL_ANALYZED,)

        class _Backend:
            committed_fragment_operation_count = 0

            def __init__(
                self,
                *,
                mutation_gateway,
                semantic_native_body_materializer,
            ):
                assert mutation_gateway is not None
                captured["semantic_native_body_materializer"] = (
                    semantic_native_body_materializer
                )

            def capabilities(self):
                return frozenset()

        class _Facts:
            def __init__(self):
                self._values = {}

            def put_analysis(self, name, value):
                self._values[name] = value

            def get_analysis(self, name, default=None):
                return self._values.get(name, default)

        class _FunctionPassManager:
            def __init__(self):
                self.facts = _Facts()

            def reset_all(self):
                pass

            def reset_func(self, func_ea):
                captured["reset_func"] = int(func_ea)

            def facts_for(self, source, *, input_facts=None, analysis_seeds=None):
                captured["prepared_input_facts"] = input_facts
                captured["prepared_analysis_seeds"] = dict(analysis_seeds or {})
                for name, value in (analysis_seeds or {}).items():
                    self.facts.put_analysis(name, value)
                return self.facts

            def run(self, **kwargs):
                captured.update(kwargs)
                return kwargs["source"].flow_graph

            def analysis_manager_for(self, func_ea):
                captured["analysis_manager_for"] = int(func_ea)
                return self.facts

        captured: dict[str, object] = {}
        scheduler = object()
        family = _Family()
        fact_view = SimpleNamespace(active_observations=("state",))
        flow_graph = SimpleNamespace(blocks={})
        native_preanalysis = NativePreanalysisSessionState(evidence_generation=5)
        resolver_state = ResolverSessionState(
            native_preanalysis=native_preanalysis,
            native_key=NATIVE_KEY,
            identity_index=MbaBlockIdentityIndex.from_flow_graph(
                generation=ida_hexrays.MMAT_GLBOPT1,
                evidence_generation=native_preanalysis.evidence_generation,
                maturity=ida_hexrays.MMAT_GLBOPT1,
                native_key=NATIVE_KEY,
                flow_graph=flow_graph,
                session_id="live-pipeline-input-facts",
            ),
        )
        monkeypatch.setattr(
            indirect_jump_labels,
            "is_materialized_indirect_dispatcher",
            lambda _ea: False,
        )
        monkeypatch.setattr(
            StateMachineCffUnflattener,
            "_should_run_unflatten_round",
            lambda self, func_ea, *, is_indirect, maturity, one_shot=False: True,
        )
        monkeypatch.setattr(
            StateMachineCffUnflattener,
            "_publish_unflat_diagnostics",
            lambda self, *args, **kwargs: None,
        )
        monkeypatch.setattr(
            unflat_mod,
            "FunctionPassManager",
            _FunctionPassManager,
        )
        monkeypatch.setattr(
            unflat_mod.RepeatedLifter,
            "lift",
            lambda self, mba: SimpleNamespace(
                flow_graph=flow_graph,
                func_ea=int(mba.entry_ea),
                live_source=mba,
            ),
        )
        monkeypatch.setattr(
            unflat_mod,
            "register_extra_dispatcher_resolver",
            lambda *_args, **_kwargs: None,
        )
        monkeypatch.setattr(
            unflat_mod,
            "recover_dispatcher",
            lambda *_args, **_kwargs: SimpleNamespace(
                dispatcher_block_serial=None,
                state_var_stkoff=None,
                state_var_reg=None,
                dispatch_map=None,
            ),
        )
        monkeypatch.setattr(
            unflat_mod, "select_family", lambda *_args, **_kwargs: family
        )
        monkeypatch.setattr(unflat_mod, "HexRaysMutationBackend", _Backend)
        monkeypatch.setattr(
            unflat_mod, "HexRaysValRangeCapability", lambda _mba: object()
        )
        monkeypatch.setattr(unflat_mod, "HexRaysUseDefSafetyBackend", lambda: object())
        monkeypatch.setattr(
            unflat_mod,
            "HexRaysMachineRecoveryEnginesCapability",
            lambda **_kwargs: object(),
        )

        rule = StateMachineCffUnflattener()
        rule.config = {}
        rule.set_project_config(
            {
                "pipeline_v2": [
                    {"pass_id": "recover_dispatcher"},
                    {"pass_id": "recover_state_transitions"},
                    {"pass_id": "plan_semantic_regions"},
                    {"pass_id": "lower_state_machine"},
                    {"pass_id": "cleanup_residual_dispatcher"},
                ]
            }
        )
        rule.flow_context = SimpleNamespace(
            validated_fact_view=lambda _maturity: fact_view,
            new_mba_mutation_gateway=lambda: object(),
            semantic_native_body_materializer=lambda: materializer,
            native_cfg_freeze_observer=lambda: None,
        )
        rule.current_resolver_session_state = lambda: resolver_state
        rule.set_pass_scheduler(scheduler)
        rule._union_maturities_cache = frozenset({ida_hexrays.MMAT_GLBOPT1})

        mba = SimpleNamespace(
            entry_ea=_EA,
            maturity=ida_hexrays.MMAT_GLBOPT1,
        )
        assert rule.optimize(SimpleNamespace(mba=mba, serial=0)) == 0

        assert captured["maturity"] is IRMaturity.GLOBAL_ANALYZED
        assert captured["semantic_native_body_materializer"] is materializer
        assert captured["input_facts"] is fact_view
        assert captured["prepared_input_facts"] is fact_view
        current_identity_index = captured["analysis_seeds"][
            "current_block_identity_index"
        ]
        assert isinstance(current_identity_index, MbaBlockIdentityIndex)
        assert current_identity_index.evidence_generation == 5
        expected_analysis_seeds = {
            "range_evidence": None,
            "current_block_identity_index": current_identity_index,
            "materialized_indirect_transfers": (),
            "imported_native_eas_by_serial": {},
            "native_carrier_consumer_serials_by_load_ea": {},
            "materialized_state_routes": (),
            "legacy_handler_by_state": {},
            "materialized_handler_by_state": {},
            "materialized_state_var_reg": None,
            "materialized_computed_goto_profile": False,
            "materialized_handler_entry_eas": {},
            "authoritative_handler_serials": frozenset(),
            "portable_materialized_handler_identity_misses": (),
            "unmapped_materialized_handler_targets": (),
            "materialized_dispatcher_entry_serial": None,
            "materialized_dispatcher_router_serials": frozenset(),
            "residual_entry_bridge_evidence": None,
            "imported_direct_boundary_evidence": (),
            "imported_conditional_boundary_evidence": (),
        }
        assert captured["analysis_seeds"] == expected_analysis_seeds
        assert captured["prepared_analysis_seeds"] == expected_analysis_seeds
        assert captured["reset_func"] == _EA

    @pytest.mark.parametrize("materialized_continuation", (False, True))
    def test_config_v2_mode_executes_selected_semantic_pipeline(
        self,
        monkeypatch,
        materialized_continuation,
        tmp_path,
    ) -> None:
        """Config-v2 preserves canonical fragment publication when selected."""
        from d810.core.execution_journal import (
            DecompilationSessionId,
            ExecutionAttemptId,
        )
        from d810.core.execution_journal_store import ExecutionJournalStore
        from d810.hexrays.preanalysis import indirect_jump_labels
        from d810.optimizers.microcode.flow.flattening import (
            state_machine_cff_unflattener as unflat_mod,
        )

        class _Family:
            name = "fake"
            recovery_maturities = (IRMaturity.GLOBAL_ANALYZED,)

        class _Backend:
            committed_fragment_operation_count = 0

            def __init__(
                self,
                *,
                mutation_gateway,
                semantic_native_body_materializer,
            ):
                assert mutation_gateway is not None
                captured["semantic_native_body_materializer"] = (
                    semantic_native_body_materializer
                )

            def capabilities(self):
                return frozenset()

        class _Facts:
            def __init__(self):
                self._values = {}

            def put_analysis(self, name, value):
                self._values[name] = value

            def get_analysis(self, name, default=None):
                return self._values.get(name, default)

        class _FunctionPassManager:
            def __init__(self):
                self.facts = _Facts()

            def reset_all(self):
                pass

            def reset_func(self, func_ea):
                captured["reset_func"] = int(func_ea)

            def facts_for(self, source, *, input_facts=None, analysis_seeds=None):
                for name, value in (analysis_seeds or {}).items():
                    self.facts.put_analysis(name, value)
                return self.facts

            def run(self, **kwargs):
                captured.update(kwargs)
                return kwargs["source"].flow_graph

            def analysis_manager_for(self, func_ea):
                captured["analysis_manager_for"] = int(func_ea)
                return self.facts

        captured: dict[str, object] = {}
        materializer = object()
        journal = ExecutionJournalStore(tmp_path / "execution.sqlite")
        session_id = DecompilationSessionId.new()
        parent_attempt_id = ExecutionAttemptId.new(session=session_id, sequence=1)
        family = (
            unflat_mod._MaterializedComputedGotoContinuationFamily()
            if materialized_continuation
            else _Family()
        )
        test_maturity = (
            ida_hexrays.MMAT_CALLS
            if materialized_continuation
            else ida_hexrays.MMAT_GLBOPT1
        )
        rule_config = {
            "min_state_constant": 16777216,
            "enable_transition_validator": True,
        }
        project_config = {
            "pipeline_v2": [
                {"pass_id": "recover_dispatcher"},
                {"pass_id": "recover_state_transitions"},
                {"pass_id": "plan_semantic_regions"},
                {"pass_id": "lower_state_machine"},
                {"pass_id": "cleanup_residual_dispatcher"},
            ],
            "profile_guidance_enabled": True,
            "profile_guidance_budget_ms": 3.5,
            "profile_guidance_exploration_slots": 2,
        }

        monkeypatch.setattr(
            indirect_jump_labels,
            "is_materialized_indirect_dispatcher",
            lambda _ea: False,
        )
        monkeypatch.setattr(
            StateMachineCffUnflattener,
            "_should_run_unflatten_round",
            lambda self, func_ea, *, is_indirect, maturity, one_shot=False: True,
        )
        monkeypatch.setattr(
            StateMachineCffUnflattener,
            "_publish_unflat_diagnostics",
            lambda self, *args, **kwargs: None,
        )
        monkeypatch.setattr(unflat_mod, "FunctionPassManager", _FunctionPassManager)
        monkeypatch.setattr(
            unflat_mod.RepeatedLifter,
            "lift",
            lambda self, mba: SimpleNamespace(
                flow_graph=SimpleNamespace(blocks={}),
                func_ea=int(mba.entry_ea),
                live_source=mba,
            ),
        )
        monkeypatch.setattr(
            unflat_mod,
            "register_extra_dispatcher_resolver",
            lambda *_args, **_kwargs: None,
        )
        monkeypatch.setattr(
            unflat_mod,
            "recover_dispatcher",
            lambda *_args, **_kwargs: SimpleNamespace(
                dispatcher_block_serial=None,
                state_var_stkoff=None,
                state_var_reg=None,
                dispatch_map=None,
            ),
        )
        monkeypatch.setattr(
            unflat_mod, "select_family", lambda *_args, **_kwargs: family
        )
        monkeypatch.setattr(unflat_mod, "HexRaysMutationBackend", _Backend)
        monkeypatch.setattr(
            unflat_mod, "HexRaysValRangeCapability", lambda _mba: object()
        )
        monkeypatch.setattr(unflat_mod, "HexRaysUseDefSafetyBackend", lambda: object())
        monkeypatch.setattr(
            unflat_mod,
            "HexRaysMachineRecoveryEnginesCapability",
            lambda **_kwargs: object(),
        )

        rule = StateMachineCffUnflattener()
        rule.config = rule_config
        rule.set_project_config(project_config)
        rule.flow_context = SimpleNamespace(
            validated_fact_view=lambda _maturity: SimpleNamespace(
                active_observations=()
            ),
            new_mba_mutation_gateway=lambda: object(),
            semantic_native_body_materializer=lambda: materializer,
            native_cfg_freeze_observer=lambda: None,
            execution_attempt_context=lambda: (
                journal,
                session_id,
                parent_attempt_id,
            ),
        )
        rule._union_maturities_cache = frozenset({test_maturity})

        mba = SimpleNamespace(
            entry_ea=_EA,
            maturity=test_maturity,
        )
        assert rule.optimize(SimpleNamespace(mba=mba, serial=0)) == 0

        assert captured["semantic_native_body_materializer"] is materializer
        pipeline_v2_specs = captured["pipeline_v2_specs"]
        expected_pass_ids = (
            (
                "recover_dispatcher",
                "recover_state_transitions",
                "plan_semantic_regions",
                "lower_state_machine",
            )
            if materialized_continuation
            else (
                "recover_dispatcher",
                "recover_state_transitions",
                "plan_semantic_regions",
                "lower_state_machine",
                "cleanup_residual_dispatcher",
            )
        )
        assert tuple(spec.pass_id for spec in pipeline_v2_specs) == expected_pass_ids
        if materialized_continuation:
            assert pipeline_v2_specs[-1].backend_route.value == "fragment_publication"
        # The live optimizer passes the selected rule configuration.  Passing
        # the project-wide config here re-enabled every configured rule and
        # was the branch-only full-suite memory regression.
        assert captured["project_config"] == rule_config
        assert captured["project_config"] != project_config
        assert captured["journal"] is journal
        assert captured["session_id"] == session_id
        assert captured["parent_attempt_id"] == parent_attempt_id
        assert captured["reset_func"] == _EA
        assert rule._last_config_v2_pass_ids == (
            "recover_dispatcher",
            "recover_state_transitions",
            "plan_semantic_regions",
            "lower_state_machine",
            "cleanup_residual_dispatcher",
        )
        journal.close()

    def test_block_optimizer_manager_forwards_project_config_to_rules(self, tmp_path):
        """Project additional config reaches private implementations."""
        from d810.hexrays.hooks.optblock_adapter import BlockOptimizerManager

        class _Rule:
            def __init__(self):
                self.project_configs: list[dict[str, object]] = []
                self.scheduler = None

            def set_project_config(self, config):
                self.project_configs.append(dict(config))

            def set_pass_scheduler(self, scheduler):
                self.scheduler = scheduler

        rule = _Rule()
        manager = BlockOptimizerManager(
            stats=SimpleNamespace(),
            log_dir=tmp_path,
            ctx_cls=object,
        )
        manager.add_rule(rule)
        manager.configure(
            pipeline_v2=({"pass_id": "recover_dispatcher"},),
            profile_guidance_enabled=True,
            profile_guidance_budget_ms=3.5,
            profile_guidance_exploration_slots=2,
        )

        assert rule.project_configs[-1] == {
            "pipeline_v2": ({"pass_id": "recover_dispatcher"},),
            "profile_guidance_enabled": True,
            "profile_guidance_budget_ms": 3.5,
            "profile_guidance_exploration_slots": 2,
        }
        manager.configure(project_name="legacy.json")
        assert rule.project_configs[-1] == {}


def test_unflat_diagnostics_budget_is_snapshot_scoped_and_fresh_per_publication(
    monkeypatch,
) -> None:
    main_snapshots: list[object] = []
    incomplete: list[tuple[object, dict[str, object]]] = []
    downstream: list[str] = []
    budgets: list[object] = []
    build_calls = 0

    def request_snapshot(*, label, **_kwargs):
        snapshot = object()
        if label == "unflat_recover_dispatcher":
            main_snapshots.append(snapshot)
        return snapshot

    def observe_fact(snapshot, _func_ea, observations):
        for observation in observations:
            if observation["semantic_key"] == "diagnostics_incomplete":
                incomplete.append((snapshot, observation))

    def build_live_dag(**kwargs):
        nonlocal build_calls
        build_calls += 1
        budget = kwargs["diagnostics_work_budget"]
        budgets.append(budget)
        attempts = (
            unflattener._DIAGNOSTIC_LIVE_DAG_WORK_BUDGET + 1
            if build_calls == 1
            else 3
        )
        for _ in range(attempts):
            budget.consume("base_handler_path_state")
        return SimpleNamespace(nodes=(), edges=())

    monkeypatch.setattr(unflattener, "_capture_diagnostics_enabled", lambda: True)
    monkeypatch.setattr(
        unflattener, "_preanalysis_diagnostics_enabled", lambda: False
    )
    monkeypatch.setattr(unflattener, "request_capture_mba_snapshot", request_snapshot)
    monkeypatch.setattr(unflattener, "observe_fact_observation", observe_fact)
    monkeypatch.setattr(
        unflattener,
        "observe_reachability",
        lambda *_args, **_kwargs: downstream.append("reachability"),
    )
    monkeypatch.setattr(
        unflattener, "build_live_linearized_state_dag_from_graph", build_live_dag
    )
    monkeypatch.setattr(
        unflattener,
        "observe_dag",
        lambda *_args, **_kwargs: downstream.append("dag"),
    )
    monkeypatch.setattr(
        unflattener,
        "observe_dag_local_facts",
        lambda *_args, **_kwargs: downstream.append("dag_local_facts"),
    )
    monkeypatch.setattr(
        unflattener,
        "lower_to_direct_graph",
        lambda *_args, **_kwargs: downstream.append("lower")
        or SimpleNamespace(modifications=()),
    )
    monkeypatch.setattr(
        unflattener,
        "observe_modifications",
        lambda *_args, **_kwargs: downstream.append("modifications"),
    )

    rule = StateMachineCffUnflattener()
    monkeypatch.setattr(
        rule,
        "_dual_build_read_dag_diff",
        lambda *_args, **_kwargs: downstream.append("dual_build"),
    )
    flow_graph = SimpleNamespace(
        blocks={
            1: SimpleNamespace(
                block_type=1,
                start_ea=0x401000,
                end_ea=0x401010,
                succs=(),
                preds=(),
            )
        }
    )
    dmap = SimpleNamespace(
        dispatcher_entry_block=1,
        router_kind=SimpleNamespace(name="COMPARISON"),
        rows=(),
        state_var_stkoff=None,
    )
    rec = SimpleNamespace(
        dispatch_map=dmap,
        dispatcher_block_serial=1,
        state_var_stkoff=None,
        state_var_reg=None,
        reachable_block_serials=(1,),
        condition_chain_block_serials=(),
    )
    source = SimpleNamespace(flow_graph=flow_graph, live_source=None)
    mba = SimpleNamespace(entry_ea=0x401000, maturity=ida_hexrays.MMAT_GLBOPT1)
    transition_result = SimpleNamespace(transitions=(object(),))

    rule._publish_unflat_diagnostics(
        mba,
        source,
        rec,
        transition_result,
        (),
        object(),
    )

    assert downstream == ["reachability"]
    assert len(incomplete) == 1
    assert incomplete[0][0] is main_snapshots[0]
    payload = incomplete[0][1]["payload"]
    assert payload == {
        "reason": "live_dag_work_budget_exhausted",
        "budget": 256,
        "consumed_units": 256,
        "phase": "base_handler_path_state",
        "func_ea": 0x401000,
        "maturity": "MMAT_GLBOPT1",
        "capture_scope": "reachability_only",
        "dag_published": False,
        "plan_published": False,
        "modifications_published": False,
    }

    downstream.clear()
    rule._publish_unflat_diagnostics(
        mba,
        source,
        rec,
        transition_result,
        (),
        object(),
    )

    assert budgets[0] is not budgets[1]
    assert budgets[0].consumed == 256
    assert budgets[1].consumed == 3
    assert downstream == [
        "reachability",
        "dag",
        "dag_local_facts",
        "dual_build",
        "lower",
        "modifications",
    ]
    assert len(incomplete) == 1


class TestTigressIndirectMaterializationConfig:
    def test_non_tigress_profile_does_not_register_materialization(
        self, monkeypatch
    ) -> None:
        """OLLVM/state-map configs must not arm Tigress indirect materialization."""
        calls: list[str] = []

        from d810.core import project as project_mod
        from d810.hexrays.preanalysis import indirect_jump_labels as label_mod

        monkeypatch.setattr(
            project_mod,
            "register_project_reload_cleanup",
            lambda *_args, **_kwargs: calls.append("cleanup"),
        )
        monkeypatch.setattr(
            label_mod,
            "register_indirect_materialization",
            lambda *_args, **_kwargs: calls.append("register"),
        )
        monkeypatch.setattr(
            label_mod,
            "materialize_discovered_indirect_label_targets",
            lambda *_args, **_kwargs: calls.append("idb_scan"),
        )

        rule = StateMachineCffUnflattener()
        rule.configure({"profile": "state_dispatcher_map"})

        assert calls == []

    def test_tigress_profile_registers_current_function_materialization_only(
        self,
        monkeypatch,
    ) -> None:
        """Tigress indirect arms flowchart events but never scans the whole IDB."""
        calls: list[tuple[str, object]] = []

        from d810.core import project as project_mod
        from d810.hexrays.preanalysis import indirect_jump_labels as label_mod

        monkeypatch.setattr(
            project_mod,
            "register_project_reload_cleanup",
            lambda name, _callback: calls.append(("cleanup", name)),
        )
        monkeypatch.setattr(
            label_mod,
            "reset_indirect_materialization",
            lambda: calls.append(("reset", None)),
        )
        monkeypatch.setattr(
            label_mod,
            "register_indirect_materialization",
            lambda info: calls.append(("register", dict(info))),
        )

        def _fail_idb_scan(*_args, **_kwargs):
            raise AssertionError("whole-IDB Tigress prepass must not run")

        monkeypatch.setattr(
            label_mod,
            "materialize_discovered_indirect_label_targets",
            _fail_idb_scan,
        )

        rule = StateMachineCffUnflattener()
        rule.configure({"profile": "tigress_indirect"})

        assert calls == [
            ("cleanup", "hexrays.indirect_jump_label_materialization"),
            ("reset", None),
            ("register", {}),
        ]

    def test_tigress_profile_preserves_configured_goto_table_info(
        self, monkeypatch
    ) -> None:
        """Configured layout remains supported as the precise override path."""
        registered: list[dict] = []

        from d810.core import project as project_mod
        from d810.hexrays.preanalysis import indirect_jump_labels as label_mod

        monkeypatch.setattr(
            project_mod,
            "register_project_reload_cleanup",
            lambda *_args, **_kwargs: None,
        )
        monkeypatch.setattr(label_mod, "reset_indirect_materialization", lambda: None)
        monkeypatch.setattr(
            label_mod,
            "register_indirect_materialization",
            lambda info: registered.append(dict(info)),
        )

        goto_table_info = {
            "0x1800175c0": {
                "table_address": "0x180019f10",
                "table_nb_elt": 37,
            },
        }
        rule = StateMachineCffUnflattener()
        rule.configure(
            {
                "profile": "tigress_indirect",
                "goto_table_info": goto_table_info,
            }
        )

        assert registered == [goto_table_info]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
