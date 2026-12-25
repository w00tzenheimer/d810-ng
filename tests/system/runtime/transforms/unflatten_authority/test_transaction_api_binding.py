"""Authority transaction checks that bind or run a plan through the Hex-Rays mutation layer."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import fields, replace
from types import SimpleNamespace
import pytest
from d810.transforms.plan import PatchPlan, PatchRedirectGoto
from d810.transforms.cfg_transaction import CfgProjection, TransactionAttemptId
from d810.transforms.unflatten_authority.ids import authority_id
from d810.transforms.unflatten_authority import model, transaction_api
from tests.unit.transforms.unflatten_authority.helpers import (
    observed_patch_binding_for_test,
)
from tests.unit.transforms.unflatten_authority.test_transaction_api import (
    _c1_direct_preparation_case,
    _observed_gates,
    _replace_observed_block_without_eas,
)


def test_revalidate_bound_patch_plan_trusts_sealed_rows_but_requires_prepared_occurrence():
    """DTO coverage belongs to BoundPatchPlan; preparation identity remains exact."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.patch_binding import BoundPatchPlan
    from d810.transforms.unflatten_authority import model, transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    assert type(preparation) is model.UnflattenAuthorityPreparationAccepted
    prepared = preparation.prepared
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    bound_plan = bind_patch_plan(plan, index, fixture.attempt_id).bound_plan
    assert transaction_api.revalidate_bound_patch_plan_against_prepared(
        prepared, bound_plan,
    ) is bound_plan

    foreign_plan = replace(
        plan, snapshot_id=authority_id("foreign-prepared-occurrence"),
    )
    foreign_bound_plan = BoundPatchPlan(
        foreign_plan, bound_plan.attempt_id, bound_plan.session_id,
        bound_plan.generation, bound_plan.maturity, bound_plan.bindings,
    )
    with pytest.raises(ValueError, match="foreign plan"):
        transaction_api.revalidate_bound_patch_plan_against_prepared(
            prepared, foreign_bound_plan,
        )
    index.abort_proxy_transaction(fixture.attempt_id.attempt_id)


def _logical_dag_source_bind_case(
    *,
    bootstrap: bool = False,
    endpoint_kind_name: str = "zero_way",
    endpoint_override: dict[str, object] | None = None,
):
    """Build one public source bind with an owned logical function exit.

    The decision compares the dispatcher state and branches either to its
    native handler or to an instructionless BADADDR logical function exit.
    The function exit may use the Hex-Rays STOP or ZERO_WAY sink shape.  An
    unrelated STOP is deliberately present in the graph without a source
    coordinate: it remains structural bookkeeping rather than semantic route
    authority.
    """
    from d810.analyses.control_flow import semantic_route_evidence as route
    from d810.analyses.control_flow.route_predicate import RouteComparison
    from d810.ir.expressions import ValueOpKind
    from d810.ir.flowgraph import (
        BlockKind, BlockSnapshot, ControlTransferKind, FlowGraph, InsnKind,
        MopSnapshot, OperandKind, PredicateKind,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.transforms.graph_modification import RedirectGoto
    from d810.transforms.plan import PatchPlan
    from d810.transforms.unflatten_authority import model, producer_api, transaction_api
    from d810.transforms.unflatten_authority.proposal import canonical_redirect_manifest
    from tests.typed_patch_authority import compile_patch_plan
    from tests.unit.transforms.unflatten_authority import test_bind

    source_seed, base, _exclusion, native_refs = test_bind.exact_fixture()
    blocks = dict(source_seed.blocks)
    state = base.route_evidence.route_proofs[0].state_write.state_variable
    first, branch = blocks[1].insn_snapshots
    state_number = MopSnapshot(kind=OperandKind.NUMBER, size=4, value=7)
    state_slot = MopSnapshot(
        kind=OperandKind.STACK, size=4, stkoff=4, stack_refs=(4,),
    )
    dag_entry = 2
    dag_instruction_ea = blocks[dag_entry].insn_snapshots[0].ea
    native_handler = replace(branch.d, block_ref=4)
    route_goto = replace(
        branch,
        l=None,
        r=None,
        d=MopSnapshot(kind=OperandKind.BLOCK, block_ref=dag_entry),
        kind=InsnKind.GOTO,
        control_transfer_kind=ControlTransferKind.GOTO,
        branch_predicate=None,
        predicate_kind=None,
        is_conditional_jump=False,
        is_unconditional_jump=True,
        operands=(MopSnapshot(kind=OperandKind.BLOCK, block_ref=dag_entry),),
        operand_slots=(("d", MopSnapshot(kind=OperandKind.BLOCK, block_ref=dag_entry)),),
    )
    blocks[1] = replace(
        blocks[1],
        succs=(dag_entry,),
        insn_snapshots=(
            replace(
                first,
                kind=InsnKind.MOV,
                value_op_kind=ValueOpKind.MOVE,
                l=state_number,
                d=state_slot,
                operands=(state_number, state_slot),
                operand_slots=(
                    ("l", state_number),
                    ("d", state_slot),
                ),
            ),
            route_goto,
        ),
        kind=BlockKind.ONE_WAY,
        tail_kind=InsnKind.GOTO,
    )
    dag_comparison = replace(
        branch,
        ea=dag_instruction_ea,
        d=native_handler,
        control_transfer_kind=ControlTransferKind.CONDITIONAL_BRANCH,
        branch_predicate=PredicateKind.EQ,
        predicate_kind=PredicateKind.EQ,
        is_conditional_jump=True,
        is_unconditional_jump=False,
        operands=(branch.l, branch.r, native_handler),
        operand_slots=(("l", branch.l), ("r", branch.r), ("d", native_handler)),
    )
    blocks[2] = replace(
        blocks[2], succs=(4, 5), preds=(1,), insn_snapshots=(dag_comparison,),
        kind=BlockKind.TWO_WAY, tail_kind=InsnKind.COND_JUMP,
    )
    blocks[3] = replace(blocks[3], preds=(4,))
    handler_goto = replace(
        blocks[4].insn_snapshots[0],
        d=MopSnapshot(kind=OperandKind.BLOCK, block_ref=3),
        kind=InsnKind.GOTO,
        control_transfer_kind=ControlTransferKind.GOTO,
        is_unconditional_jump=True,
    )
    blocks[4] = replace(
        blocks[4],
        succs=(3,),
        preds=(2,),
        insn_snapshots=(handler_goto,),
        kind=BlockKind.ONE_WAY,
        tail_kind=InsnKind.GOTO,
    )
    endpoint_kind = {
        "zero_way": BlockKind.ZERO_WAY,
        "stop": BlockKind.STOP,
    }[endpoint_kind_name]
    blocks[5] = BlockSnapshot(
        5, 0, (), (2,), 0, 0xFFFFFFFFFFFFFFFF, (), None,
        endpoint_kind, None, None,
    )
    blocks[6] = BlockSnapshot(
        6, 0, (), (), 0, 0xFFFFFFFFFFFFFFFF, (), None,
        BlockKind.STOP, None, None,
    )
    source = FlowGraph(blocks, source_seed.entry_serial, source_seed.func_ea)
    ref_index = MbaBlockIdentityIndex.from_flow_graph(
        generation=1,
        native_key=base.route_evidence.native_key,
        flow_graph=source,
        session_id="logical-dag-public",
    )
    refs = dict(ref_index.plan_refs_by_serial())
    logical_exit = refs[5]
    endpoint = route.SemanticLogicalDagEndpoint(
        route.SemanticDagEndpointKind.FUNCTION_EXIT,
        5,
        **({
            "session_id": logical_exit.session_id,
            "proxy_token": logical_exit.proxy_token,
            "version": logical_exit.version,
        } | (endpoint_override or {})),
    )
    dag = route.DecisionDagRouteWitness(
        state, 7, dag_entry, blocks[dag_entry].start_ea,
        (dag_entry,), (blocks[dag_entry].start_ea,),
        (
            route.DecisionDagComparisonWitness(
                dag_entry,
                RouteComparison(dag_entry, "jz", 7, 4, 5),
                state,
            ),
        ),
        (),
    )
    bootstrap_witness = route.SemanticBootstrapRouteWitness(
        0, 1, blocks[1].start_ea, dag_entry, 4, state, 7, 4,
        (1, dag_entry, 4),
        (
            blocks[1].start_ea,
            blocks[dag_entry].start_ea,
            blocks[4].start_ea,
        ),
        (), dag,
    )
    fact = route.SemanticRouteFact(
        route.SemanticRouteFactKind.BOOTSTRAP
        if bootstrap else route.SemanticRouteFactKind.DECISION_DAG,
        dag_entry if bootstrap else 1,
        1,
        blocks[1].start_ea,
        7,
        4,
        blocks[dag_entry].start_ea if bootstrap else blocks[1].start_ea,
        blocks[4].start_ea,
        (1, dag_entry) if bootstrap else (1,),
        ((1, dag_entry),) if bootstrap else (),
        authority_id(("logical-dag-public-fact", bootstrap)),
        decision_dag_witness=dag,
        bootstrap_witness=bootstrap_witness if bootstrap else None,
    )
    context = route.CanonicalSemanticEvidenceProductionContext(
        base.route_evidence.native_key,
        1,
        authority_id(("logical-dag-public-group", bootstrap)),
        state,
        tuple(source.blocks.values()),
        tuple(
            (serial, ref.identity)
            for serial, ref in refs.items()
            if type(ref).__name__ == "NativeBlockRef"
        ),
        logical_endpoints_by_serial=((5, endpoint),),
        entry_serial=source.entry_serial,
    )
    produced = route.build_canonical_semantic_evidence((fact,), context)
    assert produced.abstention is None and produced.evidence is not None
    proof = produced.evidence.route_proofs[0]
    proposal = producer_api.build_proposal(
        plan_id=authority_id(("logical-dag-public-plan", bootstrap)),
        source=source,
        block_refs_by_serial=refs,
        source_generation=1,
        canonical_route_evidence=produced.evidence,
        selected_route_proof_ids=(proof.proof_id,),
        exact_state_effect_exclusions=(),
        dispatcher_entry_serial=1,
        dispatcher_member_serials=(1, dag_entry),
        authoritative_handler_serials=(4,),
        state_identity=state,
        use_def_witness=replace(
            base.use_def_witness,
            redirect_owner_refs=(refs[1],),
        ),
    )
    compiled = compile_patch_plan(
        [RedirectGoto(1, dag_entry, 4)],
        source,
        plan_id=proposal.plan_id,
        source_generation=1,
        block_refs_by_serial=refs,
    )
    plan = PatchPlan(
        plan_id=compiled.plan_id,
        snapshot_id=compiled.snapshot_id,
        source_maturity=compiled.source_maturity,
        source_generation=compiled.source_generation,
        steps=compiled.steps,
        new_blocks=compiled.new_blocks,
        relocation_map=compiled.relocation_map,
        execution_policy=compiled.execution_policy,
        metadata=compiled.metadata,
        semantic_contract=compiled.semantic_contract,
        source_coordinates=tuple((refs[serial], serial) for serial in sorted(refs)),
        unflatten_proposal=proposal,
    )
    manifest = canonical_redirect_manifest(plan)
    proposal = replace(
        proposal,
        use_def_witness=replace(
            proposal.use_def_witness,
            redirect_owner_refs=manifest.owner_refs,
            redirect_digest=manifest.digest,
        ),
    )
    plan = replace(plan, unflatten_proposal=proposal)
    materialization = route.CanonicalRouteMaterialization.capture(
        source, generation=1, phase=route.CanonicalRouteAssessmentPhase.SOURCE,
    )
    inventory = transaction_api._build_semantic_graph_inventory(
        source, proposal, plan, source=True,
        phase=model.UnflattenAuthorityPhase.PRODUCER_FORECAST,
        materialization=materialization,
    )
    return source, plan, proposal, inventory, materialization, endpoint


@pytest.mark.parametrize("bootstrap", (False, True), ids=("ordinary", "bootstrap"))
@pytest.mark.parametrize("endpoint_kind_name", ("zero_way", "stop"))
def test_public_source_bind_accepts_owned_logical_decision_dag_exit(
    bootstrap: bool, endpoint_kind_name: str,
):
    """Both selected producer proof families survive the public source bind."""
    from d810.transforms.unflatten_authority import bind, model

    _source, _plan, proposal, inventory, materialization, endpoint = (
        _logical_dag_source_bind_case(
            bootstrap=bootstrap,
            endpoint_kind_name=endpoint_kind_name,
        )
    )
    result = bind.bind_source_route_authority(
        proposal=proposal,
        source_inventory=inventory,
        source_materialization=materialization,
    )

    assert type(result) is model.SourceBoundRouteAuthorityAccepted
    assert any(
        item == endpoint
        for proof in result.authority.proposal.route_evidence.route_proofs
        for comparison in proof.state_dag.witness.comparisons
        for item in (comparison.true_target, comparison.false_target)
    )
    stop = next(row for row in inventory.blocks if row.serial == 6)
    assert stop.block_ref is None


def test_selected_logical_dag_exit_is_a_typed_route_endpoint_subject():
    """The selected route claim owns its logical leaf outside redirect targets."""
    from d810.transforms.unflatten_authority import model

    _source, _plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    (claim,) = tuple(
        item for item in proposal.claims
        if type(item) is model.EquivalentSemanticRouteClaim
    )

    logical_subjects = tuple(
        subject for subject in claim.dag_endpoint_subjects
        if type(subject.locator) is model.LogicalFunctionExitSubjectLocator
    )
    assert len(logical_subjects) == 1
    logical_subject = logical_subjects[0]
    assert logical_subject.kind is model.SemanticSubjectKind.BLOCK
    assert logical_subject.role is model.SemanticSubjectRole.SEMANTIC_DAG_ENDPOINT
    assert logical_subject.block_ref == next(
        ref for ref, serial in _plan.source_coordinates if serial == 5
    )
    assert logical_subject.anchor_ea is None
    assert logical_subject.locator.serial == 5
    assert logical_subject.locator.block_ref == logical_subject.block_ref
    assert logical_subject.locator in claim.retired_route_subject.locator.dag_endpoint_locators
    assert all(
        type(subject.locator) is model.BlockSubjectLocator
        for subject in claim.destination_subjects
    )


def test_patch_lineage_admits_exact_selected_logical_dag_endpoint():
    """A redirect may target the logical leaf sealed by its route claim."""
    from d810.transforms.plan import PatchRedirectGoto
    from d810.transforms.unflatten_authority import transaction_api

    _source, plan, _proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    refs_by_serial = {serial: ref for ref, serial in plan.source_coordinates}
    exact_logical_exit = refs_by_serial[5]
    redirect = plan.steps[0]
    assert type(redirect) is PatchRedirectGoto
    logical_target_plan = replace(
        plan,
        steps=(replace(redirect, new_target=exact_logical_exit),),
    )

    (fact,) = transaction_api._derive_patch_lineage_facts(
        inventory,
        logical_target_plan,
    )

    assert fact.step_type == "PatchRedirectGoto"
    assert fact.owner_ref == redirect.from_serial


def test_patch_lineage_admits_exact_source_logical_exit_without_route_claim():
    """The transaction binds an exact source ZERO_WAY exit as a coordinate."""
    from d810.transforms.cfg_transaction import LogicalBlockRef
    from d810.transforms.plan import PatchRedirectGoto
    from d810.transforms.unflatten_authority import model, transaction_api

    source, plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    redirect = plan.steps[0]
    assert type(redirect) is PatchRedirectGoto
    exact_logical_exit = next(
        ref for ref, serial in plan.source_coordinates if serial == 5
    )
    assert exact_logical_exit in inventory.serial_by_ref
    tampered_proposal = deepcopy(proposal)
    (tampered_route_claim,) = tuple(
        claim for claim in tampered_proposal.claims
        if type(claim) is model.EquivalentSemanticRouteClaim
    )
    object.__setattr__(
        tampered_route_claim,
        "dag_endpoint_subjects",
        (),
    )
    closure_removed_plan = replace(
        plan,
        steps=(replace(redirect, new_target=exact_logical_exit),),
        unflatten_proposal=tampered_proposal,
    )

    assert transaction_api._catalog_serials(
        source,
        tampered_proposal,
        closure_removed_plan,
    )[exact_logical_exit] == 5

    (fact,) = transaction_api._derive_patch_lineage_facts(
        inventory,
        closure_removed_plan,
    )

    assert fact.step_type == "PatchRedirectGoto"
    assert fact.owner_ref == redirect.from_serial


def test_source_catalog_admits_only_reciprocal_source_logical_stop():
    """A reciprocal source STOP is owned; the detached synthetic STOP is not."""
    from d810.transforms.unflatten_authority import evaluate, model, transaction_api

    source, plan, proposal, _inventory, materialization, _endpoint = (
        _logical_dag_source_bind_case(endpoint_kind_name="stop")
    )
    reciprocal_logical_stop = next(
        ref for ref, serial in plan.source_coordinates if serial == 5
    )
    tampered_proposal = deepcopy(proposal)
    object.__setattr__(tampered_proposal, "claims", ())
    unclaimed_plan = replace(plan, unflatten_proposal=tampered_proposal)

    catalog = transaction_api._catalog_serials(
        source,
        tampered_proposal,
        unclaimed_plan,
    )

    assert catalog[reciprocal_logical_stop] == 5
    assert 6 not in catalog.values()

    inventory = transaction_api._build_semantic_graph_inventory(
        source,
        tampered_proposal,
        unclaimed_plan,
        source=True,
        phase=model.UnflattenAuthorityPhase.PRODUCER_FORECAST,
        materialization=materialization,
    )
    logical_endpoint_subjects = tuple(
        subject
        for subject in inventory.subjects
        if subject.role is model.SemanticSubjectRole.SOURCE_LOGICAL_EXIT
        and type(subject.locator) is model.LogicalFunctionExitSubjectLocator
    )
    assert tuple(
        (subject.block_ref, subject.locator.serial)
        for subject in logical_endpoint_subjects
    ) == ((reciprocal_logical_stop, 5),)
    assert all(
        terminal.owner_ref != reciprocal_logical_stop
        for terminal in inventory.terminals
    )
    (logical_binding,) = tuple(
        binding
        for binding in inventory.bindings
        if binding.subject is logical_endpoint_subjects[0]
    )
    assert logical_binding.status is model.SubjectBindingStatus.UNIQUE
    assert logical_binding.serial == 5
    assert logical_binding.anchor_ea is None
    assert evaluate.REQUIRED_DIMENSIONS[
        (
            model.SemanticSubjectKind.BLOCK,
            model.SemanticSubjectRole.SOURCE_LOGICAL_EXIT,
        )
    ] == (model.SafetyDimension.IDENTITY_BINDING,)


def test_patch_lineage_rejects_unselected_reminted_logical_dag_endpoint():
    """A reminted logical endpoint is not selected route authority."""
    import re

    from d810.transforms.cfg_transaction import LogicalBlockRef
    from d810.transforms.plan import PatchRedirectGoto
    from d810.transforms.unflatten_authority import transaction_api

    _source, plan, _proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    redirect = plan.steps[0]
    assert type(redirect) is PatchRedirectGoto
    reminted_exit = LogicalBlockRef(
        plan.plan_id,
        "reminted-selected-logical-exit",
        1,
    )
    reminted_target_plan = replace(
        plan,
        steps=(replace(redirect, new_target=reminted_exit),),
    )

    with pytest.raises(
        ValueError,
        match=re.escape(
            "foreign to the source plan: step=0 kind=PatchRedirectGoto "
            "ref_position=2 ref_type=LogicalBlockRef source_member=False "
            "route_member=False structural_preimage=False serial_anchor=None@None "
            f"logical_ref={reminted_exit!r} source_coordinate_candidates=()"
        ),
    ):
        transaction_api._derive_patch_lineage_facts(
            inventory,
            reminted_target_plan,
        )


def test_selected_route_subject_closure_includes_native_dag_alias_members():
    """Patch lineage consumes every native member of the selected DAG proof."""
    from types import SimpleNamespace

    from d810.analyses.control_flow.semantic_route_evidence import (
        SemanticCorridorPoint,
    )
    from d810.transforms.unflatten_authority import transaction_api

    source, _plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    refs_by_serial = {
        serial: ref for ref, serial in _plan.source_coordinates
    }
    alias_source_ref = refs_by_serial[3]
    alias_target_ref = refs_by_serial[4]
    proof = proposal.route_evidence.route_proofs[0]
    assert proof.state_dag is not None
    alias = (
        SemanticCorridorPoint(
            alias_source_ref.identity, source.blocks[3].start_ea,
        ),
        SemanticCorridorPoint(
            alias_target_ref.identity, source.blocks[4].start_ea,
        ),
    )
    aliased_proof = replace(
        proof,
        state_dag=replace(
            proof.state_dag,
            witness=replace(proof.state_dag.witness, aliases=(alias,)),
        ),
    )
    selected_proposal = SimpleNamespace(
        claims=proposal.claims,
        route_evidence=SimpleNamespace(route_proofs=(aliased_proof,)),
        source_identity_catalog=proposal.source_identity_catalog,
    )

    route_refs = transaction_api._selected_route_subject_refs(selected_proposal)

    assert alias_source_ref in route_refs
    assert alias_target_ref in route_refs


def test_selected_route_subject_closure_includes_bootstrap_corridor_members():
    """Patch lineage consumes the selected proof's exact entry corridor."""
    from d810.transforms.unflatten_authority import transaction_api

    _source, plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case(bootstrap=True)
    )
    proof = proposal.route_evidence.route_proofs[0]
    assert proof.bootstrap is not None
    refs_by_identity = {
        ref.identity: ref
        for ref, _serial in plan.source_coordinates
        if hasattr(ref, "identity")
    }

    route_refs = transaction_api._selected_route_subject_refs(proposal)

    expected = {
        refs_by_identity[point.identity]
        for point in (
            proof.bootstrap.entry,
            proof.bootstrap.source,
            proof.bootstrap.owner,
            proof.bootstrap.dispatcher,
            *proof.bootstrap.corridor,
        )
    }
    assert expected <= route_refs


def test_selected_route_subject_closure_includes_distinct_route_owner():
    """The canonical delivery owner is part of the selected route closure."""
    from types import SimpleNamespace

    from d810.transforms.unflatten_authority import transaction_api

    source, plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    refs_by_serial = {
        serial: ref for ref, serial in plan.source_coordinates
    }
    owner_ref = refs_by_serial[3]
    proof = proposal.route_evidence.route_proofs[0]
    owned_proof = replace(
        proof,
        source_owner_identity=owner_ref.identity,
        source_owner_anchor_ea=source.blocks[3].start_ea,
    )
    selected_proposal = SimpleNamespace(
        claims=proposal.claims,
        route_evidence=SimpleNamespace(route_proofs=(owned_proof,)),
        source_identity_catalog=proposal.source_identity_catalog,
    )

    route_refs = transaction_api._selected_route_subject_refs(selected_proposal)

    assert owner_ref in route_refs


def test_projected_inventory_uniquely_binds_retained_logical_function_exit():
    """Projected preflight retains the one sealed logical DAG endpoint."""
    from d810.analyses.control_flow.semantic_route_evidence import (
        CanonicalRouteAssessmentPhase,
        CanonicalRouteMaterialization,
    )
    from d810.transforms.unflatten_authority import model, transaction_api

    source, plan, proposal, source_inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    projected_inventory = transaction_api._build_semantic_graph_inventory(
        source,
        proposal,
        plan,
        source=False,
        phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        source_subjects=source_inventory.subjects,
        materialization=CanonicalRouteMaterialization.capture(
            source,
            generation=1,
            phase=CanonicalRouteAssessmentPhase.PROJECTED,
        ),
    )

    logical_binding = next(
        binding
        for binding in projected_inventory.bindings
        if type(binding.subject.locator) is model.LogicalFunctionExitSubjectLocator
    )
    assert logical_binding.status is model.SubjectBindingStatus.UNIQUE
    assert logical_binding.block_ref == logical_binding.subject.locator.block_ref
    assert logical_binding.serial == logical_binding.subject.locator.serial
    assert logical_binding.anchor_ea is None
    assert logical_binding.native_instruction_eas == ()


def test_observed_inventory_uses_producer_endpoint_authority_for_missing_route_leaf():
    """Observed route loss is classified from the sealed producer endpoint.

    The candidate inventory carries the route subject but not the logical STOP
    coordinate.  It must therefore bind MISSING rather than treating its own
    sibling subject as proof of source ownership.
    """
    from d810.ir.flowgraph import FlowGraph
    from d810.transforms.unflatten_authority import model, transaction_api

    source, plan, proposal, source_inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    observed = FlowGraph(
        {
            **{serial: block for serial, block in source.blocks.items() if serial != 5},
            2: replace(source.blocks[2], succs=(4,)),
        },
        source.entry_serial,
        source.func_ea,
    )

    inventory = transaction_api._build_semantic_graph_inventory(
        observed,
        proposal,
        plan,
        source=False,
        phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
        source_subjects=source_inventory.subjects,
        source_inventory=source_inventory,
    )
    route_binding = next(
        binding
        for binding in inventory.bindings
        if binding.subject.role is model.SemanticSubjectRole.SEMANTIC_ROUTE_SOURCE
        and type(binding.subject.locator) is model.RouteSubjectLocator
        and any(
            type(member) is model.LogicalFunctionExitSubjectLocator
            for member in binding.subject.locator.dag_endpoint_members()
        )
    )
    assert route_binding.status is model.SubjectBindingStatus.MISSING


@pytest.mark.parametrize(
    "observed_mutation",
    (None, "endpoint_shape", "comparison_edge"),
    ids=("accepted", "endpoint-shape-drift", "comparison-edge-drift"),
)
def test_public_logical_dag_authority_lifecycle_closes_one_endpoint_authority(
    observed_mutation: str | None,
):
    """One logical endpoint is closed by prepare, bind, and observation.

    This deliberately uses only the transaction facade.  The selected
    ``SemanticDagEndpoint`` therefore has to survive the proposal, projected
    inventory, immutable prepared authority, live patch binding, and observed
    inventory as the same logical coordinate rather than as a native anchor.
    """
    from d810.analyses.control_flow.graph_checks import (
        check_effectful_reachability_preserved,
        check_entry_reachability_not_collapsed,
        check_terminal_reachability_preserved,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.edit_simulator import project_post_state
    from d810.transforms.cfg_transaction import CfgProjection, TransactionAttemptId
    from d810.transforms.unflatten_authority import model, transaction_api
    from d810.transforms.unflatten_authority.gates import GenericCfgGateBundle

    source, plan, proposal, _inventory, _materialization, endpoint = (
        _logical_dag_source_bind_case()
    )
    attempt = TransactionAttemptId(
        plan.plan_id,
        "logical-dag-public",
        1,
        authority_id(("logical-dag-public-attempt", plan.plan_id)),
    )
    projected = project_post_state(source, plan)
    gates = GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=projected),
        check_effectful_reachability_preserved(source, post_cfg=projected),
        check_effectful_reachability_preserved(source, post_cfg=projected),
        check_terminal_reachability_preserved(source, post_cfg=projected),
    )
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=attempt,
        generic_gates=gates,
    )
    assert type(preparation) is model.UnflattenAuthorityPreparationAccepted
    prepared = preparation.prepared
    assert prepared is not None
    (claim,) = tuple(
        item for item in proposal.claims
        if type(item) is model.EquivalentSemanticRouteClaim
    )
    assert claim.dag_endpoint_subjects
    endpoint_subject_ids = tuple(
        subject.subject_id for subject in claim.dag_endpoint_subjects
    )
    route_payloads = tuple(
        item.payload
        for item in prepared.projected_case.evidence
        if type(item.payload) is model.SemanticRouteEvidencePayload
    )
    assert route_payloads
    assert all(
        payload.dag_endpoint_subject_ids == endpoint_subject_ids
        for payload in route_payloads
    )
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_flow_graph(
        generation=attempt.generation,
        maturity=None,
        native_key=proposal.source_identity_catalog.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=attempt.session_id,
        flow_graph=source,
    )
    assert dict(index.plan_refs_by_serial()) == {
        serial: ref for ref, serial in refs
    }
    index.begin_transaction(attempt, quantity=len(source.blocks))
    binding = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, attempt).bound_plan,
    )
    assert binding.authority is not None
    observed_graph = projected
    if observed_mutation is not None:
        from d810.ir.flowgraph import BlockKind, FlowGraph

        if observed_mutation == "endpoint_shape":
            changed_blocks = {
                **projected.blocks,
                5: replace(
                    projected.blocks[5],
                    succs=(3,),
                    kind=BlockKind.ONE_WAY,
                ),
            }
        else:
            changed_blocks = {
                **projected.blocks,
                2: replace(projected.blocks[2], succs=(3, 5)),
            }
        observed_graph = FlowGraph(
            changed_blocks, projected.entry_serial, projected.func_ea,
        )
    observed_gates = GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=observed_graph),
        check_effectful_reachability_preserved(source, post_cfg=observed_graph),
        check_effectful_reachability_preserved(source, post_cfg=observed_graph),
        check_terminal_reachability_preserved(source, post_cfg=observed_graph),
    )
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=binding.authority,
        observed=observed_graph,
        observed_generation=attempt.generation,
        generic_gates=observed_gates,
        observed_patch_binding=observed_patch_binding_for_test(binding.authority),
    )
    if observed_mutation is not None:
        assert not observed.accepted
        assert observed.reason is model.UnflattenAuthorityReason.LIVE_BINDING_FAILED
        return
    assert observed.accepted
    assert observed.observed_acceptance is not None
    assert observed.observed_acceptance.bound_authority is binding.authority
    assert any(
        item == endpoint
        for proof in binding.authority.prepared.proposal.route_evidence.route_proofs
        for comparison in proof.state_dag.witness.comparisons
        for item in (comparison.true_target, comparison.false_target)
    )


def test_observed_logical_endpoint_occurrence_rebinds_exact_plan_owned_sink():
    """One prepared logical target may move without changing its identity."""
    from d810.ir.flowgraph import FlowGraph, MopSnapshot, OperandKind
    from d810.transforms.plan import PatchRedirectGoto
    from d810.transforms.unflatten_authority import bind, model, transaction_api
    from d810.transforms.unflatten_authority.proposal import (
        canonical_redirect_manifest,
    )

    source, plan, proposal, source_inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    refs_by_serial = {
        serial: ref for ref, serial in plan.source_coordinates
    }
    logical_ref = refs_by_serial[5]
    redirect = plan.steps[0]
    assert type(redirect) is PatchRedirectGoto
    logical_plan = replace(
        plan,
        steps=(replace(redirect, new_target=logical_ref),),
    )
    manifest = canonical_redirect_manifest(logical_plan)
    proposal = replace(
        proposal,
        use_def_witness=replace(
            proposal.use_def_witness,
            redirect_owner_refs=manifest.owner_refs,
            redirect_digest=manifest.digest,
        ),
    )
    logical_plan = replace(logical_plan, unflatten_proposal=proposal)

    def retarget(block, target_serial):
        tail = replace(
            block.insn_snapshots[-1],
            d=MopSnapshot(kind=OperandKind.BLOCK, block_ref=target_serial),
            operands=(MopSnapshot(kind=OperandKind.BLOCK, block_ref=target_serial),),
            operand_slots=((
                "d", MopSnapshot(kind=OperandKind.BLOCK, block_ref=target_serial),
            ),),
        )
        return replace(
            block,
            succs=(target_serial,),
            insn_snapshots=(*block.insn_snapshots[:-1], tail),
        )

    projected_blocks = {
        **source.blocks,
        1: retarget(source.blocks[1], 5),
        2: replace(source.blocks[2], preds=()),
        5: replace(source.blocks[5], preds=(1, 2)),
    }
    projected = FlowGraph(
        projected_blocks, source.entry_serial, source.func_ea,
    )
    projected_inventory = transaction_api._build_semantic_graph_inventory(
        projected,
        proposal,
        logical_plan,
        source=False,
        phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        source_subjects=source_inventory.subjects,
        source_inventory=source_inventory,
    )

    observed_serial = 127
    observed_blocks = {
        **{
            serial: block
            for serial, block in projected.blocks.items()
            if serial != 5
        },
        1: retarget(projected.blocks[1], observed_serial),
        2: replace(
            projected.blocks[2],
            succs=tuple(
                observed_serial if serial == 5 else serial
                for serial in projected.blocks[2].succs
            ),
        ),
        observed_serial: replace(
            projected.blocks[5], serial=observed_serial,
        ),
    }
    observed = FlowGraph(
        observed_blocks, projected.entry_serial, projected.func_ea,
    )
    serial_by_ref = transaction_api._projected_serials(
        observed,
        proposal,
        plan=logical_plan,
        phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
    )
    occurrence = transaction_api._resolve_observed_logical_endpoint_occurrences(
        blocks=observed.blocks,
        plan=logical_plan,
        serial_by_ref=serial_by_ref,
        projected_inventory=projected_inventory,
    )

    assert occurrence == (
        model.ObservedLogicalEndpointOccurrence(
            logical_ref=logical_ref,
            projected_serial=5,
            observed_serial=observed_serial,
            owner_ref=refs_by_serial[1],
            predecessor_refs=(refs_by_serial[1], refs_by_serial[2]),
        ),
    )
    bind._validate_observed_logical_endpoint_occurrence(occurrence[0])
    with pytest.raises(ValueError, match="not minted"):
        bind._validate_observed_logical_endpoint_occurrence(
            model.ObservedLogicalEndpointOccurrence(
                logical_ref=logical_ref,
                projected_serial=5,
                observed_serial=observed_serial,
                owner_ref=refs_by_serial[1],
                predecessor_refs=(refs_by_serial[1], refs_by_serial[2]),
            ),
        )

    foreign_target = MopSnapshot(kind=OperandKind.BLOCK, block_ref=999)
    contradictory_owner = replace(
        observed.blocks[1],
        insn_snapshots=(
            *observed.blocks[1].insn_snapshots[:-1],
            replace(
                observed.blocks[1].insn_snapshots[-1],
                l=foreign_target,
            ),
        ),
    )
    assert not transaction_api._is_exact_unconditional_goto_to(
        contradictory_owner, observed_serial,
    )

    hidden_predecessor_blocks = {
        **observed.blocks,
        6: replace(observed.blocks[6], succs=(observed_serial,)),
    }
    assert transaction_api._resolve_observed_logical_endpoint_occurrences(
        blocks=hidden_predecessor_blocks,
        plan=logical_plan,
        serial_by_ref=serial_by_ref,
        projected_inventory=projected_inventory,
    ) == ()

    malformed_sink_blocks = {
        **observed.blocks,
        observed_serial: replace(
            observed.blocks[observed_serial],
            kind=observed.blocks[1].kind,
            succs=(3,),
        ),
    }
    assert transaction_api._resolve_observed_logical_endpoint_occurrences(
        blocks=malformed_sink_blocks,
        plan=logical_plan,
        serial_by_ref=serial_by_ref,
        projected_inventory=projected_inventory,
    ) == ()


def test_logical_clone_catalog_ref_is_not_labeled_as_function_exit() -> None:
    """Logical refs also name native clone occurrences; they are not exits."""
    from d810.transforms.cfg_transaction import LogicalBlockRef

    _source, plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    logical_ref = LogicalBlockRef("session", "clone", 1)
    catalog = model.SourceIdentityCatalog(
        proposal.source_identity_catalog.native_key,
        proposal.source_identity_catalog.generation,
        (*proposal.source_identity_catalog.blocks,
         model.SourceBlockIdentityWitness(logical_ref, 0x1004, (0x1004,))),
    )
    proposal = replace(proposal, source_identity_catalog=catalog)
    source_serials = {
        **dict(plan.source_coordinates),
        logical_ref: 99,
    }

    subjects = transaction_api._inventory_subjects(
        proposal,
        source_serials,
        (),
        (),
        plan,
    )

    assert not any(
        subject.role is model.SemanticSubjectRole.SOURCE_LOGICAL_EXIT
        and subject.block_ref == logical_ref
        for subject in subjects
    )


def test_projected_serials_exclude_unsealed_or_malformed_logical_stops():
    """Only the selected, sealed, exact logical exit survives projection."""
    from d810.ir.flowgraph import BlockKind, FlowGraph
    from d810.transforms.cfg_transaction import LogicalBlockRef
    from d810.transforms.unflatten_authority import transaction_api

    source, plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    logical_ref = next(ref for ref, serial in plan.source_coordinates if serial == 5)
    assert transaction_api._projected_serials(source, proposal, plan=plan)[logical_ref] == 5

    malformed = FlowGraph(
        {**source.blocks, 5: replace(source.blocks[5], succs=(4,), kind=BlockKind.ONE_WAY)},
        source.entry_serial,
        source.func_ea,
    )
    assert logical_ref not in transaction_api._projected_serials(
        malformed, proposal, plan=plan,
    )

    unrelated = LogicalBlockRef("logical-dag-public", "unrelated-exit", 1)
    wrong_coordinate = replace(
        plan,
        source_coordinates=tuple(
            (unrelated if serial == 5 else ref, serial)
            for ref, serial in plan.source_coordinates
        ),
    )
    assert unrelated not in transaction_api._projected_serials(
        source, proposal, plan=wrong_coordinate,
    )

    wrong_serial = replace(
        plan,
        source_coordinates=tuple(
            (next(ref for ref, candidate in plan.source_coordinates if candidate == 6)
             if serial == 5 else logical_ref if serial == 6 else ref, serial)
            for ref, serial in plan.source_coordinates
        ),
    )
    assert logical_ref not in transaction_api._projected_serials(
        source, proposal, plan=wrong_serial,
    )


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("session_id", "reminted-logical-session"),
        ("proxy_token", "reminted-logical-token"),
        ("version", 2),
    ),
)
@pytest.mark.parametrize("endpoint_kind_name", ("zero_way", "stop"))
def test_public_source_bind_rejects_reminted_logical_endpoint_at_source_authority(
    field: str, value: object, endpoint_kind_name: str,
):
    """Graph-valid endpoint evidence still needs the live transaction identity."""
    from d810.transforms.unflatten_authority import bind, model

    _source, _plan, proposal, inventory, materialization, _endpoint = (
        _logical_dag_source_bind_case(
            endpoint_kind_name=endpoint_kind_name,
            endpoint_override={field: value},
        )
    )
    # The reminted proof is itself canonical; rejection must occur at the
    # transaction-owned source inventory comparison, not during ID minting.
    proposal.route_evidence.__post_init__()
    result = bind.bind_source_route_authority(
        proposal=proposal,
        source_inventory=inventory,
        source_materialization=materialization,
    )

    assert type(result) is model.SourceBoundRouteAuthorityRejected
    assert result.failures[0].stage is model.RouteRealizationFailureStage.SOURCE_AUTHORITY


def test_public_source_bind_rejects_unrelated_logical_coordinate():
    """Only the exact routed logical exit may be present beside the STOP row."""
    from d810.transforms.cfg_transaction import LogicalBlockRef
    from d810.transforms.unflatten_authority import model, transaction_api

    source, plan, proposal, _inventory, materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    unrelated = LogicalBlockRef("logical-dag-public", "unrelated", 1)
    malformed = replace(
        plan,
        source_coordinates=(
            *tuple((ref, serial) for ref, serial in plan.source_coordinates if serial != 5),
            (unrelated, 5),
        ),
    )
    with pytest.raises(ValueError, match="logical function-exit coordinate"):
        transaction_api._build_semantic_graph_inventory(
            source,
            proposal,
            malformed,
            source=True,
            phase=model.UnflattenAuthorityPhase.PRODUCER_FORECAST,
            materialization=materialization,
        )


def test_public_source_inventory_rejects_unselected_logical_zero_way_coordinate():
    """Only selected DAG evidence may mint an owned anchorless ZERO_WAY row."""
    from d810.ir.flowgraph import BlockKind, FlowGraph
    from d810.transforms.unflatten_authority import model, transaction_api

    source, plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    unselected = FlowGraph(
        {**source.blocks, 6: replace(source.blocks[6], kind=BlockKind.ZERO_WAY)},
        source.entry_serial,
        source.func_ea,
    )
    with pytest.raises(ValueError, match="unowned non-structural"):
        transaction_api._build_semantic_graph_inventory(
            unselected,
            proposal,
            plan,
            source=True,
            phase=model.UnflattenAuthorityPhase.PRODUCER_FORECAST,
        )


@pytest.mark.parametrize(
    "mutation",
    (None, "wrong_target", "foreign_source_origin", "unrelated_edge_loss"),
)
def test_observed_guarded_convert_to_goto_binds_backend_generated_tail(
    mutation: str | None,
    caplog,
) -> None:
    """Observed validation consumes the same fold after Hex-Rays m_goto mint."""

    from d810.analyses.control_flow.graph_checks import (
        check_effectful_reachability_preserved,
        check_entry_reachability_not_collapsed,
        check_terminal_reachability_preserved,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.ir.flowgraph import (
        BlockKind, FlowGraph, InsnKind, InsnSnapshot, MopSnapshot, OperandKind,
    )
    from d810.ir.semantics import ControlTransferKind
    from d810.transforms.cfg_transaction import CfgProjection
    from d810.transforms.unflatten_authority import model, transaction_api
    from d810.transforms.unflatten_authority.gates import GenericCfgGateBundle
    from tests.unit.transforms.unflatten_authority import test_bind

    values = test_bind._compiler_guarded_convert_to_goto_case(
        include_graphs=True,
    )
    plan, attempt, source, projected = values[1], values[5], values[6], values[7]
    projected_gates = GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=projected),
        check_effectful_reachability_preserved(source, post_cfg=projected),
        check_effectful_reachability_preserved(source, post_cfg=projected),
        check_terminal_reachability_preserved(source, post_cfg=projected),
    )
    prepared = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=attempt,
        generic_gates=projected_gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=attempt.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=attempt.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(attempt, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, attempt).bound_plan,
    ).authority
    assert authority is not None

    folded_serial = dict(plan.source_coordinates)[plan.steps[0].block_serial]
    folded = projected.blocks[folded_serial]
    backend_target = folded.succs[0]
    if mutation == "wrong_target":
        backend_target = next(
            target for target in source.blocks[folded_serial].succs
            if target != folded.succs[0]
        )
    backend_goto = InsnSnapshot(
        opcode=55,
        raw_opcode=55,
        ea=source.func_ea,
        native_ea=(
            source.blocks[7].insn_snapshots[0].ea
            if mutation == "foreign_source_origin" else None
        ),
        operands=(),
        l=MopSnapshot(kind=OperandKind.BLOCK, block_ref=backend_target),
        kind=InsnKind.GOTO,
        control_transfer_kind=ControlTransferKind.GOTO,
    )
    observed = FlowGraph(
        {
            **projected.blocks,
            folded_serial: replace(
                folded,
                insn_snapshots=(*folded.insn_snapshots[:-1], backend_goto),
                tail_opcode=backend_goto.opcode,
                raw_tail_opcode=backend_goto.raw_opcode,
                tail_kind=InsnKind.GOTO,
            ),
        },
        projected.entry_serial,
        projected.func_ea,
    )
    if mutation == "unrelated_edge_loss":
        # Route the entry through the source-catalog-only discarded block so
        # every generic reachability gate remains green while the unrelated
        # semantic predecessor edge 7 -> folded_serial is removed.  Edges
        # incident to block 2 do not masquerade as route-role topology.
        observed = FlowGraph(
            {
                **observed.blocks,
                7: replace(observed.blocks[7], succs=(2,)),
                2: replace(
                    observed.blocks[2],
                    kind=BlockKind.ONE_WAY,
                    preds=(7,),
                    succs=(folded_serial,),
                ),
                folded_serial: replace(
                    observed.blocks[folded_serial], preds=(2,),
                ),
            },
            observed.entry_serial,
            observed.func_ea,
        )
    observed_gates = GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=observed),
        check_effectful_reachability_preserved(source, post_cfg=observed),
        check_effectful_reachability_preserved(source, post_cfg=observed),
        check_terminal_reachability_preserved(source, post_cfg=observed),
    )
    if mutation == "unrelated_edge_loss":
        assert observed_gates.entry.passed
        assert observed_gates.effectful_raw.passed
        assert observed_gates.effectful_effective.passed
        assert observed_gates.terminal.passed

    with caplog.at_level(
        "WARNING",
        logger="d810.transforms.unflatten_authority.transaction_api",
    ):
        verdict = transaction_api.revalidate_observed_unflatten_authority(
            authority=authority,
            observed=observed,
            observed_generation=attempt.generation,
            generic_gates=observed_gates,
            observed_patch_binding=observed_patch_binding_for_test(authority),
        )

    if mutation in {
        "wrong_target", "foreign_source_origin", "unrelated_edge_loss",
    }:
        assert not verdict.accepted
        if mutation in {"wrong_target", "foreign_source_origin"}:
            assert verdict.reason is (
                model.UnflattenAuthorityReason.LIVE_BINDING_FAILED
            )
        else:
            assert any(
                item.key.dimension is model.SafetyDimension.TOPOLOGY_INTEGRITY
                and item.state is model.ObligationState.VIOLATED
                for item in verdict.failed_obligations
            )
        if mutation == "unrelated_edge_loss":
            assert any(
                "observed authority first failure dimension=" in record.getMessage()
                and " state=" in record.getMessage()
                and " subject=" in record.getMessage()
                for record in caplog.records
            )
        return

    failed = tuple(
        (
            item.key.subject.kind.value,
            item.key.subject.role.value,
            item.key.subject.anchor_ea,
            item.key.dimension.value,
            item.state.value,
        )
        for item in verdict.failed_obligations
    )
    assert verdict.accepted, (verdict.reason, failed)


def test_direct_observed_validation_retains_one_exact_observed_authority_result():
    """A Direct observed pass closes the bound/projected occurrences once."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    assert preparation.prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    binding = transaction_api.bind_prepared_unflatten_authority(
        prepared=preparation.prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    )
    assert binding.authority is not None

    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=binding.authority,
        observed=projected,
        observed_generation=fixture.attempt_id.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(binding.authority),
    )

    accepted = observed.observed_acceptance
    assert accepted.bound_authority is binding.authority
    assert accepted.projected_ledger is preparation.prepared.projected_loss_ledger
    assert accepted.observed_case is observed.safety_case
    assert accepted.observed_ledger.case is accepted.observed_case
    assert accepted.delta.projected_ledger_id == accepted.projected_ledger.ledger_id
    assert accepted.delta.observed_ledger_id == accepted.observed_ledger.ledger_id


@pytest.mark.parametrize(
    ("failure_stage", "error_type"),
    (
        ("bound_authority_validation", TypeError),
        ("bound_patch_plan_validation", ValueError),
        ("observed_helper_bindings", AttributeError),
        ("observed_inventory", ValueError),
        ("observed_input_derivation", TypeError),
        ("authority_type", TypeError),
    ),
)
def test_observed_live_binding_failure_logs_its_stage_and_cause(
    monkeypatch, caplog, failure_stage, error_type,
):
    """A live binding failure remains fail-closed with an actionable warning."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import model, transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    assert preparation.prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    binding = transaction_api.bind_prepared_unflatten_authority(
        prepared=preparation.prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    )
    assert binding.authority is not None
    observed_identity = {}

    def raise_live_binding_failure(*_args, **_kwargs):
        if failure_stage == "observed_input_derivation":
            observed_identity["candidate_fingerprint"] = _args[1].graph_fingerprint
        raise error_type("controlled observed live binding failure")

    if failure_stage == "bound_authority_validation":
        monkeypatch.setattr(
            model.BoundUnflattenAuthority,
            "__post_init__",
            raise_live_binding_failure,
        )
    elif failure_stage == "bound_patch_plan_validation":
        monkeypatch.setattr(
            transaction_api,
            "revalidate_bound_patch_plan_against_prepared",
            raise_live_binding_failure,
        )
    elif failure_stage == "observed_helper_bindings":
        monkeypatch.setattr(
            transaction_api,
            "_observed_helper_serial_bindings",
            raise_live_binding_failure,
        )
    elif failure_stage == "observed_inventory":
        monkeypatch.setattr(
            transaction_api,
            "_build_semantic_graph_inventory",
            raise_live_binding_failure,
        )
    elif failure_stage == "observed_input_derivation":
        monkeypatch.setattr(
            transaction_api,
            "_derive_inputs",
            raise_live_binding_failure,
        )

    authority = object() if failure_stage == "authority_type" else binding.authority
    expected_message = (
        "expected BoundUnflattenAuthority, got object"
        if failure_stage == "authority_type"
        else "controlled observed live binding failure"
    )

    with caplog.at_level("WARNING", logger="d810.transforms.unflatten_authority.transaction_api"):
        verdict = transaction_api.revalidate_observed_unflatten_authority(
            authority=authority,
            observed=projected,
            observed_generation=fixture.attempt_id.generation,
            generic_gates=gates,
            observed_patch_binding=observed_patch_binding_for_test(binding.authority),
        )

    assert verdict.reason is model.UnflattenAuthorityReason.LIVE_BINDING_FAILED
    if failure_stage in {
        "bound_authority_validation",
        "bound_patch_plan_validation",
        "observed_helper_bindings",
        "authority_type",
    }:
        assert verdict.authority_id is None
        assert verdict.binding_id is None
        assert verdict.candidate_fingerprint == (
            transaction_api._unavailable_candidate_fingerprint(
                "observed-live-binding"
            )
        )
    elif failure_stage == "observed_inventory":
        assert verdict.authority_id == binding.authority.prepared.authority_id
        assert verdict.binding_id == binding.authority.binding_id
        assert verdict.candidate_fingerprint == (
            transaction_api._unavailable_candidate_fingerprint(
                "observed-inventory"
            )
        )
    else:
        assert verdict.authority_id == binding.authority.prepared.authority_id
        assert verdict.binding_id == binding.authority.binding_id
        assert verdict.candidate_fingerprint == observed_identity["candidate_fingerprint"]
    assert any(
        f"stage={failure_stage}" in record.getMessage()
        and f"cause={error_type.__name__}: {expected_message}"
        in record.getMessage()
        for record in caplog.records
    )


def test_observed_validation_does_not_recursively_replay_sealed_projected_case(
    monkeypatch,
):
    """Observation validates its new case, not the already-sealed projected tree."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import model, transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    prepared = preparation.prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None

    original = model.SemanticSafetyCase.__post_init__
    projected_replays = 0
    observed_validations = 0

    def counted(case):
        nonlocal projected_replays, observed_validations
        if case is prepared.projected_case:
            projected_replays += 1
        else:
            observed_validations += 1
        return original(case)

    monkeypatch.setattr(model.SemanticSafetyCase, "__post_init__", counted)
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=projected,
        observed_generation=fixture.attempt_id.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert observed.accepted
    assert projected_replays == 0
    # One construction validation and one unified ledger-gate validation.
    # Case-ID sealing and row construction compose exact sealed occurrences;
    # neither may replay the complete observed tree.
    assert observed_validations == 2


def test_direct_observed_route_rewrite_preserves_anchor_subset_structurally():
    """A sealed route rewrite owns live removal of its replaced transfer origin."""
    from d810.analyses.control_flow.graph_checks import (
        check_effectful_reachability_preserved,
        check_entry_reachability_not_collapsed,
        check_terminal_reachability_preserved,
    )
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.ir.flowgraph import FlowGraph
    from d810.transforms.unflatten_authority import model, transaction_api
    from d810.transforms.unflatten_authority.gates import GenericCfgGateBundle

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    assert preparation.prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=preparation.prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None

    owner = projected.blocks[0]
    synthetic_goto = replace(
        owner.insn_snapshots[-1],
        ea=0x6000,
        native_ea=0x6000,
        l=replace(owner.insn_snapshots[-1].l, block_ref=owner.succs[0]),
    )
    observed = FlowGraph(
        {
            **projected.blocks,
            0: replace(
                owner,
                insn_snapshots=(owner.insn_snapshots[0], synthetic_goto),
            ),
        },
        projected.entry_serial,
        projected.func_ea,
    )
    observed_gates = GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=observed),
        check_effectful_reachability_preserved(source, post_cfg=observed),
        check_effectful_reachability_preserved(source, post_cfg=observed),
        check_terminal_reachability_preserved(source, post_cfg=observed),
    )

    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=observed,
        observed_generation=fixture.attempt_id.generation,
        generic_gates=observed_gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert verdict.accepted, verdict.failed_obligations
    assert verdict.safety_case is not None
    owner_subject = next(
        subject for subject in verdict.safety_case.subjects
        if subject.role is model.SemanticSubjectRole.SOURCE_CATALOG_BLOCK
        and subject.block_ref == plan.steps[0].from_serial
    )
    structural = next(
        cell for cell in verdict.safety_case.obligation_index.cells
        if cell.key.subject == owner_subject
        and cell.key.dimension is model.SafetyDimension.STRUCTURAL_ACCOUNTING
    )
    assert structural.state is model.ObligationState.SATISFIED


def test_direct_observed_validation_uses_one_inventory_without_reassessment(monkeypatch):
    """Breaking the old assessor cannot affect a bound Direct observation."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    prepared = transaction_api.prepare_unflatten_authority(
        source=source, projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan, attempt_id=fixture.attempt_id, generic_gates=gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation, maturity=None,
        native_key=refs[0][0].identity.native_key, snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None
    original_inventory = transaction_api._build_semantic_graph_inventory
    observed_inventory_calls = []

    def inventory(*args, **kwargs):
        if kwargs.get("phase").value == "observed_post_apply":
            observed_inventory_calls.append(args)
        return original_inventory(*args, **kwargs)

    monkeypatch.setattr(transaction_api, "_build_semantic_graph_inventory", inventory)
    assert not hasattr(transaction_api, "route_model")
    assert not hasattr(transaction_api, "assess_canonical_route")
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority, observed=projected,
        observed_generation=fixture.attempt_id.generation, generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )
    assert observed.accepted
    assert len(observed_inventory_calls) == 1


def test_direct_observed_validation_never_replays_preparation_claim_derivation(monkeypatch):
    """Observed authority consumes sealed preparation facts, never planner replay."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import transaction_api

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    prepared = transaction_api.prepare_unflatten_authority(
        source=source, projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan, attempt_id=fixture.attempt_id, generic_gates=gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation, maturity=None,
        native_key=refs[0][0].identity.native_key, snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None

    def forbidden(*_args, **_kwargs):
        raise AssertionError("observed authority replayed preparation work")

    monkeypatch.setattr(transaction_api, "_derive_transaction_facts", forbidden)
    monkeypatch.setattr(transaction_api, "_derive_patch_lineage_relations", forbidden)
    monkeypatch.setattr(
        transaction_api.authority_bind,
        "bind_retired_dispatcher_infrastructure_claim",
        forbidden,
    )
    monkeypatch.setattr(
        transaction_api.authority_bind, "bind_terminal_cycle_break_claim", forbidden,
    )
    monkeypatch.setattr(
        transaction_api.authority_bind, "bind_corridor_coverage_forecast", forbidden,
    )

    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority, observed=projected,
        observed_generation=fixture.attempt_id.generation, generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )
    assert observed.accepted


def test_direct_observed_gate_consumes_one_exact_ledger_once(monkeypatch):
    """Observed validation consumes its accepted ledger occurrence once."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority import gates, transaction_api

    fixture, source, plan, projected, generic_gates = _c1_direct_preparation_case()
    prepared = transaction_api.prepare_unflatten_authority(
        source=source, projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan, attempt_id=fixture.attempt_id, generic_gates=generic_gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation, maturity=None,
        native_key=refs[0][0].identity.native_key, snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None
    seen = []
    original = gates.validate_projected_loss_ledger
    def wrapped(ledger, case):
        seen.append(ledger)
        return original(ledger, case)
    monkeypatch.setattr(gates, "validate_projected_loss_ledger", wrapped)
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority, observed=projected,
        observed_generation=fixture.attempt_id.generation, generic_gates=generic_gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )
    assert observed.accepted
    assert seen == [observed.observed_acceptance.observed_ledger]


def test_transaction_phases_own_distinct_closed_canonical_sessions(monkeypatch):
    """Preparation seals its inventories once; observation starts fresh."""

    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.unflatten_authority.canonical_session import (
        CanonicalSessionPhase,
        active_canonical_session,
    )

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    seen = []
    builder = transaction_api._build_semantic_graph_inventory

    def capture_session(*args, **kwargs):
        seen.append((kwargs["phase"], active_canonical_session()))
        return builder(*args, **kwargs)

    monkeypatch.setattr(
        transaction_api, "_build_semantic_graph_inventory", capture_session,
    )
    prepared = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    ).authority
    assert authority is not None
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=projected,
        observed_generation=fixture.attempt_id.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )
    assert observed.accepted

    assert [phase for phase, _session in seen] == [
        model.UnflattenAuthorityPhase.PRODUCER_FORECAST,
        model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
    ]
    projected_session = seen[0][1]
    assert projected_session is seen[1][1]
    assert projected_session.phase is CanonicalSessionPhase.PROJECTED_PREPARATION
    # Each constructor still computes the supplied digest plus the strict
    # public dataclass digest check.  The session removes later consumers'
    # replays; internal single-digest minting remains a separate plan step.
    assert projected_session.metrics.inventory_validations == 4
    observed_session = seen[2][1]
    assert observed_session is not projected_session
    assert observed_session.phase is CanonicalSessionPhase.OBSERVED_REVALIDATION
    assert projected_session.closed and observed_session.closed
    assert active_canonical_session() is None


def _prepared_lowered_conditional_observed_case(*, unrelated_same_owner_site=False):
    """Prepare the RF-1 fixture through the public observed boundary once."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.ir.flowgraph import BlockKind
    from d810.analyses.control_flow.graph_checks import (
        check_effectful_reachability_preserved,
        check_entry_reachability_not_collapsed,
        check_terminal_reachability_preserved,
    )
    from d810.transforms.unflatten_authority import transaction_api, model
    from tests.unit.transforms.unflatten_authority import test_bind

    fixture = test_bind._task_15_lowered_conditional_vertical_case(
        include_graph=True,
        separate_terminal=True,
        unrelated_same_owner_site=unrelated_same_owner_site,
    )
    source, plan, projected, attempt = (
        fixture.source_graph, fixture.plan, fixture.projected_graph, fixture.attempt_id,
    )
    from d810.transforms.plan import PatchRedirectGoto
    from d810.transforms.unflatten_authority.proposal import canonical_redirect_manifest
    plan = replace(plan, snapshot_id=authority_id(("c3-lowered", plan.plan_id)))
    refs_by_serial = dict((serial, ref) for ref, serial in plan.source_coordinates)
    plan = replace(plan, steps=(*plan.steps, PatchRedirectGoto(
        refs_by_serial[0], refs_by_serial[1], refs_by_serial[1],
    )))
    manifest = canonical_redirect_manifest(plan)
    plan = replace(plan, unflatten_proposal=replace(plan.unflatten_proposal, use_def_witness=replace(plan.unflatten_proposal.use_def_witness, redirect_owner_refs=manifest.owner_refs, redirect_digest=manifest.digest)))
    raw = check_effectful_reachability_preserved(source, post_cfg=projected)
    gates = transaction_api.GenericCfgGateBundle(
        check_entry_reachability_not_collapsed(source, post_cfg=projected), raw, raw,
        check_terminal_reachability_preserved(source, post_cfg=projected),
    )
    prepared = transaction_api.prepare_unflatten_authority(
        source=source, projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan, attempt_id=attempt, generic_gates=gates,
    ).prepared
    assert prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=attempt.generation, maturity=None, native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id, session_id=attempt.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(attempt, quantity=len(source.blocks))
    authority = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared, patch_binding=bind_patch_plan(plan, index, attempt).bound_plan,
    ).authority
    assert authority is not None
    return source, projected, attempt, authority


def _lowered_conditional_observed_helper_case(*, valid_helper: bool):
    """Materialize RF-1's portable false arm through one backend helper.

    The projected RF-1 relation is the portable ``F -> {false, true}``
    conditional.  Hex-Rays may instead retain the false arm through a fresh,
    ownerless helper: ``F -> {H, true}``, ``H -> false``.  This helper has no
    source identity, so the observed transaction must accept it only through
    the sealed lower-conditional realization and its exact patch fact.
    """
    from d810.ir.flowgraph import BlockKind, BlockSnapshot, FlowGraph, InsnKind, InsnSnapshot, MopSnapshot, OperandKind

    source, projected, attempt, authority = _prepared_lowered_conditional_observed_case()
    # Native insertion shifts every following serial.  Model that real backend
    # coordinate change rather than using a non-adjacent synthetic helper.
    renumber = {0: 0, 1: 2, 2: 3, 3: 4, 4: 5}
    helper_serial, feeder_serial, false_serial, true_serial = 1, 0, 4, 3
    badaddr = 0xFFFFFFFFFFFFFFFF
    helper_target = false_serial if valid_helper else 4
    helper = BlockSnapshot(
        helper_serial,
        0,
        (false_serial,),
        (feeder_serial,),
        0,
        badaddr,
        (
            InsnSnapshot(
                55,
                badaddr,
                (),
                d=MopSnapshot(kind=OperandKind.BLOCK, block_ref=helper_target),
                kind=InsnKind.GOTO,
                raw_opcode=55 if valid_helper else 0,
            ),
        ),
        tail_opcode=55,
        kind=BlockKind.ONE_WAY,
        tail_kind=InsnKind.GOTO,
        raw_tail_opcode=55 if valid_helper else 0,
    )
    def remap_operand(operand):
        if operand is None or operand.kind is not OperandKind.BLOCK:
            return operand
        return replace(operand, block_ref=renumber.get(operand.block_ref, operand.block_ref))

    remapped = {
        renumber[serial]: replace(
            block,
            serial=renumber[serial],
            succs=tuple(renumber[item] for item in block.succs),
            preds=tuple(renumber[item] for item in block.preds),
            insn_snapshots=tuple(replace(
                item,
                l=remap_operand(item.l), r=remap_operand(item.r),
                d=remap_operand(item.d),
            ) for item in block.insn_snapshots),
        )
        for serial, block in projected.blocks.items()
    }
    observed = FlowGraph(
        {
            **remapped,
            helper_serial: helper,
            feeder_serial: replace(
                remapped[feeder_serial],
                succs=(helper_serial, true_serial),
            ),
            false_serial: replace(
                remapped[false_serial],
                preds=(helper_serial, renumber[1]),
            ),
        },
        projected.entry_serial,
        projected.func_ea,
        metadata=projected.metadata,
    )
    return source, attempt, authority, observed


def test_observed_lowered_conditional_helper_reuses_sealed_route_relation() -> None:
    """RF-1 accepts only the exact lowered route represented by its receipt."""
    from d810.transforms.unflatten_authority import model, transaction_api

    source, attempt, authority, observed = _lowered_conditional_observed_helper_case(
        valid_helper=True,
    )
    (row,) = authority.prepared.projected_route_realization.rows
    assert type(row.relation) is model.LoweredConditionalRouteRealization
    assert row.plan_step_type is model.PatchStepKind.LOWER_CONDITIONAL

    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=observed,
        observed_generation=attempt.generation,
        generic_gates=_observed_gates(source, observed),
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert verdict.accepted, verdict.failed_obligations


def test_observed_lowered_conditional_rejects_missing_false_edge_without_valid_helper() -> None:
    """RF-1 must not excuse a lost false arm merely because its feeder lowered."""
    from d810.transforms.unflatten_authority import transaction_api

    source, attempt, authority, observed = _lowered_conditional_observed_helper_case(
        valid_helper=False,
    )
    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=observed,
        observed_generation=attempt.generation,
        generic_gates=_observed_gates(source, observed),
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert not verdict.accepted


def test_unrepresented_lowered_conditional_helper_mints_exact_transaction_occurrence() -> None:
    """A plan-bound conditional omitted from route rows still has one authority."""
    from d810.transforms.unflatten_authority import bind, model, transaction_api

    _source, _attempt, authority, observed = _lowered_conditional_observed_helper_case(
        valid_helper=True,
    )
    prepared = authority.prepared
    plan = authority.patch_binding.plan
    projected = prepared.source_inputs.candidate_inventory
    lower_step_index = next(
        index for index, step in enumerate(plan.steps)
        if type(step).__name__ == "PatchLowerConditionalStateTransition"
    )
    facts = tuple(
        fact for fact in prepared.source_inputs.patch_step_facts
        if fact.step_index == lower_step_index
    )
    observed_serial_by_ref = {
        ref: (serial if serial == 0 else serial + 1)
        for ref, serial in projected.serial_by_ref.items()
    }

    occurrences = transaction_api._mint_observed_lowered_conditional_topology_occurrences(
        blocks=observed.blocks,
        serial_by_ref=observed_serial_by_ref,
        projected_inventory=projected,
        realization=None,
        patch_facts=facts,
        plan=plan,
    )

    assert len(occurrences) == 1
    occurrence = occurrences[0]
    assert type(occurrence) is model.ObservedLoweredConditionalTopologyOccurrence
    assert occurrence.patch_fact is facts[0]
    assert occurrence.source_ref == plan.steps[lower_step_index].source_serial
    assert occurrence.false_target_ref == plan.steps[lower_step_index].false_target_serial
    assert occurrence.true_target_ref == plan.steps[lower_step_index].true_target_serial
    bind.validate_observed_lowered_conditional_topology_occurrence(occurrence)


def test_unrepresented_lowered_conditional_occurrence_rejects_non_synthetic_helper() -> None:
    """A real or malformed helper cannot borrow lowered-conditional authority."""
    from d810.transforms.unflatten_authority import transaction_api

    _source, _attempt, authority, observed = _lowered_conditional_observed_helper_case(
        valid_helper=False,
    )
    prepared = authority.prepared
    plan = authority.patch_binding.plan
    projected = prepared.source_inputs.candidate_inventory
    lower_step_index = next(
        index for index, step in enumerate(plan.steps)
        if type(step).__name__ == "PatchLowerConditionalStateTransition"
    )
    facts = tuple(
        fact for fact in prepared.source_inputs.patch_step_facts
        if fact.step_index == lower_step_index
    )
    observed_serial_by_ref = {
        ref: (serial if serial == 0 else serial + 1)
        for ref, serial in projected.serial_by_ref.items()
    }

    assert transaction_api._mint_observed_lowered_conditional_topology_occurrences(
        blocks=observed.blocks,
        serial_by_ref=observed_serial_by_ref,
        projected_inventory=projected,
        realization=None,
        patch_facts=facts,
        plan=plan,
    ) == ()


def test_lowered_conditional_observed_only_exact_loss_correlates_to_latent_binding():
    """An observed-only CALL loss consumes the projected latent exact authority."""
    from d810.transforms.unflatten_authority import transaction_api, model
    from d810.ir.flowgraph import BlockKind

    source, projected, attempt, authority = _prepared_lowered_conditional_observed_case()
    observed = _replace_observed_block_without_eas(
        projected, 3, {0x4001}, kind=BlockKind.ZERO_WAY,
    )
    assert tuple(item.ea for item in observed.blocks[3].insn_snapshots) == (0x4000, 0x4002)
    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority, observed=observed, observed_generation=attempt.generation,
        generic_gates=_observed_gates(source, observed),
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )
    assert verdict.accepted
    ledger = verdict.observed_acceptance.observed_ledger
    assert len(ledger.rows) == 1
    assert ledger.rows[0].kind is model.SemanticLossKind.EXACT_INFEASIBLE_EFFECT
    expected_claims = tuple(
        claim for claim in authority.prepared.source_inputs.claims
        if (
            type(claim) is model.ExactInfeasibleEffectClaim
            and type(claim.discarded_effect_subject.locator)
            is model.EffectSubjectLocator
            and claim.discarded_effect_subject.locator.owner_anchor_ea == 0x4000
            and claim.discarded_effect_subject.locator.instruction_ea == 0x4001
            and claim.discarded_effect_subject.locator.effect_kind
            is model.EffectSiteKind.CALL
        )
    )
    assert len(expected_claims) == 1
    (exact_claim,) = expected_claims
    # The fixture also carries another exact-effect claim.  Its ID must not
    # satisfy the observed-loss row merely because it has the same claim kind.
    assert all(
        claim.claim_id != exact_claim.claim_id
        for claim in authority.prepared.source_inputs.claims
        if (
            type(claim) is model.ExactInfeasibleEffectClaim
            and claim is not exact_claim
        )
    )
    assert ledger.rows[0].claim_ids == (exact_claim.claim_id,)
    effect_cell = next(
        cell for cell in verdict.safety_case.obligation_index.cells
        if cell.key == model.ObligationKey(
            exact_claim.discarded_effect_subject,
            model.SafetyDimension.EFFECT_PRESERVATION,
        )
    )
    assert effect_cell.state is model.ObligationState.SATISFIED
    assert any(
        item.rule is model.UnflattenJustificationRule.EXACT_INFEASIBLE_EFFECT_PROVEN
        and item.claim_id == exact_claim.claim_id
        for item in verdict.safety_case.justifications
        if item.conclusion == effect_cell.key
    )


def test_lowered_conditional_observed_unclaimed_same_owner_losses_reject_atomically(monkeypatch):
    """An exact CALL allowance cannot conceal a same-owner unclaimed STORE loss."""
    from d810.transforms.unflatten_authority import transaction_api, model
    from d810.ir.flowgraph import BlockKind

    source, projected, attempt, authority = _prepared_lowered_conditional_observed_case(
        unrelated_same_owner_site=True,
    )
    observed = _replace_observed_block_without_eas(
        projected, 3, {0x4001}, kind=BlockKind.ZERO_WAY,
    )
    # Keep the GOTO tail and native anchor: this is a missing effect, not a
    # topology or terminal fixture shortcut.
    observed = _replace_observed_block_without_eas(
        observed, 4, {0x5000}, retain_native_anchor=True,
    )
    assert tuple(item.ea for item in observed.blocks[3].insn_snapshots) == (0x4000, 0x4002)
    assert observed.blocks[4].tail_kind.name == "GOTO"
    ledgers = []
    factory = transaction_api.build_semantic_loss_ledger
    monkeypatch.setattr(
        transaction_api,
        "build_semantic_loss_ledger",
        lambda case, verdict: ledgers.append(factory(case, verdict)) or ledgers[-1],
    )

    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=observed,
        observed_generation=attempt.generation,
        generic_gates=_observed_gates(source, observed),
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert not verdict.accepted
    assert verdict.observed_acceptance is None
    assert len(ledgers) == 1
    ledger = ledgers[0]
    assert ledger.case is verdict.safety_case
    # Each physical source owner has one canonical row. The exact CALL owner is
    # allowed, while the separate unclaimed STORE owner rejects atomically.
    assert len(ledger.rows) == 2
    assert {row.kind for row in ledger.rows} == {
        model.SemanticLossKind.EXACT_INFEASIBLE_EFFECT,
        model.SemanticLossKind.UNCLASSIFIED,
    }
    unclaimed_effect = next(
        subject for subject in verdict.safety_case.subjects
        if subject.role is model.SemanticSubjectRole.EFFECT_SITE
        and subject.kind is model.SemanticSubjectKind.EFFECT
        and subject.locator.instruction_ea == 0x5000
    )
    unclaimed_cell = next(
        cell for cell in verdict.safety_case.obligation_index.cells
        if cell.key == model.ObligationKey(
            unclaimed_effect, model.SafetyDimension.EFFECT_PRESERVATION,
        )
    )
    assert unclaimed_cell.state is model.ObligationState.VIOLATED


def test_new_plan_has_no_legacy_metadata_or_shadow_transport_after_cutover() -> None:
    """Task20 removes transaction-local legacy synchronization seams."""

    from d810.hexrays.mutation import patch_transaction
    from d810.transforms.unflatten_authority import transaction_api, views
    from d810.transforms.unflatten_authority.proposal import reserved_metadata_keys

    # PatchPlan is the typed authority carrier after cutover; the temporary
    # shadow is not a dormant compatibility field or an attribute channel.
    assert "legacy_unflatten_shadow" not in {
        item.name for item in fields(PatchPlan)
    }
    new_plan = PatchPlan(plan_id="task20-plan", snapshot_id="task20-snapshot")
    assert reserved_metadata_keys(new_plan) == ()

    # Compatibility names are projections, never independently assigned
    # validation objects.  The views module remains graph-free by contract.
    compatibility_names = (
        "projected_dispatcher_removal_validation",
        "projected_dispatcher_coverage_validation",
        "observed_dispatcher_removal_validation",
        "observed_dispatcher_coverage_validation",
    )
    for owner in (
        patch_transaction.PatchTransactionExecution,
        patch_transaction.PatchTransactionPreflightRejected,
        patch_transaction.PatchTransactionPostObservationRejected,
        patch_transaction.PatchTransactionPoisoned,
    ):
        for name in compatibility_names:
            assert isinstance(getattr(owner, name, None), property)
        assert views.VIEW_GRAPH_TRAVERSALS == 0


def test_compatibility_properties_project_the_exact_canonical_verdict() -> None:
    from d810.hexrays.mutation.patch_transaction import (
        PatchTransactionExecution,
        PatchTransactionPoisoned,
        PatchTransactionPostObservationRejected,
        PatchTransactionPreflightRejected,
    )
    from d810.transforms.cfg_transaction import (
        CfgProjection,
        CfgTransactionFailure,
        CfgTransactionPhase,
    )
    from d810.transforms.unflatten_authority import model, views
    from d810.transforms.unflatten_authority import transaction_api
    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    attempt = fixture.attempt_id
    prepared = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=attempt,
        generic_gates=gates,
    )
    assert prepared.prepared is not None
    preflight = PatchTransactionPreflightRejected(
        "preflight", unflatten_verdict=prepared.verdict,
    )
    projected_view = views.compatibility_projection(prepared.verdict, "removal")
    assert preflight.projected_dispatcher_removal_validation.to_payload() == projected_view.to_payload()
    projected_accepted = prepared.verdict
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan

    refs = {
        block.block_ref: block
        for block in plan.unflatten_proposal.source_identity_catalog.blocks
    }
    index = MbaBlockIdentityIndex.from_bindings(
        generation=attempt.generation,
        maturity=None,
        native_key=next(iter(refs)).identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=attempt.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in plan.source_coordinates),
    )
    index.begin_transaction(attempt, quantity=len(source.blocks))
    bound = transaction_api.bind_prepared_unflatten_authority(
        prepared=prepared.prepared,
        patch_binding=bind_patch_plan(plan, index, attempt).bound_plan,
    )
    assert bound.authority is not None
    observed_accepted = transaction_api.revalidate_observed_unflatten_authority(
        authority=bound.authority,
        observed=projected,
        observed_generation=attempt.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(bound.authority),
    )
    assert observed_accepted.accepted
    rejected_projected = model.UnflattenAuthorityVerdict(
        False,
        model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        model.UnflattenAuthorityReason.PROJECTED_BINDING_FAILED,
        authority_id("compatibility-rejected-projected"),
        None,
        None,
        authority_id("compatibility-rejected-candidate"),
        None,
        (),
    )
    rejected_observed = model.UnflattenAuthorityVerdict(
        False,
        model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
        model.UnflattenAuthorityReason.LIVE_BINDING_FAILED,
        authority_id("compatibility-rejected-observed"),
        authority_id("compatibility-rejected-binding"),
        None,
        authority_id("compatibility-rejected-observed-candidate"),
        None,
        (),
    )
    projected_view = views.compatibility_projection(projected_accepted, "removal")
    observed_view = views.compatibility_projection(observed_accepted, "removal")
    execution = PatchTransactionExecution(
        applied_count=1,
        graph=projected,
        receipt=object(),
        projected_unflatten_verdict=projected_accepted,
        observed_unflatten_verdict=observed_accepted,
    )
    assert execution.projected_dispatcher_removal_validation.to_payload() == projected_view.to_payload()
    assert execution.observed_dispatcher_removal_validation.to_payload() == observed_view.to_payload()
    assert execution.projected_dispatcher_removal_validation.phase == "projected_preflight"
    assert execution.observed_dispatcher_removal_validation.phase == "observed_post_apply"
    assert execution.projected_dispatcher_removal_validation.authority_id == execution.observed_dispatcher_removal_validation.authority_id
    assert execution.projected_dispatcher_removal_validation.binding_id != execution.observed_dispatcher_removal_validation.binding_id
    assert execution.projected_dispatcher_removal_validation.case_id != execution.observed_dispatcher_removal_validation.case_id
    with pytest.raises((AttributeError, TypeError)):
        execution.observed_dispatcher_removal_validation = None

    preflight_view = views.compatibility_projection(rejected_projected, "removal")
    observed_rejection_view = views.compatibility_projection(rejected_observed, "coverage")
    preflight = PatchTransactionPreflightRejected(
        "preflight", unflatten_verdict=rejected_projected,
    )
    observed = PatchTransactionPostObservationRejected(
        "observed", unflatten_verdict=rejected_observed,
    )
    failure = CfgTransactionFailure(
        TransactionAttemptId(
            "compatibility-plan", "compatibility-session", 1,
            "compatibility-attempt",
        ),
        CfgTransactionPhase.POISONED_RESTART_REQUIRED,
        "poisoned",
        True,
        failure_phase="post_observation_contract",
    )
    poisoned = PatchTransactionPoisoned(failure, unflatten_verdict=rejected_observed)
    assert preflight.projected_dispatcher_removal_validation.to_payload() == preflight_view.to_payload()
    assert preflight.observed_dispatcher_removal_validation is None
    assert observed.observed_dispatcher_coverage_validation.to_payload() == observed_rejection_view.to_payload()
    assert observed.projected_dispatcher_removal_validation is None
    assert poisoned.observed_dispatcher_removal_validation.to_payload() == (
        views.compatibility_projection(rejected_observed, "removal").to_payload()
    )
    assert observed.unflatten_verdict is poisoned.unflatten_verdict is rejected_observed
