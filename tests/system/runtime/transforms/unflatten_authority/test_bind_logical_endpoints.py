"""Route subjects of a logical function exit, bound through the Hex-Rays block index."""

from __future__ import annotations

from dataclasses import replace
import pytest
from d810.transforms.unflatten_authority import bind
from d810.transforms.unflatten_authority import model
from d810.transforms.cfg_transaction import LogicalBlockRef, NativeBlockRef
from d810.transforms.unflatten_authority.ids import _subject_factory, authority_id
from tests.unit.transforms.unflatten_authority.test_bind import (
    _source_inventory_with_logical_endpoint_rows,
)


from tests.system.runtime.transforms.unflatten_authority.test_transaction_api_binding import (
    _logical_dag_source_bind_case,
)


def test_projected_logical_function_exit_subject_is_missing_without_endpoint() -> None:
    """Projected absence is MISSING; it is never rebound to another row."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    (binding,) = bind.bind_projected_subjects(
        (subject,),
        catalog=proposal.source_identity_catalog,
        phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        graph_fingerprint=authority_id("missing-logical-project"),
        generation=proposal.source_identity_catalog.generation,
        serial_by_ref={},
        native_instruction_eas_by_ref={},
    )

    assert binding.status is model.SubjectBindingStatus.MISSING
    assert binding.block_ref is None


def test_observed_route_subject_is_missing_when_its_logical_endpoint_was_removed() -> None:
    """A removed source-owned logical endpoint makes its route subject MISSING.

    The native route owner remains in the observed graph, but the logical
    function-exit leaf is closure evidence and has no surviving coordinate.
    It must not be treated as a foreign source identity.
    """

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(
            type(ref) is LogicalBlockRef
            for ref in bind._locator_refs(item)
        )
    )
    logical_endpoint = next(
        item for item in inventory.subjects
        if type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    bindings = bind.bind_projected_subjects(
        (subject, logical_endpoint),
        catalog=proposal.source_identity_catalog,
        phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
        graph_fingerprint=authority_id("observed-removed-logical-route"),
        generation=proposal.source_identity_catalog.generation,
        serial_by_ref=serial_by_ref,
        native_instruction_eas_by_ref={
            witness.block_ref: witness.native_instruction_eas
            for witness in proposal.source_identity_catalog.blocks
        },
        source_inventory=inventory,
    )
    binding = next(item for item in bindings if item.subject is subject)

    assert binding.status is model.SubjectBindingStatus.MISSING
    assert binding.block_ref is None


def test_projected_route_subject_rejects_missing_logical_endpoint_even_with_source_inventory() -> None:
    """A source exit may explain observed loss, never projected preflight loss."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(type(ref) is LogicalBlockRef for ref in bind._locator_refs(item))
    )
    logical_endpoint = next(
        item for item in inventory.subjects
        if type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    with pytest.raises(ValueError, match="foreign or missing source reference"):
        bind.bind_projected_subjects(
            (subject, logical_endpoint),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
            graph_fingerprint=authority_id("projected-missing-logical-route"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref=serial_by_ref,
            native_instruction_eas_by_ref={
                witness.block_ref: witness.native_instruction_eas
                for witness in proposal.source_identity_catalog.blocks
            },
            source_inventory=inventory,
        )


def test_observed_route_subject_rejects_when_source_has_no_exact_logical_endpoint() -> None:
    """A route member cannot use a source inventory that omits its exit proof."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    route_subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(type(ref) is LogicalBlockRef for ref in bind._locator_refs(item))
    )
    endpoint_subject = next(
        item for item in inventory.subjects
        if item.role is model.SemanticSubjectRole.SEMANTIC_DAG_ENDPOINT
        and type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    source_without_endpoint = _source_inventory_with_logical_endpoint_rows(
        inventory,
        subjects=tuple(item for item in inventory.subjects if item is not endpoint_subject),
        bindings=tuple(
            item for item in inventory.bindings if item.subject is not endpoint_subject
        ),
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    with pytest.raises(ValueError, match="foreign or missing source reference"):
        bind.bind_projected_subjects(
            (route_subject,),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
            graph_fingerprint=authority_id("observed-source-missing-logical-endpoint"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref=serial_by_ref,
            native_instruction_eas_by_ref={
                witness.block_ref: witness.native_instruction_eas
                for witness in proposal.source_identity_catalog.blocks
            },
            source_inventory=source_without_endpoint,
        )


def test_observed_route_subject_rejects_wrong_paired_logical_endpoint() -> None:
    """A source exit proves only its own sealed logical ref and serial."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    route_subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(type(ref) is LogicalBlockRef for ref in bind._locator_refs(item))
    )
    route_locator = route_subject.locator
    assert type(route_locator) is model.RouteSubjectLocator
    wrong_locator = model.LogicalFunctionExitSubjectLocator(
        LogicalBlockRef("wrong-logical-endpoint", "foreign", 1),
        5,
    )
    wrong_route_subject = _subject_factory(
        model.SemanticSubjectRef,
        kind=model.SemanticSubjectKind.ROUTE,
        role=model.SemanticSubjectRole.SEMANTIC_ROUTE_SOURCE,
        block_ref=route_subject.block_ref,
        anchor_ea=route_subject.anchor_ea,
        locator=replace(
            route_locator,
            dag_endpoint_locators=(wrong_locator,),
        ),
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    with pytest.raises(ValueError, match="foreign or missing source reference"):
        bind.bind_projected_subjects(
            (wrong_route_subject,),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
            graph_fingerprint=authority_id("observed-wrong-paired-logical-endpoint"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref=serial_by_ref,
            native_instruction_eas_by_ref={
                witness.block_ref: witness.native_instruction_eas
                for witness in proposal.source_identity_catalog.blocks
            },
            source_inventory=inventory,
        )


def test_source_inventory_rejects_nonunique_semantic_dag_endpoint() -> None:
    """A producer inventory cannot carry two claim-owned proofs for one exit."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    endpoint_subject = next(
        item for item in inventory.subjects
        if item.role is model.SemanticSubjectRole.SEMANTIC_DAG_ENDPOINT
        and type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    locator = endpoint_subject.locator
    assert type(locator) is model.LogicalFunctionExitSubjectLocator
    duplicate_subject = _subject_factory(
        model.SemanticSubjectRef,
        kind=model.SemanticSubjectKind.BLOCK,
        role=model.SemanticSubjectRole.SEMANTIC_DAG_ENDPOINT,
        block_ref=locator.block_ref,
        anchor_ea=None,
        locator=locator,
    )
    duplicate_binding = model.PhaseSubjectBinding(
        subject=duplicate_subject,
        phase=inventory.phase,
        block_ref=locator.block_ref,
        graph_fingerprint=inventory.graph_fingerprint,
        generation=inventory.generation,
        status=model.SubjectBindingStatus.UNIQUE,
        serial=locator.serial,
        anchor_ea=None,
        native_instruction_eas=(),
        role=duplicate_subject.role,
    )
    with pytest.raises(ValueError, match="source_subject_ids must be sorted and unique"):
        _source_inventory_with_logical_endpoint_rows(
            inventory,
            subjects=(*inventory.subjects, duplicate_subject),
            bindings=(*inventory.bindings, duplicate_binding),
        )


def test_observed_route_subject_rejects_source_inventory_generation_drift() -> None:
    """Source logical-endpoint authority is sealed to the candidate generation."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    route_subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(type(ref) is LogicalBlockRef for ref in bind._locator_refs(item))
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    drifted_bindings = tuple(
        replace(item, generation=inventory.generation + 1)
        for item in inventory.bindings
    )
    drifted_source_inventory = _source_inventory_with_logical_endpoint_rows(
        inventory,
        subjects=inventory.subjects,
        bindings=drifted_bindings,
        generation=inventory.generation + 1,
    )
    with pytest.raises(ValueError, match="generation differs from catalog"):
        bind.bind_projected_subjects(
            (route_subject,),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
            graph_fingerprint=authority_id("observed-source-logical-generation-drift"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref=serial_by_ref,
            native_instruction_eas_by_ref={
                witness.block_ref: witness.native_instruction_eas
                for witness in proposal.source_identity_catalog.blocks
            },
            source_inventory=drifted_source_inventory,
        )


def test_observed_route_subject_rejects_unowned_removed_logical_endpoint() -> None:
    """A route cannot authorize a missing logical ref by itself."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.RouteSubjectLocator
        and any(
            type(ref) is LogicalBlockRef
            for ref in bind._locator_refs(item)
        )
    )
    serial_by_ref = {
        ref: serial
        for ref, serial in _plan.source_coordinates
        if type(ref) is NativeBlockRef
    }

    with pytest.raises(ValueError, match="foreign or missing source reference"):
        bind.bind_projected_subjects(
            (subject,),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
            graph_fingerprint=authority_id("observed-unowned-logical-route"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref=serial_by_ref,
            native_instruction_eas_by_ref={
                witness.block_ref: witness.native_instruction_eas
                for witness in proposal.source_identity_catalog.blocks
            },
        )


def test_projected_logical_function_exit_subject_rejects_serial_drift() -> None:
    """A retained logical ref must retain the serial sealed by its locator."""

    _source, _plan, proposal, inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    subject = next(
        item for item in inventory.subjects
        if type(item.locator) is model.LogicalFunctionExitSubjectLocator
    )
    with pytest.raises(ValueError, match="logical function-exit coordinate is not exact"):
        bind.bind_projected_subjects(
            (subject,),
            catalog=proposal.source_identity_catalog,
            phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
            graph_fingerprint=authority_id("drifted-logical-project"),
            generation=proposal.source_identity_catalog.generation,
            serial_by_ref={subject.locator.block_ref: subject.locator.serial + 1},
            native_instruction_eas_by_ref={subject.locator.block_ref: ()},
        )


def test_route_native_destination_selection_uses_proof_identity_not_logical_member_order() -> None:
    """A logical DAG leaf closes the claim but cannot become the redirect target."""

    _source, _plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    claim = next(
        item for item in proposal.claims
        if type(item) is model.EquivalentSemanticRouteClaim
    )
    proof = next(
        item for item in proposal.route_evidence.route_proofs
        if item.proof_id == claim.route_proof_ids[0]
    )

    selected = bind._native_route_destination_subject_for_proof_destination(
        claim=claim,
        proof_destination=proof.destinations[0],
        catalog=proposal.source_identity_catalog,
    )

    assert type(selected.locator) is model.BlockSubjectLocator
    assert selected.block_ref == next(
        ref for ref, serial in _plan.source_coordinates if serial == 4
    )
    assert selected in claim.destination_subjects
    assert all(
        type(subject.locator) is model.BlockSubjectLocator
        for subject in claim.destination_subjects
    )
    assert any(
        subject.role is model.SemanticSubjectRole.SEMANTIC_DAG_ENDPOINT
        and type(subject.locator) is model.LogicalFunctionExitSubjectLocator
        for subject in claim.dag_endpoint_subjects
    )


def test_route_native_destination_selection_rejects_target_identity_not_in_claim() -> None:
    """A redirect target must be the proof-selected native destination."""

    _source, _plan, proposal, _inventory, _materialization, _endpoint = (
        _logical_dag_source_bind_case()
    )
    claim = next(
        item for item in proposal.claims
        if type(item) is model.EquivalentSemanticRouteClaim
    )
    proof = next(
        item for item in proposal.route_evidence.route_proofs
        if item.proof_id == claim.route_proof_ids[0]
    )

    with pytest.raises(ValueError, match="native destination"):
        bind._native_route_destination_subject_for_proof_destination(
            claim=claim,
            proof_destination=replace(
                proof.destinations[0],
                target_identity=proof.source_identity,
                target_anchor_ea=proof.source_anchor_ea,
            ),
            catalog=proposal.source_identity_catalog,
        )
