"""Authority view checks that bind a plan through the Hex-Rays mutation layer."""

from __future__ import annotations

from d810.transforms.unflatten_authority import views
from d810.transforms.unflatten_authority import model
import pytest
from tests.unit.transforms.unflatten_authority.helpers import (
    observed_patch_binding_for_test,
)


def _bound_direct_authority_cases(*, exact_effect_loss: bool = False):
    """Return the exact source/projected/observed authority occurrences."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.cfg_transaction import CfgProjection, TransactionAttemptId
    from d810.transforms.unflatten_authority import transaction_api
    from tests.unit.transforms.unflatten_authority.test_transaction_api import (
        _c1_direct_preparation_case,
        _c2_exact_direct_preparation_case,
    )

    if exact_effect_loss:
        source, plan, projected, attempt, gates = _c2_exact_direct_preparation_case()
    else:
        fixture, source, plan, projected, gates = _c1_direct_preparation_case()
        attempt = fixture.attempt_id
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=attempt,
        generic_gates=gates,
    )
    assert preparation.prepared is not None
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
    binding = transaction_api.bind_prepared_unflatten_authority(
        prepared=preparation.prepared,
        patch_binding=bind_patch_plan(plan, index, attempt).bound_plan,
    )
    assert binding.authority is not None
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=binding.authority,
        observed=projected,
        observed_generation=attempt.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(binding.authority),
    )
    assert observed.accepted and observed.observed_acceptance is not None
    return preparation.prepared, observed.observed_acceptance


def test_compatibility_loss_row_is_not_an_authority_row() -> None:
    prepared, _accepted = _bound_direct_authority_cases(exact_effect_loss=True)
    row = views.semantic_loss_projection(prepared.projected_loss_ledger).rows[0]
    assert type(row) is views.SemanticLossProjectionRow
    assert "case" not in row.__dataclass_fields__
    assert row.source_subject in prepared.projected_case.subjects
    assert row.kind is model.SemanticLossKind.EXACT_INFEASIBLE_EFFECT
    assert row.classification_kinds == (
        model.SemanticLossKind.EXACT_INFEASIBLE_EFFECT,
    )


def test_observed_delta_rejects_wrong_phase_before_comparing_rows() -> None:
    prepared, _accepted = _bound_direct_authority_cases()
    with pytest.raises(ValueError, match="observed case"):
        views.observed_only_loss(
            prepared.projected_loss_ledger,
            prepared.projected_loss_ledger,
        )


def test_compatibility_observed_delta_is_a_non_authoritative_projection() -> None:
    prepared, accepted = _bound_direct_authority_cases(exact_effect_loss=True)
    projected_ledger = prepared.projected_loss_ledger
    observed_ledger = accepted.observed_ledger
    projection = views.observed_loss_delta(projected_ledger, observed_ledger)

    assert projection.rows == ()
    assert projection.reclassifications == ()
    assert "authority_id" not in projection.__dataclass_fields__
    assert "ledger_id" not in projection.__dataclass_fields__
    assert views.observed_only_loss(projected_ledger, observed_ledger) == ()
