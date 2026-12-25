"""Authority diagnostics published through the Hex-Rays observability events."""

from __future__ import annotations

from types import SimpleNamespace
from d810.transforms.unflatten_authority import model
from d810.transforms.unflatten_authority.ids import authority_id
from d810.transforms.unflatten_authority.diagnostics import phase_observation
from d810.transforms.cfg_transaction import TransactionAttemptId


from tests.system.runtime.transforms.unflatten_authority.test_views_binding import (
    _bound_direct_authority_cases,
)


def test_accepted_observed_diagnostics_do_not_reclassify_a_receipted_ledger(
    monkeypatch,
) -> None:

    prepared, accepted = _bound_direct_authority_cases(exact_effect_loss=True)
    observed_case = accepted.observed_case
    verdict = model.UnflattenAuthorityVerdict(
        accepted=True,
        phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
        reason=model.UnflattenAuthorityReason.ACCEPTED,
        authority_id=observed_case.authority_id,
        binding_id=accepted.bound_authority.binding_id,
        case_id=observed_case.case_id,
        candidate_fingerprint=observed_case.candidate_fingerprint,
        safety_case=observed_case,
        failed_obligations=(),
        observed_acceptance=accepted,
        loss_ledger=accepted.observed_ledger,
    )

    observation = phase_observation(
        verdict,
        maturity="MMAT_GLBOPT1",
        source_ea=0x401000,
        correlation=TransactionAttemptId(
            authority_id("diagnostic-plan"),
            authority_id("diagnostic-session"),
            3,
            authority_id("diagnostic-attempt"),
        ),
    )

    records = observation.payload["observed_loss_reclassification"]
    assert records == ()
    assert observation.payload["authority_id"] == observed_case.authority_id
    assert observation.payload["plan_id"] == authority_id("diagnostic-plan")
    assert observation.payload["session_id"] == authority_id("diagnostic-session")
    assert observation.payload["generation"] == 3

    import d810.hexrays.observability as authority_observability
    from d810.core import observability_preanalysis

    captured = []
    monkeypatch.setattr(
        authority_observability,
        "request_capture_mba_snapshot",
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError("must not capture MBA")),
    )
    monkeypatch.setattr(
        authority_observability,
        "mba_to_block_snapshots",
        lambda _mba: (_ for _ in ()).throw(AssertionError("must not serialize MBA")),
    )
    monkeypatch.setattr(
        authority_observability, "_has_subscribers", lambda _event: True
    )
    monkeypatch.setattr(
        observability_preanalysis,
        "observe_fact_observations_for_latest_snapshot",
        lambda source_ea, observations: captured.append((source_ea, observations)),
    )
    authority_observability.observe_unflatten_authority_phase(
        mba=SimpleNamespace(entry_ea=0x401000, maturity=0),
        verdict=verdict,
        observation_factory=lambda: (observation,),
    )
    assert len(captured) == 1
    assert captured[0][0] == 0x401000
    persisted = captured[0][1][0]
    assert (
        persisted.fact_id
        == f"{observation.fact_id}:attempt:{observation.payload['attempt_id']}"
    )
    assert persisted.payload["canonical_fact_id"] == observation.fact_id
