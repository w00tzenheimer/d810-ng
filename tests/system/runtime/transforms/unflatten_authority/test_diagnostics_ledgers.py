"""Authority diagnostics of a plan bound through the Hex-Rays mutation layer."""

from __future__ import annotations

import re
import pytest
from d810.transforms.unflatten_authority import model
from d810.transforms.unflatten_authority.diagnostics import CanonicalPhaseCounters, build_phase_payload, phase_observation


from tests.system.runtime.transforms.unflatten_authority.test_views_binding import (
    _bound_direct_authority_cases,
)


def test_direct_diagnostics_project_receipted_ledgers_without_rebuilding_them(
    monkeypatch,
) -> None:
    """Accepted records render the transaction occurrences, not view products."""
    import d810.transforms.unflatten_authority.diagnostics as diagnostics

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
    monkeypatch.setattr(
        diagnostics,
        "observed_loss_delta",
        lambda _projected, _observed: pytest.fail(
            "accepted diagnostics rebuilt a delta"
        ),
    )

    payload = build_phase_payload(verdict)

    assert (
        payload["authority_id"] == prepared.authority_id == observed_case.authority_id
    )
    assert tuple(row["anchor"] for row in payload["loss_ledger"]) == tuple(
        row.anchored_location for row in accepted.observed_ledger.rows
    )
    assert tuple(row["anchor"] for row in payload["observed_only_loss"]) == tuple(
        row.anchored_location for row in accepted.delta.rows
    )
    assert payload["loss_summary"]["observed_only"] == tuple(
        row.anchored_location for row in accepted.delta.rows
    )


def test_canonical_phase_counters_are_derived_from_case_metrics() -> None:

    prepared, _accepted = _bound_direct_authority_cases()
    counters = CanonicalPhaseCounters.from_case(prepared.projected_case)
    assert counters.source_inventory_builds == 1
    assert counters.candidate_inventory_builds == 1
    assert counters.view_graph_traversals == 0


def test_one_anchored_fact_observation_per_case_phase_has_exact_ids_and_labels() -> (
    None
):

    prepared, accepted = _bound_direct_authority_cases(exact_effect_loss=True)
    attempt = accepted.bound_authority.attempt_id
    projected = model.UnflattenAuthorityVerdict(
        accepted=True,
        phase=model.UnflattenAuthorityPhase.PROJECTED_PREFLIGHT,
        reason=model.UnflattenAuthorityReason.ACCEPTED,
        authority_id=prepared.authority_id,
        binding_id=None,
        case_id=prepared.projected_case.case_id,
        candidate_fingerprint=prepared.projected_case.candidate_fingerprint,
        safety_case=prepared.projected_case,
        failed_obligations=(),
        loss_ledger=prepared.projected_loss_ledger,
    )
    observed = model.UnflattenAuthorityVerdict(
        accepted=True,
        phase=model.UnflattenAuthorityPhase.OBSERVED_POST_APPLY,
        reason=model.UnflattenAuthorityReason.ACCEPTED,
        authority_id=accepted.observed_case.authority_id,
        binding_id=accepted.bound_authority.binding_id,
        case_id=accepted.observed_case.case_id,
        candidate_fingerprint=accepted.observed_case.candidate_fingerprint,
        safety_case=accepted.observed_case,
        failed_obligations=(),
        observed_acceptance=accepted,
        loss_ledger=accepted.observed_ledger,
    )
    rows = (
        phase_observation(
            projected,
            maturity="MMAT_GLBOPT1",
            source_ea=0x401000,
            correlation=attempt,
            prepared_authority=prepared,
        ),
        phase_observation(
            observed,
            maturity="MMAT_GLBOPT1",
            source_ea=0x401000,
            correlation=attempt,
        ),
    )
    authority = prepared.authority_id
    assert len(rows) == 2
    assert {row.phase for row in rows} == {"projected_preflight", "observed_post_apply"}
    assert {row.payload["authority_id"] for row in rows} == {authority}
    assert len({row.fact_id for row in rows}) == 2
    assert all(row.payload["case_id"] for row in rows)
    assert rows[0].payload["binding_id"] is None
    assert rows[1].payload["binding_id"] == observed.binding_id
    assert all(row.payload["plan_id"] == attempt.plan_id for row in rows)
    assert all(row.payload["attempt_id"] == attempt.attempt_id for row in rows)
    assert all(row.payload["session_id"] == attempt.session_id for row in rows)
    assert all(row.payload["generation"] == attempt.generation for row in rows)
    assert all(
        "serial" not in binding for row in rows for binding in row.payload["bindings"]
    )
    assert all(
        re.fullmatch(r"(blk[0-9]+|subject:[^@]+)(@0x[0-9a-f]+)?", item["subject"])
        for row in rows
        for item in row.payload["obligation_states"]
    )
    assert all(
        re.fullmatch(r"sha256:[0-9a-f]{64}", item["subject_id"])
        for row in rows
        for item in row.payload["obligation_states"]
    )
    assert all(
        set(item) == {"subject", "subject_id", "dimension", "state"}
        for row in rows
        for item in row.payload["coverage"]
    )
    assert all(
        re.fullmatch(r"sha256:[0-9a-f]{64}", item["subject_id"])
        for row in rows
        for item in row.payload["loss_ledger"]
    )
    assert all(
        set(item["conclusion"]) == {"subject", "subject_id", "dimension"}
        and re.fullmatch(r"sha256:[0-9a-f]{64}", item["conclusion"]["subject_id"])
        for row in rows
        for item in row.payload["explanations"]
    )
