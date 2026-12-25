"""Observed entry obligations of a plan bound through the Hex-Rays mutation layer."""

from __future__ import annotations

from d810.transforms.unflatten_authority import model
from tests.system.runtime.transforms.unflatten_authority.test_transaction_api_binding import (
    _prepared_lowered_conditional_observed_case,
)
from tests.unit.transforms.unflatten_authority.helpers import (
    observed_patch_binding_for_test,
)
from tests.unit.transforms.unflatten_authority.test_transaction_api import (
    _observed_gates,
)


def test_observed_entry_obligation_uses_typed_entry_reachability_not_raw_loss_ratio() -> None:
    """Observed validation retains a failed aggregate row without obeying it."""
    from d810.analyses.control_flow.graph_checks import EntryReachabilityResult
    from d810.transforms.unflatten_authority import transaction_api

    source, observed, attempt, authority = _prepared_lowered_conditional_observed_case()
    generic_gates = _observed_gates(source, observed)
    gates = transaction_api.GenericCfgGateBundle(
        EntryReachabilityResult(
            False, 20, 9, 0.45, 20, 0.5, "observed entry count collapsed",
        ),
        generic_gates.effectful_raw,
        generic_gates.effectful_effective,
        generic_gates.terminal,
    )

    verdict = transaction_api.revalidate_observed_unflatten_authority(
        authority=authority,
        observed=observed,
        observed_generation=attempt.generation,
        generic_gates=gates,
        observed_patch_binding=observed_patch_binding_for_test(authority),
    )

    assert verdict.accepted is True
    case = verdict.safety_case
    entry = next(
        cell for cell in case.obligation_index.cells
        if cell.key.subject.role is model.SemanticSubjectRole.SOURCE_ENTRY
        and cell.key.dimension is model.SafetyDimension.ENTRY_REACHABILITY
    )
    raw_entry = next(
        evidence.payload for evidence in case.evidence
        if type(evidence.payload) is model.GenericCfgGateEvidencePayload
        and evidence.payload.gate is model.GenericCfgGateKind.ENTRY_REACHABILITY
    )
    assert raw_entry.passed is False
    assert raw_entry.reason_code == "observed entry count collapsed"
    assert entry.state is model.ObligationState.SATISFIED
    assert any(
        justification.conclusion == entry.key
        and justification.rule is model.UnflattenJustificationRule.SUBJECT_REACHABLE
        for justification in case.justifications
    )
    assert not any(
        justification.conclusion == entry.key
        and justification.rule in {
            model.UnflattenJustificationRule.GENERIC_CFG_GATE_PASSED,
            model.UnflattenJustificationRule.GENERIC_CFG_GATE_FAILED,
        }
        for justification in case.justifications
    )
