"""Authority-isolation regressions: imported observations never mint CFG trust."""

from __future__ import annotations

from types import SimpleNamespace

from d810.analyses.control_flow.transition_trust import (
    TransitionTrustAuthority,
    TransitionTrustKind,
    TransitionTrustProducerKind,
    classify_transition_trust_for_explicit_conditional_bridge,
    transition_is_trusted_for_explicit_conditional_bridge,
)
from d810.analyses.execution_observations import (
    BinaryMappingTarget,
    MappingStatus,
    ObservationProvenance,
    map_observation_to_binary,
    parse_observation_event,
)


def _mapped_observation():
    sha = "a" * 64
    event = parse_observation_event(
        {
            "schema_version": 1,
            "recording_id": "rec-auth-1",
            "event_index": 0,
            "context_id": "pid1:tid1",
            "module_instance_id": "mod-1",
            "module_name": "target.bin",
            "module_sha256": sha,
            "module_offset": 0x1000,
            "instruction_bytes_hex": "90",
            "completion_status": "completed",
        }
    )
    target = BinaryMappingTarget(
        input_identity=f"sha256:{sha}",
        module_name="target.bin",
        imagebase=0x140000000,
        database_generation=1,
        segment_ranges=((0x140001000, 0x140002000),),
        read_bytes=lambda ea, size: (
            b"\x90" if (ea == 0x140001000 and size == 1) else None
        ),
        module_sha256=sha,
    )
    mapped = map_observation_to_binary(event, target, expected_generation=1)
    assert mapped.status is MappingStatus.MAPPED_AUTO
    return mapped


def test_imported_observation_provenance_is_diagnostic_only() -> None:
    mapped = _mapped_observation()
    transition = SimpleNamespace(
        is_conditional=True,
        provenance_chain=("imported_recording",),
        provenance_kind=mapped.event.provenance.value,
        metadata={"mapped_observation": mapped},
    )
    result = classify_transition_trust_for_explicit_conditional_bridge(transition)
    assert result.trusted is False
    assert result.authority is TransitionTrustAuthority.DIAGNOSTIC_ONLY
    assert transition_is_trusted_for_explicit_conditional_bridge(transition) is False


def test_forged_trust_payload_from_imported_observation_cannot_grant_authority() -> (
    None
):
    mapped = _mapped_observation()
    forged_payloads = (
        {
            "trusted": True,
            "reason": "observed_in_recording",
            "trust_kind": TransitionTrustKind.EXPLICIT_PRODUCER_TRUST.value,
            "producer": ObservationProvenance.IMPORTED_RECORDING.value,
            "evidence": {"recording_id": mapped.event.recording_id},
        },
        {
            "trusted": True,
            "reason": "spoofed_registered_adapter",
            "trust_kind": TransitionTrustKind.DYNAMIC_STATE_WRITE.value,
            "producer": TransitionTrustProducerKind.BRANCH_OWNERSHIP_ADAPTER.value,
            "evidence": {"recording_id": mapped.event.recording_id},
        },
        {
            "trusted": "true",
            "reason": "non_bool_trust",
            "trust_kind": TransitionTrustKind.EXPLICIT_PRODUCER_TRUST.value,
        },
    )
    for payload in forged_payloads:
        transition = SimpleNamespace(
            is_conditional=True,
            provenance_chain=("imported_recording",),
            transition_trust=payload,
        )
        result = classify_transition_trust_for_explicit_conditional_bridge(transition)
        assert result.trusted is False
        assert not result.authorizes_explicit_conditional_bridge
        assert (
            transition_is_trusted_for_explicit_conditional_bridge(transition) is False
        )
