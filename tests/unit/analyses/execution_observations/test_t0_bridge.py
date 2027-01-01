"""Unit tests for the T0 bounded offline execution-observation bridge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from d810.analyses.execution_observations import (
    MAX_OBSERVATION_MEMORY_BYTES,
    MAX_OBSERVATION_PAGE_EVENTS,
    OBSERVATION_SCHEMA_VERSION,
    BinaryMappingTarget,
    CompletionStatus,
    DuplicateRecordingError,
    ManualModuleMapping,
    MappingStatus,
    MemoryAccessKind,
    MemoryObservation,
    ObservationImportCancelled,
    ObservationImportError,
    ObservationImportRegistry,
    ObservationMemoryLimitError,
    ObservationProvenance,
    RegisterObservation,
    StateAvailability,
    iter_observation_pages,
    map_observation_to_binary,
    parse_observation_event,
    slice_memory_observation,
)


_SHA_A = "0123456789abcdef" * 4
_SHA_B = "fedcba9876543210" * 4
_FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "fixtures/execution_observations/sample_observations.jsonl"
)


def _raw_event(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "recording_id": "rec-1",
        "event_index": 0,
        "context_id": "pid1:tid1",
        "module_instance_id": "mod-1",
        "module_name": "sample_target.bin",
        "module_sha256": _SHA_A,
        "module_offset": 0x1000,
        "runtime_va": 0x7FF700001000,
        "instruction_bytes_hex": "4889c8",
        "completion_status": "completed",
        "gap_before": False,
        "registers": {"availability": "partial", "values": {"rax": "0x2a"}},
        "memory_availability": "missing",
    }
    base.update(overrides)
    return base


def _target(
    *,
    imagebase: int = 0x140000000,
    generation: int = 7,
    code_by_ea: dict[int, bytes] | None = None,
    module_sha256: str | None = _SHA_A,
    module_name: str = "sample_target.bin",
) -> BinaryMappingTarget:
    memory = code_by_ea or {imagebase + 0x1000: b"\x48\x89\xc8\xc3"}

    def read_bytes(ea: int, size: int) -> bytes | None:
        for base, blob in memory.items():
            if base <= ea and ea + size <= base + len(blob):
                start = ea - base
                return blob[start : start + size]
        return None

    return BinaryMappingTarget(
        input_identity=f"sha256:{module_sha256 or _SHA_A}",
        module_name=module_name,
        imagebase=imagebase,
        database_generation=generation,
        segment_ranges=((imagebase + 0x1000, imagebase + 0x5000),),
        read_bytes=read_bytes,
        module_sha256=module_sha256,
    )


def test_fixture_streams_explicit_availability_and_gaps() -> None:
    registry = ObservationImportRegistry()
    pages = list(iter_observation_pages(_FIXTURE, registry=registry))
    assert len(pages) == 1
    page = pages[0]
    assert page.recording_id == "rec-fixture-001"
    assert page.has_more is False
    assert len(page.events) == 3

    first, second, third = page.events
    assert first.provenance is ObservationProvenance.IMPORTED_RECORDING
    assert first.registers.availability is StateAvailability.PARTIAL
    assert first.registers.is_complete_snapshot is False
    assert first.registers.values["rax"] == 0x11223344
    assert first.memory_observations[0].data == bytes.fromhex("78563412")

    assert second.registers.availability is StateAvailability.MISSING
    assert len(second.registers.values) == 0
    assert second.memory_availability is StateAvailability.MISSING

    # Empty change set with PARTIAL is not a complete snapshot; missing mem is not zero.
    assert third.completion_status is CompletionStatus.FAULTED
    assert third.gap_before is True
    assert third.registers.availability is StateAvailability.PARTIAL
    assert third.registers.is_complete_snapshot is False
    assert third.memory_observations[0].availability is StateAvailability.MISSING
    assert third.memory_observations[0].data is None
    assert slice_memory_observation(third.memory_observations[0]) is None
    assert registry.contains("rec-fixture-001")


def test_rebasing_resolves_by_module_offset_and_verifies_bytes() -> None:
    event = parse_observation_event(
        _raw_event(runtime_va=0x7FF900001000, module_offset=0x1000)
    )
    target = _target(imagebase=0x180000000)
    mapped = map_observation_to_binary(event, target, expected_generation=7)
    assert mapped.status is MappingStatus.MAPPED_AUTO
    assert mapped.is_attached is True
    assert mapped.is_manual is False
    assert mapped.target_ea == 0x180001000
    assert mapped.diagnostic_only is True


def test_unload_reload_at_same_va_preserves_distinct_module_instances() -> None:
    lines = [
        json.dumps(_raw_event(event_index=0, module_instance_id="load-1")),
        json.dumps(_raw_event(event_index=1, module_instance_id="load-2")),
    ]
    events = list(iter_observation_pages(lines))[0].events
    assert events[0].runtime_va == events[1].runtime_va
    assert events[0].module_instance_id != events[1].module_instance_id

    # Manual mapping for load-1 does not silently apply to load-2.
    manual = {"load-1": ManualModuleMapping("load-1", 0x180000000, "analyst_rebase")}
    target = _target(imagebase=0x180000000, module_sha256=_SHA_B)
    m1 = map_observation_to_binary(events[0], target, manual_mappings=manual)
    m2 = map_observation_to_binary(events[1], target, manual_mappings=manual)
    assert m1.status is MappingStatus.MAPPED_MANUAL
    assert m1.is_manual is True
    assert m2.status is MappingStatus.UNMAPPED_MODULE
    assert m2.is_attached is False


def test_two_processes_sharing_virtual_address_stay_isolated() -> None:
    lines = [
        json.dumps(_raw_event(event_index=0, context_id="procA:tid1")),
        json.dumps(_raw_event(event_index=0, context_id="procB:tid1")),
        json.dumps(_raw_event(event_index=1, context_id="procA:tid1")),
        json.dumps(_raw_event(event_index=1, context_id="procB:tid1")),
    ]
    events = list(iter_observation_pages(lines))[0].events
    assert [(e.context_id, e.event_index) for e in events] == [
        ("procA:tid1", 0),
        ("procB:tid1", 0),
        ("procA:tid1", 1),
        ("procB:tid1", 1),
    ]


def test_self_modified_bytes_reject_without_attaching() -> None:
    event = parse_observation_event(_raw_event(instruction_bytes_hex="909090"))
    target = _target(imagebase=0x140000000)
    mapped = map_observation_to_binary(event, target, expected_generation=7)
    assert mapped.status is MappingStatus.UNMAPPED_BYTE_MISMATCH
    assert mapped.target_ea is None
    assert mapped.is_attached is False


def test_ambiguous_candidate_modules_reject_without_attaching() -> None:
    event = parse_observation_event(_raw_event())
    t1 = _target(imagebase=0x140000000)
    t2 = _target(imagebase=0x180000000)
    mapped = map_observation_to_binary(event, t1, candidate_targets=(t1, t2))
    assert mapped.status is MappingStatus.UNMAPPED_AMBIGUOUS
    assert mapped.target_ea is None
    assert mapped.is_attached is False


def test_stale_database_generation_rejects_without_attaching() -> None:
    event = parse_observation_event(_raw_event())
    target = _target(generation=9)
    mapped = map_observation_to_binary(event, target, expected_generation=8)
    assert mapped.status is MappingStatus.STALE_GENERATION
    assert mapped.target_ea is None
    assert mapped.is_attached is False


def test_truncated_record_raises_typed_error_and_leaves_no_committed_import() -> None:
    registry = ObservationImportRegistry()
    lines = [
        json.dumps(_raw_event(event_index=0)),
        '{"schema_version": 1, "recording_id": "rec-1", "event_index": 1',
    ]
    with pytest.raises(ObservationImportError) as exc_info:
        list(iter_observation_pages(lines, registry=registry))
    assert exc_info.value.reason == "malformed_json"
    assert exc_info.value.line_number == 2
    assert not registry.contains("rec-1")


def test_skipped_event_index_marks_discontinuity_and_non_monotonic_fails() -> None:
    skipped = [
        json.dumps(_raw_event(event_index=0, gap_before=False)),
        json.dumps(_raw_event(event_index=4, gap_before=False)),
    ]
    events = list(iter_observation_pages(skipped))[0].events
    assert events[0].gap_before is False
    assert events[1].gap_before is True

    backwards = [
        json.dumps(_raw_event(event_index=2)),
        json.dumps(_raw_event(event_index=2)),
    ]
    with pytest.raises(ObservationImportError) as exc_info:
        list(iter_observation_pages(backwards))
    assert exc_info.value.reason == "non_monotonic_event_index"


def test_duplicate_recording_id_is_rejected() -> None:
    registry = ObservationImportRegistry()
    lines = [json.dumps(_raw_event(recording_id="rec-dup", event_index=0))]
    assert len(list(iter_observation_pages(lines, registry=registry))) == 1
    with pytest.raises(DuplicateRecordingError) as exc_info:
        list(iter_observation_pages(lines, registry=registry))
    assert exc_info.value.reason == "duplicate_recording_id"


def test_pagination_memory_cap_and_cancellation_are_enforced() -> None:
    # Page ceiling: >1000 rejected; 1050 streams cleanly into 1000 + 50.
    with pytest.raises(ValueError, match="page_size"):
        list(iter_observation_pages([], page_size=MAX_OBSERVATION_PAGE_EVENTS + 1))

    stream = (json.dumps(_raw_event(event_index=i)) for i in range(1050))
    pages = list(iter_observation_pages(stream))
    assert [len(p.events) for p in pages] == [1000, 50]
    assert pages[0].has_more is True
    assert pages[1].has_more is False

    # Memory ceiling: >64 KiB rejected both at parse time and slice time.
    oversized = _raw_event(
        memory_availability="complete",
        memory_observations=[
            {
                "kind": "read",
                "address": "0x1000",
                "size": MAX_OBSERVATION_MEMORY_BYTES + 1,
                "availability": "missing",
            }
        ],
    )
    with pytest.raises(ObservationMemoryLimitError):
        parse_observation_event(oversized)

    mem_ok = MemoryObservation(
        kind=MemoryAccessKind.READ,
        address=0x1000,
        size=16,
        availability=StateAvailability.COMPLETE,
        data=b"\x01" * 16,
    )
    with pytest.raises(ObservationMemoryLimitError):
        slice_memory_observation(mem_ok, length=MAX_OBSERVATION_MEMORY_BYTES + 1)

    # Cooperative cancellation aborts streaming without registering import.
    registry = ObservationImportRegistry()
    seen = 0

    def cancel_after_three() -> bool:
        nonlocal seen
        seen += 1
        return seen > 3

    infinite_like = (
        json.dumps(_raw_event(recording_id="rec-cancel", event_index=i))
        for i in range(500)
    )
    with pytest.raises(ObservationImportCancelled):
        list(
            iter_observation_pages(
                infinite_like, cancelled=cancel_after_three, registry=registry
            )
        )
    assert not registry.contains("rec-cancel")


def test_missing_state_rejects_null_coercion_and_unknown_fields() -> None:
    with pytest.raises(ObservationImportError) as null_exc:
        parse_observation_event(
            _raw_event(registers={"availability": "partial", "values": {"rax": None}})
        )
    assert null_exc.value.reason == "null_register_value"

    with pytest.raises(ObservationImportError) as extra_exc:
        parse_observation_event(_raw_event(block_serial=12))
    assert extra_exc.value.reason == "schema_fields_mismatch"

    with pytest.raises(ValueError, match="MISSING"):
        RegisterObservation(StateAvailability.MISSING, {"rax": 0})
