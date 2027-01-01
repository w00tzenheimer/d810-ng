"""Streaming reader, bounds enforcement, and binary mapping for T0 observations."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
import json
from pathlib import Path

from d810.analyses.execution_observations.model import (
    MAX_OBSERVATION_MEMORY_BYTES,
    MAX_OBSERVATION_PAGE_EVENTS,
    OBSERVATION_SCHEMA_VERSION,
    BinaryMappingTarget,
    CompletionStatus,
    DuplicateRecordingError,
    ExecutionObservationEvent,
    ManualModuleMapping,
    MappedObservation,
    MappingStatus,
    MemoryAccessKind,
    MemoryObservation,
    ObservationImportCancelled,
    ObservationImportError,
    ObservationMemoryLimitError,
    ObservationPage,
    ObservationProvenance,
    RegisterObservation,
    StateAvailability,
)


_REQUIRED_EVENT_FIELDS = frozenset(
    {
        "schema_version",
        "recording_id",
        "event_index",
        "context_id",
        "module_instance_id",
        "module_name",
        "module_offset",
        "completion_status",
    }
)

_ALLOWED_EVENT_FIELDS = _REQUIRED_EVENT_FIELDS | frozenset(
    {
        "gap_before",
        "module_sha256",
        "runtime_va",
        "instruction_bytes_hex",
        "registers",
        "memory_availability",
        "memory_observations",
    }
)

_ALLOWED_REGISTER_FIELDS = frozenset({"availability", "values"})
_ALLOWED_MEMORY_FIELDS = frozenset(
    {"kind", "address", "size", "availability", "data_hex"}
)


class ObservationImportRegistry:
    """Session-local duplicate-recording guard (no global mutable state)."""

    def __init__(self) -> None:
        self._imported_recording_ids: set[str] = set()

    def contains(self, recording_id: str) -> bool:
        return recording_id in self._imported_recording_ids

    def record_completed_import(self, recording_id: str) -> None:
        if recording_id in self._imported_recording_ids:
            raise DuplicateRecordingError(
                f"duplicate recording_id: {recording_id!r}",
                reason="duplicate_recording_id",
            )
        self._imported_recording_ids.add(recording_id)

    @property
    def imported_recording_ids(self) -> frozenset[str]:
        return frozenset(self._imported_recording_ids)


def _parse_int_field(
    value: object,
    name: str,
    *,
    line_number: int | None,
    event_index: int | None = None,
) -> int:
    if type(value) is int and value >= 0:
        return value
    if type(value) is str and value.startswith(("0x", "0X")):
        try:
            parsed = int(value, 16)
        except ValueError as exc:
            raise ObservationImportError(
                f"invalid hex integer for {name}: {value!r}",
                reason="invalid_integer",
                line_number=line_number,
                event_index=event_index,
            ) from exc
        if parsed >= 0:
            return parsed
    raise ObservationImportError(
        f"{name} must be a non-negative int or 0x-prefixed hex string",
        reason="invalid_integer",
        line_number=line_number,
        event_index=event_index,
    )


def _parse_hex_bytes(
    value: object,
    name: str,
    *,
    line_number: int | None,
    event_index: int | None,
) -> bytes:
    if type(value) is not str:
        raise ObservationImportError(
            f"{name} must be a hex string",
            reason="invalid_hex",
            line_number=line_number,
            event_index=event_index,
        )
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ObservationImportError(
            f"malformed hex bytes in {name}",
            reason="invalid_hex",
            line_number=line_number,
            event_index=event_index,
        ) from exc


def _parse_enum(
    enum_cls,
    value: object,
    name: str,
    *,
    line_number: int | None,
    event_index: int | None,
):
    if type(value) is not str:
        raise ObservationImportError(
            f"{name} must be a string",
            reason="invalid_enum",
            line_number=line_number,
            event_index=event_index,
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        raise ObservationImportError(
            f"unsupported {name}: {value!r}",
            reason="invalid_enum",
            line_number=line_number,
            event_index=event_index,
        ) from exc


def _parse_registers(
    raw: object,
    *,
    line_number: int | None,
    event_index: int | None,
) -> RegisterObservation:
    if raw is None:
        return RegisterObservation(StateAvailability.MISSING)
    if not isinstance(raw, Mapping):
        raise ObservationImportError(
            "registers must be a JSON object",
            reason="invalid_registers",
            line_number=line_number,
            event_index=event_index,
        )
    extra = set(raw) - _ALLOWED_REGISTER_FIELDS
    if extra or "availability" not in raw:
        raise ObservationImportError(
            f"invalid registers fields: extra={sorted(extra)}",
            reason="invalid_registers",
            line_number=line_number,
            event_index=event_index,
        )
    availability = _parse_enum(
        StateAvailability,
        raw["availability"],
        "registers.availability",
        line_number=line_number,
        event_index=event_index,
    )
    raw_values = raw.get("values")
    if raw_values is None:
        values: dict[str, int] = {}
    else:
        if not isinstance(raw_values, Mapping):
            raise ObservationImportError(
                "registers.values must be a mapping",
                reason="invalid_registers",
                line_number=line_number,
                event_index=event_index,
            )
        values = {}
        for reg_name, reg_val in raw_values.items():
            if type(reg_name) is not str or not reg_name.strip():
                raise ObservationImportError(
                    "register name must be a non-empty string",
                    reason="invalid_registers",
                    line_number=line_number,
                    event_index=event_index,
                )
            if reg_val is None:
                raise ObservationImportError(
                    f"register {reg_name!r} cannot be null; omit unknown registers",
                    reason="null_register_value",
                    line_number=line_number,
                    event_index=event_index,
                )
            values[reg_name.strip()] = _parse_int_field(
                reg_val,
                f"registers.values[{reg_name!r}]",
                line_number=line_number,
                event_index=event_index,
            )
    try:
        return RegisterObservation(availability=availability, values=values)
    except (TypeError, ValueError) as exc:
        raise ObservationImportError(
            str(exc),
            reason="invalid_registers",
            line_number=line_number,
            event_index=event_index,
        ) from exc


def _parse_memory_observations(
    raw_list: object,
    *,
    availability: StateAvailability,
    line_number: int | None,
    event_index: int | None,
) -> tuple[MemoryObservation, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise ObservationImportError(
            "memory_observations must be a JSON array",
            reason="invalid_memory_observations",
            line_number=line_number,
            event_index=event_index,
        )
    if availability is StateAvailability.MISSING and raw_list:
        raise ObservationImportError(
            "memory_observations must be empty when memory_availability is missing",
            reason="inconsistent_memory_availability",
            line_number=line_number,
            event_index=event_index,
        )
    parsed: list[MemoryObservation] = []
    for item in raw_list:
        if not isinstance(item, Mapping):
            raise ObservationImportError(
                "each memory observation must be a JSON object",
                reason="invalid_memory_observations",
                line_number=line_number,
                event_index=event_index,
            )
        extra = set(item) - _ALLOWED_MEMORY_FIELDS
        missing = {"kind", "address", "size", "availability"} - set(item)
        if extra or missing:
            raise ObservationImportError(
                f"memory observation fields mismatch: missing={sorted(missing)} extra={sorted(extra)}",
                reason="invalid_memory_observations",
                line_number=line_number,
                event_index=event_index,
            )
        kind = _parse_enum(
            MemoryAccessKind,
            item["kind"],
            "memory_observations[].kind",
            line_number=line_number,
            event_index=event_index,
        )
        mem_avail = _parse_enum(
            StateAvailability,
            item["availability"],
            "memory_observations[].availability",
            line_number=line_number,
            event_index=event_index,
        )
        address = _parse_int_field(
            item["address"],
            "memory_observations[].address",
            line_number=line_number,
            event_index=event_index,
        )
        size = _parse_int_field(
            item["size"],
            "memory_observations[].size",
            line_number=line_number,
            event_index=event_index,
        )
        raw_hex = item.get("data_hex")
        data = (
            None
            if raw_hex is None
            else _parse_hex_bytes(
                raw_hex,
                "memory_observations[].data_hex",
                line_number=line_number,
                event_index=event_index,
            )
        )
        try:
            parsed.append(
                MemoryObservation(
                    kind=kind,
                    address=address,
                    size=size,
                    availability=mem_avail,
                    data=data,
                )
            )
        except ObservationMemoryLimitError:
            raise
        except (TypeError, ValueError) as exc:
            raise ObservationImportError(
                str(exc),
                reason="invalid_memory_observations",
                line_number=line_number,
                event_index=event_index,
            ) from exc
    return tuple(parsed)


def parse_observation_event(
    raw: Mapping[str, object],
    *,
    line_number: int | None = None,
) -> ExecutionObservationEvent:
    """Validate and parse one JSON mapping into an immutable observation event."""

    if not isinstance(raw, Mapping):
        raise ObservationImportError(
            "observation record must be a JSON object",
            reason="invalid_record_type",
            line_number=line_number,
        )
    missing = _REQUIRED_EVENT_FIELDS - set(raw)
    extra = set(raw) - _ALLOWED_EVENT_FIELDS
    if missing or extra:
        raise ObservationImportError(
            f"observation schema fields mismatch: missing={sorted(missing)} extra={sorted(extra)}",
            reason="schema_fields_mismatch",
            line_number=line_number,
        )
    schema_version = raw["schema_version"]
    if type(schema_version) is not int or schema_version != OBSERVATION_SCHEMA_VERSION:
        raise ObservationImportError(
            f"unsupported schema_version: {schema_version!r}",
            reason="unsupported_schema_version",
            line_number=line_number,
        )
    event_index = _parse_int_field(
        raw["event_index"], "event_index", line_number=line_number
    )
    module_offset = _parse_int_field(
        raw["module_offset"],
        "module_offset",
        line_number=line_number,
        event_index=event_index,
    )
    runtime_va_raw = raw.get("runtime_va")
    runtime_va = (
        None
        if runtime_va_raw is None
        else _parse_int_field(
            runtime_va_raw,
            "runtime_va",
            line_number=line_number,
            event_index=event_index,
        )
    )
    completion = _parse_enum(
        CompletionStatus,
        raw["completion_status"],
        "completion_status",
        line_number=line_number,
        event_index=event_index,
    )
    gap_before = raw.get("gap_before", False)
    if type(gap_before) is not bool:
        raise ObservationImportError(
            "gap_before must be a boolean",
            reason="invalid_gap_before",
            line_number=line_number,
            event_index=event_index,
        )
    insn_hex = raw.get("instruction_bytes_hex")
    instruction_bytes = (
        None
        if insn_hex is None
        else _parse_hex_bytes(
            insn_hex,
            "instruction_bytes_hex",
            line_number=line_number,
            event_index=event_index,
        )
    )
    registers = _parse_registers(
        raw.get("registers"),
        line_number=line_number,
        event_index=event_index,
    )
    raw_mem_avail = raw.get("memory_availability")
    mem_availability = (
        StateAvailability.MISSING
        if raw_mem_avail is None
        else _parse_enum(
            StateAvailability,
            raw_mem_avail,
            "memory_availability",
            line_number=line_number,
            event_index=event_index,
        )
    )
    memory_observations = _parse_memory_observations(
        raw.get("memory_observations"),
        availability=mem_availability,
        line_number=line_number,
        event_index=event_index,
    )
    try:
        return ExecutionObservationEvent(
            schema_version=schema_version,
            recording_id=raw["recording_id"],  # type: ignore[arg-type]
            event_index=event_index,
            context_id=raw["context_id"],  # type: ignore[arg-type]
            module_instance_id=raw["module_instance_id"],  # type: ignore[arg-type]
            module_name=raw["module_name"],  # type: ignore[arg-type]
            module_offset=module_offset,
            completion_status=completion,
            gap_before=gap_before,
            module_sha256=raw.get("module_sha256"),  # type: ignore[arg-type]
            runtime_va=runtime_va,
            instruction_bytes=instruction_bytes,
            registers=registers,
            memory_availability=mem_availability,
            memory_observations=memory_observations,
            provenance=ObservationProvenance.IMPORTED_RECORDING,
        )
    except ObservationMemoryLimitError:
        raise
    except (TypeError, ValueError) as exc:
        raise ObservationImportError(
            str(exc),
            reason="invalid_event_value",
            line_number=line_number,
            event_index=event_index,
        ) from exc


def slice_memory_observation(
    observation: MemoryObservation,
    *,
    offset: int = 0,
    length: int | None = None,
    max_bytes: int = MAX_OBSERVATION_MEMORY_BYTES,
) -> bytes | None:
    """Return a bounded memory slice or None when bytes are unavailable."""

    if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_OBSERVATION_MEMORY_BYTES:
        raise ObservationMemoryLimitError(
            f"max_bytes must be within [0, {MAX_OBSERVATION_MEMORY_BYTES}]",
            reason="memory_size_limit_exceeded",
        )
    if type(offset) is not int or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if length is not None:
        if type(length) is not int or length < 0:
            raise ValueError("length must be a non-negative integer")
        if length > max_bytes:
            raise ObservationMemoryLimitError(
                f"requested memory slice length {length} exceeds {max_bytes} bytes",
                reason="memory_response_limit_exceeded",
            )
    if observation.data is None:
        return None
    end = (
        len(observation.data)
        if length is None
        else min(len(observation.data), offset + length)
    )
    sliced = observation.data[offset:end]
    if len(sliced) > max_bytes:
        raise ObservationMemoryLimitError(
            f"memory slice length {len(sliced)} exceeds {max_bytes} bytes",
            reason="memory_response_limit_exceeded",
        )
    return sliced


def _iter_lines(source: Path | Iterable[str]) -> Iterator[tuple[int, str]]:
    if isinstance(source, Path):
        try:
            with source.open("r", encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    yield line_number, line
        except UnicodeDecodeError as exc:
            raise ObservationImportError(
                f"invalid UTF-8 in observation recording: {exc}",
                reason="invalid_utf8",
            ) from exc
        except OSError as exc:
            raise ObservationImportError(
                f"cannot read observation recording: {exc}",
                reason="io_error",
            ) from exc
        return
    for line_number, line in enumerate(source, start=1):
        yield line_number, line


def iter_observation_pages(
    source: Path | Iterable[str],
    *,
    page_size: int = MAX_OBSERVATION_PAGE_EVENTS,
    max_memory_bytes: int = MAX_OBSERVATION_MEMORY_BYTES,
    cancelled: Callable[[], bool] | None = None,
    registry: ObservationImportRegistry | None = None,
) -> Iterator[ObservationPage]:
    """Stream normalized JSONL observations in bounded pages.

    Enforces:
    - at most ``MAX_OBSERVATION_PAGE_EVENTS`` (1,000) events per page;
    - at most ``MAX_OBSERVATION_MEMORY_BYTES`` (64 KiB) of materialized memory
      bytes per page;
    - single ``recording_id`` per stream and duplicate rejection via ``registry``
      (registered only after clean end-of-stream so failed imports leave zero
      committed entries);
    - strictly increasing ``event_index`` per ``context_id`` (skipped indices
      explicitly mark ``gap_before=True`` so gaps are never continuity);
    - cooperative cancellation via ``cancelled``.
    """

    if type(page_size) is not int or not 1 <= page_size <= MAX_OBSERVATION_PAGE_EVENTS:
        raise ValueError(
            f"page_size must be an integer in [1, {MAX_OBSERVATION_PAGE_EVENTS}]"
        )
    if (
        type(max_memory_bytes) is not int
        or not 0 <= max_memory_bytes <= MAX_OBSERVATION_MEMORY_BYTES
    ):
        raise ValueError(
            f"max_memory_bytes must be an integer in [0, {MAX_OBSERVATION_MEMORY_BYTES}]"
        )

    recording_id: str | None = None
    last_index_by_context: dict[str, int] = {}
    buffered: list[ExecutionObservationEvent] = []
    buffered_mem = 0
    page_index = 0

    for line_number, raw_line in _iter_lines(source):
        if cancelled is not None and cancelled():
            raise ObservationImportCancelled(
                f"observation import cancelled at line {line_number}"
            )
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ObservationImportError(
                f"truncated or malformed JSON at line {line_number}: {exc.msg}",
                reason="malformed_json",
                line_number=line_number,
            ) from exc

        event = parse_observation_event(payload, line_number=line_number)
        if recording_id is None:
            recording_id = event.recording_id
            if registry is not None and registry.contains(recording_id):
                raise DuplicateRecordingError(
                    f"duplicate recording_id: {recording_id!r}",
                    reason="duplicate_recording_id",
                    line_number=line_number,
                    event_index=event.event_index,
                )
        elif event.recording_id != recording_id:
            raise ObservationImportError(
                f"mixed recording_id in one stream: {event.recording_id!r} != {recording_id!r}",
                reason="mixed_recording_id",
                line_number=line_number,
                event_index=event.event_index,
            )

        previous_index = last_index_by_context.get(event.context_id)
        if previous_index is not None:
            if event.event_index <= previous_index:
                raise ObservationImportError(
                    f"non-monotonic event_index {event.event_index} after {previous_index} "
                    f"in context {event.context_id!r}",
                    reason="non_monotonic_event_index",
                    line_number=line_number,
                    event_index=event.event_index,
                )
            if event.event_index > previous_index + 1 and not event.gap_before:
                event = ExecutionObservationEvent(
                    schema_version=event.schema_version,
                    recording_id=event.recording_id,
                    event_index=event.event_index,
                    context_id=event.context_id,
                    module_instance_id=event.module_instance_id,
                    module_name=event.module_name,
                    module_offset=event.module_offset,
                    completion_status=event.completion_status,
                    gap_before=True,
                    module_sha256=event.module_sha256,
                    runtime_va=event.runtime_va,
                    instruction_bytes=event.instruction_bytes,
                    registers=event.registers,
                    memory_availability=event.memory_availability,
                    memory_observations=event.memory_observations,
                    provenance=event.provenance,
                )
        last_index_by_context[event.context_id] = event.event_index

        event_mem = event.total_memory_bytes
        if event_mem > max_memory_bytes:
            raise ObservationMemoryLimitError(
                f"event memory payload {event_mem} exceeds configured cap {max_memory_bytes}",
                reason="event_memory_limit_exceeded",
                line_number=line_number,
                event_index=event.event_index,
            )

        if buffered and (
            len(buffered) >= page_size or buffered_mem + event_mem > max_memory_bytes
        ):
            yield ObservationPage(
                recording_id=recording_id,
                page_index=page_index,
                events=tuple(buffered),
                has_more=True,
                total_memory_bytes=buffered_mem,
            )
            page_index += 1
            buffered.clear()
            buffered_mem = 0

        buffered.append(event)
        buffered_mem += event_mem

    if recording_id is None:
        raise ObservationImportError(
            "observation recording contains no events",
            reason="empty_recording",
        )

    if buffered:
        yield ObservationPage(
            recording_id=recording_id,
            page_index=page_index,
            events=tuple(buffered),
            has_more=False,
            total_memory_bytes=buffered_mem,
        )

    if registry is not None:
        registry.record_completed_import(recording_id)


def _target_matches_module(
    event: ExecutionObservationEvent,
    target: BinaryMappingTarget,
) -> bool:
    if event.module_sha256 is not None and target.module_sha256 is not None:
        return event.module_sha256 == target.module_sha256
    return event.module_name.lower() == target.module_name.lower()


def map_observation_to_binary(
    event: ExecutionObservationEvent,
    target: BinaryMappingTarget,
    *,
    expected_generation: int | None = None,
    manual_mappings: Mapping[str, ManualModuleMapping] | None = None,
    candidate_targets: Sequence[BinaryMappingTarget] = (),
) -> MappedObservation:
    """Resolve one event's module offset and bytes against a loaded binary.

    Refuses stale database generations, ambiguous module candidates, module
    mismatches, unmapped offsets, and byte mismatches (such as self-modified
    code). Manual overrides remain visibly ``MAPPED_MANUAL``.
    """

    if (
        expected_generation is not None
        and target.database_generation != expected_generation
    ):
        return MappedObservation(
            event=event,
            status=MappingStatus.STALE_GENERATION,
            target_ea=None,
            database_generation=target.database_generation,
            input_identity=target.input_identity,
            reason=(
                f"database generation {target.database_generation} != "
                f"expected {expected_generation}"
            ),
        )

    manual = (
        manual_mappings.get(event.module_instance_id)
        if manual_mappings is not None
        else None
    )

    if manual is None:
        if candidate_targets:
            matches = [
                candidate
                for candidate in candidate_targets
                if _target_matches_module(event, candidate)
            ]
            if len(matches) > 1:
                return MappedObservation(
                    event=event,
                    status=MappingStatus.UNMAPPED_AMBIGUOUS,
                    target_ea=None,
                    database_generation=target.database_generation,
                    input_identity=target.input_identity,
                    reason=f"ambiguous module match ({len(matches)} candidates)",
                )
        if not _target_matches_module(event, target):
            return MappedObservation(
                event=event,
                status=MappingStatus.UNMAPPED_MODULE,
                target_ea=None,
                database_generation=target.database_generation,
                input_identity=target.input_identity,
                reason="module identity does not match current binary",
            )
        base_ea = target.imagebase
        resolved_status = MappingStatus.MAPPED_AUTO
        reason = "matched_module_offset_and_bytes"
    else:
        base_ea = manual.base_ea
        resolved_status = MappingStatus.MAPPED_MANUAL
        reason = f"manual_mapping:{manual.reason}"

    target_ea = base_ea + event.module_offset
    if not target.contains_ea(target_ea):
        return MappedObservation(
            event=event,
            status=MappingStatus.UNMAPPED_OFFSET,
            target_ea=None,
            database_generation=target.database_generation,
            input_identity=target.input_identity,
            reason=f"resolved address 0x{target_ea:x} is outside mapped segments",
        )

    if event.instruction_bytes is not None:
        current_bytes = target.read_bytes(target_ea, len(event.instruction_bytes))
        if current_bytes is None or current_bytes != event.instruction_bytes:
            return MappedObservation(
                event=event,
                status=MappingStatus.UNMAPPED_BYTE_MISMATCH,
                target_ea=None,
                database_generation=target.database_generation,
                input_identity=target.input_identity,
                reason=f"instruction bytes mismatch at 0x{target_ea:x}",
            )

    return MappedObservation(
        event=event,
        status=resolved_status,
        target_ea=target_ea,
        database_generation=target.database_generation,
        input_identity=target.input_identity,
        reason=reason,
    )
