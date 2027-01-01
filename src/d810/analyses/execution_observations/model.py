"""Immutable, typed contracts for imported execution observations.

Every state field carries explicit availability so that missing data is never
coerced to zero, an empty change set is never mistaken for a complete
snapshot, and a trace gap is never mistaken for continuity.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType


OBSERVATION_SCHEMA_VERSION = 1
MAX_OBSERVATION_PAGE_EVENTS = 1000
MAX_OBSERVATION_MEMORY_BYTES = 65536


class ObservationImportError(ValueError):
    """Typed fail-closed error raised on invalid imported observation input."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_observation",
        line_number: int | None = None,
        event_index: int | None = None,
    ) -> None:
        self.reason = reason
        self.line_number = line_number
        self.event_index = event_index
        super().__init__(message)


class DuplicateRecordingError(ObservationImportError):
    """Raised when the same recording identity is imported more than once."""


class ObservationMemoryLimitError(ObservationImportError):
    """Raised when a memory observation or response exceeds the 64 KiB cap."""


class ObservationImportCancelled(RuntimeError):
    """Raised when an inherited cancellation token interrupts streaming import."""


class CompletionStatus(str, Enum):
    """Execution completion state of one observed event."""

    STARTED = "started"
    COMPLETED = "completed"
    FAULTED = "faulted"
    UNKNOWN = "unknown"


class StateAvailability(str, Enum):
    """Explicit state availability contract: MISSING is never zero."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    MISSING = "missing"


class MemoryAccessKind(str, Enum):
    """Direction of an observed memory event."""

    READ = "read"
    WRITE = "write"


class MappingStatus(str, Enum):
    """Outcome of resolving a module-offset observation against a binary."""

    MAPPED_AUTO = "mapped_auto"
    MAPPED_MANUAL = "mapped_manual"
    UNMAPPED_MODULE = "unmapped_module"
    UNMAPPED_OFFSET = "unmapped_offset"
    UNMAPPED_BYTE_MISMATCH = "unmapped_byte_mismatch"
    UNMAPPED_AMBIGUOUS = "unmapped_ambiguous"
    STALE_GENERATION = "stale_generation"


class ObservationProvenance(str, Enum):
    """Diagnostic-only provenance label for imported observations.

    Deliberately distinct from any transition-trust producer identity.
    """

    IMPORTED_RECORDING = "imported_recording"


def _require_non_empty_str(value: object, name: str) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _require_non_negative_int(value: object, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _require_optional_sha256(value: object, name: str) -> str | None:
    if value is None:
        return None
    if type(value) is not str or len(value) != 64:
        raise ValueError(f"{name} must be a 64-character hex sha256 digest")
    lowered = value.lower()
    if any(ch not in "0123456789abcdef" for ch in lowered):
        raise ValueError(f"{name} must be valid lowercase hex")
    return lowered


@dataclass(frozen=True, slots=True)
class MemoryObservation:
    """One bounded memory read or write observation with explicit availability."""

    kind: MemoryAccessKind
    address: int
    size: int
    availability: StateAvailability
    data: bytes | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, MemoryAccessKind):
            raise TypeError("kind must be a MemoryAccessKind")
        _require_non_negative_int(self.address, "address")
        _require_non_negative_int(self.size, "size")
        if self.size > MAX_OBSERVATION_MEMORY_BYTES:
            raise ObservationMemoryLimitError(
                f"memory observation size {self.size} exceeds "
                f"{MAX_OBSERVATION_MEMORY_BYTES} bytes",
                reason="memory_size_limit_exceeded",
            )
        if not isinstance(self.availability, StateAvailability):
            raise TypeError("availability must be a StateAvailability")
        if self.data is not None and not isinstance(self.data, bytes):
            raise TypeError("data must be bytes or None")
        if self.availability is StateAvailability.MISSING:
            if self.data is not None:
                raise ValueError("MISSING memory observation cannot carry bytes")
        elif self.availability is StateAvailability.COMPLETE:
            if self.data is None or len(self.data) != self.size:
                raise ValueError(
                    "COMPLETE memory observation must carry exact byte length"
                )
        elif self.data is not None and len(self.data) > self.size:
            raise ValueError("PARTIAL memory observation exceeds declared size")

    @property
    def observed_byte_count(self) -> int:
        return 0 if self.data is None else len(self.data)


@dataclass(frozen=True, slots=True)
class RegisterObservation:
    """Observed register values with explicit completeness semantics."""

    availability: StateAvailability
    values: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.availability, StateAvailability):
            raise TypeError("availability must be a StateAvailability")
        if not isinstance(self.values, Mapping):
            raise TypeError("values must be a mapping")
        normalized: dict[str, int] = {}
        for reg_name, reg_val in self.values.items():
            clean_name = _require_non_empty_str(reg_name, "register name")
            if type(reg_val) is not int or reg_val < 0:
                raise ValueError(
                    f"register {clean_name!r} value must be a non-negative int"
                )
            normalized[clean_name] = reg_val
        if self.availability is StateAvailability.MISSING and normalized:
            raise ValueError("MISSING register observation cannot carry values")
        object.__setattr__(self, "values", MappingProxyType(normalized))

    @property
    def is_complete_snapshot(self) -> bool:
        return self.availability is StateAvailability.COMPLETE


@dataclass(frozen=True, slots=True)
class ExecutionObservationEvent:
    """One versioned, immutable target execution observation event."""

    schema_version: int
    recording_id: str
    event_index: int
    context_id: str
    module_instance_id: str
    module_name: str
    module_offset: int
    completion_status: CompletionStatus
    gap_before: bool = False
    module_sha256: str | None = None
    runtime_va: int | None = None
    instruction_bytes: bytes | None = None
    registers: RegisterObservation = field(
        default_factory=lambda: RegisterObservation(StateAvailability.MISSING)
    )
    memory_availability: StateAvailability = StateAvailability.MISSING
    memory_observations: tuple[MemoryObservation, ...] = ()
    provenance: ObservationProvenance = ObservationProvenance.IMPORTED_RECORDING

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or (
            self.schema_version != OBSERVATION_SCHEMA_VERSION
        ):
            raise ValueError(
                f"unsupported observation schema_version: {self.schema_version!r}"
            )
        object.__setattr__(
            self,
            "recording_id",
            _require_non_empty_str(self.recording_id, "recording_id"),
        )
        _require_non_negative_int(self.event_index, "event_index")
        object.__setattr__(
            self, "context_id", _require_non_empty_str(self.context_id, "context_id")
        )
        object.__setattr__(
            self,
            "module_instance_id",
            _require_non_empty_str(self.module_instance_id, "module_instance_id"),
        )
        object.__setattr__(
            self, "module_name", _require_non_empty_str(self.module_name, "module_name")
        )
        _require_non_negative_int(self.module_offset, "module_offset")
        if not isinstance(self.completion_status, CompletionStatus):
            raise TypeError("completion_status must be a CompletionStatus")
        if type(self.gap_before) is not bool:
            raise TypeError("gap_before must be a bool")
        object.__setattr__(
            self,
            "module_sha256",
            _require_optional_sha256(self.module_sha256, "module_sha256"),
        )
        if self.runtime_va is not None:
            _require_non_negative_int(self.runtime_va, "runtime_va")
        if self.instruction_bytes is not None:
            if (
                not isinstance(self.instruction_bytes, bytes)
                or not self.instruction_bytes
            ):
                raise ValueError("instruction_bytes must be non-empty bytes or None")
            if len(self.instruction_bytes) > 64:
                raise ValueError("instruction_bytes exceeds single-instruction ceiling")
        if not isinstance(self.registers, RegisterObservation):
            raise TypeError("registers must be a RegisterObservation")
        if not isinstance(self.memory_availability, StateAvailability):
            raise TypeError("memory_availability must be a StateAvailability")
        mem_tuple = tuple(self.memory_observations)
        if any(not isinstance(item, MemoryObservation) for item in mem_tuple):
            raise TypeError("memory_observations must contain MemoryObservation items")
        if self.memory_availability is StateAvailability.MISSING and mem_tuple:
            raise ValueError(
                "MISSING memory_availability cannot carry memory_observations"
            )
        total_mem = sum(item.observed_byte_count for item in mem_tuple)
        if total_mem > MAX_OBSERVATION_MEMORY_BYTES:
            raise ObservationMemoryLimitError(
                f"event memory payload {total_mem} exceeds "
                f"{MAX_OBSERVATION_MEMORY_BYTES} bytes",
                reason="event_memory_limit_exceeded",
                event_index=self.event_index,
            )
        object.__setattr__(self, "memory_observations", mem_tuple)
        if self.provenance is not ObservationProvenance.IMPORTED_RECORDING:
            raise ValueError(
                "provenance must be ObservationProvenance.IMPORTED_RECORDING"
            )

    @property
    def total_memory_bytes(self) -> int:
        return sum(item.observed_byte_count for item in self.memory_observations)


@dataclass(frozen=True, slots=True)
class ObservationPage:
    """One bounded page yielded by the streaming observation reader."""

    recording_id: str
    page_index: int
    events: tuple[ExecutionObservationEvent, ...]
    has_more: bool
    total_memory_bytes: int

    def __post_init__(self) -> None:
        _require_non_empty_str(self.recording_id, "recording_id")
        _require_non_negative_int(self.page_index, "page_index")
        events = tuple(self.events)
        if len(events) > MAX_OBSERVATION_PAGE_EVENTS:
            raise ValueError(
                f"page event count {len(events)} exceeds {MAX_OBSERVATION_PAGE_EVENTS}"
            )
        if type(self.has_more) is not bool:
            raise TypeError("has_more must be a bool")
        _require_non_negative_int(self.total_memory_bytes, "total_memory_bytes")
        if self.total_memory_bytes > MAX_OBSERVATION_MEMORY_BYTES:
            raise ObservationMemoryLimitError(
                f"page memory payload {self.total_memory_bytes} exceeds "
                f"{MAX_OBSERVATION_MEMORY_BYTES} bytes",
                reason="page_memory_limit_exceeded",
            )
        object.__setattr__(self, "events", events)


@dataclass(frozen=True, slots=True)
class ManualModuleMapping:
    """Explicit analyst-supplied module base override (always visibly manual)."""

    module_instance_id: str
    base_ea: int
    reason: str = "manual_override"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "module_instance_id",
            _require_non_empty_str(self.module_instance_id, "module_instance_id"),
        )
        _require_non_negative_int(self.base_ea, "base_ea")
        object.__setattr__(
            self, "reason", _require_non_empty_str(self.reason, "reason")
        )


@dataclass(frozen=True, slots=True)
class BinaryMappingTarget:
    """Portable snapshot of a loaded binary used to resolve module offsets."""

    input_identity: str
    module_name: str
    imagebase: int
    database_generation: int
    segment_ranges: tuple[tuple[int, int], ...]
    read_bytes: Callable[[int, int], bytes | None]
    module_sha256: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "input_identity",
            _require_non_empty_str(self.input_identity, "input_identity"),
        )
        object.__setattr__(
            self, "module_name", _require_non_empty_str(self.module_name, "module_name")
        )
        _require_non_negative_int(self.imagebase, "imagebase")
        _require_non_negative_int(self.database_generation, "database_generation")
        ranges = tuple(self.segment_ranges)
        for start, end in ranges:
            _require_non_negative_int(start, "segment start")
            _require_non_negative_int(end, "segment end")
            if end < start:
                raise ValueError("segment end must be >= start")
        object.__setattr__(self, "segment_ranges", ranges)
        if not callable(self.read_bytes):
            raise TypeError("read_bytes must be callable")
        object.__setattr__(
            self,
            "module_sha256",
            _require_optional_sha256(self.module_sha256, "module_sha256"),
        )

    def contains_ea(self, ea: int) -> bool:
        return any(start <= ea < end for start, end in self.segment_ranges)


@dataclass(frozen=True, slots=True)
class MappedObservation:
    """Resolution outcome for one observation event against a binary target.

    Observations are diagnostic-only: ``diagnostic_only`` is always ``True``
    and no transition-trust authority is ever conferred.
    """

    event: ExecutionObservationEvent
    status: MappingStatus
    target_ea: int | None
    database_generation: int | None
    input_identity: str | None
    reason: str
    diagnostic_only: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.event, ExecutionObservationEvent):
            raise TypeError("event must be an ExecutionObservationEvent")
        if not isinstance(self.status, MappingStatus):
            raise TypeError("status must be a MappingStatus")
        if self.status in {MappingStatus.MAPPED_AUTO, MappingStatus.MAPPED_MANUAL}:
            _require_non_negative_int(self.target_ea, "target_ea")
        elif self.target_ea is not None:
            raise ValueError("unmapped or stale observations must not carry target_ea")
        if self.database_generation is not None:
            _require_non_negative_int(self.database_generation, "database_generation")
        object.__setattr__(
            self, "reason", _require_non_empty_str(self.reason, "reason")
        )
        if self.diagnostic_only is not True:
            raise ValueError("imported observations are diagnostic-only")

    @property
    def is_attached(self) -> bool:
        return self.status in {MappingStatus.MAPPED_AUTO, MappingStatus.MAPPED_MANUAL}

    @property
    def is_manual(self) -> bool:
        return self.status is MappingStatus.MAPPED_MANUAL
