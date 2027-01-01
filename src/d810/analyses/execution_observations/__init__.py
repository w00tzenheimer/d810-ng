"""Portable, bounded offline execution-observation bridge (read-only).

This package models normalized target execution observations imported from
external recordings. Observations are strictly diagnostic by default: they
never carry mutation authority, never mint transition-trust registrations,
and never embed an emulator or persistent block-serial identity.
"""

from __future__ import annotations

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
from d810.analyses.execution_observations.reader import (
    ObservationImportRegistry,
    iter_observation_pages,
    map_observation_to_binary,
    parse_observation_event,
    slice_memory_observation,
)
from d810.analyses.execution_observations.summaries import (
    DEFAULT_MAX_DISTINCT_VALUES,
    CoverageSummary,
    ObservedValueSummary,
    SampleCheckResult,
    SampleCheckVerdict,
    check_candidate_against_sample,
    summarize_coverage,
    summarize_observed_values,
)

__all__ = [
    "DEFAULT_MAX_DISTINCT_VALUES",
    "MAX_OBSERVATION_MEMORY_BYTES",
    "MAX_OBSERVATION_PAGE_EVENTS",
    "OBSERVATION_SCHEMA_VERSION",
    "BinaryMappingTarget",
    "CompletionStatus",
    "CoverageSummary",
    "DuplicateRecordingError",
    "ExecutionObservationEvent",
    "ManualModuleMapping",
    "MappedObservation",
    "MappingStatus",
    "MemoryAccessKind",
    "MemoryObservation",
    "ObservationImportCancelled",
    "ObservationImportError",
    "ObservationImportRegistry",
    "ObservationMemoryLimitError",
    "ObservationPage",
    "ObservationProvenance",
    "ObservedValueSummary",
    "RegisterObservation",
    "SampleCheckResult",
    "SampleCheckVerdict",
    "StateAvailability",
    "check_candidate_against_sample",
    "iter_observation_pages",
    "map_observation_to_binary",
    "parse_observation_event",
    "slice_memory_observation",
    "summarize_coverage",
    "summarize_observed_values",
]
