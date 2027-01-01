"""Bounded coverage, observed-value, and sample-check summaries (T1).

All outputs are diagnostic-only. Sample agreement supports that specific
observed sample only: it never proves equivalence, never removes a fallback,
and never establishes an exhaustive target set or transition-trust grant.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from d810.analyses.execution_observations.model import (
    CompletionStatus,
    MappedObservation,
    MappingStatus,
    StateAvailability,
)


DEFAULT_MAX_DISTINCT_VALUES = 256


class SampleCheckVerdict(str, Enum):
    """Diagnostic verdict comparing one candidate prediction against one sample."""

    SAMPLE_CORROBORATED = "sample_corroborated"
    SAMPLE_MISMATCH = "sample_mismatch"
    SAMPLE_INCOMPLETE = "sample_incomplete"
    SAMPLE_UNMAPPED = "sample_unmapped"


@dataclass(frozen=True, slots=True)
class CoverageSummary:
    """Bounded coverage summary over mapped execution observations."""

    recording_id: str | None
    context_id: str | None
    start_index: int | None
    end_index: int | None
    total_events: int
    started_count: int
    completed_count: int
    faulted_count: int
    unknown_status_count: int
    gap_count: int
    mapped_auto_count: int
    mapped_manual_count: int
    unmapped_count: int
    distinct_mapped_offsets: tuple[int, ...]
    distinct_mapped_eas: tuple[int, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "recording_id": self.recording_id,
            "context_id": self.context_id,
            "start_index": self.start_index,
            "end_index": self.end_index,
            "total_events": self.total_events,
            "status_counts": {
                "started": self.started_count,
                "completed": self.completed_count,
                "faulted": self.faulted_count,
                "unknown": self.unknown_status_count,
            },
            "gap_count": self.gap_count,
            "mapping_counts": {
                "mapped_auto": self.mapped_auto_count,
                "mapped_manual": self.mapped_manual_count,
                "unmapped": self.unmapped_count,
            },
            "distinct_mapped_offset_count": len(self.distinct_mapped_offsets),
            "distinct_mapped_offsets": [
                f"0x{off:x}" for off in self.distinct_mapped_offsets
            ],
            "distinct_mapped_eas": [f"0x{ea:x}" for ea in self.distinct_mapped_eas],
            "diagnostic_only": True,
        }


@dataclass(frozen=True, slots=True)
class ObservedValueSummary:
    """Value frequencies strictly scoped to one recording, context, and window."""

    recording_id: str
    context_id: str
    register_name: str
    start_index: int
    end_index: int
    window_event_count: int
    observed_count: int
    unknown_count: int
    value_counts: Mapping[int, int]
    truncated_distinct: bool

    def __post_init__(self) -> None:
        if type(self.recording_id) is not str or not self.recording_id.strip():
            raise ValueError("recording_id must be non-empty")
        if type(self.context_id) is not str or not self.context_id.strip():
            raise ValueError("context_id must be non-empty")
        if type(self.register_name) is not str or not self.register_name.strip():
            raise ValueError("register_name must be non-empty")
        if self.end_index < self.start_index:
            raise ValueError("end_index must be >= start_index")
        ordered = {int(k): int(v) for k, v in sorted(self.value_counts.items())}
        object.__setattr__(self, "value_counts", MappingProxyType(ordered))

    def to_dict(self) -> dict[str, object]:
        return {
            "recording_id": self.recording_id,
            "context_id": self.context_id,
            "register_name": self.register_name,
            "window": {"start_index": self.start_index, "end_index": self.end_index},
            "window_event_count": self.window_event_count,
            "observed_count": self.observed_count,
            "unknown_count": self.unknown_count,
            "value_counts": {f"0x{k:x}": v for k, v in self.value_counts.items()},
            "truncated_distinct": self.truncated_distinct,
            "diagnostic_only": True,
        }


@dataclass(frozen=True, slots=True)
class SampleCheckResult:
    """Outcome of testing one candidate model against one observed sample."""

    candidate_name: str
    recording_id: str
    context_id: str
    event_index: int
    module_offset: int
    target_ea: int | None
    verdict: SampleCheckVerdict
    expected_value: int | None
    observed_value: int | None
    reason: str
    proves_equivalence: bool = False
    exhaustive_targets: bool = False
    grants_trust: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, SampleCheckVerdict):
            raise TypeError("verdict must be a SampleCheckVerdict")
        if self.proves_equivalence or self.exhaustive_targets or self.grants_trust:
            raise ValueError(
                "sampled observations never prove equivalence, exhaustiveness, or trust"
            )

    def to_dict(self) -> dict[str, object]:
        return {
            "candidate_name": self.candidate_name,
            "recording_id": self.recording_id,
            "context_id": self.context_id,
            "event_index": self.event_index,
            "module_offset": f"0x{self.module_offset:x}",
            "target_ea": None if self.target_ea is None else f"0x{self.target_ea:x}",
            "verdict": self.verdict.value,
            "expected_value": (
                None if self.expected_value is None else f"0x{self.expected_value:x}"
            ),
            "observed_value": (
                None if self.observed_value is None else f"0x{self.observed_value:x}"
            ),
            "reason": self.reason,
            "proves_equivalence": self.proves_equivalence,
            "exhaustive_targets": self.exhaustive_targets,
            "grants_trust": self.grants_trust,
        }


def _in_window(
    mapped: MappedObservation,
    *,
    recording_id: str | None,
    context_id: str | None,
    start_index: int | None,
    end_index: int | None,
) -> bool:
    ev = mapped.event
    if recording_id is not None and ev.recording_id != recording_id:
        return False
    if context_id is not None and ev.context_id != context_id:
        return False
    if start_index is not None and ev.event_index < start_index:
        return False
    if end_index is not None and ev.event_index > end_index:
        return False
    return True


def summarize_coverage(
    observations: Iterable[MappedObservation],
    *,
    recording_id: str | None = None,
    context_id: str | None = None,
    start_index: int | None = None,
    end_index: int | None = None,
) -> CoverageSummary:
    """Aggregate execution coverage, completion statuses, gaps, and mappings."""

    total = 0
    started = completed = faulted = unknown = 0
    gaps = 0
    mapped_auto = mapped_manual = unmapped = 0
    offsets: set[int] = set()
    eas: set[int] = set()

    for mapped in observations:
        if not _in_window(
            mapped,
            recording_id=recording_id,
            context_id=context_id,
            start_index=start_index,
            end_index=end_index,
        ):
            continue
        ev = mapped.event
        total += 1
        if ev.completion_status is CompletionStatus.STARTED:
            started += 1
        elif ev.completion_status is CompletionStatus.COMPLETED:
            completed += 1
        elif ev.completion_status is CompletionStatus.FAULTED:
            faulted += 1
        else:
            unknown += 1
        if ev.gap_before:
            gaps += 1
        if mapped.status is MappingStatus.MAPPED_AUTO:
            mapped_auto += 1
            offsets.add(ev.module_offset)
            if mapped.target_ea is not None:
                eas.add(mapped.target_ea)
        elif mapped.status is MappingStatus.MAPPED_MANUAL:
            mapped_manual += 1
            offsets.add(ev.module_offset)
            if mapped.target_ea is not None:
                eas.add(mapped.target_ea)
        else:
            unmapped += 1

    return CoverageSummary(
        recording_id=recording_id,
        context_id=context_id,
        start_index=start_index,
        end_index=end_index,
        total_events=total,
        started_count=started,
        completed_count=completed,
        faulted_count=faulted,
        unknown_status_count=unknown,
        gap_count=gaps,
        mapped_auto_count=mapped_auto,
        mapped_manual_count=mapped_manual,
        unmapped_count=unmapped,
        distinct_mapped_offsets=tuple(sorted(offsets)),
        distinct_mapped_eas=tuple(sorted(eas)),
    )


def summarize_observed_values(
    observations: Iterable[MappedObservation],
    *,
    recording_id: str,
    context_id: str,
    register_name: str,
    start_index: int,
    end_index: int,
    max_distinct: int = DEFAULT_MAX_DISTINCT_VALUES,
) -> ObservedValueSummary:
    """Count observed register values inside one explicit recording/context window.

    Preserves ``unknown_count`` explicitly whenever registers are missing or the
    requested register was not recorded; never coerces absent state to zero.
    """

    if type(max_distinct) is not int or max_distinct < 1:
        raise ValueError("max_distinct must be a positive integer")
    if end_index < start_index:
        raise ValueError("end_index must be >= start_index")

    counts: Counter[int] = Counter()
    window_events = 0
    observed = 0
    unknown = 0
    truncated = False

    for mapped in observations:
        if not _in_window(
            mapped,
            recording_id=recording_id,
            context_id=context_id,
            start_index=start_index,
            end_index=end_index,
        ):
            continue
        window_events += 1
        regs = mapped.event.registers
        if regs.availability is StateAvailability.MISSING:
            unknown += 1
            continue
        if register_name not in regs.values:
            unknown += 1
            continue
        value = regs.values[register_name]
        observed += 1
        if value in counts or len(counts) < max_distinct:
            counts[value] += 1
        else:
            truncated = True

    return ObservedValueSummary(
        recording_id=recording_id,
        context_id=context_id,
        register_name=register_name,
        start_index=start_index,
        end_index=end_index,
        window_event_count=window_events,
        observed_count=observed,
        unknown_count=unknown,
        value_counts=dict(counts),
        truncated_distinct=truncated,
    )


def check_candidate_against_sample(
    mapped: MappedObservation,
    *,
    candidate_name: str,
    register_name: str,
    predictor: Callable[[Mapping[str, int]], int | None],
) -> SampleCheckResult:
    """Compare one candidate's predicted value against one observed sample.

    - Unmapped/stale observations return ``SAMPLE_UNMAPPED``.
    - Non-completed, gapped, or missing-register observations return
      ``SAMPLE_INCOMPLETE``.
    - A mismatch returns ``SAMPLE_MISMATCH`` and refutes the candidate on this
      observed state.
    - Agreement returns ``SAMPLE_CORROBORATED`` for this sample only, with
      ``proves_equivalence=False``, ``exhaustive_targets=False``, and
      ``grants_trust=False``.
    """

    ev = mapped.event
    if not mapped.is_attached:
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=None,
            verdict=SampleCheckVerdict.SAMPLE_UNMAPPED,
            expected_value=None,
            observed_value=None,
            reason=f"observation_not_attached:{mapped.status.value}",
        )
    if ev.completion_status is not CompletionStatus.COMPLETED:
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=mapped.target_ea,
            verdict=SampleCheckVerdict.SAMPLE_INCOMPLETE,
            expected_value=None,
            observed_value=None,
            reason=f"non_completed_event:{ev.completion_status.value}",
        )
    if ev.gap_before:
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=mapped.target_ea,
            verdict=SampleCheckVerdict.SAMPLE_INCOMPLETE,
            expected_value=None,
            observed_value=None,
            reason="trace_gap_before_event",
        )
    if (
        ev.registers.availability is StateAvailability.MISSING
        or register_name not in ev.registers.values
    ):
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=mapped.target_ea,
            verdict=SampleCheckVerdict.SAMPLE_INCOMPLETE,
            expected_value=None,
            observed_value=None,
            reason=f"missing_observed_register:{register_name}",
        )

    observed = ev.registers.values[register_name]
    predicted = predictor(ev.registers.values)
    if predicted is None:
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=mapped.target_ea,
            verdict=SampleCheckVerdict.SAMPLE_INCOMPLETE,
            expected_value=None,
            observed_value=observed,
            reason="candidate_predictor_abstained",
        )
    if int(predicted) != observed:
        return SampleCheckResult(
            candidate_name=candidate_name,
            recording_id=ev.recording_id,
            context_id=ev.context_id,
            event_index=ev.event_index,
            module_offset=ev.module_offset,
            target_ea=mapped.target_ea,
            verdict=SampleCheckVerdict.SAMPLE_MISMATCH,
            expected_value=int(predicted),
            observed_value=observed,
            reason="observed_value_refutes_candidate",
        )
    return SampleCheckResult(
        candidate_name=candidate_name,
        recording_id=ev.recording_id,
        context_id=ev.context_id,
        event_index=ev.event_index,
        module_offset=ev.module_offset,
        target_ea=mapped.target_ea,
        verdict=SampleCheckVerdict.SAMPLE_CORROBORATED,
        expected_value=int(predicted),
        observed_value=observed,
        reason="sample_matches_observed_value_only",
    )


__all__ = [
    "DEFAULT_MAX_DISTINCT_VALUES",
    "CoverageSummary",
    "ObservedValueSummary",
    "SampleCheckResult",
    "SampleCheckVerdict",
    "check_candidate_against_sample",
    "summarize_coverage",
    "summarize_observed_values",
]
