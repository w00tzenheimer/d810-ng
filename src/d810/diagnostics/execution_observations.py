"""Offline diagnostic report rendering for imported execution observations (T1).

Deliberately keeps imported execution observations separate from the optimizer
``lifecycle_events`` / ``lifecycle_timeline`` SQLite tables.
"""

from __future__ import annotations

from collections.abc import Sequence
import json
from pathlib import Path

from d810.analyses.execution_observations.model import (
    BinaryMappingTarget,
    MappedObservation,
    MappingStatus,
)
from d810.analyses.execution_observations.reader import (
    iter_observation_pages,
    map_observation_to_binary,
)
from d810.analyses.execution_observations.summaries import (
    CoverageSummary,
    ObservedValueSummary,
    SampleCheckResult,
    summarize_coverage,
    summarize_observed_values,
)


def render_coverage_report(summary: CoverageSummary, *, as_json: bool = False) -> str:
    """Render one coverage summary as deterministic JSON or plain text."""

    if as_json:
        return json.dumps(summary.to_dict(), indent=2, sort_keys=True)
    lines = [
        f"recording={summary.recording_id or '*'} context={summary.context_id or '*'} "
        f"window={summary.start_index if summary.start_index is not None else '*'}.."
        f"{summary.end_index if summary.end_index is not None else '*'} "
        f"(diagnostic_only=true)",
        f"events={summary.total_events} started={summary.started_count} "
        f"completed={summary.completed_count} faulted={summary.faulted_count} "
        f"unknown={summary.unknown_status_count} gaps={summary.gap_count}",
        f"mapping auto={summary.mapped_auto_count} manual={summary.mapped_manual_count} "
        f"unmapped={summary.unmapped_count} "
        f"distinct_offsets={len(summary.distinct_mapped_offsets)}",
    ]
    return "\n".join(lines)


def render_observed_values_report(
    summary: ObservedValueSummary, *, as_json: bool = False
) -> str:
    """Render one window-scoped register-value frequency summary."""

    if as_json:
        return json.dumps(summary.to_dict(), indent=2, sort_keys=True)
    lines = [
        f"recording={summary.recording_id} context={summary.context_id} "
        f"register={summary.register_name} "
        f"window={summary.start_index}..{summary.end_index} (diagnostic_only=true)",
        f"window_events={summary.window_event_count} observed={summary.observed_count} "
        f"unknown={summary.unknown_count} truncated={summary.truncated_distinct}",
    ]
    for value, count in summary.value_counts.items():
        lines.append(f"  0x{value:x}\t{count}")
    return "\n".join(lines)


def render_sample_checks_report(
    results: Sequence[SampleCheckResult], *, as_json: bool = False
) -> str:
    """Render sample replay check verdicts with explicit non-authority markers."""

    if as_json:
        return json.dumps(
            [item.to_dict() for item in results], indent=2, sort_keys=True
        )
    lines = [
        "candidate\trecording\tcontext\tindex\toffset\tverdict\texpected\tobserved\treason"
    ]
    for item in results:
        exp = "-" if item.expected_value is None else f"0x{item.expected_value:x}"
        obs = "-" if item.observed_value is None else f"0x{item.observed_value:x}"
        lines.append(
            "\t".join(
                (
                    item.candidate_name,
                    item.recording_id,
                    item.context_id,
                    str(item.event_index),
                    f"0x{item.module_offset:x}",
                    item.verdict.value,
                    exp,
                    obs,
                    item.reason,
                )
            )
        )
    return "\n".join(lines)


def _offline_unmapped_observations(
    recording_path: Path,
) -> tuple[str, list[MappedObservation]]:
    mapped: list[MappedObservation] = []
    recording_id: str | None = None
    for page in iter_observation_pages(recording_path):
        recording_id = page.recording_id
        for ev in page.events:
            mapped.append(
                MappedObservation(
                    event=ev,
                    status=MappingStatus.UNMAPPED_MODULE,
                    target_ea=None,
                    database_generation=None,
                    input_identity=None,
                    reason="offline_report_without_binary_target",
                )
            )
    assert recording_id is not None
    return recording_id, mapped


def run_observation_summary(
    recording_path: Path,
    *,
    target: BinaryMappingTarget | None = None,
    expected_generation: int | None = None,
    context_id: str | None = None,
    register_name: str | None = None,
    start_index: int | None = None,
    end_index: int | None = None,
    as_json: bool = False,
) -> str:
    """Stream one recording file and render coverage plus optional value counts."""

    if target is None:
        recording_id, mapped = _offline_unmapped_observations(recording_path)
    else:
        mapped = []
        recording_id = ""
        for page in iter_observation_pages(recording_path):
            recording_id = page.recording_id
            for ev in page.events:
                mapped.append(
                    map_observation_to_binary(
                        ev, target, expected_generation=expected_generation
                    )
                )

    coverage = summarize_coverage(
        mapped,
        recording_id=recording_id,
        context_id=context_id,
        start_index=start_index,
        end_index=end_index,
    )
    values_summary: ObservedValueSummary | None = None
    if register_name is not None:
        if context_id is None:
            raise ValueError("--register requires --context-id for scoped value counts")
        win_start = 0 if start_index is None else start_index
        win_end = (
            max((m.event.event_index for m in mapped), default=win_start)
            if end_index is None
            else end_index
        )
        values_summary = summarize_observed_values(
            mapped,
            recording_id=recording_id,
            context_id=context_id,
            register_name=register_name,
            start_index=win_start,
            end_index=win_end,
        )

    if as_json:
        payload: dict[str, object] = {"coverage": coverage.to_dict()}
        if values_summary is not None:
            payload["observed_values"] = values_summary.to_dict()
        return json.dumps(payload, indent=2, sort_keys=True)

    sections = [render_coverage_report(coverage, as_json=False)]
    if values_summary is not None:
        sections.append(render_observed_values_report(values_summary, as_json=False))
    return "\n\n".join(sections)


__all__ = [
    "render_coverage_report",
    "render_observed_values_report",
    "render_sample_checks_report",
    "run_observation_summary",
]
