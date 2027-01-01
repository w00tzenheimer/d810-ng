"""Unit tests for T1 coverage, observed-value, and sample-check summaries."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from d810.analyses.control_flow.handler_transitions import HandlerTransitionsCollector
from d810.analyses.control_flow.transition_report import (
    DispatcherTransitionReport,
    TransitionKind,
    TransitionPath,
    TransitionRow,
    TransitionSummary,
)
from d810.analyses.execution_observations import (
    BinaryMappingTarget,
    SampleCheckResult,
    SampleCheckVerdict,
    check_candidate_against_sample,
    map_observation_to_binary,
    parse_observation_event,
    summarize_coverage,
    summarize_observed_values,
)


_SHA = "b" * 64


def _target() -> BinaryMappingTarget:
    mem = {0x140001000: b"\x90" * 16}

    def read_bytes(ea: int, size: int) -> bytes | None:
        base = 0x140001000
        if base <= ea and ea + size <= base + 16:
            return mem[base][ea - base : ea - base + size]
        return None

    return BinaryMappingTarget(
        input_identity=f"sha256:{_SHA}",
        module_name="sample.bin",
        imagebase=0x140000000,
        database_generation=5,
        segment_ranges=((0x140001000, 0x140002000),),
        read_bytes=read_bytes,
        module_sha256=_SHA,
    )


def _mapped(
    *,
    event_index: int,
    recording_id: str = "rec-t1",
    context_id: str = "pid1:tid1",
    module_offset: int = 0x1000,
    status: str = "completed",
    gap_before: bool = False,
    regs: dict[str, object] | None = None,
    insn_hex: str = "90",
):
    raw: dict[str, object] = {
        "schema_version": 1,
        "recording_id": recording_id,
        "event_index": event_index,
        "context_id": context_id,
        "module_instance_id": "mod-1",
        "module_name": "sample.bin",
        "module_sha256": _SHA,
        "module_offset": module_offset,
        "instruction_bytes_hex": insn_hex,
        "completion_status": status,
        "gap_before": gap_before,
    }
    if regs is not None:
        raw["registers"] = regs
    ev = parse_observation_event(raw)
    return map_observation_to_binary(ev, _target(), expected_generation=5)


def test_coverage_distinguishes_statuses_gaps_and_mapping_states() -> None:
    obs = (
        _mapped(event_index=0, module_offset=0x1000, status="started"),
        _mapped(event_index=1, module_offset=0x1000, status="completed"),
        _mapped(event_index=2, module_offset=0x1004, status="faulted", gap_before=True),
        _mapped(event_index=3, module_offset=0x1008, status="unknown"),
        _mapped(event_index=4, module_offset=0x1000, status="completed", insn_hex="cc"),
    )
    summary = summarize_coverage(obs, recording_id="rec-t1", context_id="pid1:tid1")
    assert summary.total_events == 5
    assert summary.started_count == 1
    assert summary.completed_count == 2
    assert summary.faulted_count == 1
    assert summary.unknown_status_count == 1
    assert summary.gap_count == 1
    assert summary.mapped_auto_count == 4
    assert summary.unmapped_count == 1
    assert summary.distinct_mapped_offsets == (0x1000, 0x1004, 0x1008)


def test_observed_values_are_strictly_scoped_and_preserve_unknown_counts() -> None:
    obs = (
        _mapped(
            event_index=0,
            context_id="ctxA",
            regs={"availability": "partial", "values": {"rax": 0x10}},
        ),
        _mapped(
            event_index=1,
            context_id="ctxA",
            regs={"availability": "missing"},
        ),
        _mapped(
            event_index=2,
            context_id="ctxA",
            regs={"availability": "partial", "values": {"rbx": 0x99}},
        ),
        _mapped(
            event_index=3,
            context_id="ctxA",
            regs={"availability": "partial", "values": {"rax": 0x10}},
        ),
        # Different context and out-of-window events must never bleed in.
        _mapped(
            event_index=1,
            context_id="ctxB",
            regs={"availability": "complete", "values": {"rax": 0x777}},
        ),
        _mapped(
            event_index=10,
            context_id="ctxA",
            regs={"availability": "complete", "values": {"rax": 0x888}},
        ),
    )
    summary = summarize_observed_values(
        obs,
        recording_id="rec-t1",
        context_id="ctxA",
        register_name="rax",
        start_index=0,
        end_index=5,
    )
    assert summary.window_event_count == 4
    assert summary.observed_count == 2
    assert summary.unknown_count == 2
    assert dict(summary.value_counts) == {0x10: 2}
    assert 0 not in summary.value_counts
    assert summary.truncated_distinct is False


def test_observed_values_enforces_max_distinct_cap() -> None:
    obs = tuple(
        _mapped(
            event_index=i,
            regs={"availability": "partial", "values": {"rax": i}},
        )
        for i in range(5)
    )
    summary = summarize_observed_values(
        obs,
        recording_id="rec-t1",
        context_id="pid1:tid1",
        register_name="rax",
        start_index=0,
        end_index=10,
        max_distinct=2,
    )
    assert summary.observed_count == 5
    assert len(summary.value_counts) == 2
    assert summary.truncated_distinct is True


def test_sample_check_mismatch_refutes_and_corroboration_never_proves_exhaustiveness() -> (
    None
):
    # Unobserved alternative target regression:
    # Real branch has feasible targets {0x140001004, 0x140001008}; sample only hits 0x140001004.
    sample_t1 = _mapped(
        event_index=0,
        regs={"availability": "partial", "values": {"rcx": 0, "rip_next": 0x140001004}},
    )
    corroborated = check_candidate_against_sample(
        sample_t1,
        candidate_name="singleton_target_0x140001004",
        register_name="rip_next",
        predictor=lambda _regs: 0x140001004,
    )
    assert corroborated.verdict is SampleCheckVerdict.SAMPLE_CORROBORATED
    assert corroborated.proves_equivalence is False
    assert corroborated.exhaustive_targets is False
    assert corroborated.grants_trust is False

    # When an alternative target IS observed, mismatch refutes the singleton candidate.
    sample_t2 = _mapped(
        event_index=1,
        regs={"availability": "partial", "values": {"rcx": 1, "rip_next": 0x140001008}},
    )
    refuted = check_candidate_against_sample(
        sample_t2,
        candidate_name="singleton_target_0x140001004",
        register_name="rip_next",
        predictor=lambda _regs: 0x140001004,
    )
    assert refuted.verdict is SampleCheckVerdict.SAMPLE_MISMATCH
    assert refuted.expected_value == 0x140001004
    assert refuted.observed_value == 0x140001008

    # Gapped, faulted, missing, or unmapped samples yield INCOMPLETE / UNMAPPED.
    gapped = check_candidate_against_sample(
        _mapped(
            event_index=2,
            gap_before=True,
            regs={"availability": "partial", "values": {"rip_next": 0x140001004}},
        ),
        candidate_name="c",
        register_name="rip_next",
        predictor=lambda _regs: 0x140001004,
    )
    assert gapped.verdict is SampleCheckVerdict.SAMPLE_INCOMPLETE

    unmapped = check_candidate_against_sample(
        _mapped(event_index=3, insn_hex="cc"),
        candidate_name="c",
        register_name="rip_next",
        predictor=lambda _regs: 0x140001004,
    )
    assert unmapped.verdict is SampleCheckVerdict.SAMPLE_UNMAPPED

    # Authority flags cannot be constructed True.
    with pytest.raises(ValueError, match="never prove"):
        SampleCheckResult(
            candidate_name="bad",
            recording_id="rec",
            context_id="ctx",
            event_index=0,
            module_offset=0,
            target_ea=0x1000,
            verdict=SampleCheckVerdict.SAMPLE_CORROBORATED,
            expected_value=1,
            observed_value=1,
            reason="invalid",
            exhaustive_targets=True,
        )


def test_handler_transitions_collector_optional_observation_ref_is_backwards_compatible() -> (
    None
):
    report = DispatcherTransitionReport(
        dispatcher_entry_serial=1,
        state_var_stkoff=0x10,
        state_var_lvar_idx=None,
        pre_header_serial=0,
        initial_state=0x1,
        handler_state_map={2: 0x1},
        handler_range_map={},
        condition_chain_blocks=(),
        rows=(
            TransitionRow(
                state_const=0x1,
                state_range_lo=None,
                state_range_hi=None,
                handler_serial=2,
                kind=TransitionKind.TRANSITION,
                next_state=0x2,
                conditional_states=(),
                state_label="0x1",
                transition_label="-> 0x2",
                chain_preview=(2, 3),
                path=TransitionPath(
                    handler_serial=2,
                    chain=(2, 3),
                    next_state=0x2,
                    conditional_states=(),
                    back_edge=False,
                    reaches_exit_block=False,
                    classified_exit=False,
                    unresolved=False,
                ),
            ),
        ),
        summary=TransitionSummary(
            handlers_total=1,
            known_count=1,
            conditional_count=0,
            exit_count=0,
            unknown_count=0,
        ),
        diagnostics=(),
    )
    collector = HandlerTransitionsCollector()

    baseline = collector.collect(
        SimpleNamespace(metadata={"transition_report": report}),
        func_ea=0x140001000,
        maturity=4,
    )
    assert "observation_summary_ref" not in baseline.metrics

    with_ref = collector.collect(
        SimpleNamespace(
            metadata={
                "transition_report": report,
                "observation_summary_ref": {
                    "recording_id": "rec-t1",
                    "diagnostic_only": True,
                },
            }
        ),
        func_ea=0x140001000,
        maturity=4,
    )
    assert with_ref.metrics["observation_summary_ref"]["recording_id"] == "rec-t1"
    assert with_ref.metrics["handlers_total"] == baseline.metrics["handlers_total"]
    assert (
        with_ref.metrics["transition_report"] == baseline.metrics["transition_report"]
    )
