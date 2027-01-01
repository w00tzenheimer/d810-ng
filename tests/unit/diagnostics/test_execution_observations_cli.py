"""Unit tests for T1 offline observation diagnostics CLI & lifecycle isolation."""

from __future__ import annotations

import json
from pathlib import Path

from d810.core.diag import create_diag_database
from d810.diagnostics.__main__ import main as diag_main
from d810.diagnostics.execution_observations import (
    render_sample_checks_report,
    run_observation_summary,
)
from d810.analyses.execution_observations import (
    SampleCheckResult,
    SampleCheckVerdict,
)


_FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "fixtures/execution_observations/sample_observations.jsonl"
)


def test_obs_summary_cli_renders_json_and_text_without_touching_lifecycle_tables(
    tmp_path: Path, capsys
) -> None:
    db_path = tmp_path / "diag.sqlite"
    db = create_diag_database(str(db_path))
    conn = db.connection()
    before_events = conn.execute("SELECT COUNT(*) FROM lifecycle_events").fetchone()[0]
    assert before_events == 0

    rc = diag_main(
        [
            "obs-summary",
            str(_FIXTURE),
            "--context-id",
            "proc1:tid1",
            "--register",
            "rax",
            "--start-index",
            "0",
            "--end-index",
            "5",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["coverage"]["recording_id"] == "rec-fixture-001"
    assert payload["coverage"]["total_events"] == 3
    assert payload["coverage"]["status_counts"]["completed"] == 2
    assert payload["coverage"]["status_counts"]["faulted"] == 1
    assert payload["coverage"]["gap_count"] == 1
    assert payload["observed_values"]["observed_count"] == 1
    assert payload["observed_values"]["unknown_count"] == 2
    assert payload["observed_values"]["value_counts"] == {"0x11223344": 1}

    # Text mode renders deterministic human-readable report.
    text = run_observation_summary(
        _FIXTURE,
        context_id="proc1:tid1",
        register_name="rax",
        start_index=0,
        end_index=5,
        as_json=False,
    )
    assert "recording=rec-fixture-001" in text
    assert "diagnostic_only=true" in text
    assert "unknown=2" in text

    # Optimizer lifecycle tables stay untouched.
    after_events = conn.execute("SELECT COUNT(*) FROM lifecycle_events").fetchone()[0]
    assert after_events == 0
    conn.close()


def test_obs_summary_cli_rejects_register_without_context_and_bad_input(
    tmp_path: Path, capsys
) -> None:
    rc = diag_main(["obs-summary", str(_FIXTURE), "--register", "rax"])
    assert rc == 2
    assert "requires --context-id" in capsys.readouterr().err

    bad_file = tmp_path / "truncated.jsonl"
    bad_file.write_text('{"schema_version": 1, "recording_id": "x"', encoding="utf-8")
    rc2 = diag_main(["obs-summary", str(bad_file)])
    assert rc2 == 2
    assert "error:" in capsys.readouterr().err


def test_render_sample_checks_report_preserves_non_authority_fields() -> None:
    row = SampleCheckResult(
        candidate_name="handler_candidate_1",
        recording_id="rec-1",
        context_id="pid1:tid1",
        event_index=7,
        module_offset=0x1040,
        target_ea=0x140001040,
        verdict=SampleCheckVerdict.SAMPLE_CORROBORATED,
        expected_value=0x55,
        observed_value=0x55,
        reason="sample_matches_observed_value_only",
    )
    parsed = json.loads(render_sample_checks_report((row,), as_json=True))
    assert parsed[0]["proves_equivalence"] is False
    assert parsed[0]["exhaustive_targets"] is False
    assert parsed[0]["grants_trust"] is False
    tsv = render_sample_checks_report((row,), as_json=False)
    assert (
        "handler_candidate_1\trec-1\tpid1:tid1\t7\t0x1040\tsample_corroborated" in tsv
    )
