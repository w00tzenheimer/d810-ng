"""The pattern-guess log is written only on request."""

from __future__ import annotations

from types import SimpleNamespace

import ida_hexrays
import pytest

from d810.optimizers.microcode.instructions.analysis import pattern_guess


@pytest.mark.parametrize(
    ("config", "analyzed"),
    [({"min_nb_diff_opcodes": 3}, 0), ({"write_pattern_log": True}, 1)],
)
def test_analysis_runs_only_when_the_log_is_requested(
    monkeypatch, tmp_path, config, analyzed
) -> None:
    built = []
    monkeypatch.setattr(pattern_guess, "minsn_to_ast", built.append)
    monkeypatch.setattr(pattern_guess, "format_minsn_t", lambda _ins: "add")
    rule = pattern_guess.ExampleGuessingRule()
    rule.set_log_dir(tmp_path)
    rule.configure(config)
    rule.set_maturity(ida_hexrays.MMAT_LOCOPT)

    instruction = SimpleNamespace(opcode=ida_hexrays.m_add)
    assert rule.analyze_instruction(object(), instruction) is False

    assert len(built) == analyzed
    logged = (tmp_path / "pattern_guess.log").read_text()
    assert bool(logged) is bool(analyzed)
