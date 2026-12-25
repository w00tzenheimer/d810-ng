"""Attempts that found nothing are skipped only when that is safe."""

from __future__ import annotations

from collections import defaultdict
from types import SimpleNamespace

import ida_hexrays
import pytest

from d810.backends.mba.ida import IDAPatternAdapter
from d810.core.stats import OptimizationStatistics
from d810.hexrays.hooks import optinsn_adapter
from d810.hexrays.hooks.optinsn_adapter import InstructionOptimizerManager
from d810.hexrays.hooks.quiet_attempts import QuietAttempts
from d810.mba import attempt_observation
from d810.optimizers.microcode.instructions.chain.handler import ChainOptimizer
from d810.optimizers.microcode.instructions.handler import (
    InstructionOptimizationRule,
    InstructionOptimizer,
)
from d810.optimizers.microcode.instructions.pattern_matching.handler import (
    PatternOptimizer,
)
from d810.optimizers.microcode.instructions.z3.handler import Z3Optimizer

LOCOPT = ida_hexrays.MMAT_LOCOPT


class _QuietRule(InstructionOptimizationRule):
    """A rule that never matches and runs ``during`` on every attempt."""

    NAME = "QuietRule"
    during = staticmethod(lambda: None)

    def check_and_replace(self, blk, ins):
        self.calls = getattr(self, "calls", 0) + 1
        self.during()
        return None


# The rule stands in for one of D810's own.
_QuietRule.__module__ = "d810.tests"


class _Optimizer(InstructionOptimizer):
    RULE_CLASSES = [InstructionOptimizationRule]
    repeatable = True

    def depends_only_on_instruction(self, ins, maturity):
        return self.repeatable


def _ins(text="xor eax.4, ebx.4, eax.4", iprops=0):
    return SimpleNamespace(
        opcode=ida_hexrays.m_xor,
        iprops=iprops,
        ea=0x1000,
        dstr=lambda: text,
        _print=lambda: text,
    )


def _blk(maturity=LOCOPT, entry_ea=0x1000):
    return SimpleNamespace(
        serial=1, mba=SimpleNamespace(entry_ea=entry_ea, maturity=maturity)
    )


@pytest.fixture()
def site(monkeypatch):
    """A manager with one optimizer that holds one rule."""
    monkeypatch.delenv("D810_SHADOW_DSL_MATCHING", raising=False)
    monkeypatch.setattr(
        optinsn_adapter, "hash_minsn", lambda ins, _ea=0: hash(ins.dstr())
    )
    maturities = [LOCOPT, ida_hexrays.MMAT_CALLS]
    rule = _QuietRule()
    rule.maturities = maturities
    optimizer = _Optimizer(maturities, stats=OptimizationStatistics())
    assert optimizer.add_rule(rule)
    manager = InstructionOptimizerManager.__new__(InstructionOptimizerManager)
    manager.current_maturity = LOCOPT
    manager._active_optimizers = [optimizer]
    manager._last_optimizer_tried = None
    manager._rewrite_seen = defaultdict(set)
    manager._cycle_quarantined_rule_names = defaultdict(set)
    manager._scheduled_implementation_names = frozenset()
    manager._quiet_attempts = QuietAttempts()
    manager._invalidate_residual_admission_cache()
    manager._resolve_active_instruction_rule_names = lambda _blk: None
    manager.analyzer = SimpleNamespace(analyze=lambda _blk, _ins: None)
    manager.stats = None
    manager.generate_z3_code = False
    rule.calls = 0
    return SimpleNamespace(manager=manager, optimizer=optimizer, rule=rule)


def _attempts(site, *visits):
    for blk, ins in visits:
        assert not site.manager.optimize(blk, ins)
    return site.rule.calls


def test_a_repeated_attempt_is_skipped(site):
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 1


@pytest.mark.parametrize(
    "second",
    [
        (_blk(), _ins("xor eax.4, ecx.4, eax.4")),
        (_blk(), _ins(iprops=256)),
        (_blk(maturity=ida_hexrays.MMAT_CALLS), _ins()),
        (_blk(entry_ea=0x2000), _ins()),
    ],
    ids=["other text", "other flags", "other maturity", "other function"],
)
def test_a_different_attempt_runs(site, second):
    assert _attempts(site, (_blk(), _ins()), second) == 2


def test_an_optimizer_that_reads_surrounding_code_always_runs(site):
    site.optimizer.repeatable = False
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 2


@pytest.mark.parametrize(
    "during",
    [
        lambda: IDAPatternAdapter._eval_runtime_constant(None, 32, None, None),
        lambda: (_ for _ in ()).throw(RuntimeError("temporary")),
    ],
    ids=["reads surrounding code", "fails"],
)
def test_an_unrepeatable_attempt_runs_again(site, during):
    site.rule.during = during
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 2


def test_an_attempt_that_asks_to_run_later_runs_again(site):
    site.rule.during = lambda: site.rule.run_later(None)
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 2


def test_an_external_rule_always_runs(site, monkeypatch):
    monkeypatch.setattr(_QuietRule, "plugin_services", object())
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 2


def test_nothing_is_skipped_while_outcomes_are_captured(site):
    assert _attempts(site, (_blk(), _ins())) == 1
    attempt_observation.begin_outcome_capture()
    try:
        assert _attempts(site, (_blk(), _ins())) == 2
    finally:
        attempt_observation.end_outcome_capture()


def test_shadow_matching_sees_every_attempt(site, monkeypatch):
    monkeypatch.setenv("D810_SHADOW_DSL_MATCHING", "1")
    site.manager.reset_cycle_detection()
    assert _attempts(site, (_blk(), _ins()), (_blk(), _ins())) == 2


def test_a_released_quarantine_is_a_different_attempt(site):
    key = (0x1000, LOCOPT, 0x1000)
    site.manager._cycle_quarantined_rule_names[key] = {site.rule.name}
    assert _attempts(site, (_blk(), _ins())) == 0
    site.manager._cycle_quarantined_rule_names.clear()
    assert _attempts(site, (_blk(), _ins())) == 1


@pytest.mark.parametrize(
    "forget",
    [
        lambda manager: manager.reset_cycle_detection(),
        lambda manager: manager._invalidate_residual_admission_cache(),
    ],
    ids=["new session", "changed rules"],
)
def test_attempts_are_forgotten(site, forget):
    assert _attempts(site, (_blk(), _ins())) == 1
    forget(site.manager)
    assert _attempts(site, (_blk(), _ins())) == 2


def test_only_the_pattern_and_chain_rules_can_be_skipped():
    ins = SimpleNamespace(opcode=ida_hexrays.m_xor, d=None)
    chain = ChainOptimizer([LOCOPT], stats=None)
    assert chain.depends_only_on_instruction(ins, LOCOPT)
    assert not chain.depends_only_on_instruction(
        SimpleNamespace(opcode=ida_hexrays.m_mov), LOCOPT
    )
    assert not Z3Optimizer([LOCOPT], stats=None).depends_only_on_instruction(
        ins, LOCOPT
    )


def test_a_pattern_that_may_use_the_tracker_is_not_skipped():
    optimizer = PatternOptimizer([LOCOPT], stats=None)
    optimizer.rules.add(object())
    optimizer._allowed_root_opcodes = {ida_hexrays.m_add}
    optimizer._use_tracker_resolution_fallback = True
    versioned = SimpleNamespace(
        opcode=ida_hexrays.m_add,
        d=SimpleNamespace(t=ida_hexrays.mop_r, r=8, valnum=3),
    )
    nested = SimpleNamespace(
        opcode=ida_hexrays.m_add, d=SimpleNamespace(t=ida_hexrays.mop_z, valnum=0)
    )
    assert not optimizer.depends_only_on_instruction(versioned, LOCOPT)
    assert optimizer.depends_only_on_instruction(
        versioned, ida_hexrays.MMAT_PREOPTIMIZED
    )
    assert optimizer.depends_only_on_instruction(nested, LOCOPT)
