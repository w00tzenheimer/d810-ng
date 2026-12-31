"""Provider cleanup visits registered participants, not the pattern catalogue."""

import pytest

from d810.ir.maturity import IRMaturity
from d810.optimizers.microcode.instructions.handler import (
    InstructionOptimizationRule,
    InstructionOptimizer,
    _may_have_run_later_requests,
)


class _PlainRule:
    pass


class _ProviderRule:
    def __init__(self):
        self.calls = []

    def finalize_provider_observation(self, context, *, accepted, reason):
        self.calls.append((accepted, reason))


def _optimizer():
    return InstructionOptimizer([], None)


def test_cleanup_does_not_dispatch_non_provider_rules(monkeypatch):
    optimizer = _optimizer()
    for _ in range(100):
        optimizer.rules.add(_PlainRule())
    provider = _ProviderRule()
    optimizer.rules.add(provider)
    visited = []
    original = optimizer._finalize_provider_rule

    def finalize(rule, *args, **kwargs):
        visited.append(rule)
        return original(rule, *args, **kwargs)

    monkeypatch.setattr(optimizer, "_finalize_provider_rule", finalize)
    optimizer.clear_pending_provider_observation()
    optimizer.clear_pending_provider_observation()
    assert provider.calls == [(False, "callback_cleanup")]
    assert visited == [provider]


def test_cleanup_uses_replaced_hook_and_reset_discards_participants():
    optimizer = _optimizer()
    provider = _ProviderRule()
    optimizer.rules.add(provider)
    calls = []
    provider.finalize_provider_observation = lambda *a, **kw: calls.append(kw)
    optimizer.clear_pending_provider_observation()
    assert len(calls) == 1
    assert provider.calls == []
    optimizer.reset_rules()
    optimizer.clear_pending_provider_observation()
    assert len(calls) == 1


def test_reregistration_refreshes_provider_capability():
    optimizer = _optimizer()
    rule = _PlainRule()
    optimizer.rules.add(rule)
    calls = []
    rule.finalize_provider_observation = lambda *a, **kw: calls.append(kw)
    optimizer.rules.add(rule)
    optimizer.clear_pending_provider_observation()
    assert len(calls) == 1
    assert len(optimizer.rules) == 1


def test_late_provider_capability_preserves_original_rule_order():
    optimizer = _optimizer()
    first, second = _PlainRule(), _ProviderRule()
    optimizer.rules.add(first)
    optimizer.rules.add(second)
    order = []
    first.finalize_provider_observation = lambda *a, **kw: order.append("first")
    second.finalize_provider_observation = lambda *a, **kw: order.append("second")
    optimizer.rules.add(first)
    optimizer.clear_pending_provider_observation()
    assert order == ["first", "second"]


class _DefaultHooksRule(InstructionOptimizationRule):
    def check_and_replace(self, blk, ins):
        return None


class _PendingHookRule(_DefaultHooksRule):
    def pending_provider_observation(self):
        return None


class _FinalizeHookRule(_DefaultHooksRule):
    def finalize_provider_observation(self, context, *, accepted, reason):
        return None


class _OwnDrainRule(_DefaultHooksRule):
    def drain_run_later_requests(self):
        return ()


@pytest.mark.parametrize(
    ("rule_class", "is_provider"),
    ((_DefaultHooksRule, False), (_PendingHookRule, True), (_FinalizeHookRule, True)),
)
def test_a_rule_is_a_provider_only_if_it_overrides_a_hook(rule_class, is_provider):
    optimizer = _optimizer()
    rule = rule_class()
    optimizer.rules.add(rule)
    assert optimizer.rules.is_provider(rule) is is_provider
    assert optimizer.has_provider_state() is is_provider


def test_run_later_is_reported_only_when_a_rule_may_have_asked():
    rule = _DefaultHooksRule()
    assert not _may_have_run_later_requests(rule)
    rule.run_later(IRMaturity.GLOBAL_ANALYZED)
    assert _may_have_run_later_requests(rule)
    rule.drain_run_later_requests()
    assert not _may_have_run_later_requests(rule)
    assert _may_have_run_later_requests(_OwnDrainRule())
    assert _may_have_run_later_requests(_PlainRule())
