"""The collector limits are raised only while D810 decompiles."""

from __future__ import annotations

import gc

import pytest

from d810.core.garbage_collection import (
    DECOMPILATION_THRESHOLDS,
    DecompilationGarbageCollection,
)


@pytest.fixture(autouse=True)
def _restore_collector():
    enabled, thresholds = gc.isenabled(), gc.get_threshold()
    gc.enable()
    gc.set_threshold(700, 10, 10)
    yield
    gc.set_threshold(*thresholds)
    (gc.enable if enabled else gc.disable)()


def test_limits_are_raised_and_restored():
    before = gc.get_threshold()
    policy = DecompilationGarbageCollection()
    policy.start()
    assert policy.is_active
    assert gc.get_threshold()[0] == DECOMPILATION_THRESHOLDS[0]
    policy.stop()
    assert not policy.is_active
    assert gc.get_threshold() == before


def test_repeated_start_keeps_the_original_limits():
    before = gc.get_threshold()
    policy = DecompilationGarbageCollection()
    policy.start()
    policy.start()
    policy.stop()
    policy.stop()
    assert gc.get_threshold() == before


def test_higher_limits_are_kept():
    gc.set_threshold(900_000, 10, 10)
    policy = DecompilationGarbageCollection()
    policy.start()
    assert gc.get_threshold()[0] == 900_000


@pytest.mark.parametrize("switch_off", [gc.disable, lambda: gc.set_threshold(0)])
def test_a_collector_that_is_off_stays_off(switch_off):
    switch_off()
    enabled, before = gc.isenabled(), gc.get_threshold()
    policy = DecompilationGarbageCollection()
    policy.start()
    assert not policy.is_active
    policy.stop()
    assert (gc.isenabled(), gc.get_threshold()) == (enabled, before)


def test_limits_changed_by_other_code_are_not_overwritten():
    policy = DecompilationGarbageCollection()
    policy.start()
    gc.set_threshold(1234, 10, 10)
    changed = gc.get_threshold()
    policy.stop()
    assert gc.get_threshold() == changed


def test_stop_without_start_changes_nothing():
    before = gc.get_threshold()
    DecompilationGarbageCollection().stop()
    assert gc.get_threshold() == before
