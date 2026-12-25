"""Fail when decompiling a known function takes far more work than it used to.

Time depends on the machine and its load, so this counts Python function calls.
Two runs of the same code differ by about 15 calls in millions.

If this fails, run it with ``-s`` on the old and the new code: it prints the most
called functions. Raise a budget only when the extra work is intended.
"""

from __future__ import annotations

import collections
import sys
import threading
from types import CodeType

import idaapi
import pytest

from d810.testing.runner import _resolve_test_project_index

_TOOL_ID = 3

# Measured on 2026-12-24 in the CI image, in pure Python with diagnostics on:
# 4,294,703 and 6,868,276 calls. Compiled speedups make fewer. The budgets add 15%.
BUDGETS = {
    0x1800115D0: 4_940_000,
    0x180011460: 7_900_000,
}


def _count_calls(function_ea: int) -> collections.Counter[CodeType]:
    calls: collections.Counter[CodeType] = collections.Counter()
    this_thread = threading.get_ident()

    def on_start(code: CodeType, _offset: int) -> None:
        if threading.get_ident() == this_thread:
            calls[code] += 1

    monitoring = sys.monitoring  # novermin: the test is skipped before 3.12
    started = monitoring.events.PY_START
    monitoring.use_tool_id(_TOOL_ID, "d810-work-budget")
    try:
        monitoring.register_callback(_TOOL_ID, started, on_start)
        monitoring.set_events(_TOOL_ID, started)
        assert idaapi.decompile(function_ea, flags=idaapi.DECOMP_NO_CACHE) is not None
    finally:
        monitoring.set_events(_TOOL_ID, 0)
        monitoring.register_callback(_TOOL_ID, started, None)
        monitoring.free_tool_id(_TOOL_ID)
    return calls


@pytest.mark.ida_required
@pytest.mark.skipif(sys.version_info < (3, 12), reason="needs sys.monitoring")
class TestDecompileWorkBudget:
    binary_name = "libobfuscated.dll"

    def test_calls_stay_within_budget(
        self, ida_database, configure_hexrays, d810_state
    ):
        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "example_libobfuscated.json")
            )
            state.start_d810()
            # The first decompile also fills caches that later ones reuse.
            idaapi.decompile(0x180014660, flags=idaapi.DECOMP_NO_CACHE)
            over_budget = []
            for function_ea, budget in BUDGETS.items():
                calls = _count_calls(function_ea)
                total = sum(calls.values())
                print(f"{function_ea:#x}: {total} calls, budget {budget}")
                for code, count in calls.most_common(15):
                    print(f"  {count:>9} {code.co_filename}:{code.co_qualname}")
                if total > budget:
                    over_budget.append(f"{function_ea:#x}: {total} > {budget}")
            assert not over_budget, over_budget
