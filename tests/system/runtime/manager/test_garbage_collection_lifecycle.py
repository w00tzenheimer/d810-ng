"""One real decompilation raises the collector limits and restores them."""

from __future__ import annotations

import gc

import idaapi
import pytest

from d810.core.decompilation_session import DecompilationEvent
from d810.core.garbage_collection import DECOMPILATION_THRESHOLDS
from d810.testing.runner import _resolve_test_project_index


@pytest.mark.ida_required
class TestGarbageCollectionLifecycle:
    binary_name = "libobfuscated.dll"

    @pytest.mark.parametrize("print_text", [True, False])
    def test_limits_apply_only_during_a_session(
        self, print_text, ida_database, configure_hexrays, d810_state
    ):
        during: list[int] = []
        before = gc.get_threshold()
        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "example_libobfuscated.json")
            )
            state.start_d810()
            state.manager.event_emitter.on(
                DecompilationEvent.MATURITY_CHANGED,
                lambda *_args, **_kwargs: during.append(gc.get_threshold()[0]),
            )
            function = idaapi.decompile(0x180014660, flags=idaapi.DECOMP_NO_CACHE)
            assert function is not None
            if print_text:
                # The pseudocode window asks for the text this way.
                assert function.get_pseudocode().size() > 0
                assert gc.get_threshold() == before
            else:
                # Without it, stopping D810 has to put the limits back.
                state.stop_d810()
                assert gc.get_threshold() == before
        assert during
        assert min(during) >= DECOMPILATION_THRESHOLDS[0]
