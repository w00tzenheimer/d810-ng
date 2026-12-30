"""Decompiling a function again must not inherit the previous session."""

import ida_hexrays
import pytest

from d810.testing.runner import _resolve_test_project_index

FUNCTION_EA = 0x18000FD80


@pytest.mark.ida_required
class TestRepeatedDecompileSession:
    binary_name = "libobfuscated.dll"

    def test_each_decompile_has_its_own_session(
        self, ida_database, configure_hexrays, d810_state
    ):
        with d810_state() as state:
            state.load_project(
                _resolve_test_project_index(state, "eidolon_v3_const_solve.json")
            )
            state.start_d810()
            lifecycle = state.manager.decompilation_lifecycle
            sessions = []
            for _ in range(3):
                cfunc = ida_hexrays.decompile(
                    FUNCTION_EA, flags=ida_hexrays.DECOMP_NO_CACHE
                )
                assert str(cfunc)
                sessions.append(lifecycle.current_session(FUNCTION_EA))
        assert None not in sessions
        assert len({str(session.session_id) for session in sessions}) == 3
