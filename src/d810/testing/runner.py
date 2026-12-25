"""Test runner for deobfuscation test cases.

This module provides the main entry point for running deobfuscation tests
defined as DeobfuscationCase dataclasses.

Architecture Note:
    This module runs inside IDA Pro and requires IDA modules (idaapi, idc).
    It is NOT re-exported from d810.testing.__init__ to avoid breaking unit
    tests that import from d810.testing. System tests should import directly::

        from d810.testing.runner import run_deobfuscation_test
"""

from __future__ import annotations

import contextlib
import dataclasses
from pathlib import Path
from d810.core import ida_compat
from d810.core.typing import Any, Callable, Optional

import idaapi
import idc

try:
    import pytest

    _HAS_PYTEST = True
except ImportError:
    _HAS_PYTEST = False

from .assertions import (
    assert_code_changed,
    assert_cfg_rules_patched,
    assert_code_equivalent,
    assert_contains,
    assert_not_contains,
    assert_operator_complexity,
    assert_regex_contains,
    assert_rules_fired,
)
from .cases import DeobfuscationCase
from .semantic_equivalence import (
    SemanticOracleUnavailable,
    assert_semantic_equivalence,
)
from .skip_controls import should_skip_reason
from d810.core.config import ProjectConfiguration
from d810.core.logging import getLogger


logger = getLogger("d810.testing.runner")


def _resolve_test_project_index(state: Any, project_name: str) -> int:
    """Resolve project index deterministically for system tests.

    When a project with the same filename exists in ``~/.idapro/cfg/d810``,
    D810 intentionally lets the user override bundled templates. That is
    desirable at runtime, but it makes tests non-deterministic across machines.

    For the DSL/system runner, prefer bundled ``src/d810/conf/<project_name>``
    when available so CI/local use the same rule sets.
    """
    bundled_path = Path(__file__).resolve().parents[1] / "conf" / project_name
    if not bundled_path.exists():
        return state.project_manager.index(project_name)

    bundled_project = ProjectConfiguration.from_file(bundled_path)
    try:
        current_project = state.project_manager.get(project_name)
    except KeyError:
        state.project_manager.add(bundled_project)
        return state.project_manager.index(project_name)

    try:
        current_path = Path(current_project.path).resolve()
        bundled_resolved = bundled_path.resolve()
    except Exception:
        current_path = Path(current_project.path)
        bundled_resolved = bundled_path

    if current_path != bundled_resolved:
        state.project_manager.update(project_name, bundled_project)

    return state.project_manager.index(project_name)


def get_func_ea(name: str) -> int:
    """Get function address by name, handling macOS underscore prefix.

    Args:
        name: Function name (without leading underscore).

    Returns:
        The function's effective address, or BADADDR if not found.
    """
    ea = idc.get_name_ea_simple(name)
    if ea == idaapi.BADADDR:
        # Try with macOS underscore prefix
        ea = idc.get_name_ea_simple("_" + name)
    return ea


def get_binary_suffix() -> str:
    """Get the suffix of the current binary being analyzed.

    Returns:
        The file suffix (e.g., ".dll", ".dylib", ".so").
    """
    input_file = idaapi.get_input_file_path()
    return Path(input_file).suffix if input_file else ""


def run_deobfuscation_test(
    case: DeobfuscationCase,
    d810_state: Callable,
    pseudocode_to_string: Callable,
    code_comparator: Optional[Any] = None,
    capture_stats: Optional[Callable] = None,
    prepare_runtime_state: Optional[Callable] = None,
    capture_runtime_state: Optional[Callable] = None,
    load_expected_stats: Optional[Callable] = None,
    db_capture: Optional[Any] = None,
) -> None:
    """Run a deobfuscation test case.

    This is the main test runner that handles all the common patterns:
    1. Get function EA
    2. Decompile without d810 (check obfuscation patterns)
    3. Decompile with d810 (check deobfuscation)
    4. Verify code equivalence
    5. Check rule statistics

    Args:
        case: The test case specification.
        d810_state: Context manager fixture for D810 state.
        pseudocode_to_string: Function to convert pseudocode to string.
        code_comparator: Optional CodeComparator for AST comparison.
        capture_stats: Optional function to capture statistics.
        prepare_runtime_state: Optional function called with the live D810 state
            immediately before the D810-enabled decompilation.
        capture_runtime_state: Optional function called with the live D810 state
            after decompilation and before the state context closes.
        load_expected_stats: Optional function to load expected stats.
        db_capture: Optional database capture fixture.

    Raises:
        pytest.skip: If the test should be skipped.
        AssertionError: If any assertion fails.
    """
    if not _HAS_PYTEST:
        raise RuntimeError(
            "pytest is required for the d810 test runner. "
            "Install it with: pip install pytest"
        )

    # Apply binary-specific overrides
    binary_suffix = get_binary_suffix()
    effective_case = case.get_effective_config(binary_suffix)

    # Handle per-case skip controls
    if effective_case.skip and should_skip_reason(effective_case.skip):
        pytest.skip(effective_case.skip)

    # Get function address
    func_ea = get_func_ea(effective_case.function)
    if func_ea == idaapi.BADADDR:
        if effective_case.skip_if_function_absent and _HAS_PYTEST:
            pytest.skip(
                f"Function '{effective_case.function}' absent from this binary "
                f"(Windows-only MASM fixture); skipping."
            )
        raise AssertionError(f"Function '{effective_case.function}' not found")

    # Validate code_comparator if expected_code is specified
    if effective_case.expected_code and code_comparator is None:
        raise AssertionError(
            "code_comparator fixture is required when expected_code is specified. "
            "Install libclang: pip install clang"
        )

    with d810_state() as state:
        # Configure project if specified
        if effective_case.project:
            # Load the project by name using deterministic test resolution.
            # Bundled configs route to their config-v2 runtime inside
            # ``state.load_project`` activates the canonical project document.
            project_index = _resolve_test_project_index(state, effective_case.project)
            state.load_project(project_index)

        code_before: str | None = None
        baseline_required = effective_case.requires_baseline or db_capture is not None
        if baseline_required:
            # ==========================================
            # BEFORE: Decompile without d810 (obfuscated)
            # ==========================================
            state.stop_d810()
            decompiled_before = idaapi.decompile(func_ea, flags=idaapi.DECOMP_NO_CACHE)
            if decompiled_before is None:
                if not effective_case.allow_missing_baseline_cfunc:
                    raise AssertionError(
                        f"Decompilation failed for '{effective_case.function}'"
                    )
            else:
                code_before = pseudocode_to_string(decompiled_before.get_pseudocode())

            # Assert obfuscation patterns are present
            if code_before is not None and effective_case.obfuscated_contains:
                assert_contains(
                    code_before,
                    effective_case.obfuscated_contains,
                    context="obfuscated code",
                )

            if code_before is not None and effective_case.obfuscated_regexes:
                assert_regex_contains(
                    code_before,
                    effective_case.obfuscated_regexes,
                    context="obfuscated code",
                )

            # Assert forbidden patterns are not present
            if code_before is not None and effective_case.obfuscated_not_contains:
                assert_not_contains(
                    code_before,
                    effective_case.obfuscated_not_contains,
                    context="obfuscated code",
                )

        # ==========================================
        # AFTER: Decompile with d810 (deobfuscated)
        # ==========================================
        state.start_d810()
        manager = getattr(state, "manager", None)
        if effective_case.native_patch_opt_in:
            set_native_patch_opted_in = getattr(
                manager, "set_native_patch_opted_in", None
            )
            if not callable(set_native_patch_opted_in):
                raise AssertionError(
                    "native_patch_opt_in requires a manager-owned native writer"
                )
            set_native_patch_opted_in(function_addr=func_ea, enabled=True)
        recipe_activation = contextlib.nullcontext()
        if (
            effective_case.state_cff_min_state_constant is not None
            or effective_case.disabled_pass_ids
        ):
            draft = state.create_active_workbench_recipe_draft(func_ea)
            if effective_case.state_cff_min_state_constant is not None:
                current_options = state.get_workbench_recipe_state_cff_options(draft)
                draft = state.replace_workbench_recipe_state_cff_options(
                    draft,
                    dataclasses.replace(
                        current_options,
                        min_state_constant=effective_case.state_cff_min_state_constant,
                    ),
                )
            for pass_id in effective_case.disabled_pass_ids:
                matching_items = tuple(
                    item for item in draft.passes if item.pass_id == pass_id
                )
                if not matching_items:
                    raise AssertionError(
                        f"case requested unknown or inactive pass {pass_id!r}"
                    )
                for item in matching_items:
                    draft = state.set_workbench_recipe_pass_enabled(
                        draft,
                        item.item_id,
                        False,
                    )
            recipe_activation = state.activate_workbench_recipe(draft)
        with recipe_activation:
            if prepare_runtime_state is not None:
                prepare_runtime_state(state)
            # Exercise the production decompilation lifecycle. Config-v2
            # state-machine passes can stage evidence at CALLS for a fresh
            # GENERATED/PREOPT graph; a raw one-shot ``idaapi.decompile``
            # cannot consume that request after it unwinds. Manager-less
            # adapter states retain the historical one-shot capability.
            controlled_decompile = getattr(
                manager,
                "decompile_with_native_preanalysis",
                None,
            )
            lifecycle = getattr(manager, "decompilation_lifecycle", None)
            has_pending_restart = getattr(
                lifecycle,
                "has_pending_generated_restart",
                None,
            )
            if callable(controlled_decompile) and effective_case.eager_native_preanalysis:
                decompiled_after = controlled_decompile(
                    func_ea,
                    lambda: idaapi.decompile(
                        func_ea,
                        flags=idaapi.DECOMP_NO_CACHE,
                    ),
                    lambda: idaapi.mark_cfunc_dirty(func_ea, False),
                    eager_native_preanalysis=True,
                )
            else:
                decompiled_after = idaapi.decompile(
                    func_ea,
                    flags=idaapi.DECOMP_NO_CACHE,
                )
                if (
                    callable(controlled_decompile)
                    and callable(has_pending_restart)
                    and has_pending_restart(func_ea)
                ):
                    decompiled_after = controlled_decompile(
                        func_ea,
                        lambda: idaapi.decompile(
                            func_ea,
                            flags=idaapi.DECOMP_NO_CACHE,
                        ),
                        lambda: idaapi.mark_cfunc_dirty(func_ea, False),
                    )
            if decompiled_after is None:
                state.stop_d810()
                failure = idaapi.hexrays_failure_t()
                failed_function = ida_compat.get_func_pointer(idaapi, func_ea)
                ida_compat.decompile_func(
                    idaapi,
                    failed_function,
                    failure,
                    idaapi.DECOMP_NO_CACHE,
                )
                frame_details = "missing_func"
                if failed_function is not None:
                    stack_points = ",".join(
                        f"0x{int(point.ea):X}:{int(point.spd)}"
                        for point in failed_function.points
                    )
                    frame_details = (
                        f"range=0x{int(failed_function.start_ea):X}-"
                        f"0x{int(failed_function.end_ea):X} "
                        f"frsize=0x{int(failed_function.frsize):X} "
                        f"frregs=0x{int(failed_function.frregs):X} "
                        f"argsize=0x{int(failed_function.argsize):X} "
                        f"fpd={int(failed_function.fpd)} "
                        f"stkpnts={int(failed_function.pntqty)}[{stack_points}]"
                    )
                raise AssertionError(
                    f"Decompilation with d810 failed for '{effective_case.function}': "
                    f"code={int(failure.code)} ea=0x{int(failure.errea):X} "
                    f"reason={failure.desc()} frame=({frame_details})"
                )

        code_after = pseudocode_to_string(decompiled_after.get_pseudocode())

        # Assert code changed (if required). Some SDK releases simplify a
        # call in the renderer before D810 sees the nested MMAT_CALLS m_icall.
        # A case may opt into the narrowly stronger native-mutation oracle:
        # unchanged text is accepted only when its required block rule recorded
        # an actual positive microcode patch.
        if effective_case.must_change:
            if code_before is None:
                assert effective_case.allow_missing_baseline_cfunc
            elif code_before != code_after:
                assert_code_changed(code_before, code_after)
            elif not effective_case.allow_unchanged_pseudocode_if_rules_fired:
                assert_code_changed(code_before, code_after)
            else:
                if not effective_case.check_stats or not effective_case.required_rules:
                    raise AssertionError(
                        "allow_unchanged_pseudocode_if_rules_fired requires "
                        "check_stats=True and at least one required rule"
                    )
                assert_cfg_rules_patched(
                    state.stats,
                    effective_case.required_rules,
                )

        # Behavioral semantic-equivalence oracle (strictly stronger than
        # must_change, which has passed on real miscompiles): compile the AFTER
        # pseudocode next to the reference source and diff their outputs.  A
        # missing host compiler is an infrastructural skip of THIS check only,
        # not the whole test (the other assertions still ran).
        if effective_case.semantic_reference:
            try:
                assert_semantic_equivalence(
                    code_after,
                    effective_case.function,
                    effective_case.semantic_reference,
                )
            except SemanticOracleUnavailable as exc:
                import warnings

                warnings.warn(
                    f"semantic-equivalence oracle skipped for "
                    f"{effective_case.function}: {exc}",
                    UserWarning,
                    stacklevel=2,
                )

        # Optional operator-complexity trend checks (case-specific)
        if effective_case.operator_complexity_mode:
            assert code_before is not None
            assert_operator_complexity(
                code_before,
                code_after,
                mode=effective_case.operator_complexity_mode,
                operators=effective_case.operator_complexity_ops,
                context=effective_case.function,
            )

        # Assert deobfuscation patterns are present
        if effective_case.deobfuscated_contains:
            assert_contains(
                code_after,
                effective_case.deobfuscated_contains,
                context="deobfuscated code",
            )

        if effective_case.deobfuscated_regexes:
            assert_regex_contains(
                code_after,
                effective_case.deobfuscated_regexes,
                context="deobfuscated code",
            )

        # Assert forbidden patterns are not present after deobfuscation
        if effective_case.deobfuscated_not_contains:
            assert_not_contains(
                code_after,
                effective_case.deobfuscated_not_contains,
                context="deobfuscated code",
            )

        # Check code equivalence if expected_code is specified
        if effective_case.expected_code:
            assert_code_equivalent(
                code_after,
                effective_case.expected_code,
                code_comparator,
                effective_case.acceptable_patterns,
            )
        elif effective_case.acceptable_patterns:
            # No exact expected code, but check patterns
            assert_contains(
                code_after,
                effective_case.acceptable_patterns,
                context="deobfuscated code",
                all_required=False,  # ANY pattern is acceptable
            )

        # ==========================================
        # AST METRICS: Verify structural regression
        # ==========================================
        sdk_version = int(getattr(idaapi, "IDA_SDK_VERSION", 0))
        expected_ast_stats = effective_case.expected_ast_stats_for_sdk(sdk_version)
        if expected_ast_stats and code_comparator is not None:
            actual_ast = code_comparator.count_ast_statements(code_after)
            diffs = {}
            for metric, expected_val in expected_ast_stats.items():
                actual_val = actual_ast.get(metric, 0)
                if actual_val != expected_val:
                    diffs[metric] = (
                        expected_val,
                        actual_val,
                        actual_val - expected_val,
                    )
            if diffs:
                diff_lines = [
                    f"  {m}: expected={e} actual={a} delta={d:+d}"
                    for m, (e, a, d) in diffs.items()
                ]
                raise AssertionError(
                    f"{effective_case.function}: AST metric regression:\n"
                    + "\n".join(diff_lines)
                )

        # ==========================================
        # STATS: Verify rule firing
        # ==========================================
        if capture_runtime_state is not None:
            capture_runtime_state(state)
        if effective_case.check_stats:
            # Check required/expected/forbidden rules
            if (
                effective_case.required_rules
                or effective_case.expected_rules
                or effective_case.forbidden_rules
            ):
                assert_rules_fired(
                    state.stats,
                    required_rules=effective_case.required_rules,
                    expected_rules=effective_case.expected_rules,
                    forbidden_rules=effective_case.forbidden_rules,
                    function_name=effective_case.function,
                )

            # Verify against expected stats file if available
            if capture_stats and load_expected_stats:
                capture_stats(state.stats)
                expected = load_expected_stats()
                if expected is not None:
                    state.stats.assert_matches(
                        expected,
                        check_counts=False,
                        allow_extra_rules=True,
                    )

        # ==========================================
        # DATABASE CAPTURE: Record results if enabled
        # ==========================================
        if db_capture is not None:
            assert code_before is not None
            db_capture.record(
                function_name=effective_case.function,
                code_before=code_before,
                code_after=code_after,
                stats=state.stats,
                passed=True,  # If we got here, test passed
                function_address=hex(func_ea) if func_ea else None,
            )


def create_parametrized_test(
    cases: list[DeobfuscationCase],
) -> Callable:
    """Create a parametrized test function for a list of cases.

    This is a helper for creating pytest-parametrized tests from case lists.

    Args:
        cases: List of test cases.

    Returns:
        A pytest.mark.parametrize decorator.

    Example::

        CASES = [DeobfuscationCase(...), ...]

        @create_parametrized_test(CASES)
        def test_deobfuscation(case, d810_state, ...):
            run_deobfuscation_test(case, d810_state, ...)
    """
    if not _HAS_PYTEST:
        raise RuntimeError(
            "pytest is required for the d810 test runner. "
            "Install it with: pip install pytest"
        )

    return pytest.mark.parametrize(
        "case",
        cases,
        ids=lambda c: c.test_id,
    )
