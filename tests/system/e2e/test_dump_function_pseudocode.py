"""Manual utility test to dump before/after pseudocode for specific functions.

Usage:
    pytest -s tests/system/e2e/test_dump_function_pseudocode.py \
      --dump-function-pseudocode mixed_dispatcher_pattern \
      --dump-project example_libobfuscated.json

Multiple functions:
    pytest -s tests/system/e2e/test_dump_function_pseudocode.py \
      --dump-function-pseudocode "func_a,func_b,func_c"

Use default platform binary, or override with:
    D810_TEST_BINARY=libobfuscated.dll
"""

from __future__ import annotations

import json
import os
import platform
import re
import tempfile
from pathlib import Path

import pytest

import ida_hexrays
import idaapi
import idc

from d810.core import ida_compat
from d810.analyses.control_flow.linearized_state_dag import (
    BoundaryInlineMode,
    LabelRenderMode,
    ProgramCommentMode,
    ProgramRenderStrategy,
    RenderOrderStrategy,
)
from d810.backends.hexrays.evidence.microcode_dump import (
    build_live_linearized_program,
    dump_dispatcher_tree,
    dump_linearized_dag,
    dump_linearized_program,
    dump_linearized_dag_dot,
    dump_state_machine_graph,
    mba_to_human_readable,
)
from d810.hexrays.diagnostics.microcode_capture import dump_function_microcode
from d810.testing.runner import _resolve_test_project_index
from d810.testing.skip_controls import unskip_cases_enabled

_SUB7FFD_NAME = "sub_7FFD3338C040"
_SUB7FFD_PROJECT = "hodur_flag2.json"


def _extract_pseudocode_stats(text: str) -> dict:
    """Extract simple metrics from a pseudocode string.

    Counts are approximate — based on pattern matching, not AST parsing.

    Args:
        text: Pseudocode string (BEFORE or AFTER decompilation output).

    Returns:
        Dict with keys: lines, returns, whiles, gotos, calls, ifs.

    Examples:
        >>> s = 'int x;\\nif (a) return 1;\\nwhile (b) { sub_foo(); }\\nreturn 0;'
        >>> stats = _extract_pseudocode_stats(s)
        >>> stats['lines']
        4
        >>> stats['returns']
        2
        >>> stats['whiles']
        1
        >>> stats['ifs']
        1
        >>> stats['calls'] >= 1
        True
    """
    lines = [ln for ln in text.splitlines() if ln.strip()]
    returns = len(re.findall(r"\breturn\b", text))
    whiles = len(re.findall(r"\bwhile\s*\(", text))
    gotos = len(re.findall(r"\bgoto\b", text))
    ifs = len(re.findall(r"\bif\s*\(", text))
    # Count sub_XXXX style calls explicitly, plus identifier(...) patterns
    sub_calls = len(re.findall(r"\bsub_[0-9A-Fa-f]+\s*\(", text))
    # identifier( where identifier is a word not a keyword and not alone on a
    # continuation line — approximate function-call detection
    kw = {"if", "while", "for", "switch", "return", "sizeof", "typeof", "goto"}
    ident_calls = len(
        [
            m
            for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
            if m.group(1) not in kw
        ]
    )
    calls = max(sub_calls, ident_calls)
    return {
        "lines": len(lines),
        "returns": returns,
        "whiles": whiles,
        "gotos": gotos,
        "calls": calls,
        "ifs": ifs,
    }


def _ctree_pseudocode_stats(cfunc: "object", text: str) -> dict:
    """Exact metric counts from IDA's ctree (the decompiler AST).

    Visits every ctree item and counts ``cot_call`` / ``cit_if`` /
    ``cit_while`` + ``cit_do`` / ``cit_return`` / ``cit_goto`` nodes. This is the
    authoritative count: unlike a regex/text scan it is not fooled by
    function-pointer casts (e.g. ``(void (__fastcall *)(...))f(...)`` is ONE
    call, not several) and it sees calls nested inside expressions. ``lines`` is
    the non-empty rendered-line count (text presentation, not an AST property).
    """
    counts = {"calls": 0, "ifs": 0, "whiles": 0, "returns": 0, "gotos": 0}

    class _StatsVisitor(ida_hexrays.ctree_visitor_t):
        def __init__(self) -> None:
            ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)

        def visit_expr(self, expr: "object") -> int:
            if expr.op == ida_hexrays.cot_call:
                counts["calls"] += 1
            return 0

        def visit_insn(self, insn: "object") -> int:
            op = insn.op
            if op == ida_hexrays.cit_if:
                counts["ifs"] += 1
            elif op in (ida_hexrays.cit_while, ida_hexrays.cit_do):
                counts["whiles"] += 1
            elif op == ida_hexrays.cit_return:
                counts["returns"] += 1
            elif op == ida_hexrays.cit_goto:
                counts["gotos"] += 1
            return 0

    _StatsVisitor().apply_to(cfunc.body, None)
    counts["lines"] = len([ln for ln in text.splitlines() if ln.strip()])
    return counts


def _format_stats_block(function_name: str, before: dict, after: dict) -> str:
    """Format a BEFORE/AFTER/DELTA stats block for a function."""
    keys = ("lines", "returns", "whiles", "gotos", "calls", "ifs")

    def _fmt(d: dict) -> str:
        return " ".join(f"{k}={d[k]}" for k in keys)

    def _delta(b: dict, a: dict) -> str:
        parts = []
        for k in keys:
            diff = a[k] - b[k]
            parts.append(f"{k}={diff:+d}")
        return " ".join(parts)

    lines = [
        f"=== STATS: {function_name} ===",
        f"BEFORE: {_fmt(before)}",
        f"AFTER:  {_fmt(after)}",
        f"DELTA:  {_delta(before, after)}",
    ]
    return "\n".join(lines)


def _print_terminal_return_valranges(mba, func_ea: int) -> None:
    """Terminal-return valrange diagnostics (legacy report builder removed)."""
    print("\n--- TERMINAL RETURN VALRANGES ---")
    print("[terminal return valrange report no longer available]")


def _get_default_binary() -> str:
    """Get default binary name based on platform, with env var override."""
    override = os.environ.get("D810_TEST_BINARY")
    if override:
        return override
    return (
        "libobfuscated.dylib" if platform.system() == "Darwin" else "libobfuscated.dll"
    )


def _get_func_ea(name: str) -> int:
    """Get function address by name or hex address string.

    Handles:
    - Named symbols (e.g. ``_hodur_func``)
    - macOS underscore-prefixed names (e.g. ``hodur_func`` -> ``_hodur_func``)
    - Hex address strings (e.g. ``0x180012B60``) for functions without a
      named export (auto-named ``sub_*`` functions not present in the IDB)
    """
    ea = idc.get_name_ea_simple(name)
    if ea == idaapi.BADADDR:
        ea = idc.get_name_ea_simple("_" + name)
    if ea == idaapi.BADADDR and name.startswith("0x"):
        try:
            ea = int(name, 16)
            if not ida_compat.get_func(idaapi, ea):
                ea = idaapi.BADADDR
        except ValueError:
            pass
    return ea


def _is_sub7ffd_hodur_dump(
    function_name: str,
    project_name: str,
    *,
    use_project: bool,
) -> bool:
    return (
        use_project
        and function_name.lstrip("_") == _SUB7FFD_NAME
        and project_name == _SUB7FFD_PROJECT
    )


def _configure_sub7ffd_dump_priors(state, func_ea: int) -> None:
    """Mirror the Hodur baseline's sub7FFD priors in the dump harness."""
    from tests.system.e2e.test_hodur_baselines import SUB_7FFD_FUNCTION_PRIORS

    state.manager.add_function_analysis_priors(func_ea, SUB_7FFD_FUNCTION_PRIORS)
    assert (
        state.manager.function_analysis_priors_for_ea(func_ea)
        == SUB_7FFD_FUNCTION_PRIORS
    )


@pytest.mark.pseudocode_dump
class TestDumpFunctionPseudocode:
    """Ad-hoc pseudocode dump harness for local debugging."""

    binary_name = _get_default_binary()

    @pytest.fixture(scope="class")
    def _dump_target(self, request) -> str:
        raw = request.config.getoption("--dump-function-pseudocode")
        if not raw:
            raw = os.environ.get("D810_DUMP_FUNCTION_PSEUDOCODE")
        if not raw and unskip_cases_enabled():
            # Research default: run against a stable baseline function.
            raw = "test_xor"
        if not raw:
            pytest.skip("No --dump-function-pseudocode value provided")
        return raw

    @pytest.fixture(scope="class")
    def libobfuscated_setup(
        self,
        _dump_target,
        ida_database,
        configure_hexrays,
        setup_libobfuscated_funcs,
    ):
        if not idaapi.init_hexrays_plugin():
            pytest.skip("Hex-Rays decompiler plugin not available")
        # Dump utility prefers fully expanded locals for copy/paste-compilable output.
        idaapi.change_hexrays_config("COLLAPSE_LVARS = NO")
        return ida_database

    def test_dump_function_pseudocode(
        self,
        request,
        _dump_target,
        libobfuscated_setup,
        d810_state,
        pseudocode_to_string,
    ):
        raw = _dump_target
        function_names = [name.strip() for name in raw.split(",") if name.strip()]
        if not function_names:
            raise AssertionError(
                "No valid function names provided to --dump-function-pseudocode"
            )

        use_project = not request.config.getoption("--dump-no-project")
        project_name = request.config.getoption("--dump-project")

        with d810_state() as state:
            if use_project:
                project_index = _resolve_test_project_index(state, project_name)
                state.load_project(project_index)

            for function_name in function_names:
                func_ea = _get_func_ea(function_name)
                if func_ea == idaapi.BADADDR:
                    raise AssertionError(f"Function '{function_name}' not found")
                is_sub7ffd_hodur_dump = _is_sub7ffd_hodur_dump(
                    function_name,
                    project_name,
                    use_project=use_project,
                )
                if is_sub7ffd_hodur_dump:
                    _configure_sub7ffd_dump_priors(state, func_ea)

                force_rettype = request.config.getoption(
                    "--dump-force-rettype", default=None
                )
                if force_rettype:
                    import ida_typeinf

                    tif = ida_typeinf.tinfo_t()
                    decl_str = f"{force_rettype} __fastcall {function_name}(void);"
                    if ida_typeinf.parse_decl(tif, None, decl_str, ida_typeinf.PT_SIL):
                        ida_typeinf.apply_tinfo(
                            func_ea, tif, ida_typeinf.TINFO_DEFINITE
                        )
                        print(f"[FORCE-RETTYPE] Applied: {decl_str}")
                    else:
                        print(f"[FORCE-RETTYPE] FAILED to parse: {decl_str}")

                state.stop_d810()
                before = idaapi.decompile(func_ea, flags=idaapi.DECOMP_NO_CACHE)
                if before is None:
                    raise AssertionError(
                        f"Failed to decompile '{function_name}' without d810"
                    )
                code_before = pseudocode_to_string(before.get_pseudocode())

                state.stats.reset()
                state.start_d810()
                after = idaapi.decompile(func_ea, flags=idaapi.DECOMP_NO_CACHE)
                if after is None:
                    raise AssertionError(
                        f"Failed to decompile '{function_name}' with d810"
                    )
                code_after = pseudocode_to_string(after.get_pseudocode())
                rules_fired = state.stats.get_fired_rule_names()
                # Block/CFG rules are tracked in cfg_rule_usages: name -> [patch_counts].
                # A rule "fired" if it produced at least one positive patch count.
                block_rules_fired = sorted(
                    name
                    for name, counts in state.stats.cfg_rule_usages.items()
                    if any(c > 0 for c in counts)
                )

                # Build per-maturity annotation helpers
                from d810.core.stats import _maturity_name

                def _insn_rule_maturity_note(rule_name: str) -> str:
                    mat = state.stats.maturity_rule_usages.get(rule_name)
                    if not mat:
                        return ""
                    parts = [
                        f"@{_maturity_name(m)}:{c}" for m, c in sorted(mat.items())
                    ]
                    return " [" + ", ".join(parts) + "]"

                def _cfg_rule_maturity_note(rule_name: str) -> str:
                    mat = state.stats.maturity_cfg_rule_usages.get(rule_name)
                    if not mat:
                        return ""
                    parts = [
                        f"@{_maturity_name(m)}:{sum(p)}p"
                        for m, p in sorted(mat.items())
                    ]
                    return " [" + ", ".join(parts) + "]"

                print("\n" + "=" * 88)
                print(f"FUNCTION: {function_name} @ {hex(func_ea)}")
                print(f"BINARY: {self.binary_name}")
                print(f"PROJECT: {project_name if use_project else '<none>'}")
                print(f"CODE_CHANGED: {code_before != code_after}")
                if rules_fired:
                    print("RULES_FIRED (instruction):")
                    for r in rules_fired:
                        print(f"  {r}{_insn_rule_maturity_note(r)}")
                else:
                    print("RULES_FIRED (instruction): <none>")
                if block_rules_fired:
                    print("RULES_FIRED (block):")
                    for r in block_rules_fired:
                        print(f"  {r}{_cfg_rule_maturity_note(r)}")
                else:
                    print("RULES_FIRED (block): <none>")
                print("\n--- BEFORE ---")
                print(code_before)
                print("\n--- AFTER ---")
                print(code_after)
                print("=" * 88)

                # Stats summary — call/if/while/return/goto counted from IDA's
                # ctree (the decompiler AST), so the counts are exact (no regex
                # miscount on function-pointer casts); lines from rendered text.
                stats_before = _ctree_pseudocode_stats(before, code_before)
                stats_after = _ctree_pseudocode_stats(after, code_after)
                print(_format_stats_block(function_name, stats_before, stats_after))
                if is_sub7ffd_hodur_dump:
                    # The meaningful, stable invariant is FULL unflattening: no
                    # residual dispatcher loop. Exact counts (calls/ifs/lines)
                    # vary across decompiler runs, so assert the structural
                    # invariant + the semantic checks, not a brittle exact match.
                    assert stats_after["whiles"] == 0, (
                        "sub_7FFD3338C040 not fully unflattened (residual "
                        f"dispatcher loop): stats={stats_after}"
                    )
                    assert "return 0;" not in code_after, (
                        "sub_7FFD3338C040 dump regressed to return 0"
                    )
                    # The terminal value 0x5644FD01B1049C4BLL must survive; the
                    # decompiler may render it as `return 0x...;` OR as
                    # `result = 0x...; return result;`, so check for the constant
                    # itself rather than one exact rendering.
                    assert "0x5644FD01B1049C4BLL" in code_after, (
                        "sub_7FFD3338C040 dump lost the expected return constant"
                    )

                # Dump dispatcher tree if available
                manual_diag_handlers_installed = False
                try:
                    _condition_chain_maturity_name = request.config.getoption(
                        "--dump-condition-chain-maturity", default=None
                    )
                    _condition_chain_maturity_map = {
                        "GENERATED": ida_hexrays.MMAT_GENERATED,
                        "PREOPTIMIZED": ida_hexrays.MMAT_PREOPTIMIZED,
                        "LOCOPT": ida_hexrays.MMAT_LOCOPT,
                        "CALLS": ida_hexrays.MMAT_CALLS,
                        "GLBOPT1": ida_hexrays.MMAT_GLBOPT1,
                        "GLBOPT2": ida_hexrays.MMAT_GLBOPT2,
                        "GLBOPT3": ida_hexrays.MMAT_GLBOPT3,
                        "LVARS": ida_hexrays.MMAT_LVARS,
                    }
                    # Get the MBA from a fresh decompile without d810
                    state.stop_d810()
                    if os.environ.get("D810_DIAG_SNAPSHOT") == "1":
                        try:
                            from d810.core.diag.event_handlers import (
                                install_diag_event_handlers,
                                is_installed as diag_handlers_installed,
                            )

                            if not diag_handlers_installed():
                                install_diag_event_handlers()
                                manual_diag_handlers_installed = True
                        except Exception:
                            pass
                    if _condition_chain_maturity_name:
                        target_mat = _condition_chain_maturity_map.get(
                            _condition_chain_maturity_name.upper(),
                            ida_hexrays.MMAT_GLBOPT1,
                        )
                        func = ida_compat.get_func(idaapi, func_ea)
                        mbr = ida_compat.microcode_ranges(idaapi)
                        mbr.ranges.push_back(idaapi.range_t(func.start_ea, func.end_ea))
                        hf = idaapi.hexrays_failure_t()
                        mba = idaapi.gen_microcode(
                            mbr, hf, None, idaapi.DECOMP_NO_WAIT, target_mat
                        )
                        mba_source = (
                            f"gen_microcode({_condition_chain_maturity_name.upper()})"
                        )
                    else:
                        cfunc_raw = idaapi.decompile(
                            func_ea, flags=idaapi.DECOMP_NO_CACHE
                        )
                        mba = cfunc_raw.mba if cfunc_raw else None
                        mba_source = "decompile(LVARS)"
                    rendered_programs_to_snapshot = []
                    if mba:
                        # Find dispatcher entry (block with most predecessors, typically blk[2])
                        max_preds = 0
                        dispatcher_serial = -1
                        for i in range(mba.qty):
                            blk = mba.get_mblock(i)
                            if blk.npred() > max_preds:
                                max_preds = blk.npred()
                                dispatcher_serial = i
                        if dispatcher_serial >= 0:
                            # Detector context (state slot / constants / transitions)
                            # is no longer threaded from the legacy unflattener; the
                            # dump primitives self-detect when these are None.
                            hodur_stkoff = None
                            hodur_state_constants = None
                            hodur_transitions = None
                            detector = getattr(state, "_state_machine_detector", None)
                            if detector is not None:
                                hodur_stkoff = getattr(
                                    detector, "state_var_stkoff", None
                                )
                                hodur_state_constants = getattr(
                                    detector, "state_constants", None
                                )
                                hodur_transitions = getattr(
                                    detector, "transitions", None
                                )
                            tree_str = dump_dispatcher_tree(
                                mba,
                                dispatcher_serial,
                                state_var_stkoff=hodur_stkoff,
                                state_constants=hodur_state_constants,
                                transitions=hodur_transitions,
                            )
                            print(f"\n--- DISPATCHER TREE ({mba_source}) ---")
                            print(
                                f"Entry: blk[{dispatcher_serial}] ({max_preds} predecessors)"
                            )
                            print(tree_str)
                            print("=" * 88)
                            try:
                                dag_str = dump_linearized_dag(
                                    mba,
                                    dispatcher_serial,
                                    state_var_stkoff=hodur_stkoff,
                                )
                                print(f"\n--- LINEARIZED DAG ({mba_source}) ---")
                                print(dag_str)
                                print("=" * 88)
                            except Exception as e:
                                print(f"\n[linearized DAG dump failed: {e}]")
                            dump_all_linearized_programs = (
                                os.environ.get("D810_DUMP_ALL_LINEARIZED_PROGRAMS")
                                == "1"
                            )
                            if dump_all_linearized_programs:
                                try:
                                    linearized_program = build_live_linearized_program(
                                        mba,
                                        dispatcher_serial,
                                        state_var_stkoff=hodur_stkoff,
                                    )
                                    rendered_programs_to_snapshot.append(
                                        linearized_program
                                    )
                                    print(
                                        f"\n--- LINEARIZED PROGRAM ({mba_source}) ---"
                                    )
                                    print(dump_linearized_program(linearized_program))
                                    print("=" * 88)
                                except Exception as e:
                                    print(f"\n[linearized program dump failed: {e}]")
                                try:
                                    semantic_program = build_live_linearized_program(
                                        mba,
                                        dispatcher_serial,
                                        state_var_stkoff=hodur_stkoff,
                                        order_strategy=RenderOrderStrategy.SEMANTIC,
                                    )
                                    rendered_programs_to_snapshot.append(
                                        semantic_program
                                    )
                                    print(
                                        f"\n--- LINEARIZED PROGRAM SEMANTIC ({mba_source}) ---"
                                    )
                                    print(dump_linearized_program(semantic_program))
                                    print("=" * 88)
                                except Exception as e:
                                    print(
                                        f"\n[linearized semantic program dump failed: {e}]"
                                    )
                                try:
                                    semantic_boundary_program = build_live_linearized_program(
                                        mba,
                                        dispatcher_serial,
                                        state_var_stkoff=hodur_stkoff,
                                        order_strategy=RenderOrderStrategy.SEMANTIC,
                                        program_strategy=ProgramRenderStrategy.LOCAL_BOUNDARY_SELECTIVE,
                                        boundary_inline_mode=BoundaryInlineMode.INLINE_SINGLE_LEVEL,
                                    )
                                    rendered_programs_to_snapshot.append(
                                        semantic_boundary_program
                                    )
                                    print(
                                        f"\n--- LINEARIZED PROGRAM SEMANTIC LOCAL BOUNDARIES ({mba_source}) ---"
                                    )
                                    print(
                                        dump_linearized_program(
                                            semantic_boundary_program
                                        )
                                    )
                                    print("=" * 88)
                                except Exception as e:
                                    print(
                                        "\n[linearized semantic local-boundary program dump failed: "
                                        f"{e}]"
                                    )
                            try:
                                reference_like_program = build_live_linearized_program(
                                    mba,
                                    dispatcher_serial,
                                    state_var_stkoff=hodur_stkoff,
                                    order_strategy=RenderOrderStrategy.SEMANTIC,
                                    program_strategy=ProgramRenderStrategy.LOCAL_BOUNDARY_SELECTIVE,
                                    boundary_inline_mode=BoundaryInlineMode.INLINE_SINGLE_LEVEL,
                                    comment_mode=ProgramCommentMode.MINIMAL,
                                )
                                rendered_programs_to_snapshot.append(
                                    reference_like_program
                                )
                                print(
                                    f"\n--- LINEARIZED PROGRAM SEMANTIC REFERENCE-LIKE ({mba_source}) ---"
                                )
                                print(dump_linearized_program(reference_like_program))
                                print("=" * 88)
                            except Exception as e:
                                print(
                                    "\n[linearized semantic reference-like program dump failed: "
                                    f"{e}]"
                                )
                            if os.environ.get("D810_USE_STRUCTURER") == "1":
                                # State slot: pass preanalysis's detected value straight
                                # through (None when the detector context isn't
                                # available at this maturity -- the structurer then
                                # self-detects on its own mba). No hardcoded-slot
                                # override: the dispatcher state var is detected,
                                # never guessed.
                                _ret_slot = int(
                                    os.environ.get(
                                        "D810_STRUCTURER_RETURN_SLOT", "0x7F0"
                                    ),
                                    0,
                                )
                                print(
                                    f"\n[D810_USE_STRUCTURER active: state_slot={hodur_stkoff!r}"
                                    f" (auto-detect if None) return_slot={hex(_ret_slot)}]"
                                )
                                try:
                                    from d810.backends.hexrays.evidence.structured_program_live import (
                                        structure_recovered_program_live,
                                    )

                                    structured = structure_recovered_program_live(
                                        mba,
                                        state_var_stkoff=hodur_stkoff,
                                        return_slot_stkoff=_ret_slot,
                                        dispatcher_entry_serial=dispatcher_serial,
                                    )
                                    print(
                                        f"\n--- STRUCTURED PROGRAM (D810_USE_STRUCTURER, {mba_source}) ---"
                                    )
                                    print(structured)
                                    print("=" * 88)
                                except Exception as exc:
                                    import traceback as _tb

                                    print(
                                        f"\n[structured program failed: {exc}]\n{_tb.format_exc()}"
                                    )
                            if dump_all_linearized_programs:
                                try:
                                    ida_label_program = build_live_linearized_program(
                                        mba,
                                        dispatcher_serial,
                                        state_var_stkoff=hodur_stkoff,
                                        order_strategy=RenderOrderStrategy.SEMANTIC,
                                        program_strategy=ProgramRenderStrategy.LOCAL_BOUNDARY_SELECTIVE,
                                        label_render_mode=LabelRenderMode.IDA_BLOCK_SERIAL,
                                        boundary_inline_mode=BoundaryInlineMode.INLINE_SINGLE_LEVEL,
                                    )
                                    rendered_programs_to_snapshot.append(
                                        ida_label_program
                                    )
                                    print(
                                        f"\n--- LINEARIZED PROGRAM SEMANTIC LOCAL BOUNDARIES IDA LABELS ({mba_source}) ---"
                                    )
                                    print(dump_linearized_program(ida_label_program))
                                    print("=" * 88)
                                except Exception as e:
                                    print(
                                        "\n[linearized semantic local-boundary program dump with IDA labels failed: "
                                        f"{e}]"
                                    )
                            try:
                                dag_dot_dir = os.environ.get(
                                    "D810_DUMP_DIR", "/work/.tmp"
                                )
                                os.makedirs(dag_dot_dir, exist_ok=True)

                                dag_dot = dump_linearized_dag_dot(
                                    mba,
                                    dispatcher_serial,
                                    state_var_stkoff=hodur_stkoff,
                                )
                                dag_dot_path = os.path.join(
                                    dag_dot_dir,
                                    "linearized_state_dag.dot",
                                )
                                with open(dag_dot_path, "w") as f:
                                    f.write(dag_dot)
                                print(f"Linearized DAG DOT written to: {dag_dot_path}")

                                dag_dot_expanded = dump_linearized_dag_dot(
                                    mba,
                                    dispatcher_serial,
                                    state_var_stkoff=hodur_stkoff,
                                    expanded=True,
                                )
                                dag_dot_expanded_path = os.path.join(
                                    dag_dot_dir,
                                    "linearized_state_dag_expanded.dot",
                                )
                                with open(dag_dot_expanded_path, "w") as f:
                                    f.write(dag_dot_expanded)
                                print(
                                    "Expanded Linearized DAG DOT written to: "
                                    f"{dag_dot_expanded_path}"
                                )
                            except Exception as e:
                                print(f"\n[linearized DAG DOT dump failed: {e}]")
                            try:
                                dot_str, graph_summary = dump_state_machine_graph(
                                    mba,
                                    dispatcher_serial,
                                    state_var_stkoff=hodur_stkoff,
                                )
                                print(f"\n--- STATE MACHINE GRAPH ({mba_source}) ---")
                                print(graph_summary)
                                # Write DOT to file alongside the dump output
                                dot_path = os.path.join(
                                    os.environ.get("D810_DUMP_DIR", "/tmp"),
                                    "state_machine.dot",
                                )
                                with open(dot_path, "w") as f:
                                    f.write(dot_str)
                                print(f"DOT graph written to: {dot_path}")
                                print("--- DOT START ---")
                                print(dot_str)
                                print("--- DOT END ---")
                                print("=" * 88)
                            except Exception as e:
                                print(f"\n[state machine graph failed: {e}]")
                except Exception as e:
                    print(f"\n[dispatcher tree dump failed: {e}]")
                finally:
                    if manual_diag_handlers_installed:
                        try:
                            from d810.core.diag.event_handlers import (
                                uninstall_diag_event_handlers,
                            )

                            uninstall_diag_event_handlers()
                        except Exception:
                            pass

                # --- Diagnostic SQLite snapshot for condition-chain dump MBA ---
                try:
                    if mba:
                        from d810.core.diag import get_diag_conn
                        from d810.hexrays.mba_serializer import mba_to_block_snapshots
                        from d810.core.diag.snapshot import (
                            snapshot_mba as _snap_mba,
                            snapshot_rendered_program as _snap_rendered_program,
                        )

                        _condition_chain_mat = (
                            _condition_chain_maturity_name.upper()
                            if _condition_chain_maturity_name
                            else "LVARS"
                        )
                        _diag_conn = get_diag_conn(func_ea)
                        if _diag_conn is not None:
                            _snap_blocks = mba_to_block_snapshots(mba)
                            _condition_chain_snap_id = _snap_mba(
                                _diag_conn,
                                _snap_blocks,
                                label=f"dump_condition_chain_{function_name}_{_condition_chain_mat}",
                                func_ea=func_ea,
                                maturity=f"MMAT_{_condition_chain_mat}",
                                phase="pre_d810",
                            )
                            for _rendered_program in rendered_programs_to_snapshot:
                                _snap_rendered_program(
                                    _diag_conn,
                                    _condition_chain_snap_id,
                                    _rendered_program,
                                )
                            _diag_conn.close()
                            print("[diag snapshot written]")
                except Exception:
                    pass  # diagnostic, never gates test

    def test_dump_microcode(
        self,
        request,
        _dump_target,
        libobfuscated_setup,
        d810_state,
    ):
        _maturity_raw = request.config.getoption("--dump-microcode-maturity") or []
        # Flatten list and split comma-separated values: ["CALLS,GLBOPT1"] -> ["CALLS", "GLBOPT1"]
        maturity_names = [
            m.strip() for entry in _maturity_raw for m in entry.split(",") if m.strip()
        ]
        dump_d810 = request.config.getoption("--dump-microcode-d810")
        dump_human = request.config.getoption("--dump-microcode-human-readable")
        dump_terminal_valranges = request.config.getoption(
            "--dump-terminal-return-valranges"
        )
        dump_d810_maturity = request.config.getoption(
            "--dump-microcode-d810-maturity", default=None
        )
        if not maturity_names and not dump_d810 and not dump_d810_maturity:
            pytest.skip(
                "No --dump-microcode-maturity, --dump-microcode-d810, or --dump-microcode-d810-maturity provided"
            )

        _valid_maturities = {
            "GENERATED",
            "PREOPTIMIZED",
            "LOCOPT",
            "CALLS",
            "GLBOPT1",
            "GLBOPT2",
            "GLBOPT3",
            "LVARS",
        }
        for m in maturity_names:
            if m not in _valid_maturities:
                raise ValueError(
                    f"Invalid maturity '{m}'. Valid: {sorted(_valid_maturities)}"
                )

        raw = _dump_target
        function_names = [name.strip() for name in raw.split(",") if name.strip()]

        if dump_d810:
            # d810-active mode: decompile with d810 running, dump cfunc.mba
            from d810.hexrays.diagnostics.microcode_capture import mba_to_dict

            use_project = not request.config.getoption("--dump-no-project")
            project_name = request.config.getoption("--dump-project")

            with d810_state() as state:
                if use_project:
                    project_index = _resolve_test_project_index(state, project_name)
                    state.load_project(project_index)

                state.start_d810()

                for function_name in function_names:
                    func_ea = _get_func_ea(function_name)
                    if func_ea == idaapi.BADADDR:
                        raise AssertionError(f"Function '{function_name}' not found")

                    cfunc = idaapi.decompile(func_ea, flags=idaapi.DECOMP_NO_CACHE)
                    if cfunc is None:
                        raise AssertionError(
                            f"Failed to decompile '{function_name}' with d810"
                        )

                    mba = cfunc.mba
                    data = mba_to_dict(mba, func_name=function_name)

                    print("\n" + "=" * 88)
                    print(
                        f"MICROCODE DUMP (with d810): {function_name} @ {hex(func_ea)}"
                    )
                    print(f"MATURITY: {data['maturity']}")
                    print(f"BLOCKS: {data['num_blocks']}")
                    print("=" * 88)

                    for blk in data["blocks"]:
                        preds = blk["predecessors"]
                        succs = blk["successors"]
                        btype = blk.get("type_name", "")
                        print(
                            f"\n--- blk[{blk['serial']}] type={btype} preds={preds} succs={succs} ---"
                        )
                        for insn in blk["instructions"]:
                            parts = [f"  {insn['opcode']}"]
                            if insn.get("d"):
                                parts.append(f"{insn['d']} =")
                            if insn.get("l"):
                                parts.append(f"{insn['l']}")
                            if insn["opcode"] not in ("mov", "ret", "jmp", "call"):
                                if insn.get("r"):
                                    parts.append(f"{insn['r']}")
                            print(" ".join(parts))
                    if dump_human:
                        print("\n--- HUMAN MICROCODE (with d810) ---")
                        human_readable = mba_to_human_readable(mba)
                        print("\n\n".join(human_readable))
                    if dump_terminal_valranges:
                        _print_terminal_return_valranges(mba, func_ea)

                    # --- Diagnostic SQLite snapshot (gated by D810_DIAG_SNAPSHOT=1) ---
                    try:
                        from d810.core.diag import get_diag_conn
                        from d810.hexrays.mba_serializer import mba_to_block_snapshots
                        from d810.core.diag.snapshot import snapshot_mba as _snap_mba

                        _diag_conn = get_diag_conn(func_ea)
                        if _diag_conn is not None:
                            _snap_blocks = mba_to_block_snapshots(mba)
                            _snap_mba(
                                _diag_conn,
                                _snap_blocks,
                                label=f"dump_d810_{function_name}",
                                func_ea=func_ea,
                                maturity=data["maturity"],
                                phase="post_d810",
                            )
                            _diag_conn.close()
                            print("[diag snapshot written]")
                    except Exception:
                        pass  # diagnostic, never gates test

                    print("=" * 88)
        if dump_d810_maturity:
            # Post-D810 mid-pipeline capture: run decompile with D810 active,
            # but capture the MBA state *after* D810 finishes at the requested
            # maturity via the D810_CAPTURE_POST_MATURITY env-var policy handled
            # by D810Manager's post-maturity capture subscriber.

            _d810_mat_map = {
                "GENERATED": 1,
                "PREOPTIMIZED": 2,
                "LOCOPT": 3,
                "CALLS": 4,
                "GLBOPT1": 5,
                "GLBOPT2": 6,
                "GLBOPT3": 7,
                "LVARS": 8,
            }
            d810_mat_name = dump_d810_maturity.upper()
            if d810_mat_name not in _d810_mat_map:
                raise ValueError(
                    f"Invalid --dump-microcode-d810-maturity '{dump_d810_maturity}'. "
                    f"Valid: {sorted(_d810_mat_map)}"
                )
            target_mat_int = _d810_mat_map[d810_mat_name]
            capture_path = str(Path(tempfile.gettempdir()) / "d810_mid_capture.json")

            use_project = not request.config.getoption("--dump-no-project")
            project_name = request.config.getoption("--dump-project")

            with d810_state() as state:
                if use_project:
                    project_index = _resolve_test_project_index(state, project_name)
                    state.load_project(project_index)

                state.start_d810()

                for function_name in function_names:
                    func_ea = _get_func_ea(function_name)
                    if func_ea == idaapi.BADADDR:
                        raise AssertionError(f"Function '{function_name}' not found")

                    # Remove stale capture file before decompile
                    if os.path.exists(capture_path):
                        os.unlink(capture_path)

                    from d810.core.settings import configure_settings, reset_settings

                    configure_settings(
                        capture_post_maturity=target_mat_int,
                        capture_post_file=capture_path,
                    )
                    try:
                        cfunc = idaapi.decompile(func_ea, flags=idaapi.DECOMP_NO_CACHE)
                    finally:
                        reset_settings()

                    if cfunc is None:
                        raise AssertionError(
                            f"Failed to decompile '{function_name}' with d810"
                        )

                    if not os.path.exists(capture_path):
                        print(
                            f"\n[post-D810 capture at {d810_mat_name}: no snapshot written "
                            f"-- D810 may not have advanced past this maturity for this function]"
                        )
                        continue

                    with open(capture_path) as fh:
                        data = json.load(fh)
                    os.unlink(capture_path)

                    print("\n" + "=" * 88)
                    print(
                        f"POST-D810 MICROCODE @ MMAT_{d810_mat_name}: "
                        f"{function_name} @ {hex(func_ea)}"
                    )
                    print(f"MATURITY: {data['maturity']}")
                    print(f"BLOCKS: {data['num_blocks']}")
                    print(f"PROJECT: {project_name if use_project else '<none>'}")
                    print("=" * 88)

                    for blk in data["blocks"]:
                        preds = blk["predecessors"]
                        succs = blk["successors"]
                        btype = blk.get("type_name", "")
                        print(
                            f"\n--- blk[{blk['serial']}] type={btype} preds={preds} succs={succs} ---"
                        )
                        for insn in blk["instructions"]:
                            parts = [f"  {insn['opcode']}"]
                            if insn.get("d"):
                                parts.append(f"{insn['d']} =")
                            if insn.get("l"):
                                parts.append(f"{insn['l']}")
                            if insn["opcode"] not in ("mov", "ret", "jmp", "call"):
                                if insn.get("r"):
                                    parts.append(f"{insn['r']}")
                            print(" ".join(parts))

                    try:
                        from d810.core.diag import (
                            active_diag_db,
                            diag_models_on,
                            get_diag_conn,
                        )
                        from d810.diagnostics.query import rendered_program_text

                        _diag_conn = get_diag_conn(func_ea)
                        if _diag_conn is not None:
                            _snap_label = f"maturity_MMAT_{d810_mat_name}_post_d810"
                            _row = _diag_conn.execute(
                                "SELECT MAX(id) FROM snapshots WHERE label=?",
                                (_snap_label,),
                            ).fetchone()
                            _snap_id = (
                                int(_row[0])
                                if _row is not None and _row[0] is not None
                                else None
                            )
                            if _snap_id is not None:
                                # rendered_program_text uses the ORM; bind the
                                # Models to the reopened diag DB for the read.
                                with diag_models_on(active_diag_db()):
                                    _program = rendered_program_text(
                                        _diag_conn,
                                        _snap_id,
                                        "semantic_reference_like",
                                    )
                                if _program:
                                    print(
                                        f"\n--- LINEARIZED PROGRAM SEMANTIC REFERENCE-LIKE "
                                        f"(post_d810 MMAT_{d810_mat_name}) ---"
                                    )
                                    print(_program)
                                    print("=" * 88)
                            _diag_conn.close()
                    except Exception:
                        pass
                    print("=" * 88)
        if maturity_names:
            # Raw (pre-d810) microcode mode using gen_microcode()

            maturity_map = {
                "GENERATED": ida_hexrays.MMAT_GENERATED,
                "PREOPTIMIZED": ida_hexrays.MMAT_PREOPTIMIZED,
                "LOCOPT": ida_hexrays.MMAT_LOCOPT,
                "CALLS": ida_hexrays.MMAT_CALLS,
                "GLBOPT1": ida_hexrays.MMAT_GLBOPT1,
                "GLBOPT2": ida_hexrays.MMAT_GLBOPT2,
                "GLBOPT3": ida_hexrays.MMAT_GLBOPT3,
                "LVARS": ida_hexrays.MMAT_LVARS,
            }

            for maturity_name in maturity_names:
                maturity = maturity_map[maturity_name]
                for function_name in function_names:
                    func_ea = _get_func_ea(function_name)
                    if func_ea == idaapi.BADADDR:
                        raise AssertionError(f"Function '{function_name}' not found")

                    data = dump_function_microcode(func_ea, maturity)
                    if data is None:
                        raise AssertionError(
                            f"Failed to get microcode for '{function_name}' at {maturity_name}"
                        )

                    print("\n" + "=" * 88)
                    print(f"MICROCODE DUMP: {function_name} @ {hex(func_ea)}")
                    print(f"MATURITY: {maturity_name}")
                    print(f"BLOCKS: {data['num_blocks']}")
                    print("=" * 88)

                    for blk in data["blocks"]:
                        preds = blk["predecessors"]
                        succs = blk["successors"]
                        btype = blk.get("type_name", "")
                        print(
                            f"\n--- blk[{blk['serial']}] type={btype} preds={preds} succs={succs} ---"
                        )
                        for insn in blk["instructions"]:
                            parts = [f"  {insn['opcode']}"]
                            if insn.get("d"):
                                parts.append(f"{insn['d']} =")
                            if insn.get("l"):
                                parts.append(f"{insn['l']}")
                            if insn["opcode"] not in ("mov", "ret", "jmp", "call"):
                                if insn.get("r"):
                                    parts.append(f"{insn['r']}")
                            print(" ".join(parts))
                    _live_mba = None
                    if dump_human:
                        func = ida_compat.get_func(idaapi, func_ea)
                        mbr = ida_compat.microcode_ranges(idaapi)
                        mbr.ranges.push_back(idaapi.range_t(func.start_ea, func.end_ea))
                        hf = idaapi.hexrays_failure_t()
                        _live_mba = idaapi.gen_microcode(
                            mbr, hf, None, idaapi.DECOMP_NO_WAIT, maturity
                        )
                        if _live_mba is not None:
                            print(f"\n--- HUMAN MICROCODE ({maturity_name}) ---")
                            header = function_name or f"sub_{func_ea:x}"
                            print(
                                f"; ===== Microcode: {header} @ 0x{func_ea:x}  maturity={maturity_name}  blocks={data['num_blocks']} ====="
                            )
                            human_readable = mba_to_human_readable(_live_mba)
                            print("\n\n".join(human_readable))
                            print(f"\n; ===== End microcode: {header} =====")
                            if dump_terminal_valranges:
                                _print_terminal_return_valranges(_live_mba, func_ea)

                    # --- Diagnostic SQLite snapshot (gated by D810_DIAG_SNAPSHOT=1) ---
                    try:
                        from d810.core.diag import get_diag_conn

                        _diag_conn = get_diag_conn(func_ea)
                        if _diag_conn is not None:
                            from d810.hexrays.mba_serializer import (
                                mba_to_block_snapshots,
                            )
                            from d810.core.diag.snapshot import (
                                snapshot_mba as _snap_mba,
                            )

                            # Re-use the live MBA from human-readable if available,
                            # otherwise generate one now.
                            if _live_mba is None:
                                _func = ida_compat.get_func(idaapi, func_ea)
                                _mbr = ida_compat.microcode_ranges(idaapi)
                                _mbr.ranges.push_back(
                                    idaapi.range_t(_func.start_ea, _func.end_ea)
                                )
                                _hf = idaapi.hexrays_failure_t()
                                _live_mba = idaapi.gen_microcode(
                                    _mbr, _hf, None, idaapi.DECOMP_NO_WAIT, maturity
                                )
                            if _live_mba is not None:
                                _snap_blocks = mba_to_block_snapshots(_live_mba)
                                _snap_mba(
                                    _diag_conn,
                                    _snap_blocks,
                                    label=f"dump_raw_{function_name}_{maturity_name}",
                                    func_ea=func_ea,
                                    maturity=f"MMAT_{maturity_name}",
                                    phase="pre_d810",
                                )
                                print("[diag snapshot written]")
                            _diag_conn.close()
                    except Exception:
                        pass  # diagnostic, never gates test

                    print("=" * 88)
