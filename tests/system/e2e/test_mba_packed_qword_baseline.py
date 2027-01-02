"""M0 baseline qualification harness for packed-qword and conditional residuals.

Compiles the independently authored x86-64 System-V fixture, validates every
positive and negative case against its simple truth sibling via an executable
native oracle, and measures D810's current configured routes (plain, catalog,
egglog, cobra) with timing and provider receipts.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

idaapi = pytest.importorskip("idaapi")
idapro = pytest.importorskip("idapro")
ida_hexrays = pytest.importorskip("ida_hexrays")
ida_nalt = pytest.importorskip("ida_nalt")
ida_name = pytest.importorskip("ida_name")

from d810.core.config import ProjectConfiguration  # noqa: E402
from d810.mba.native_corpus_capture import (  # noqa: E402
    capture_native_provider_histories,
    native_provider_outcomes,
    observe_native_provider_histories,
)
from d810.mba.provider_outcome import ProviderOutcomeStatus  # noqa: E402


_WORKTREE_ROOT = Path(__file__).resolve().parents[3]
_SOURCE = _WORKTREE_ROOT / "samples/src/c/packed_and_conditional_residuals.c"
_INCLUDE_DIR = _WORKTREE_ROOT / "samples/include"
_ARTIFACT_DIR = _WORKTREE_ROOT / ".tmp/mba-packed-qword-baseline"

_M0_CASES = (
    ("scalar_cancel", "m0_scalar_cancel_linear"),
    ("scalar_cancel", "m0_scalar_cancel_coeff"),
    ("scalar_cancel", "m0_scalar_cancel_masked"),
    ("packed_qword_m1", "m0_packed_qword_add"),
    ("packed_qword_m1", "m0_packed_qword_sub"),
    ("packed_qword_m1", "m0_packed_qword_xor"),
    ("packed_qword_m1", "m0_packed_qword_mba_add"),
    ("packed_qword_m1_neg", "m0_packed_qword_high_lane_live"),
    ("packed_store_m2", "m0_packed_store_packuswb"),
    ("inc_byte_mod_m3a", "m0_inc_byte_mod3_magic"),
    ("inc_byte_mod_m3a", "m0_inc_byte_mod5_magic"),
    ("inc_byte_mod_m3a", "m0_inc_byte_mod7_magic"),
    ("paired_return_m3b", "m0_paired_return_caller"),
    ("two_block_sign_m3c", "m0_two_block_sign_implication"),
    ("two_block_sign_m3c_neg", "m0_two_block_sign_extra_pred"),
    ("two_block_sign_m3c_neg", "m0_two_block_sign_unmasked_lhs"),
)

_ORACLE_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern uint64_t m0_scalar_cancel_linear(uint64_t, uint64_t);
extern uint64_t m0_truth_scalar_cancel_linear(uint64_t, uint64_t);
extern uint64_t m0_scalar_cancel_coeff(uint64_t, uint64_t);
extern uint64_t m0_truth_scalar_cancel_coeff(uint64_t, uint64_t);
extern uint64_t m0_scalar_cancel_masked(uint64_t, uint64_t);
extern uint64_t m0_truth_scalar_cancel_masked(uint64_t, uint64_t);

extern uint64_t m0_packed_qword_add(uint64_t, uint64_t);
extern uint64_t m0_truth_packed_qword_add(uint64_t, uint64_t);
extern uint64_t m0_packed_qword_sub(uint64_t, uint64_t);
extern uint64_t m0_truth_packed_qword_sub(uint64_t, uint64_t);
extern uint64_t m0_packed_qword_xor(uint64_t, uint64_t);
extern uint64_t m0_truth_packed_qword_xor(uint64_t, uint64_t);
extern uint64_t m0_packed_qword_mba_add(uint64_t, uint64_t);
extern uint64_t m0_truth_packed_qword_mba_add(uint64_t, uint64_t);
extern uint64_t m0_packed_qword_high_lane_live(uint64_t, uint64_t);
extern uint64_t m0_truth_packed_qword_high_lane_live(uint64_t, uint64_t);

extern void m0_packed_store_packuswb(int16_t, int16_t, int16_t, int16_t, uint32_t *);
extern void m0_truth_packed_store_packuswb(int16_t, int16_t, int16_t, int16_t, uint32_t *);

extern uint32_t m0_inc_byte_mod3_magic(uint8_t);
extern uint32_t m0_truth_inc_byte_mod3_magic(uint8_t);
extern uint32_t m0_inc_byte_mod5_magic(uint8_t);
extern uint32_t m0_truth_inc_byte_mod5_magic(uint8_t);
extern uint32_t m0_inc_byte_mod7_magic(uint8_t);
extern uint32_t m0_truth_inc_byte_mod7_magic(uint8_t);

extern uint64_t m0_paired_return_caller(uint64_t, uint64_t);
extern uint64_t m0_truth_paired_return_caller(uint64_t, uint64_t);

extern uint32_t m0_two_block_sign_implication(uint32_t, uint32_t);
extern uint32_t m0_truth_two_block_sign_implication(uint32_t, uint32_t);
extern uint32_t m0_two_block_sign_extra_pred(uint32_t, uint32_t, uint32_t);
extern uint32_t m0_truth_two_block_sign_extra_pred(uint32_t, uint32_t, uint32_t);
extern uint32_t m0_two_block_sign_unmasked_lhs(uint32_t, uint32_t);
extern uint32_t m0_truth_two_block_sign_unmasked_lhs(uint32_t, uint32_t);

#define CHECK_EQ(label, a, b) do { \
    if ((a) != (b)) { \
        fprintf(stderr, "MISMATCH %s: got %llu expected %llu\n", \
                (label), (unsigned long long)(a), (unsigned long long)(b)); \
        return 1; \
    } \
} while (0)

int main(void) {
    const uint64_t vals[] = {
        0ULL, 1ULL, 2ULL, 0xFFULL, 0x100ULL, 0x7FFFFFFFULL, 0x80000000ULL,
        0xFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL,
        0xFFFFFFFFFFFFFFFFULL, 0x123456789ABCDEF0ULL
    };
    size_t n = sizeof(vals) / sizeof(vals[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            uint64_t a = vals[i], b = vals[j];
            CHECK_EQ("scalar_linear", m0_scalar_cancel_linear(a, b), m0_truth_scalar_cancel_linear(a, b));
            CHECK_EQ("scalar_coeff", m0_scalar_cancel_coeff(a, b), m0_truth_scalar_cancel_coeff(a, b));
            CHECK_EQ("scalar_masked", m0_scalar_cancel_masked(a, b), m0_truth_scalar_cancel_masked(a, b));
            CHECK_EQ("packed_add", m0_packed_qword_add(a, b), m0_truth_packed_qword_add(a, b));
            CHECK_EQ("packed_sub", m0_packed_qword_sub(a, b), m0_truth_packed_qword_sub(a, b));
            CHECK_EQ("packed_xor", m0_packed_qword_xor(a, b), m0_truth_packed_qword_xor(a, b));
            CHECK_EQ("packed_mba_add", m0_packed_qword_mba_add(a, b), m0_truth_packed_qword_mba_add(a, b));
            CHECK_EQ("packed_high_live", m0_packed_qword_high_lane_live(a, b), m0_truth_packed_qword_high_lane_live(a, b));
            CHECK_EQ("paired_ret", m0_paired_return_caller(a, b), m0_truth_paired_return_caller(a, b));
            CHECK_EQ("sign_imp", m0_two_block_sign_implication((uint32_t)a, (uint32_t)b),
                     m0_truth_two_block_sign_implication((uint32_t)a, (uint32_t)b));
            CHECK_EQ("sign_extra0", m0_two_block_sign_extra_pred((uint32_t)a, (uint32_t)b, 0),
                     m0_truth_two_block_sign_extra_pred((uint32_t)a, (uint32_t)b, 0));
            CHECK_EQ("sign_extra1", m0_two_block_sign_extra_pred((uint32_t)a, (uint32_t)b, 1),
                     m0_truth_two_block_sign_extra_pred((uint32_t)a, (uint32_t)b, 1));
            CHECK_EQ("sign_unmasked", m0_two_block_sign_unmasked_lhs((uint32_t)a, (uint32_t)b),
                     m0_truth_two_block_sign_unmasked_lhs((uint32_t)a, (uint32_t)b));
        }
    }

    const int16_t words[] = { -32768, -1, 0, 1, 127, 255, 256, 32767 };
    size_t nw = sizeof(words) / sizeof(words[0]);
    for (size_t i = 0; i < nw; ++i) {
        for (size_t j = 0; j < nw; ++j) {
            uint32_t got = 0, exp = 0;
            m0_packed_store_packuswb(words[i], words[j], words[(i + 1) % nw], words[(j + 3) % nw], &got);
            m0_truth_packed_store_packuswb(words[i], words[j], words[(i + 1) % nw], words[(j + 3) % nw], &exp);
            CHECK_EQ("packuswb", got, exp);
        }
    }

    for (unsigned b = 0; b < 256; ++b) {
        CHECK_EQ("mod3", m0_inc_byte_mod3_magic((uint8_t)b), m0_truth_inc_byte_mod3_magic((uint8_t)b));
        CHECK_EQ("mod5", m0_inc_byte_mod5_magic((uint8_t)b), m0_truth_inc_byte_mod5_magic((uint8_t)b));
        CHECK_EQ("mod7", m0_inc_byte_mod7_magic((uint8_t)b), m0_truth_inc_byte_mod7_magic((uint8_t)b));
    }
    CHECK_EQ("mod3_255", m0_inc_byte_mod3_magic(255), 1u);
    CHECK_EQ("mod5_255", m0_inc_byte_mod5_magic(255), 1u);
    CHECK_EQ("mod7_255", m0_inc_byte_mod7_magic(255), 4u);
    printf("ORACLE_OK\n");
    return 0;
}
"""


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def _compile_and_verify_fixture(out_dir: Path) -> tuple[Path, str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required to build the M0 x86-64 fixture")

    compiler_ver = subprocess.check_output(
        [clang, "--version"], text=True
    ).splitlines()[0]
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "darwin":
        binary = out_dir / "packed_and_conditional_residuals_x86_64.dylib"
        target_flags = ["-target", "x86_64-apple-macos13"]
        oracle_run_prefix = ["arch", "-x86_64"] if machine == "arm64" else []
    elif machine in {"x86_64", "amd64"}:
        binary = out_dir / "packed_and_conditional_residuals_x86_64.so"
        target_flags = []
        oracle_run_prefix = []
    else:
        pytest.skip(
            f"x86-64 SSE2 fixture build/oracle unsupported on {system}/{machine}"
        )

    build_cmd = [
        clang,
        *target_flags,
        "-shared",
        "-fPIC",
        "-O0",
        "-fno-inline",
        "-fno-builtin",
        "-fno-omit-frame-pointer",
        "-msse2",
        "-mssse3",
        f"-I{_INCLUDE_DIR}",
        str(_SOURCE),
        "-o",
        str(binary),
    ]
    subprocess.check_call(build_cmd)
    binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()

    # Compile and execute native oracle against the compiled fixture.
    oracle_src = out_dir / "m0_oracle_driver.c"
    oracle_bin = out_dir / "m0_oracle_driver"
    oracle_src.write_text(_ORACLE_DRIVER_C, encoding="utf-8")
    subprocess.check_call(
        [
            clang,
            *target_flags,
            "-O0",
            "-msse2",
            "-mssse3",
            f"-I{_INCLUDE_DIR}",
            str(oracle_src),
            str(_SOURCE),
            "-o",
            str(oracle_bin),
        ]
    )
    oracle_out = subprocess.check_output(
        [*oracle_run_prefix, str(oracle_bin)], text=True
    ).strip()
    assert oracle_out == "ORACLE_OK", f"native oracle failed: {oracle_out!r}"
    return binary, binary_sha256, compiler_ver


def _resolve_symbol_ea(symbol: str) -> int:
    for candidate in (symbol, f"_{symbol}"):
        ea = int(ida_name.get_name_ea(idaapi.BADADDR, candidate))
        if ea != int(idaapi.BADADDR):
            return ea
    raise AssertionError(f"symbol not found in IDA database: {symbol}")


def _decompile_uncached(ea: int) -> tuple[str, float]:
    t0 = time.process_time()
    cfunc = idaapi.decompile(ea, flags=idaapi.DECOMP_NO_CACHE)
    dt = time.process_time() - t0
    assert cfunc is not None, f"decompile failed at 0x{ea:x}"
    return str(cfunc), dt


def _route_configs() -> dict[str, dict[str, object] | None]:
    return {
        "plain": None,
        "catalog": {
            "pipeline_v2": [
                {"pass_id": "constant-simplification", "options": {}},
                {"pass_id": "mba-simplify", "options": {}},
            ]
        },
        "m1_catalog": {
            "pipeline_v2": [
                {
                    "pass_id": "mba-simplify",
                    "options": {
                        "transforms": [
                            "packed-qword-scalar-projection",
                            "add-hackers-delight-2",
                        ]
                    },
                },
            ]
        },
        "m0_residuals": {
            "pipeline_v2": [
                {
                    "pass_id": "mba-simplify",
                    "options": {
                        "transforms": [
                            "packed-qword-scalar-projection",
                            "packed-store-packuswb",
                            "paired-return-callsite",
                            "unsigned-magic-modulo-7",
                            "two-block-sign-implication",
                            "add-hackers-delight-2",
                            "add-hackers-delight-3",
                            "add-scaled-hackers-delight-1",
                            "sub-common-factor-1",
                        ]
                    },
                },
            ]
        },
        "egglog": {
            "pipeline_v2": [
                {
                    "pass_id": "mba-egraph",
                    "options": {
                        "maturities": ["GLOBAL_OPTIMIZED"],
                        "families": ["add", "and", "bnot", "mul", "or", "sub", "xor"],
                        "time_budget_ms": 200,
                    },
                }
            ]
        },
        "cobra": {
            "pipeline_v2": [
                {
                    "pass_id": "mba-solve",
                    "options": {
                        "maturities": ["GLOBAL_OPTIMIZED"],
                        "max_leaves": 12,
                        "require_proof": True,
                        "solve_timeout_ms": 100,
                        "function_solve_budget_ms": 1500,
                    },
                }
            ]
        },
    }


def _configure_inline_project(
    state, name: str, additional_configuration: dict[str, object]
) -> None:
    cfg = ProjectConfiguration(
        path=_WORKTREE_ROOT / f"src/d810/conf/_m0_inline_{name}.json",
        additional_configuration=additional_configuration,
    )
    state._activate_project(project_index=0, project=cfg)


@pytest.mark.ida_required
def test_m0_packed_qword_and_conditional_baseline() -> None:
    binary, binary_sha256, compiler_ver = _compile_and_verify_fixture(_ARTIFACT_DIR)

    # Open the compiled x86-64 fixture directly in an isolated temp copy so no
    # .i64 artifacts pollute the repo tree.
    with tempfile.TemporaryDirectory(prefix="d810-m0-") as tmp:
        staged = Path(tmp) / binary.name
        shutil.copy2(binary, staged)
        idapro.open_database(str(staged), run_auto_analysis=True)
        try:
            assert ida_hexrays.init_hexrays_plugin()
            from d810.manager.state import D810State

            eas = {name: _resolve_symbol_ea(name) for _, name in _M0_CASES}
            pair_callee_ea = _resolve_symbol_ea("m0_pair_callee")
            pair_callee_userti_after_residuals: bool | None = None
            # Warm up Hex-Rays once before timing.
            _decompile_uncached(next(iter(eas.values())))

            routes_report: dict[str, object] = {}
            for route_name, route_cfg in _route_configs().items():
                per_case: dict[str, object] = {}
                if route_cfg is None:
                    for category, name in _M0_CASES:
                        times = []
                        text = ""
                        for _ in range(3):
                            text, dt = _decompile_uncached(eas[name])
                            times.append(dt)
                        per_case[name] = {
                            "category": category,
                            "ea": hex(eas[name]),
                            "median_cpu_s": round(statistics.median(times), 6),
                            "pseudocode": text,
                            "applied_outcomes": 0,
                            "total_outcomes": 0,
                        }
                    routes_report[route_name] = {
                        "status": "ACTIVE",
                        "cases": per_case,
                    }
                    continue

                state = D810State()
                try:
                    try:
                        _configure_inline_project(state, route_name, route_cfg)
                        state.start_d810()
                    except Exception as exc:
                        routes_report[route_name] = {
                            "status": "UNAVAILABLE_OR_ERROR",
                            "error": f"{type(exc).__name__}: {exc}",
                            "cases": {},
                        }
                        continue

                    rules = tuple(getattr(state, "current_ins_rules", ()))
                    for category, name in _M0_CASES:
                        times = []
                        text = ""
                        applied = 0
                        total_obs = 0
                        for run_idx in range(3):
                            with (
                                capture_native_provider_histories(rules),
                                observe_native_provider_histories(rules) as snap,
                            ):
                                text, dt = _decompile_uncached(eas[name])
                                outcomes = native_provider_outcomes(rules, snap)
                            times.append(dt)
                            if run_idx == 0:
                                total_obs = len(outcomes)
                                applied = sum(
                                    1
                                    for o in outcomes
                                    if o.status is ProviderOutcomeStatus.APPLIED
                                )
                        per_case[name] = {
                            "category": category,
                            "ea": hex(eas[name]),
                            "median_cpu_s": round(statistics.median(times), 6),
                            "pseudocode": text,
                            "applied_outcomes": applied,
                            "total_outcomes": total_obs,
                        }
                    routes_report[route_name] = {
                        "status": "ACTIVE",
                        "active_ins_rules": len(rules),
                        "cases": per_case,
                    }
                    if route_name == "m0_residuals":
                        pair_callee_userti_after_residuals = bool(
                            ida_nalt.is_userti(pair_callee_ea)
                        )
                finally:
                    try:
                        state.stop_d810()
                    except Exception:
                        pass
        finally:
            idapro.close_database(save=False)

    import d810.hexrays.ir.minsn_utils as minsn_utils

    receipt = {
        "toolchain": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "compiler": compiler_ver,
            "binary": binary.name,
            "binary_sha256": binary_sha256,
            "minsn_to_ast_backend": getattr(
                minsn_utils, "_MINSN_TO_AST_BACKEND", "unknown"
            ),
            "d810_cobra": _pkg_version("d810-cobra"),
            "d810_egglog": _pkg_version("d810-egglog"),
            "egglog": _pkg_version("egglog"),
            "z3_solver": _pkg_version("z3-solver"),
        },
        "routes": routes_report,
    }
    json_path = _ARTIFACT_DIR / "baseline.json"
    json_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")

    # Sanity assertions: plain, catalog, and m1_catalog routes must be active.
    assert routes_report["plain"]["status"] == "ACTIVE"
    assert routes_report["catalog"]["status"] == "ACTIVE"
    assert routes_report["m1_catalog"]["status"] == "ACTIVE"
    assert len(routes_report["plain"]["cases"]) == len(_M0_CASES)

    # M1 positive cases must eliminate all SSE2 packed intrinsics when enabled.
    m1_cases = routes_report["m1_catalog"]["cases"]
    for pos_name in (
        "m0_packed_qword_add",
        "m0_packed_qword_sub",
        "m0_packed_qword_xor",
        "m0_packed_qword_mba_add",
    ):
        pseudo = m1_cases[pos_name]["pseudocode"]
        assert "_mm_" not in pseudo, f"{pos_name} retained SSE2 intrinsics:\n{pseudo}"

    # M1 negative control (live high lane) must remain completely untouched.
    neg_pseudo = m1_cases["m0_packed_qword_high_lane_live"]["pseudocode"]
    assert "_mm_unpacklo_epi64" in neg_pseudo
    assert "_mm_add_epi64" in neg_pseudo
    assert "_mm_srli_si128" in neg_pseudo

    # M0 residuals route: M1 + M2 + M3a + M3b all active together.
    assert routes_report["m0_residuals"]["status"] == "ACTIVE"
    res_cases = routes_report["m0_residuals"]["cases"]

    for pos_name in (
        "m0_packed_qword_add",
        "m0_packed_qword_sub",
        "m0_packed_qword_xor",
        "m0_packed_qword_mba_add",
    ):
        pseudo = res_cases[pos_name]["pseudocode"]
        assert "_mm_" not in pseudo, f"{pos_name} retained SSE2 intrinsics:\n{pseudo}"

    res_neg_pseudo = res_cases["m0_packed_qword_high_lane_live"]["pseudocode"]
    assert "_mm_unpacklo_epi64" in res_neg_pseudo
    assert "_mm_add_epi64" in res_neg_pseudo
    assert "_mm_srli_si128" in res_neg_pseudo

    # M2: saturating PACKUSWB+PSHUFB store must eliminate SIMD intrinsics while
    # preserving exact 0..255 signed-word saturation checks.
    m2_pseudo = res_cases["m0_packed_store_packuswb"]["pseudocode"]
    assert "_mm_" not in m2_pseudo, f"M2 retained SIMD intrinsics:\n{m2_pseudo}"
    assert "255" in m2_pseudo or "0xff" in m2_pseudo.lower(), (
        f"M2 missing saturation upper bound:\n{m2_pseudo}"
    )

    # M3a: mod3 and mod5 are natively covered by plain Hex-Rays; bounded-domain
    # unsigned magic modulo 7 requires `unsigned-magic-modulo-7`.
    plain_cases = routes_report["plain"]["cases"]
    assert "% 3" in plain_cases["m0_inc_byte_mod3_magic"]["pseudocode"]
    assert "% 5" in plain_cases["m0_inc_byte_mod5_magic"]["pseudocode"]

    m3a_pseudo = res_cases["m0_inc_byte_mod7_magic"]["pseudocode"]
    assert "% 7" in m3a_pseudo, f"M3a did not recover `% 7`:\n{m3a_pseudo}"
    assert "2454267027" not in m3a_pseudo
    assert "0x92492493" not in m3a_pseudo.lower()

    # Scalar cancellations: linear, scaled-coefficient, and masked-byte forms.
    linear_pseudo = res_cases["m0_scalar_cancel_linear"]["pseudocode"]
    assert (
        "^" not in linear_pseudo
        and "&" not in linear_pseudo
        and "|" not in linear_pseudo
    ), f"m0_scalar_cancel_linear retained MBA ops:\n{linear_pseudo}"
    coeff_pseudo = res_cases["m0_scalar_cancel_coeff"]["pseudocode"]
    assert "^" not in coeff_pseudo and "&" not in coeff_pseudo, (
        f"m0_scalar_cancel_coeff retained MBA ops:\n{coeff_pseudo}"
    )
    assert "3 * a1" in coeff_pseudo, (
        f"m0_scalar_cancel_coeff did not simplify to 3 * a1:\n{coeff_pseudo}"
    )
    masked_pseudo = res_cases["m0_scalar_cancel_masked"]["pseudocode"]
    assert "^" not in masked_pseudo and "&" not in masked_pseudo, (
        f"m0_scalar_cancel_masked retained MBA ops:\n{masked_pseudo}"
    )

    # M3b: call-site-scoped paired RAX:RDX return must remove unassigned `// rdx`
    # and widen the local call without mutating the callee's global IDB type.
    m3b_pseudo = res_cases["m0_paired_return_caller"]["pseudocode"]
    assert "unsigned __int128" in m3b_pseudo, f"M3b missing 16-byte pair:\n{m3b_pseudo}"
    assert "// rdx" not in m3b_pseudo, f"M3b retained unassigned rdx:\n{m3b_pseudo}"
    assert pair_callee_userti_after_residuals is False

    # M3c: two-block sign implication must confirm real residual in plain Hex-Rays,
    # eliminate the unreachable 0xDEADBEEF branch when enabled, and preserve both
    # negative controls (extra predecessor + unmasked lhs).
    assert "DEADBEEF" in plain_cases["m0_two_block_sign_implication"]["pseudocode"].upper()
    m3c_pseudo = res_cases["m0_two_block_sign_implication"]["pseudocode"]
    assert "DEADBEEF" not in m3c_pseudo.upper(), (
        f"M3c did not eliminate unreachable sign branch:\n{m3c_pseudo}"
    )
    assert "BAD0C0DE" in res_cases["m0_two_block_sign_extra_pred"]["pseudocode"].upper(), (
        "M3c negative control (extra predecessor) was erroneously folded"
    )
    assert "FACEB00C" in res_cases["m0_two_block_sign_unmasked_lhs"]["pseudocode"].upper(), (
        "M3c negative control (unmasked lhs) was erroneously folded"
    )
