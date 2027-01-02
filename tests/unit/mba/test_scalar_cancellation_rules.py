"""Portable Z3 proof and opt-in registration tests for scalar cancellation rules."""

from __future__ import annotations

import z3

from d810.mba.certified_rule_compiler import (
    CERTIFICATE_WIDTHS,
    RuleCompilationStatus,
    compile_selected_rules_catalogue,
)
from d810.mba.rules.add import Add_ScaledHackersDelightRule_1
from d810.mba.rules.sub import Sub_CommonFactorRule_1
from d810.passes.execution_stages import ExecutionPipeline
from d810.passes.mba_simplify import MBA_SIMPLIFY_PASS_ID, build_mba_simplify_pass
from d810.passes.mba_transform_catalog import (
    MBA_TRANSFORM_SPECS,
    mba_transform_editor_spec,
)
from d810.passes.mba_transform_options import mba_transform_stages
from d810.passes.pass_pipeline import PipelineConfig


def test_scaled_hackers_delight_compositional_z3_proof_all_widths() -> None:
    """Prove c1*(x & y) + c2*(x ^ y) == c2*(x + y) when c1 == 2*c2 for all widths.

    Monolithic bit-blasting of symbolic multiplication over bitwise ops is slow
    at >=16 bits, so we certify the two exact algebraic lemmas across every
    certificate width plus a direct monolithic check at 8 bits.
    """
    for width in CERTIFICATE_WIDTHS:
        # Lemma 1: 2*(x & y) + (x ^ y) == x + y over Z/(2^w Z).
        x, y = z3.BitVecs(f"x_{width} y_{width}", width)
        s1 = z3.Solver()
        s1.set(timeout=1000)
        s1.add((2 * (x & y) + (x ^ y)) != (x + y))
        assert s1.check() == z3.unsat, f"Lemma 1 failed at width={width}"

        # Lemma 2: c1 == 2*c2 => c1*u + c2*v == c2*(2*u + v) over Z/(2^w Z),
        # including wraparound when 2*c2 overflows width.
        c1, c2, u, v = z3.BitVecs(f"c1_{width} c2_{width} u_{width} v_{width}", width)
        s2 = z3.Solver()
        s2.set(timeout=1000)
        s2.add(c1 == 2 * c2, (c1 * u + c2 * v) != (c2 * (2 * u + v)))
        assert s2.check() == z3.unsat, f"Lemma 2 failed at width={width}"

        # Concrete wraparound sanity check: c2 = 2^(w-1) => c1 = 0 mod 2^w.
        msb = z3.BitVecVal(1 << (width - 1), width)
        s3 = z3.Solver()
        s3.set(timeout=1000)
        s3.add((msb * (x ^ y)) != (msb * (x + y)))
        assert s3.check() == z3.unsat, f"MSB wraparound failed at width={width}"

    # Direct monolithic check at 8 bits (fast and exhaustive).
    x8, y8, c1_8, c2_8 = z3.BitVecs("x8 y8 c1_8 c2_8", 8)
    s8 = z3.Solver()
    s8.set(timeout=2000)
    s8.add(
        c1_8 == 2 * c2_8, (c1_8 * (x8 & y8) + c2_8 * (x8 ^ y8)) != (c2_8 * (x8 + y8))
    )
    assert s8.check() == z3.unsat


def test_scaled_hackers_delight_rejects_mismatched_coefficients() -> None:
    """When c1 != 2*c2 the identity fails (counterexample must exist)."""
    x, y = z3.BitVecs("x y", 32)
    s = z3.Solver()
    s.set(timeout=1000)
    # c1=5 != 2*3=6
    s.add((5 * (x & y) + 3 * (x ^ y)) != (3 * (x + y)))
    assert s.check() == z3.sat


def test_sub_common_factor_is_directly_certified_at_all_widths() -> None:
    catalogue = compile_selected_rules_catalogue({"sub": (Sub_CommonFactorRule_1,)})
    receipt = catalogue.receipt_for("sub", "Sub_CommonFactorRule_1")
    assert receipt.status is RuleCompilationStatus.COMPILED
    assert receipt.compiled_rule is not None
    assert receipt.compiled_rule.proof_widths == CERTIFICATE_WIDTHS


def test_sub_common_factor_rejects_distinct_coefficients() -> None:
    x, y = z3.BitVecs("x y", 32)
    s = z3.Solver()
    s.set(timeout=1000)
    s.add((3 * x - 5 * y) != (3 * (x - y)))
    assert s.check() == z3.sat


def test_scaled_hackers_delight_skips_monolithic_catalogue_compile() -> None:
    catalogue = compile_selected_rules_catalogue(
        {"add": (Add_ScaledHackersDelightRule_1,)}
    )
    receipt = catalogue.receipt_for("add", "Add_ScaledHackersDelightRule_1")
    assert receipt.status is RuleCompilationStatus.REJECTED
    assert receipt.reason == "verification skipped"


def test_scalar_cancellation_rules_are_registered_and_opt_in() -> None:
    stages = {stage.stage_id: stage for stage in mba_transform_stages()}
    specs = {spec.transform_id: spec for spec in MBA_TRANSFORM_SPECS}
    defaults = set(mba_transform_editor_spec().default_options().get("transforms", ()))

    for transform_id, impl_name in (
        ("add-scaled-hackers-delight-1", "Add_ScaledHackersDelightRule_1"),
        ("sub-common-factor-1", "Sub_CommonFactorRule_1"),
    ):
        assert transform_id in stages
        assert stages[transform_id].implementation_name == impl_name
        assert stages[transform_id].pipeline is ExecutionPipeline.INSTRUCTION
        assert transform_id in specs
        assert specs[transform_id].default_selected is False
        assert transform_id not in defaults

        compiled = build_mba_simplify_pass(
            PipelineConfig(
                pass_id=MBA_SIMPLIFY_PASS_ID,
                options={"transforms": [transform_id]},
            )
        )
        assert compiled.transform_ids == (transform_id,)
        assert compiled.implementation_names == (impl_name,)
