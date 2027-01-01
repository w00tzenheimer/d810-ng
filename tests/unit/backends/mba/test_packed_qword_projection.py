"""Unit tests for M1 low-qword packed semantic projection and O(1) pre-filter."""

from __future__ import annotations

import time
from types import SimpleNamespace

from d810.backends.mba.packed_qword_projection import (
    PackedQwordExpr,
    PackedQwordInput,
    PackedQwordRejectionReason,
    may_be_packed_qword_candidate,
    project_packed_qword_to_scalar,
    prove_packed_qword_projection,
)
from d810.mba.typed_term import TypedBvTerm


def _inp(
    reg: int,
    *,
    zero_ext: bool = True,
    ver: int = 1,
    expected_ver: int = 1,
    spilled: bool = False,
) -> PackedQwordInput:
    return PackedQwordInput(
        leaf_key=("reg", reg),
        zero_extended_high_lane=zero_ext,
        operand_version=ver,
        expected_version=expected_ver,
        is_spilled=spilled,
    )


def test_o1_prefilter_rejects_ordinary_scalar_and_admits_packed_helpers() -> None:
    M_CALL, M_ADD, MOP_H, MOP_D, MOP_R = 40, 10, 8, 4, 1

    scalar_add = SimpleNamespace(
        opcode=M_ADD,
        l=SimpleNamespace(t=MOP_R, r=1),
        r=SimpleNamespace(t=MOP_R, r=2),
    )
    assert not may_be_packed_qword_candidate(
        scalar_add, call_opcode=M_CALL, mop_h_type=MOP_H, mop_d_type=MOP_D
    )

    unrelated_call = SimpleNamespace(
        opcode=M_CALL,
        l=SimpleNamespace(t=MOP_H, helper="__ROL8__"),
        r=None,
    )
    assert not may_be_packed_qword_candidate(
        unrelated_call, call_opcode=M_CALL, mop_h_type=MOP_H, mop_d_type=MOP_D
    )

    direct_packed = SimpleNamespace(
        opcode=M_CALL,
        l=SimpleNamespace(t=MOP_H, helper="_mm_add_epi64"),
        r=None,
    )
    assert may_be_packed_qword_candidate(
        direct_packed, call_opcode=M_CALL, mop_h_type=MOP_H, mop_d_type=MOP_D
    )

    nested_packed = SimpleNamespace(
        opcode=M_ADD,
        l=SimpleNamespace(t=MOP_D, d=direct_packed),
        r=SimpleNamespace(t=MOP_R, r=3),
    )
    assert may_be_packed_qword_candidate(
        nested_packed, call_opcode=M_CALL, mop_h_type=MOP_H, mop_d_type=MOP_D
    )


def test_pure_packed_ops_project_and_prove_including_packed_mba_add() -> None:
    a, b = _inp(1), _inp(2)
    future = time.monotonic_ns() + 5_000_000_000

    for helper, expected_op in (
        ("_mm_add_epi64", "add"),
        ("_mm_sub_epi64", "sub"),
        ("_mm_and_si128", "and"),
        ("_mm_or_si128", "or"),
        ("_mm_xor_si128", "xor"),
    ):
        expr = PackedQwordExpr(helper, (a, b))
        proj = project_packed_qword_to_scalar(expr)
        assert proj.admitted and proj.scalar_term is not None
        assert proj.scalar_term.operation == expected_op
        assert proj.scalar_term.width == 64
        assert prove_packed_qword_projection(
            expr, proj.scalar_term, deadline_ns=future, cancelled=lambda: False
        )

    # Packed MBA: _mm_add_epi64(_mm_xor_si128(a, b), _mm_slli_epi64(_mm_and_si128(a, b), 1)) == a + b
    packed_mba = PackedQwordExpr(
        "_mm_add_epi64",
        (
            PackedQwordExpr("_mm_xor_si128", (a, b)),
            PackedQwordExpr(
                "_mm_slli_epi64",
                (PackedQwordExpr("_mm_and_si128", (a, b)),),
                shift_count=1,
            ),
        ),
    )
    proj_mba = project_packed_qword_to_scalar(packed_mba)
    assert proj_mba.admitted and proj_mba.scalar_term is not None

    simplified = TypedBvTerm(
        "add",
        64,
        children=(
            TypedBvTerm(None, 64, leaf_key=("reg", 1)),
            TypedBvTerm(None, 64, leaf_key=("reg", 2)),
        ),
    )
    assert prove_packed_qword_projection(
        packed_mba, simplified, deadline_ns=future, cancelled=lambda: False
    )

    # Wrong scalar replacement must fail proof.
    wrong = TypedBvTerm(
        "sub",
        64,
        children=(
            TypedBvTerm(None, 64, leaf_key=("reg", 1)),
            TypedBvTerm(None, 64, leaf_key=("reg", 2)),
        ),
    )
    assert not prove_packed_qword_projection(
        packed_mba, wrong, deadline_ns=future, cancelled=lambda: False
    )


def test_mandatory_m1_refusal_controls() -> None:
    a, b = _inp(1), _inp(2)
    expr = PackedQwordExpr("_mm_add_epi64", (a, b))

    # 1. Live high lane.
    assert (
        project_packed_qword_to_scalar(expr, high_lane_live=True).rejection_reason
        is PackedQwordRejectionReason.HIGH_LANE_LIVE
    )
    # 2. Nonzero / unproven high lane on input.
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_add_epi64", (_inp(1, zero_ext=False), b))
        ).rejection_reason
        is PackedQwordRejectionReason.HIGH_LANE_NOT_ZERO
    )
    # 3. Swapped lanes.
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_add_epi64", (a, b), swaps_lanes=True)
        ).rejection_reason
        is PackedQwordRejectionReason.SWAPPED_LANES
    )
    # 4. Impure helper.
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_add_epi64", (a, b), is_pure=False)
        ).rejection_reason
        is PackedQwordRejectionReason.IMPURE_OPERATION
    )
    # 5. Unsupported helper.
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_packus_epi16", (a, b))
        ).rejection_reason
        is PackedQwordRejectionReason.UNSUPPORTED_HELPER
    )
    # 6. Stale register version.
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_add_epi64", (_inp(1, ver=2, expected_ver=1), b))
        ).rejection_reason
        is PackedQwordRejectionReason.STALE_OPERAND_VERSION
    )
    # 7. Spilled operand deferred (no second global propagator).
    assert (
        project_packed_qword_to_scalar(
            PackedQwordExpr("_mm_add_epi64", (_inp(1, spilled=True), b))
        ).rejection_reason
        is PackedQwordRejectionReason.SPILLED_OPERAND_DEFERRED
    )
    # 8. Stale generation.
    assert (
        project_packed_qword_to_scalar(
            expr, current_generation=4, expected_generation=3
        ).rejection_reason
        is PackedQwordRejectionReason.STALE_GENERATION
    )
    # 9. Cancelled or expired proof fails closed.
    simplified = TypedBvTerm(
        "add",
        64,
        children=(
            TypedBvTerm(None, 64, leaf_key=("reg", 1)),
            TypedBvTerm(None, 64, leaf_key=("reg", 2)),
        ),
    )
    assert not prove_packed_qword_projection(
        expr,
        simplified,
        deadline_ns=time.monotonic_ns() + 5_000_000_000,
        cancelled=lambda: True,
    )
    assert not prove_packed_qword_projection(
        expr,
        simplified,
        deadline_ns=time.monotonic_ns() - 1,
        cancelled=lambda: False,
    )
