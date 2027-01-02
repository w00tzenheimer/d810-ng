"""Portable unit tests for M3c two-block sign-implication qualification and Z3 proof."""

from __future__ import annotations

import pytest

from d810.analyses.abstract_domains.known_bits import KnownBits
from d810.analyses.control_flow.two_block_sign_implication import (
    SignImplicationAction,
    SignTestOp,
    TwoBlockSignImplicationCandidate,
    UnsignedCompareOp,
    prove_two_block_sign_implication_z3,
    qualify_two_block_sign_implication,
)


def _sign_clear(width: int) -> KnownBits:
    return KnownBits(width, zero=1 << (width - 1), one=0)


def _base_candidate(**overrides) -> TwoBlockSignImplicationCandidate:
    kwargs = dict(
        width_bits=32,
        pred_block_serial=1,
        succ_block_serial=2,
        successor_predecessor_count=1,
        successor_unique_pred_serial=1,
        compare_op=UnsignedCompareOp.ULT,
        edge_is_taken=False,  # fallthrough of `jb lhs, rhs` => lhs >=u rhs
        cmp_left_key=("reg", 0, 4),
        cmp_right_key=("reg", 4, 4),
        diff_lhs_key=("reg", 0, 4),
        diff_rhs_key=("reg", 4, 4),
        lhs_known_bits=_sign_clear(32),
        sign_test_op=SignTestOp.SGE_ZERO,
        taken_target_serial=4,
        fallthrough_target_serial=3,
    )
    kwargs.update(overrides)
    return TwoBlockSignImplicationCandidate(**kwargs)


@pytest.mark.parametrize("width", (8, 16, 32, 64))
@pytest.mark.parametrize(
    ("compare_op", "edge_is_taken", "swap_cmp"),
    (
        (UnsignedCompareOp.ULT, False, False),  # fallthrough of jb(lhs, rhs)
        (UnsignedCompareOp.UGE, True, False),  # taken of jae(lhs, rhs)
        (UnsignedCompareOp.UGT, True, False),  # taken of ja(lhs, rhs)
        (UnsignedCompareOp.ULE, False, False),  # fallthrough of jbe(lhs, rhs)
        (UnsignedCompareOp.ULT, True, True),  # taken of jb(rhs, lhs) => lhs >u rhs
        (UnsignedCompareOp.UGE, False, True),  # fallthrough of jae(rhs, lhs)
        (
            UnsignedCompareOp.UGT,
            False,
            True,
        ),  # fallthrough of ja(rhs, lhs) => lhs >=u rhs
        (UnsignedCompareOp.ULE, True, True),  # taken of jbe(rhs, lhs) => lhs >=u rhs
    ),
)
@pytest.mark.parametrize(
    ("sign_test_op", "expected_action", "expected_target"),
    (
        (SignTestOp.SGE_ZERO, SignImplicationAction.FOLD_TO_TAKEN, 4),
        (SignTestOp.SLT_ZERO, SignImplicationAction.FOLD_TO_FALLTHROUGH, 3),
    ),
)
def test_qualify_accepts_all_proven_unsigned_edges_and_widths(
    width: int,
    compare_op: UnsignedCompareOp,
    edge_is_taken: bool,
    swap_cmp: bool,
    sign_test_op: SignTestOp,
    expected_action: SignImplicationAction,
    expected_target: int,
) -> None:
    lhs_key = ("reg", 0, width // 8)
    rhs_key = ("reg", 4, width // 8)
    cand = _base_candidate(
        width_bits=width,
        compare_op=compare_op,
        edge_is_taken=edge_is_taken,
        cmp_left_key=rhs_key if swap_cmp else lhs_key,
        cmp_right_key=lhs_key if swap_cmp else rhs_key,
        diff_lhs_key=lhs_key,
        diff_rhs_key=rhs_key,
        lhs_known_bits=_sign_clear(width),
        sign_test_op=sign_test_op,
    )
    decision = qualify_two_block_sign_implication(cand)
    assert decision.accepted
    assert decision.action is expected_action
    assert decision.target_block_serial == expected_target


def test_refuses_multiple_predecessors() -> None:
    decision = qualify_two_block_sign_implication(
        _base_candidate(successor_predecessor_count=2)
    )
    assert not decision.accepted
    assert decision.reason == "multiple_or_zero_predecessors"


def test_refuses_unproven_lhs_sign_bit() -> None:
    # Even if lower bits are known, unknown MSB allows lhs = 0x80000000, rhs = 0 => diff <s 0.
    decision = qualify_two_block_sign_implication(
        _base_candidate(lhs_known_bits=KnownBits(32, zero=0x7FFFFFFF, one=0))
    )
    assert not decision.accepted
    assert decision.reason == "lhs_sign_bit_not_proven_clear"


def test_z3_prover_rejects_unproven_msb_directly() -> None:
    assert not prove_two_block_sign_implication_z3(
        width_bits=32,
        lhs_known_bits=KnownBits.top(32),
        strict_gt=False,
        sign_test_op=SignTestOp.SGE_ZERO,
        expect_taken=True,
    )


def test_refuses_wrong_branch_direction() -> None:
    # Taken edge of `jb lhs, rhs` gives lhs <u rhs, NOT lhs >=u rhs.
    decision = qualify_two_block_sign_implication(_base_candidate(edge_is_taken=True))
    assert not decision.accepted
    assert decision.reason == "difference_operands_do_not_match_edge"


def test_refuses_swapped_difference_operands() -> None:
    # Predecessor proves lhs >=u rhs, but successor tests (rhs - lhs) >=s 0.
    decision = qualify_two_block_sign_implication(
        _base_candidate(
            diff_lhs_key=("reg", 4, 4),
            diff_rhs_key=("reg", 0, 4),
        )
    )
    assert not decision.accepted
    assert decision.reason == "difference_operands_do_not_match_edge"


def test_refuses_intervening_clobber_or_flag_effect() -> None:
    decision = qualify_two_block_sign_implication(
        _base_candidate(has_intervening_clobber_or_effect=True)
    )
    assert not decision.accepted
    assert decision.reason == "intervening_clobber_or_effect"


def test_refuses_non_unsigned_predecessor_compare() -> None:
    decision = qualify_two_block_sign_implication(
        _base_candidate(is_unsigned_predecessor_compare=False)
    )
    assert not decision.accepted
    assert decision.reason == "non_unsigned_predecessor_compare"


def test_refuses_impure_operands_self_loop_and_invalid_bounds() -> None:
    assert not qualify_two_block_sign_implication(
        _base_candidate(operands_are_pure=False)
    ).accepted
    assert not qualify_two_block_sign_implication(
        _base_candidate(
            pred_block_serial=2, succ_block_serial=2, successor_unique_pred_serial=2
        )
    ).accepted
    assert not qualify_two_block_sign_implication(
        _base_candidate(width_bits=128, lhs_known_bits=_sign_clear(128))
    ).accepted
    assert not qualify_two_block_sign_implication(
        _base_candidate(lhs_known_bits=KnownBits.bottom(32))
    ).accepted
    assert not qualify_two_block_sign_implication(
        _base_candidate(), timeout_ms=500
    ).accepted


def test_exhaustive_8bit_oracle_confirms_soundness_and_counterexample() -> None:
    for lhs in range(128):  # MSB == 0
        for rhs in range(256):
            if lhs >= rhs:
                diff = (lhs - rhs) & 0xFF
                assert (diff & 0x80) == 0
    # Negative control: when MSB(lhs) == 1, lhs=128 >= rhs=0 has signed diff = -128 < 0.
    assert ((128 - 0) & 0x80) != 0
