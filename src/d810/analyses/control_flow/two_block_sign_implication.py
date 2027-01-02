"""Portable qualification and Z3 verification for two-block sign implications.

Models the narrow two-block unsigned-comparison -> signed-difference-sign-test
implication:

1. A predecessor block establishes a proven sign-clear left operand ``lhs``
   (MSB known 0 via :class:`~d810.analyses.abstract_domains.known_bits.KnownBits`,
   so ``0 <= lhs < 2^(w-1)``) and branches on an **unsigned** comparison whose
   edge into the successor block implies ``lhs >=u rhs`` (or ``lhs >u rhs``).
2. The successor block has **this predecessor as its unique entrance**, performs
   no intervening modification/clobber of ``lhs`` or ``rhs`` (and no aliasing
   store/call), and tests the sign bit of ``(lhs - rhs)`` against ``0``
   (e.g. ``(lhs - rhs) >=s 0`` or ``(lhs - rhs) <s 0``).

Because ``0 <= rhs <= lhs < 2^(w-1)``, the difference ``lhs - rhs`` never
borrows and satisfies ``0 <= lhs - rhs <= lhs < 2^(w-1)``, so its sign bit is
provably ``0`` on every execution reaching the successor block.

This module is strictly portable (zero IDA/Hex-Rays imports) and fails closed
on every negative control: multiple predecessors, potentially negative ``lhs``,
wrong branch direction, signed predecessor compare, swapped ``rhs - lhs``,
intervening clobbers/side effects, unsupported width, or Z3 non-UNSAT.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from d810.analyses.abstract_domains.known_bits import KnownBits


_SUPPORTED_WIDTHS = frozenset({8, 16, 32, 64})
_MAX_PROOF_TIMEOUT_MS = 250


class UnsignedCompareOp(str, enum.Enum):
    """Unsigned branch comparison opcode in the predecessor block."""

    ULT = "ult"  # left <u right  (m_jb)
    UGE = "uge"  # left >=u right (m_jae)
    UGT = "ugt"  # left >u right  (m_ja)
    ULE = "ule"  # left <=u right (m_jbe)


class SignTestOp(str, enum.Enum):
    """Signed comparison of ``(lhs - rhs)`` against zero in the successor block."""

    SGE_ZERO = "sge_zero"  # (lhs - rhs) >=s 0  (m_jge diff, 0 / m_jle 0, diff / setns)
    SLT_ZERO = "slt_zero"  # (lhs - rhs) <s 0   (m_jl  diff, 0 / m_jg  0, diff / sets)


class SignImplicationAction(str, enum.Enum):
    """Qualified CFG-fold disposition for the successor branch."""

    FOLD_TO_TAKEN = "fold_to_taken"
    FOLD_TO_FALLTHROUGH = "fold_to_fallthrough"
    REFUSED = "refused"


@dataclass(frozen=True, slots=True)
class TwoBlockSignImplicationCandidate:
    """Immutable portable facts describing one candidate two-block implication."""

    width_bits: int
    pred_block_serial: int
    succ_block_serial: int
    successor_predecessor_count: int
    successor_unique_pred_serial: int | None
    compare_op: UnsignedCompareOp
    edge_is_taken: bool
    cmp_left_key: tuple[object, ...]
    cmp_right_key: tuple[object, ...]
    diff_lhs_key: tuple[object, ...]
    diff_rhs_key: tuple[object, ...]
    lhs_known_bits: KnownBits
    sign_test_op: SignTestOp
    taken_target_serial: int
    fallthrough_target_serial: int
    has_intervening_clobber_or_effect: bool = False
    operands_are_pure: bool = True
    is_unsigned_predecessor_compare: bool = True


@dataclass(frozen=True, slots=True)
class TwoBlockSignImplicationDecision:
    """Qualification verdict returned by :func:`qualify_two_block_sign_implication`."""

    action: SignImplicationAction
    target_block_serial: int | None
    reason: str
    strict_gt: bool = False

    @property
    def accepted(self) -> bool:
        return self.action in {
            SignImplicationAction.FOLD_TO_TAKEN,
            SignImplicationAction.FOLD_TO_FALLTHROUGH,
        }


def _edge_unsigned_order(
    compare_op: UnsignedCompareOp,
    *,
    edge_is_taken: bool,
    left_key: tuple[object, ...],
    right_key: tuple[object, ...],
) -> tuple[tuple[object, ...], tuple[object, ...], bool]:
    """Return ``(ge_key, le_key, strict_gt)`` implied on the predecessor->successor edge."""
    if compare_op is UnsignedCompareOp.ULT:
        if edge_is_taken:
            return (right_key, left_key, True)
        return (left_key, right_key, False)
    if compare_op is UnsignedCompareOp.UGE:
        if edge_is_taken:
            return (left_key, right_key, False)
        return (right_key, left_key, True)
    if compare_op is UnsignedCompareOp.UGT:
        if edge_is_taken:
            return (left_key, right_key, True)
        return (right_key, left_key, False)
    # UnsignedCompareOp.ULE
    if edge_is_taken:
        return (right_key, left_key, False)
    return (left_key, right_key, True)


def qualify_two_block_sign_implication(
    candidate: TwoBlockSignImplicationCandidate,
    *,
    verify_z3: bool = True,
    timeout_ms: int = 100,
) -> TwoBlockSignImplicationDecision:
    """Fail-closed qualification of one two-block sign-implication candidate."""
    if (
        type(candidate.width_bits) is not int
        or candidate.width_bits not in _SUPPORTED_WIDTHS
    ):
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "unsupported_width"
        )
    if not candidate.is_unsigned_predecessor_compare:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "non_unsigned_predecessor_compare"
        )
    if not isinstance(candidate.compare_op, UnsignedCompareOp):
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "invalid_compare_op"
        )
    if not isinstance(candidate.sign_test_op, SignTestOp):
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "invalid_sign_test_op"
        )
    if candidate.successor_predecessor_count != 1:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "multiple_or_zero_predecessors"
        )
    if candidate.successor_unique_pred_serial != candidate.pred_block_serial:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "predecessor_mismatch"
        )
    if candidate.pred_block_serial == candidate.succ_block_serial:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "self_loop_predecessor"
        )
    if candidate.has_intervening_clobber_or_effect:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "intervening_clobber_or_effect"
        )
    if not candidate.operands_are_pure:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "impure_operands"
        )
    if candidate.taken_target_serial == candidate.fallthrough_target_serial:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "degenerate_branch_targets"
        )
    if (
        not candidate.cmp_left_key
        or not candidate.cmp_right_key
        or not candidate.diff_lhs_key
        or not candidate.diff_rhs_key
    ):
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "missing_operand_identity"
        )

    bits = candidate.lhs_known_bits
    if not isinstance(bits, KnownBits) or bits.width != candidate.width_bits:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "known_bits_width_mismatch"
        )
    if bits.is_bottom():
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "infeasible_known_bits"
        )
    sign_bit = 1 << (candidate.width_bits - 1)
    if (bits.zero & sign_bit) == 0:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "lhs_sign_bit_not_proven_clear"
        )

    ge_key, le_key, strict_gt = _edge_unsigned_order(
        candidate.compare_op,
        edge_is_taken=candidate.edge_is_taken,
        left_key=candidate.cmp_left_key,
        right_key=candidate.cmp_right_key,
    )
    if candidate.diff_lhs_key != ge_key or candidate.diff_rhs_key != le_key:
        return TwoBlockSignImplicationDecision(
            SignImplicationAction.REFUSED, None, "difference_operands_do_not_match_edge"
        )

    if candidate.sign_test_op is SignTestOp.SGE_ZERO:
        action = SignImplicationAction.FOLD_TO_TAKEN
        target_serial = candidate.taken_target_serial
    else:
        action = SignImplicationAction.FOLD_TO_FALLTHROUGH
        target_serial = candidate.fallthrough_target_serial

    if verify_z3:
        if not prove_two_block_sign_implication_z3(
            width_bits=candidate.width_bits,
            lhs_known_bits=bits,
            strict_gt=strict_gt,
            sign_test_op=candidate.sign_test_op,
            expect_taken=(action is SignImplicationAction.FOLD_TO_TAKEN),
            timeout_ms=timeout_ms,
        ):
            return TwoBlockSignImplicationDecision(
                SignImplicationAction.REFUSED, None, "z3_proof_failed"
            )

    return TwoBlockSignImplicationDecision(
        action=action,
        target_block_serial=target_serial,
        reason="proven_nonnegative_difference",
        strict_gt=strict_gt,
    )


def prove_two_block_sign_implication_z3(
    *,
    width_bits: int,
    lhs_known_bits: KnownBits,
    strict_gt: bool,
    sign_test_op: SignTestOp,
    expect_taken: bool,
    timeout_ms: int = 100,
) -> bool:
    """Prove the sign-branch outcome UNSAT-violated under bit-vector Z3."""
    if (
        type(width_bits) is not int
        or width_bits not in _SUPPORTED_WIDTHS
        or type(timeout_ms) is not int
        or not 0 < timeout_ms <= _MAX_PROOF_TIMEOUT_MS
    ):
        return False
    if lhs_known_bits.width != width_bits or lhs_known_bits.is_bottom():
        return False
    try:
        import z3

        lhs, rhs = z3.BitVecs("sign_imp_lhs sign_imp_rhs", width_bits)
        zero = z3.BitVecVal(0, width_bits)
        diff = lhs - rhs

        solver = z3.Solver()
        solver.set(timeout=timeout_ms)
        if lhs_known_bits.zero:
            solver.add((lhs & z3.BitVecVal(lhs_known_bits.zero, width_bits)) == zero)
        if lhs_known_bits.one:
            one_mask = z3.BitVecVal(lhs_known_bits.one, width_bits)
            solver.add((lhs & one_mask) == one_mask)
        solver.add(z3.UGT(lhs, rhs) if strict_gt else z3.UGE(lhs, rhs))

        branch_taken = (
            diff >= zero if sign_test_op is SignTestOp.SGE_ZERO else diff < zero
        )
        # First verify premises are satisfiable (avoid vacuous UNSAT).
        if solver.check() != z3.sat:
            return False
        solver.add(z3.Not(branch_taken) if expect_taken else branch_taken)
        return solver.check() == z3.unsat
    except Exception:
        return False


__all__ = [
    "SignImplicationAction",
    "SignTestOp",
    "TwoBlockSignImplicationCandidate",
    "TwoBlockSignImplicationDecision",
    "UnsignedCompareOp",
    "prove_two_block_sign_implication_z3",
    "qualify_two_block_sign_implication",
]
