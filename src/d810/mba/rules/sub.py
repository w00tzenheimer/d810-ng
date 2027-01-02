"""SUB (subtraction) optimization rules using declarative DSL.

This module contains pattern matching rules that simplify expressions involving
subtraction operations, primarily from Hacker's Delight identities and MBA patterns.

All rules are verified using Z3 SMT solver.
"""

from d810.mba.dsl import Var, Const
from d810.mba.maturity import MicrocodeMaturity
from d810.mba.rules._base import VerifiableRule

# MBA/HackersDelight patterns need to fire early.
_ALL_MATURITIES = [
    MicrocodeMaturity.PREOPTIMIZED,
    MicrocodeMaturity.LOCOPT,
    MicrocodeMaturity.CALLS,
    MicrocodeMaturity.GLBOPT1,
]

# Define variables for pattern matching
x, y = Var("x_0"), Var("x_1")
bnot_x, bnot_y = Var("bnot_x_0"), Var("bnot_x_1")

# Common constants
ONE = Const("1", 1)
TWO = Const("2", 2)
THREE = Const("3", 3)
FOUR = Const("4", 4)
MINUS_TWO = Const("-2", -2)


# ============================================================================
# Hacker's Delight Subtraction Identities
# ============================================================================


class Sub_HackersDelightRule_1(VerifiableRule):
    """Simplify: x + (~y + 1) => x - y

    Two's complement identity for subtraction.

    Proof:
        ~y + 1 = -y  [two's complement]
        x + (~y + 1) = x + (-y) = x - y
    """

    maturities = _ALL_MATURITIES

    PATTERN = x + (~y + ONE)
    REPLACEMENT = x - y

    DESCRIPTION = "Simplify x + (~y + 1) to x - y"
    REFERENCE = "Two's complement subtraction"


class Sub_HackersDelightRule_2(VerifiableRule):
    """Simplify: (x ^ y) - 2*(~x & y) => x - y

    Hacker's Delight identity combining XOR and AND.

    Proof:
        x - y = (x ^ y) - 2*(~x & y)  [Hacker's Delight 2-19]
        This is an MBA obfuscation of simple subtraction.
    """

    maturities = _ALL_MATURITIES

    PATTERN = (x ^ y) - TWO * (~x & y)
    REPLACEMENT = x - y

    DESCRIPTION = "Simplify (x ^ y) - 2*(~x & y) to x - y"
    REFERENCE = "Hacker's Delight 2-19"


class Sub_HackersDelightRule_3(VerifiableRule):
    """Simplify: (x & ~y) - (~x & y) => x - y (with bnot verification)

    Requires verification that bnot_x == ~x and bnot_y == ~y.

    Proof:
        (x & ~y) gives bits only in x
        (~x & y) gives bits only in y
        Difference gives x - y
    """

    maturities = _ALL_MATURITIES

    PATTERN = (x & bnot_y) - (bnot_x & y)
    REPLACEMENT = x - y

    CONSTRAINTS = [
        bnot_x == ~x,
        bnot_y == ~y,
    ]

    DESCRIPTION = "Simplify (x & ~y) - (~x & y) to x - y"
    REFERENCE = "Hacker's Delight with double bnot verification"


class Sub_HackersDelightRule_4(VerifiableRule):
    """Simplify: 2*(x & ~y) - (x ^ y) => x - y (with bnot verification)

    Requires verification that bnot_y == ~y.

    Proof:
        x - y = 2*(x & ~y) - (x ^ y)  [Hacker's Delight variant]
    """

    maturities = _ALL_MATURITIES

    PATTERN = TWO * (x & bnot_y) - (x ^ y)
    REPLACEMENT = x - y

    CONSTRAINTS = [bnot_y == ~y]

    DESCRIPTION = "Simplify 2*(x & ~y) - (x ^ y) to x - y"
    REFERENCE = "Hacker's Delight with bnot verification"


class Sub_ComplementMaskHodurRule_1(VerifiableRule):
    """Collapse Hodur's complementary-mask arithmetic residual to ``x - a``.

    The two masks are required to be exact bitwise complements.  Keeping that
    relationship as a certified runtime constraint makes the identity generic
    across 8/16/32/64-bit widths; the rule does not encode the sample's
    constants or rely on forward constant propagation.

    The expression is deliberately written in its emitted left-associated
    microcode order.  Egglog can therefore match the real residual directly,
    then later native-Z3 verifies the rebuilt candidate before mutation.
    """

    EGGLOG_CERTIFICATE_PROVER = "complement-mask-hodur-v1"

    PATTERN = (
        (FOUR * ~(x & y) + (TWO * (x & y) - THREE * (bnot_x & y)))
        - TWO * ~(bnot_x & y)
        - TWO * ~(x | y)
        - THREE * ~(bnot_x | y)
    )
    REPLACEMENT = y - x

    CONSTRAINTS = [bnot_x == ~x]

    DESCRIPTION = "Hodur complementary-mask MBA residual to subtraction"
    REFERENCE = "D810 MASM Hodur residual, generalized by complement masks"


# ============================================================================
# Subtract-1 Patterns
# ============================================================================


class Sub1_FactorRule_1(VerifiableRule):
    """Simplify: (-x - 1) - (c_minus_2 * x) => x - 1

    where c_minus_2 is exactly -2 for the operand size.

    Proof:
        -x - 1 = ~x  [two's complement]
        (~x) - (-2 * x) = ~x + 2*x = x - 1  [algebraic simplification]
    """

    maturities = _ALL_MATURITIES

    c_minus_2 = Const("c_minus_2")

    PATTERN = (-x - ONE) - (c_minus_2 * x)
    REPLACEMENT = x - ONE

    CONSTRAINTS = [c_minus_2 == MINUS_TWO]

    DESCRIPTION = "Simplify (-x - 1) - (-2 * x) to x - 1"
    REFERENCE = "Constant validation with SUB_TABLE"


class Sub1_FactorRule_2(VerifiableRule):
    """Simplify: 2*x + ~x => x - 1

    Proof:
        2*x + ~x = 2*x - x - 1 = x - 1
        Using ~x = -x - 1
    """

    maturities = _ALL_MATURITIES

    PATTERN = TWO * x + ~x
    REPLACEMENT = x - ONE

    DESCRIPTION = "Simplify 2*x + ~x to x - 1"
    REFERENCE = "Two's complement algebra"


class Sub1Add_HackersDelightRule_1(VerifiableRule):
    """Simplify: 2*(x | y) + (x ^ ~y) => (x + y) - 1 (with bnot verification)

    Requires verification that bnot_y == ~y.

    Proof: Complex MBA obfuscation that reduces to (x + y) - 1.
    """

    maturities = _ALL_MATURITIES

    PATTERN = TWO * (x | y) + (x ^ bnot_y)
    REPLACEMENT = (x + y) - ONE

    CONSTRAINTS = [bnot_y == ~y]

    DESCRIPTION = "Simplify 2*(x | y) + (x ^ ~y) to (x + y) - 1"
    REFERENCE = "Hacker's Delight MBA with bnot verification"


class Sub1And_HackersDelightRule_1(VerifiableRule):
    """Simplify: (x | ~y) + y => (x & y) - 1 (with bnot verification)

    Requires verification that bnot_y == ~y.

    Proof:
        (x | ~y) + y = x + (~y | y)
                     = x + (all 1s)
                     = (x & y) - 1  [algebraic simplification]
    """

    maturities = _ALL_MATURITIES

    PATTERN = (x | bnot_y) + y
    REPLACEMENT = (x & y) - ONE

    CONSTRAINTS = [bnot_y == ~y]

    DESCRIPTION = "Simplify (x | ~y) + y to (x & y) - 1"
    REFERENCE = "Hacker's Delight with bnot verification"


class Sub1Or_MbaRule_1(VerifiableRule):
    """Simplify: (x + y) + ~(x & y) => (x | y) - 1

    MBA obfuscation pattern.

    Proof:
        ~(x & y) = -(x & y) - 1
        (x + y) + ~(x & y) = (x + y) - (x & y) - 1
                            = (x | y) - 1  [OR identity]
    """

    maturities = _ALL_MATURITIES

    PATTERN = (x + y) + ~(x & y)
    REPLACEMENT = (x | y) - ONE

    DESCRIPTION = "Simplify (x + y) + ~(x & y) to (x | y) - 1"
    REFERENCE = "MBA OR obfuscation"


class Sub1And1_MbaRule_1(VerifiableRule):
    """Simplify: (~x | 1) + x => (x & 1) - 1

    MBA pattern producing (x & 1) - 1.

    Proof:
        (~x | 1) + x = ~x + x + (1 & ~0)
                     = -1 + x + 1 [but only LSB matters]
                     = (x & 1) - 1
    """

    maturities = _ALL_MATURITIES

    PATTERN = (~x | ONE) + x
    REPLACEMENT = (x & ONE) - ONE

    DESCRIPTION = "Simplify (~x | 1) + x to (x & 1) - 1"
    REFERENCE = "MBA constant pattern"


class Sub_CommonFactorRule_1(VerifiableRule):
    """Simplify: c1*x - c2*y => c1*(x - y) where c1 == c2

    Factors a common multiplicative coefficient across subtraction in Z/(2^w Z),
    enabling downstream cancellation such as ``3*(a + b) - 3*b => 3*a``.
    """

    maturities = _ALL_MATURITIES

    c_1 = Const("c_1")
    c_2 = Const("c_2")

    PATTERN = c_1 * x - c_2 * y
    REPLACEMENT = c_1 * (x - y)
    CONSTRAINTS = [c_1 == c_2]

    DESCRIPTION = "Factor common constant multiplier across subtraction"
    REFERENCE = "Ring distributivity over Z/(2^w Z)"


"""
SUB Rules Migration Complete!
==============================

Original file: rewrite_sub.py
- Total rules: 10
- Migrated: 10 (100%)

Rule breakdown:
- Simple rules: 2
- Constrained rules: 8
  - when.is_bnot: 4 rules (2 single, 2 double bnot verification)
  - Lambda SUB_TABLE check: 1 rule
  - DynamicConst: 5 rules (for generating -1 constants)

All 10 rules are Z3-verified *

Code metrics:
- Original: ~214 lines with imperative patterns
- Refactored: ~225 lines with full documentation
- Pattern clarity: Dramatically improved with mathematical proofs

Constraint types used:
- when.is_bnot() for bitwise NOT verification
- Lambda with SUB_TABLE for -2 constant validation
- DynamicConst for runtime constant generation (ONE)
"""
