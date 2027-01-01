"""Division and modulo MBA simplification rules."""

from __future__ import annotations

from dataclasses import dataclass

from d810.mba.dsl import Const, High, Umod, Var, Zext
from d810.mba.maturity import MicrocodeMaturity
from d810.mba.rules._base import VerifiableRule

_ALL_MATURITIES = [
    MicrocodeMaturity.PREOPTIMIZED,
    MicrocodeMaturity.LOCOPT,
    MicrocodeMaturity.CALLS,
    MicrocodeMaturity.GLBOPT1,
]

x = Var("x_0")
magic = Var("magic")

ONE = Const("1", 1)


@dataclass(frozen=True)
class UnsignedMagicModSpec:
    """Parameters for unsigned magic-divide remainder recovery.

    Canonical identity:

        x - d * (high(zext(x) * magic) >> shift) == x %u d

    ``magic`` remains a runtime operand in the DSL pattern because Hex-Rays can
    expose it through a folded local/temporary expression before
    constant-subtree cleanup materializes the literal.
    """

    divisor: int
    magic: int
    x_bits: int = 32
    zext_bits: int = 64
    high_bits: int = 32
    shift: int = 1
    max_valid_x: int | None = None
    commutative: bool = False

    @property
    def divisor_const(self):
        return Const(str(self.divisor), self.divisor)

    @property
    def shift_const(self):
        return Const(str(self.shift), self.shift)


def make_unsigned_magic_mod_rule(spec: UnsignedMagicModSpec):
    """Create a rule for one unsigned magic-divide remainder identity."""
    divisor = spec.divisor_const
    shift = spec.shift_const
    rule_name = f"UnsignedMagicModulo{spec.divisor}Rule"
    pattern = x - (
        divisor * (High(Zext(x, spec.zext_bits) * magic, spec.high_bits) >> shift)
    )

    def check_candidate(self, candidate) -> bool:
        try:
            x_mop = candidate["x_0"].mop
            if hasattr(x_mop, "to_mop"):
                x_mop = x_mop.to_mop()
            magic_mop = candidate["magic"].mop
        except Exception:
            return False

        if x_mop is None or getattr(x_mop, "size", None) != spec.x_bits // 8:
            return False
        if not _candidate_widths_match(candidate, spec, x_mop, magic_mop):
            return False

        if spec.max_valid_x is not None:
            upper_bound = _resolve_unsigned_upper_bound(self, candidate["x_0"], x_mop)
            if upper_bound is None or upper_bound > spec.max_valid_x:
                return False

        evaluator = getattr(self, "_runtime_constant_evaluator", None)
        if evaluator is None:
            return False
        magic_value = evaluator(magic_mop, bits=spec.zext_bits)
        if magic_value is None:
            return False
        mask = (1 << spec.zext_bits) - 1
        return (int(magic_value) & mask) == spec.magic

    return type(
        rule_name,
        (VerifiableRule,),
        {
            "__module__": __name__,
            "__doc__": (
                f"Recover ``x %u {spec.divisor}`` from an unsigned "
                "magic-divide remainder sequence."
            ),
            "_SPEC": spec,
            "maturities": _ALL_MATURITIES,
            "PATTERN": pattern,
            "REPLACEMENT": Umod(x, divisor),
            "GENERATE_COMMUTATIVE_PERMUTATIONS": spec.commutative,
            "SKIP_VERIFICATION": True,
            "DESCRIPTION": (
                "Simplify unsigned magic divide-by-"
                f"{spec.divisor} remainder to x %u {spec.divisor}"
            ),
            "REFERENCE": "Hacker's Delight unsigned division by invariant integer",
            "check_candidate": check_candidate,
        },
    )


def _size_bytes(obj) -> int | None:
    if obj is None:
        return None
    for attr in ("size", "dest_size"):
        try:
            value = getattr(obj, attr, None)
        except Exception:
            value = None
        if value is not None and int(value) > 0:
            return int(value)
    try:
        dst_mop = getattr(obj, "dst_mop", None)
    except Exception:
        dst_mop = None
    if dst_mop is not None:
        return _size_bytes(dst_mop)
    try:
        mop = getattr(obj, "mop", None)
    except Exception:
        mop = None
    if mop is not None:
        return _size_bytes(mop)
    return None


def _constant_value(obj) -> int | None:
    if obj is None:
        return None
    for attr in ("value", "expected_value"):
        try:
            value = getattr(obj, attr, None)
        except Exception:
            value = None
        if value is not None:
            return int(value)
    try:
        mop = getattr(obj, "mop", None)
    except Exception:
        mop = None
    if mop is not None:
        return _constant_value(mop)
    try:
        nnn = getattr(obj, "nnn", None)
        if nnn is not None:
            return int(nnn.value)
    except Exception:
        return None
    return None


def _child(node, name: str):
    try:
        return getattr(node, name)
    except Exception:
        return None


def _portable_unsigned_upper_bound(node, max_depth: int = 8) -> int | None:
    """Compute a sound portable upper bound for unit-test AST/stub nodes."""
    if node is None or max_depth < 0:
        return None
    explicit = getattr(node, "unsigned_upper_bound", None)
    if type(explicit) is int and explicit >= 0:
        return explicit
    mop = getattr(node, "mop", None)
    if mop is not None and mop is not node:
        mop_explicit = getattr(mop, "unsigned_upper_bound", None)
        if type(mop_explicit) is int and mop_explicit >= 0:
            return mop_explicit
    size = _size_bytes(node)
    if size is None or size <= 0 or size > 8:
        return None
    full_mask = (1 << (size * 8)) - 1
    const_val = _constant_value(node)
    if const_val is not None:
        return const_val & full_mask
    op = getattr(node, "op", None)
    if op == "xdu":
        child_ub = _portable_unsigned_upper_bound(_child(node, "left"), max_depth - 1)
        return None if child_ub is None else min(child_ub, full_mask)
    if op == "add":
        left_ub = _portable_unsigned_upper_bound(_child(node, "left"), max_depth - 1)
        right_ub = _portable_unsigned_upper_bound(_child(node, "right"), max_depth - 1)
        if left_ub is not None and right_ub is not None and left_ub + right_ub <= full_mask:
            return left_ub + right_ub
        return full_mask
    if op == "and":
        left_ub = _portable_unsigned_upper_bound(_child(node, "left"), max_depth - 1)
        right_ub = _portable_unsigned_upper_bound(_child(node, "right"), max_depth - 1)
        if left_ub is not None and right_ub is not None:
            return min(left_ub, right_ub)
        return full_mask
    if op == "shr":
        left_ub = _portable_unsigned_upper_bound(_child(node, "left"), max_depth - 1)
        shift_val = _constant_value(_child(node, "right"))
        if left_ub is not None and shift_val is not None and 0 <= shift_val < size * 8:
            return left_ub >> shift_val
        return full_mask
    return full_mask


def _resolve_unsigned_upper_bound(rule, x_node, x_mop) -> int | None:
    bound_fn = getattr(rule, "_runtime_unsigned_upper_bound", None)
    if callable(bound_fn):
        try:
            runtime_ub = bound_fn(x_mop)
        except Exception:
            runtime_ub = None
        if type(runtime_ub) is int and runtime_ub >= 0:
            return runtime_ub
    return _portable_unsigned_upper_bound(x_node)


def _split_commuted_pair(parent, predicate):
    left = _child(parent, "left")
    right = _child(parent, "right")
    if predicate(left):
        return left, right
    if predicate(right):
        return right, left
    return left, right


def _candidate_widths_match(
    candidate,
    spec: UnsignedMagicModSpec,
    x_mop,
    magic_mop,
) -> bool:
    """Validate the matched canonical tree carries the expected widths."""
    x_size = spec.x_bits // 8
    zext_size = spec.zext_bits // 8
    high_size = spec.high_bits // 8

    # Validate the result width of the matched subtraction.  In the live IDA
    # adapter path the matched pattern node carries no ``dst_mop`` (only the
    # enclosing instruction does), so fall back to the node's own size
    # (``size``/``dest_size``) when ``dst_mop`` is absent.
    result_size = _size_bytes(getattr(candidate, "dst_mop", None))
    if result_size is None:
        result_size = _size_bytes(candidate)
    if result_size != x_size:
        return False

    divisor_mul = _child(candidate, "right")
    shift_node, divisor_leaf = _split_commuted_pair(
        divisor_mul,
        lambda node: _child(node, "left") is not None
        and _child(node, "right") is not None,
    )
    high_node = _child(shift_node, "left")
    shift_leaf = _child(shift_node, "right")
    product_node = _child(high_node, "left")
    zext_node, magic_leaf = _split_commuted_pair(
        product_node,
        lambda node: _child(node, "left") is not None,
    )
    zext_x_leaf = _child(zext_node, "left")

    expected_sizes = (
        (divisor_mul, x_size),
        (shift_node, high_size),
        (high_node, high_size),
        (product_node, zext_size),
        (zext_node, zext_size),
        (zext_x_leaf, x_size),
        (magic_leaf, zext_size),
        (x_mop, x_size),
        (magic_mop, zext_size),
    )
    for node, size in expected_sizes:
        if _size_bytes(node) != size:
            return False

    divisor_value = _constant_value(divisor_leaf)
    if divisor_value is not None and divisor_value != spec.divisor:
        return False
    shift_value = _constant_value(shift_leaf)
    if shift_value is not None and shift_value != spec.shift:
        return False
    return True


UnsignedMagicModulo3Rule = make_unsigned_magic_mod_rule(
    UnsignedMagicModSpec(
        divisor=3,
        magic=0xAAAAAAAB,
        shift=1,
    )
)

# Exact mathematical threshold for 32-bit unsigned ``(x * 0x92492493) >> 34``:
# since ``7 * 0x92492493 = 2^34 + 5``, the quotient is exact for every
# ``0 <= x <= 3_435_973_840`` (0xCCCCCCD0) and fails first at 3_435_973_841.
# Guarding on a proven static upper bound admits bounded dividends such as
# ``(uint32_t)(uint8_t)b + 1`` (range 1..256) while refusing unbounded u32.
MAX_VALID_UNSIGNED_MOD7_DIVIDEND = 3435973840

UnsignedMagicModulo7Rule = make_unsigned_magic_mod_rule(
    UnsignedMagicModSpec(
        divisor=7,
        magic=0x92492493,
        shift=2,
        max_valid_x=MAX_VALID_UNSIGNED_MOD7_DIVIDEND,
        commutative=True,
    )
)
