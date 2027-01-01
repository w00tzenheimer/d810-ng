"""M1 narrow low-64-bit semantic projection for pure packed-qword operations.

Projects verified low-qword extractions of pure packed ``add``/``sub``/``and``/
``or``/``xor`` (and literal-count ``shl_epi64``) over zero-extended 64-bit
operands into ordinary 64-bit :class:`~d810.mba.typed_term.TypedBvTerm` values
so they enter D810's existing solver and strict emission-proof pipeline.

Design invariants:
- Does NOT widen ``TypedBvTerm`` or ``native_z3.py``'s 8/16/32/64-bit gates.
- Keeps 128-bit lane-wise semantics strictly local to this adapter's prover.
- Supplies an O(1) raw-instruction pre-filter (``may_be_packed_qword_candidate``)
  that rejects ordinary scalar instructions before building any AST or Z3 query.
- Refuses nonzero/unproven high lanes, live high lanes, swapped lanes, impure
  helpers, stale operand versions, and unresolved spilled operands.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
import time

from d810.core.typing import Any
from d810.mba.typed_term import TypedBvTerm, fixed_shift_term


_MAX_PROJECTION_PROOF_TIMEOUT_MS = 250


class PackedQwordOpKind(str, Enum):
    """Allowlisted pure packed-qword operations."""

    ADD = "add"
    SUB = "sub"
    AND = "and"
    OR = "or"
    XOR = "xor"
    SHL_IMM = "shl"


PACKED_QWORD_HELPER_OPS: dict[str, PackedQwordOpKind] = {
    "_mm_add_epi64": PackedQwordOpKind.ADD,
    "paddq": PackedQwordOpKind.ADD,
    "_mm_sub_epi64": PackedQwordOpKind.SUB,
    "psubq": PackedQwordOpKind.SUB,
    "_mm_and_si128": PackedQwordOpKind.AND,
    "pand": PackedQwordOpKind.AND,
    "_mm_or_si128": PackedQwordOpKind.OR,
    "por": PackedQwordOpKind.OR,
    "_mm_xor_si128": PackedQwordOpKind.XOR,
    "pxor": PackedQwordOpKind.XOR,
    "_mm_slli_epi64": PackedQwordOpKind.SHL_IMM,
    "psllq": PackedQwordOpKind.SHL_IMM,
}

_ZERO_EXTEND_HELPERS = frozenset({"_mm_cvtsi64_si128", "_mm_loadl_epi64", "movq"})
_LOW_EXTRACT_HELPERS = frozenset({"_mm_cvtsi128_si64", "movq"})
_ALL_RECOGNIZED_HELPER_NAMES = (
    frozenset(PACKED_QWORD_HELPER_OPS) | _ZERO_EXTEND_HELPERS | _LOW_EXTRACT_HELPERS
)


class PackedQwordRejectionReason(str, Enum):
    """Explicit fail-closed refusal reasons for M1 projection."""

    HIGH_LANE_LIVE = "high_lane_live"
    HIGH_LANE_NOT_ZERO = "high_lane_not_zero"
    SWAPPED_LANES = "swapped_lanes"
    UNSUPPORTED_HELPER = "unsupported_helper"
    STALE_OPERAND_VERSION = "stale_operand_version"
    SPILLED_OPERAND_DEFERRED = "spilled_operand_deferred"
    INVALID_SHIFT_COUNT = "invalid_shift_count"
    INVALID_ARITY = "invalid_arity"
    IMPURE_OPERATION = "impure_operation"
    STALE_GENERATION = "stale_generation"


@dataclass(frozen=True, slots=True)
class PackedQwordInput:
    """One 64-bit scalar input lifted into a 128-bit vector lane."""

    leaf_key: tuple[object, ...]
    zero_extended_high_lane: bool
    operand_version: int
    expected_version: int
    is_spilled: bool = False
    constant_value: int | None = None

    def __post_init__(self) -> None:
        if not self.leaf_key and self.constant_value is None:
            raise ValueError("input needs a leaf_key or constant_value")


@dataclass(frozen=True, slots=True)
class PackedQwordExpr:
    """Local 128-bit packed-qword expression tree admitted by M1."""

    helper_name: str
    args: tuple[PackedQwordExpr | PackedQwordInput, ...]
    shift_count: int | None = None
    is_pure: bool = True
    swaps_lanes: bool = False


@dataclass(frozen=True, slots=True)
class PackedQwordProjectionResult:
    """Result of projecting a packed-qword slice to a 64-bit ``TypedBvTerm``."""

    scalar_term: TypedBvTerm | None
    rejection_reason: PackedQwordRejectionReason | None = None
    source_leaf_keys: tuple[tuple[object, ...], ...] = ()

    @property
    def admitted(self) -> bool:
        return self.scalar_term is not None and self.rejection_reason is None


def _normalize_helper_name(raw_name: object) -> str | None:
    if type(raw_name) is not str:
        return None
    cleaned = raw_name.strip().lstrip("!")
    return cleaned if cleaned else None


def may_be_packed_qword_candidate(
    instruction: Any,
    *,
    call_opcode: int | None = None,
    mop_h_type: int | None = None,
    mop_d_type: int | None = None,
    max_nodes: int = 16,
) -> bool:
    """O(1)-bounded pre-filter over raw ``minsn_t`` before building any AST.

    Returns ``False`` immediately unless ``instruction`` (or a shallow nested
    expression operand within ``max_nodes``) invokes an allowlisted packed
    helper. Ordinary scalar microcode therefore incurs zero AST construction
    and zero solver overhead.
    """

    if instruction is None:
        return False
    if call_opcode is None or mop_h_type is None or mop_d_type is None:
        try:
            import ida_hexrays

            call_opcode = int(ida_hexrays.m_call)
            mop_h_type = int(ida_hexrays.mop_h)
            mop_d_type = int(ida_hexrays.mop_d)
        except Exception:
            return False

    pending = [instruction]
    visited = 0
    while pending and visited < max_nodes:
        current = pending.pop()
        visited += 1
        opcode = getattr(current, "opcode", None)
        left = getattr(current, "l", None)
        if opcode == call_opcode and left is not None:
            if getattr(left, "t", None) == mop_h_type:
                helper = _normalize_helper_name(getattr(left, "helper", None))
                if helper in _ALL_RECOGNIZED_HELPER_NAMES:
                    return True
        for attr in ("l", "r"):
            operand = getattr(current, attr, None)
            if operand is not None and getattr(operand, "t", None) == mop_d_type:
                nested = getattr(operand, "d", None)
                if nested is not None:
                    pending.append(nested)
    return False


def project_packed_qword_to_scalar(
    root: PackedQwordExpr,
    *,
    high_lane_live: bool = False,
    current_generation: int = 0,
    expected_generation: int = 0,
) -> PackedQwordProjectionResult:
    """Project a pure low-64-bit packed expression into a 64-bit ``TypedBvTerm``."""

    if current_generation != expected_generation:
        return PackedQwordProjectionResult(
            scalar_term=None,
            rejection_reason=PackedQwordRejectionReason.STALE_GENERATION,
        )
    if high_lane_live:
        return PackedQwordProjectionResult(
            scalar_term=None,
            rejection_reason=PackedQwordRejectionReason.HIGH_LANE_LIVE,
        )

    leaf_keys: list[tuple[object, ...]] = []
    seen_keys: set[tuple[object, ...]] = set()

    def lower(
        node: PackedQwordExpr | PackedQwordInput,
    ) -> tuple[TypedBvTerm | None, PackedQwordRejectionReason | None]:
        if isinstance(node, PackedQwordInput):
            if node.is_spilled:
                return None, PackedQwordRejectionReason.SPILLED_OPERAND_DEFERRED
            if node.operand_version != node.expected_version:
                return None, PackedQwordRejectionReason.STALE_OPERAND_VERSION
            if not node.zero_extended_high_lane:
                return None, PackedQwordRejectionReason.HIGH_LANE_NOT_ZERO
            if node.constant_value is not None:
                return TypedBvTerm(None, 64, value=node.constant_value), None
            if node.leaf_key not in seen_keys:
                seen_keys.add(node.leaf_key)
                leaf_keys.append(node.leaf_key)
            return TypedBvTerm(None, 64, leaf_key=node.leaf_key), None

        if not isinstance(node, PackedQwordExpr):
            return None, PackedQwordRejectionReason.UNSUPPORTED_HELPER
        if not node.is_pure:
            return None, PackedQwordRejectionReason.IMPURE_OPERATION
        if node.swaps_lanes:
            return None, PackedQwordRejectionReason.SWAPPED_LANES

        helper = _normalize_helper_name(node.helper_name)
        if helper is None or helper not in PACKED_QWORD_HELPER_OPS:
            return None, PackedQwordRejectionReason.UNSUPPORTED_HELPER
        op = PACKED_QWORD_HELPER_OPS[helper]

        if op is PackedQwordOpKind.SHL_IMM:
            if len(node.args) != 1:
                return None, PackedQwordRejectionReason.INVALID_ARITY
            if type(node.shift_count) is not int or not 0 <= node.shift_count < 64:
                return None, PackedQwordRejectionReason.INVALID_SHIFT_COUNT
            child, reason = lower(node.args[0])
            if child is None:
                return None, reason
            return fixed_shift_term("shl", 64, child, node.shift_count), None

        if len(node.args) != 2:
            return None, PackedQwordRejectionReason.INVALID_ARITY
        left, reason = lower(node.args[0])
        if left is None:
            return None, reason
        right, reason = lower(node.args[1])
        if right is None:
            return None, reason
        return TypedBvTerm(op.value, 64, children=(left, right)), None

    term, reason = lower(root)
    if term is None:
        return PackedQwordProjectionResult(scalar_term=None, rejection_reason=reason)
    return PackedQwordProjectionResult(
        scalar_term=term,
        rejection_reason=None,
        source_leaf_keys=tuple(leaf_keys),
    )


def prove_packed_qword_projection(
    root: PackedQwordExpr,
    scalar_replacement: TypedBvTerm,
    *,
    deadline_ns: int,
    cancelled: Callable[[], bool],
    timeout_ms: int = 50,
) -> bool:
    """Prove ``Extract(63, 0, eval_128(root)) == eval_64(scalar_replacement)``.

    Models true 2x64-bit lane-wise arithmetic (no carry from low qword into
    high qword on ``paddq``/``psubq``/``psllq``) strictly inside this adapter.
    """

    if scalar_replacement.width != 64:
        return False
    if cancelled():
        return False
    remaining_ns = deadline_ns - time.monotonic_ns()
    if remaining_ns <= 0:
        return False
    budget_ms = min(
        int(timeout_ms),
        _MAX_PROJECTION_PROOF_TIMEOUT_MS,
        max(1, remaining_ns // 1_000_000),
    )
    if budget_ms <= 0:
        return False

    import z3

    vars64: dict[tuple[object, ...], Any] = {}
    zero64 = z3.BitVecVal(0, 64)

    def var64(key: tuple[object, ...]) -> Any:
        return vars64.setdefault(key, z3.BitVec(f"pq_leaf_{len(vars64)}", 64))

    def eval_128(node: PackedQwordExpr | PackedQwordInput) -> Any:
        if isinstance(node, PackedQwordInput):
            if (
                node.is_spilled
                or node.operand_version != node.expected_version
                or not node.zero_extended_high_lane
            ):
                raise ValueError("unadmitted input")
            low = (
                z3.BitVecVal(node.constant_value & ((1 << 64) - 1), 64)
                if node.constant_value is not None
                else var64(node.leaf_key)
            )
            return z3.Concat(zero64, low)
        if not node.is_pure or node.swaps_lanes:
            raise ValueError("impure or swapped lanes")
        helper = _normalize_helper_name(node.helper_name)
        if helper is None or helper not in PACKED_QWORD_HELPER_OPS:
            raise ValueError("unsupported helper")
        op = PACKED_QWORD_HELPER_OPS[helper]
        if op is PackedQwordOpKind.SHL_IMM:
            if (
                len(node.args) != 1
                or type(node.shift_count) is not int
                or not 0 <= node.shift_count < 64
            ):
                raise ValueError("invalid shift")
            v = eval_128(node.args[0])
            lo = z3.Extract(63, 0, v) << node.shift_count
            hi = z3.Extract(127, 64, v) << node.shift_count
            return z3.Concat(hi, lo)
        if len(node.args) != 2:
            raise ValueError("invalid arity")
        a = eval_128(node.args[0])
        b = eval_128(node.args[1])
        if op is PackedQwordOpKind.ADD:
            return z3.Concat(
                z3.Extract(127, 64, a) + z3.Extract(127, 64, b),
                z3.Extract(63, 0, a) + z3.Extract(63, 0, b),
            )
        if op is PackedQwordOpKind.SUB:
            return z3.Concat(
                z3.Extract(127, 64, a) - z3.Extract(127, 64, b),
                z3.Extract(63, 0, a) - z3.Extract(63, 0, b),
            )
        if op is PackedQwordOpKind.AND:
            return a & b
        if op is PackedQwordOpKind.OR:
            return a | b
        if op is PackedQwordOpKind.XOR:
            return a ^ b
        raise ValueError("unsupported op")

    def eval_64(term: TypedBvTerm) -> Any:
        if term.width != 64:
            raise ValueError("non-64-bit scalar replacement")
        if term.operation is None:
            if term.value is not None:
                return z3.BitVecVal(term.value, 64)
            assert term.leaf_key is not None
            return var64(term.leaf_key)
        children = tuple(eval_64(c) for c in term.children)
        left = children[0]
        right = children[1] if len(children) == 2 else None
        ops = {
            "add": lambda: left + right,
            "sub": lambda: left - right,
            "mul": lambda: left * right,
            "and": lambda: left & right,
            "or": lambda: left | right,
            "xor": lambda: left ^ right,
            "neg": lambda: -left,
            "bnot": lambda: ~left,
            "shl": lambda: left << term.shift_count,
            "lshr": lambda: z3.LShR(left, term.shift_count),
            "rol": lambda: z3.RotateLeft(left, term.shift_count),
            "ror": lambda: z3.RotateRight(left, term.shift_count),
        }
        fn = ops.get(term.operation)
        if fn is None:
            raise ValueError("unsupported scalar op")
        return fn()

    try:
        packed_low = z3.Extract(63, 0, eval_128(root))
        scalar_expr = eval_64(scalar_replacement)
    except Exception:
        return False

    if cancelled() or time.monotonic_ns() > deadline_ns:
        return False
    solver = z3.Solver()
    solver.set(timeout=budget_ms)
    solver.add(packed_low != scalar_expr)
    verdict = solver.check()
    if cancelled() or time.monotonic_ns() > deadline_ns:
        return False
    return verdict == z3.unsat


__all__ = [
    "PACKED_QWORD_HELPER_OPS",
    "PackedQwordExpr",
    "PackedQwordInput",
    "PackedQwordOpKind",
    "PackedQwordProjectionResult",
    "PackedQwordRejectionReason",
    "may_be_packed_qword_candidate",
    "project_packed_qword_to_scalar",
    "prove_packed_qword_projection",
]
