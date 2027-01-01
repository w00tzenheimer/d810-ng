"""M2 bounded 128-bit saturating packed-store (PACKUSWB + PSHUFB) model & prover.

Models a strictly local 128-bit producer slice for ``_mm_packus_epi16`` (signed
16-bit saturation to unsigned 8-bit: ``clamp_u8(s16)``) optionally followed by
``_mm_shuffle_epi8`` with a verified read-only 16-byte mask, feeding a 4-byte
or 8-byte scalar store.

Design invariants:
- Keeps 128-bit semantics strictly local to this adapter; never widens core
  ``TypedBvTerm`` or ``native_z3.py``'s 8/16/32/64-bit policy.
- Enforces hard ceilings:
    - 12 attempts per function
    - 384 predecessor instructions per candidate
    - 256 definitions visited per candidate
    - 250 ms proof ceiling (subordinate to inherited deadline)
- ``PACKUSWB`` clamps signed 16-bit words to ``0..255`` (negative -> 0,
  ``> 255`` -> 255); truncation is explicitly invalid and rejected by Z3.
- Fails closed on writable/unverified masks, live high-lane uses, aliasing
  reads, stale epochs, cancellation, and expired deadlines.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
import time

from d810.core.typing import Any


MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION = 12
MAX_PACKED_STORE_PREDECESSOR_INSNS = 384
MAX_PACKED_STORE_DEFINITIONS = 256
MAX_PACKED_STORE_PROOF_TIMEOUT_MS = 250


class PackedStoreRejectionReason(str, Enum):
    """Explicit fail-closed refusal reasons for M2 packed-store projection."""

    ATTEMPT_LIMIT_EXCEEDED = "attempt_limit_exceeded"
    PREDECESSOR_LIMIT_EXCEEDED = "predecessor_limit_exceeded"
    DEFINITION_LIMIT_EXCEEDED = "definition_limit_exceeded"
    WRITABLE_OR_UNVERIFIED_MASK = "writable_or_unverified_mask"
    INVALID_MASK_LENGTH = "invalid_mask_length"
    LIVE_HIGH_LANE_USE = "live_high_lane_use"
    ALIASING_MEMORY_READ = "aliasing_memory_read"
    STALE_EPOCH = "stale_epoch"
    UNSUPPORTED_STORE_WIDTH = "unsupported_store_width"
    INVALID_LANE_COUNT = "invalid_lane_count"


@dataclass(frozen=True, slots=True)
class PackedWordLane:
    """One 16-bit signed word lane feeding ``_mm_packus_epi16``."""

    leaf_key: tuple[object, ...] | None = None
    constant_value: int | None = None

    def __post_init__(self) -> None:
        if self.leaf_key is None and self.constant_value is None:
            raise ValueError("lane requires either leaf_key or constant_value")
        if self.constant_value is not None:
            object.__setattr__(
                self, "constant_value", int(self.constant_value) & 0xFFFF
            )


@dataclass(frozen=True, slots=True)
class PackedStorePackuswbSlice:
    """Bounded local slice: ``low(pshufb(packuswb(lo_words, hi_words), mask))``."""

    lo_words: tuple[PackedWordLane, ...]
    hi_words: tuple[PackedWordLane, ...]
    shuffle_mask: bytes
    mask_readonly: bool
    store_size_bytes: int = 4
    has_live_high_lane_use: bool = False
    has_aliasing_reads: bool = False
    epoch_matches: bool = True
    attempt_index: int = 0
    predecessor_insns: int = 0
    definitions_visited: int = 0


@dataclass(frozen=True, slots=True)
class ScalarStoreExpr:
    """Portable AST for the emitted scalar store value (for actual-emission proof).

    Supported ops:
    - ``const``: integer literal (``value``, ``width_bits``)
    - ``word_leaf``: 16-bit input leaf (``leaf_key``, ``width_bits == 16``)
    - ``low8``: low 8 bits of 16-bit child (``width_bits == 8``)
    - ``setge_s16_zero``: 1-byte boolean ``1 if s16(child) >= 0 else 0``
    - ``setg_s16_255``: 1-byte boolean ``1 if s16(child) > 255 else 0``
    - ``neg8``: 8-bit two's complement ``-child``
    - ``and8``, ``or8``: 8-bit bitwise AND/OR
    - ``zext``: zero-extend child to ``width_bits``
    - ``shl_const``: left shift by constant ``shift_count``
    - ``or``: bitwise OR at ``width_bits``
    """

    op: str
    width_bits: int
    children: tuple[ScalarStoreExpr, ...] = ()
    value: int | None = None
    leaf_key: tuple[object, ...] | None = None
    shift_count: int | None = None


@dataclass(frozen=True, slots=True)
class PackedStoreProjectionResult:
    """Result of projecting a bounded M2 PACKUSWB+PSHUFB store slice."""

    scalar_expr: ScalarStoreExpr | None
    rejection_reason: PackedStoreRejectionReason | None = None

    @property
    def admitted(self) -> bool:
        return self.scalar_expr is not None and self.rejection_reason is None


def clamp_s16_to_u8(raw_word: int) -> int:
    """Exact ``PACKUSWB`` signed-word-to-unsigned-byte saturation."""

    w = int(raw_word) & 0xFFFF
    signed = w - 0x10000 if w >= 0x8000 else w
    if signed < 0:
        return 0
    if signed > 255:
        return 255
    return signed


def _branchless_clamp_expr(leaf_key: tuple[object, ...]) -> ScalarStoreExpr:
    """Build exact branchless ``(low8(w) & -setge(w, 0)) | -setg(w, 255)``."""

    word = ScalarStoreExpr("word_leaf", 16, leaf_key=leaf_key)
    low8 = ScalarStoreExpr("low8", 8, children=(word,))
    nonneg_mask = ScalarStoreExpr(
        "neg8",
        8,
        children=(ScalarStoreExpr("setge_s16_zero", 8, children=(word,)),),
    )
    gt255_mask = ScalarStoreExpr(
        "neg8",
        8,
        children=(ScalarStoreExpr("setg_s16_255", 8, children=(word,)),),
    )
    masked = ScalarStoreExpr("and8", 8, children=(low8, nonneg_mask))
    return ScalarStoreExpr("or8", 8, children=(masked, gt255_mask))


def validate_packed_store_slice(
    spec: PackedStorePackuswbSlice,
) -> PackedStoreRejectionReason | None:
    """Validate ceilings, permissions, aliasing, live lanes, and epoch."""

    if not spec.epoch_matches:
        return PackedStoreRejectionReason.STALE_EPOCH
    if spec.attempt_index >= MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION:
        return PackedStoreRejectionReason.ATTEMPT_LIMIT_EXCEEDED
    if spec.predecessor_insns > MAX_PACKED_STORE_PREDECESSOR_INSNS:
        return PackedStoreRejectionReason.PREDECESSOR_LIMIT_EXCEEDED
    if spec.definitions_visited > MAX_PACKED_STORE_DEFINITIONS:
        return PackedStoreRejectionReason.DEFINITION_LIMIT_EXCEEDED
    if spec.store_size_bytes not in {4, 8}:
        return PackedStoreRejectionReason.UNSUPPORTED_STORE_WIDTH
    if len(spec.lo_words) != 8 or len(spec.hi_words) != 8:
        return PackedStoreRejectionReason.INVALID_LANE_COUNT
    if not isinstance(spec.shuffle_mask, (bytes, bytearray)) or len(spec.shuffle_mask) != 16:
        return PackedStoreRejectionReason.INVALID_MASK_LENGTH
    if not spec.mask_readonly:
        return PackedStoreRejectionReason.WRITABLE_OR_UNVERIFIED_MASK
    if spec.has_live_high_lane_use:
        return PackedStoreRejectionReason.LIVE_HIGH_LANE_USE
    if spec.has_aliasing_reads:
        return PackedStoreRejectionReason.ALIASING_MEMORY_READ
    return None


def project_packed_store_packuswb(
    spec: PackedStorePackuswbSlice,
) -> PackedStoreProjectionResult:
    """Project a validated M2 PACKUSWB+PSHUFB slice to a scalar store AST."""

    rejection = validate_packed_store_slice(spec)
    if rejection is not None:
        return PackedStoreProjectionResult(scalar_expr=None, rejection_reason=rejection)

    width_bits = spec.store_size_bytes * 8
    all_words = (*spec.lo_words, *spec.hi_words)

    const_accum = 0
    dynamic_terms: list[ScalarStoreExpr] = []
    for byte_idx in range(spec.store_size_bytes):
        mask_byte = spec.shuffle_mask[byte_idx]
        if mask_byte & 0x80:
            continue
        lane = all_words[mask_byte & 0x0F]
        if lane.constant_value is not None:
            clamped = clamp_s16_to_u8(lane.constant_value)
            const_accum |= clamped << (8 * byte_idx)
            continue
        assert lane.leaf_key is not None
        byte_expr = _branchless_clamp_expr(lane.leaf_key)
        widened = ScalarStoreExpr("zext", width_bits, children=(byte_expr,))
        shifted = (
            widened
            if byte_idx == 0
            else ScalarStoreExpr(
                "shl_const",
                width_bits,
                children=(widened,),
                shift_count=8 * byte_idx,
            )
        )
        dynamic_terms.append(shifted)

    if not dynamic_terms:
        return PackedStoreProjectionResult(
            scalar_expr=ScalarStoreExpr("const", width_bits, value=const_accum)
        )

    expr = dynamic_terms[0]
    for term in dynamic_terms[1:]:
        expr = ScalarStoreExpr("or", width_bits, children=(expr, term))
    if const_accum != 0:
        expr = ScalarStoreExpr(
            "or",
            width_bits,
            children=(expr, ScalarStoreExpr("const", width_bits, value=const_accum)),
        )
    return PackedStoreProjectionResult(scalar_expr=expr)


def prove_packed_store_packuswb(
    spec: PackedStorePackuswbSlice,
    emitted_expr: ScalarStoreExpr,
    *,
    deadline_ns: int,
    cancelled: Callable[[], bool],
    timeout_ms: int = 100,
) -> bool:
    """Prove ``Extract(N-1, 0, PSHUFB(PACKUSWB(lo, hi), mask)) == eval(emitted)``."""

    if validate_packed_store_slice(spec) is not None:
        return False
    width_bits = spec.store_size_bytes * 8
    if emitted_expr.width_bits != width_bits:
        return False
    if cancelled():
        return False
    remaining_ns = deadline_ns - time.monotonic_ns()
    if remaining_ns <= 0:
        return False
    budget_ms = min(
        int(timeout_ms),
        MAX_PACKED_STORE_PROOF_TIMEOUT_MS,
        max(1, remaining_ns // 1_000_000),
    )
    if budget_ms <= 0:
        return False

    import z3

    vars16: dict[tuple[object, ...], Any] = {}

    def var16(key: tuple[object, ...]) -> Any:
        return vars16.setdefault(key, z3.BitVec(f"ps_w16_{len(vars16)}", 16))

    def z3_packuswb_byte(lane: PackedWordLane) -> Any:
        if lane.constant_value is not None:
            return z3.BitVecVal(clamp_s16_to_u8(lane.constant_value), 8)
        assert lane.leaf_key is not None
        w = var16(lane.leaf_key)
        return z3.If(
            w < 0,
            z3.BitVecVal(0, 8),
            z3.If(w > 255, z3.BitVecVal(255, 8), z3.Extract(7, 0, w)),
        )

    all_words = (*spec.lo_words, *spec.hi_words)
    packed_bytes = [z3_packuswb_byte(lane) for lane in all_words]
    shuffled_bytes: list[Any] = []
    for j in range(16):
        m = spec.shuffle_mask[j]
        if m & 0x80:
            shuffled_bytes.append(z3.BitVecVal(0, 8))
        else:
            shuffled_bytes.append(packed_bytes[m & 0x0F])

    # Little-endian concatenation: byte 15 is MSB, byte 0 is LSB.
    vec128 = z3.Concat(*reversed(shuffled_bytes))
    expected_scalar = z3.Extract(width_bits - 1, 0, vec128)

    def eval_scalar(node: ScalarStoreExpr) -> Any:
        op = node.op
        w = node.width_bits
        if op == "const":
            assert node.value is not None
            return z3.BitVecVal(int(node.value) & ((1 << w) - 1), w)
        if op == "word_leaf":
            if w != 16 or node.leaf_key is None:
                raise ValueError("word_leaf must be 16-bit")
            return var16(node.leaf_key)
        if op == "low8":
            if w != 8 or len(node.children) != 1:
                raise ValueError("invalid low8")
            return z3.Extract(7, 0, eval_scalar(node.children[0]))
        if op == "setge_s16_zero":
            if w != 8 or len(node.children) != 1:
                raise ValueError("invalid setge_s16_zero")
            c = eval_scalar(node.children[0])
            return z3.If(c >= 0, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
        if op == "setg_s16_255":
            if w != 8 or len(node.children) != 1:
                raise ValueError("invalid setg_s16_255")
            c = eval_scalar(node.children[0])
            return z3.If(c > 255, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
        if op == "neg8":
            if w != 8 or len(node.children) != 1:
                raise ValueError("invalid neg8")
            return -eval_scalar(node.children[0])
        if op == "and8":
            if w != 8 or len(node.children) != 2:
                raise ValueError("invalid and8")
            return eval_scalar(node.children[0]) & eval_scalar(node.children[1])
        if op == "or8":
            if w != 8 or len(node.children) != 2:
                raise ValueError("invalid or8")
            return eval_scalar(node.children[0]) | eval_scalar(node.children[1])
        if op == "zext":
            if len(node.children) != 1:
                raise ValueError("invalid zext")
            child = node.children[0]
            if child.width_bits >= w:
                raise ValueError("zext must widen")
            return z3.ZeroExt(w - child.width_bits, eval_scalar(child))
        if op == "shl_const":
            if len(node.children) != 1 or node.shift_count is None:
                raise ValueError("invalid shl_const")
            if not 0 <= node.shift_count < w:
                raise ValueError("shift out of range")
            return eval_scalar(node.children[0]) << node.shift_count
        if op == "or":
            if len(node.children) != 2:
                raise ValueError("invalid or")
            return eval_scalar(node.children[0]) | eval_scalar(node.children[1])
        raise ValueError(f"unsupported scalar store op: {op}")

    try:
        actual_scalar = eval_scalar(emitted_expr)
    except Exception:
        return False

    if cancelled() or time.monotonic_ns() > deadline_ns:
        return False
    solver = z3.Solver()
    solver.set(timeout=budget_ms)
    solver.add(expected_scalar != actual_scalar)
    verdict = solver.check()
    if cancelled() or time.monotonic_ns() > deadline_ns:
        return False
    return verdict == z3.unsat


__all__ = [
    "MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION",
    "MAX_PACKED_STORE_DEFINITIONS",
    "MAX_PACKED_STORE_PREDECESSOR_INSNS",
    "MAX_PACKED_STORE_PROOF_TIMEOUT_MS",
    "PackedStorePackuswbSlice",
    "PackedStoreProjectionResult",
    "PackedStoreRejectionReason",
    "PackedWordLane",
    "ScalarStoreExpr",
    "clamp_s16_to_u8",
    "project_packed_store_packuswb",
    "prove_packed_store_packuswb",
    "validate_packed_store_slice",
]
