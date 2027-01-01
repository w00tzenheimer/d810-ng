"""Opt-in Hex-Rays peephole rule for M2 saturating packed stores (PACKUSWB).

Rewrites bounded ``stx low.4(_mm_shuffle_epi8(_mm_packus_epi16(...), mask), seg, ptr)``
(and direct unshuffled ``_mm_packus_epi16``) instructions into exact 32-bit
scalar stores using branchless signed-word-to-unsigned-byte saturation
``(low8(w) & -setge(w, 0)) | -setg(w, 255)`` (or folded constants when all
selected lanes are literals).

Performance & safety invariants:
- O(1) hot-path guard: exits immediately for every non-``m_stx`` instruction
  and every ``m_stx`` whose stored value is not ``m_low(call !_mm_shuffle_epi8 |
  !_mm_packus_epi16)``.
- Enforces M2 hard ceilings: <= 12 attempts per function, <= 384 predecessor
  instructions, <= 256 definitions visited, <= 250 ms proof ceiling.
- Verifies shuffle mask segment permissions via ``d810.core.ida_compat.get_segment``
  and refuses writable or unmapped masks.
- Re-parses the ACTUAL emitted scalar store value into a portable
  :class:`~d810.backends.mba.packed_store_projection.ScalarStoreExpr` and proves
  equivalence against full 128-bit ``PACKUSWB`` + ``PSHUFB`` in Z3 before
  minting a host-verified :class:`~d810.mba.emission_receipt.NativeMbaEmissionReceipt`.
"""

from __future__ import annotations

import time

import ida_bytes
import ida_hexrays
import ida_segment

from d810.backends.mba.native_emission import (
    NativeMbaEmissionReceipt,
    NativeMbaEmissionSource,
    verify_native_mba_emission,
)
from d810.backends.mba.packed_store_projection import (
    MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION,
    MAX_PACKED_STORE_DEFINITIONS,
    MAX_PACKED_STORE_PREDECESSOR_INSNS,
    MAX_PACKED_STORE_PROOF_TIMEOUT_MS,
    PackedStorePackuswbSlice,
    PackedWordLane,
    ScalarStoreExpr,
    project_packed_store_packuswb,
    prove_packed_store_packuswb,
)
from d810.core import ida_compat, typing
from d810.hexrays.hooks.optinsn_adapter import hash_minsn
from d810.hexrays.ir.native_identity import native_object_identity
from d810.hexrays.mutation.instruction_commit import NativeEpoch
from d810.hexrays.utils.hexrays_helpers import dup_mop
from d810.mba.native_callback_lease import active_native_mba_lease
from d810.optimizers.microcode.instructions.peephole.handler import (
    PeepholeSimplificationRule,
)


_IDENTITY_SHUFFLE_MASK = bytes(range(16))
_PROOF_DEADLINE_NS = MAX_PACKED_STORE_PROOF_TIMEOUT_MS * 1_000_000
_PROOF_TIMEOUT_MS = 120
_MAX_EXTRACT_DEPTH = 24
_PACKED_STORE_ROOT_HELPERS = frozenset({"_mm_shuffle_epi8", "_mm_packus_epi16"})
_PURE_SLICE_HELPERS = frozenset(
    {
        "_mm_shuffle_epi8",
        "_mm_packus_epi16",
        "_mm_insert_epi16",
        "_mm_cvtsi32_si128",
        "_mm_setzero_si128",
    }
)


def _helper_name(call_ins: ida_hexrays.minsn_t | None) -> str | None:
    if (
        call_ins is None
        or call_ins.opcode != ida_hexrays.m_call
        or call_ins.l is None
        or call_ins.l.t != ida_hexrays.mop_h
    ):
        return None
    raw = getattr(call_ins.l, "helper", None)
    if type(raw) is not str:
        return None
    cleaned = raw.strip().lstrip("!")
    return cleaned if cleaned else None


def _call_args(call_ins: ida_hexrays.minsn_t) -> tuple[ida_hexrays.mop_t, ...] | None:
    for slot in (call_ins.d, call_ins.r):
        if (
            slot is not None
            and slot.t == ida_hexrays.mop_f
            and getattr(slot, "f", None) is not None
        ):
            args = slot.f.args
            if args is None:
                return ()
            return tuple(args[i] for i in range(len(args)))
    return None


def _storage_key(mop: ida_hexrays.mop_t | None) -> tuple[object, ...] | None:
    if mop is None or int(mop.size) <= 0:
        return None
    if mop.t == ida_hexrays.mop_r:
        return ("reg", int(mop.r), int(mop.size))
    if mop.t == ida_hexrays.mop_S and getattr(mop, "s", None) is not None:
        return ("stk", int(mop.s.off), int(mop.size))
    if mop.t == ida_hexrays.mop_l and getattr(mop, "l", None) is not None:
        return ("lvar", int(mop.l.idx), int(mop.l.off), int(mop.size))
    if mop.t == ida_hexrays.mop_v:
        return ("glb", int(mop.g), int(mop.size))
    return None


def _same_insn(first: ida_hexrays.minsn_t | None, second: ida_hexrays.minsn_t | None) -> bool:
    if first is None or second is None:
        return False
    return native_object_identity(first) == native_object_identity(second)


def _ranges_overlap(start_a: int, size_a: int, start_b: int, size_b: int) -> bool:
    return start_a < start_b + size_b and start_b < start_a + size_a


def _dest_overlaps(dest: ida_hexrays.mop_t | None, key: tuple[object, ...]) -> bool:
    if dest is None or dest.t == ida_hexrays.mop_z or int(dest.size) <= 0:
        return False
    kind = key[0]
    if dest.t == ida_hexrays.mop_r:
        return kind == "reg" and _ranges_overlap(
            int(dest.r), int(dest.size), int(key[1]), int(key[2])
        )
    if dest.t == ida_hexrays.mop_S and getattr(dest, "s", None) is not None:
        return kind == "stk" and _ranges_overlap(
            int(dest.s.off), int(dest.size), int(key[1]), int(key[2])
        )
    if dest.t == ida_hexrays.mop_l and getattr(dest, "l", None) is not None:
        return (
            kind == "lvar"
            and int(dest.l.idx) == int(key[1])
            and _ranges_overlap(
                int(dest.l.off), int(dest.size), int(key[2]), int(key[3])
            )
        )
    return True


def _contains_impure_call(ins: ida_hexrays.minsn_t) -> bool:
    pending = [ins]
    visited = 0
    while pending and visited < 64:
        cur = pending.pop()
        visited += 1
        if cur.opcode == ida_hexrays.m_call:
            if _helper_name(cur) not in _PURE_SLICE_HELPERS:
                return True
            args = _call_args(cur)
            if args is not None:
                for arg in args:
                    if arg.t == ida_hexrays.mop_d and arg.d is not None:
                        pending.append(arg.d)
            continue
        for slot in (cur.l, cur.r):
            if slot is not None and slot.t == ida_hexrays.mop_d and slot.d is not None:
                pending.append(slot.d)
    return visited >= 64


def _unclobbered_between(
    after_ins: ida_hexrays.minsn_t,
    stop_ins: ida_hexrays.minsn_t,
    key: tuple[object, ...],
    counters: dict[str, int],
) -> bool:
    kind = key[0]
    cur = after_ins.next
    while cur is not None:
        if _same_insn(cur, stop_ins):
            return True
        counters["preds"] += 1
        if counters["preds"] > MAX_PACKED_STORE_PREDECESSOR_INSNS:
            return False
        if cur.opcode == ida_hexrays.m_stx and kind != "reg":
            return False
        if _contains_impure_call(cur):
            return False
        if _dest_overlaps(cur.d, key):
            return False
        cur = cur.next
    return False


def _find_same_block_def(
    before_ins: ida_hexrays.minsn_t,
    key: tuple[object, ...],
    counters: dict[str, int],
) -> ida_hexrays.minsn_t | None:
    kind = key[0]
    cur = before_ins.prev
    while cur is not None:
        counters["preds"] += 1
        if counters["preds"] > MAX_PACKED_STORE_PREDECESSOR_INSNS:
            return None
        if _storage_key(cur.d) == key:
            counters["defs"] += 1
            if counters["defs"] > MAX_PACKED_STORE_DEFINITIONS:
                return None
            return cur
        if _dest_overlaps(cur.d, key):
            return None
        if cur.opcode == ida_hexrays.m_stx and kind != "reg":
            return None
        if _contains_impure_call(cur):
            return None
        cur = cur.prev
    return None


def _read_readonly_mask(mask_mop: ida_hexrays.mop_t) -> tuple[bytes, bool] | None:
    """Resolve a 16-byte global shuffle mask and strictly verify read-only perm."""

    if mask_mop is None or mask_mop.t != ida_hexrays.mop_v or int(mask_mop.size) != 16:
        return None
    mask_ea = int(mask_mop.g)
    seg = ida_compat.get_segment(ida_segment, mask_ea)
    if seg is None:
        return None
    is_readonly = (int(seg.perm) & int(ida_segment.SEGPERM_WRITE)) == 0
    raw = ida_bytes.get_bytes(mask_ea, 16)
    if raw is None or len(raw) != 16:
        return None
    return bytes(raw), is_readonly


def _extract_word_lane(
    arg: ida_hexrays.mop_t | None,
    *,
    anchor_ins: ida_hexrays.minsn_t,
    root_ins: ida_hexrays.minsn_t,
    word_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
    counters: dict[str, int],
) -> PackedWordLane | None:
    """Extract one 16-bit signed word lane from a constant or 16-bit operand."""

    if arg is None:
        return None
    if arg.t == ida_hexrays.mop_n and getattr(arg, "nnn", None) is not None:
        return PackedWordLane(constant_value=int(arg.nnn.value) & 0xFFFF)

    # Unwrap xdu.4(w.2) / xds.4(w.2) commonly produced by _mm_insert_epi16 / _mm_cvtsi32_si128.
    inner = arg
    if (
        inner.t == ida_hexrays.mop_d
        and inner.d is not None
        and inner.d.opcode in {ida_hexrays.m_xdu, ida_hexrays.m_xds}
        and inner.d.l is not None
        and int(inner.d.l.size) == 2
    ):
        inner = inner.d.l

    if inner.t == ida_hexrays.mop_n and getattr(inner, "nnn", None) is not None:
        return PackedWordLane(constant_value=int(inner.nnn.value) & 0xFFFF)
    if int(inner.size) != 2:
        return None
    try:
        if inner.has_side_effects(False):
            return None
    except Exception:
        return None
    key = _storage_key(inner)
    if key is None or key[0] == "glb":
        return None
    if not _same_insn(anchor_ins, root_ins) and not _unclobbered_between(
        anchor_ins, root_ins, key, counters
    ):
        return None
    if key not in word_mops:
        word_mops[key] = dup_mop(inner)
    return PackedWordLane(leaf_key=key)


def _extract_word_vector(
    mop: ida_hexrays.mop_t | None,
    *,
    anchor_ins: ida_hexrays.minsn_t,
    root_ins: ida_hexrays.minsn_t,
    word_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
    counters: dict[str, int],
    depth: int,
) -> tuple[PackedWordLane, ...] | None:
    """Extract an 8-element tuple of 16-bit word lanes from a 128-bit vector."""

    if mop is None or depth > _MAX_EXTRACT_DEPTH:
        return None

    zero_vec = tuple(PackedWordLane(constant_value=0) for _ in range(8))

    if mop.t == ida_hexrays.mop_d and mop.d is not None:
        sub = mop.d
        if (
            sub.opcode in {ida_hexrays.m_xds, ida_hexrays.m_xdu}
            and sub.l is not None
            and sub.l.t == ida_hexrays.mop_n
            and getattr(sub.l, "nnn", None) is not None
            and int(sub.l.nnn.value) == 0
        ):
            return zero_vec
        if sub.opcode != ida_hexrays.m_call:
            return None
        helper = _helper_name(sub)
        args = _call_args(sub)
        if helper is None or args is None:
            return None
        if helper == "_mm_setzero_si128" and len(args) == 0:
            return zero_vec
        if helper == "_mm_cvtsi32_si128" and len(args) == 1:
            arg = args[0]
            if arg.t == ida_hexrays.mop_n and getattr(arg, "nnn", None) is not None:
                v = int(arg.nnn.value) & 0xFFFFFFFF
                lanes = list(zero_vec)
                lanes[0] = PackedWordLane(constant_value=v & 0xFFFF)
                lanes[1] = PackedWordLane(constant_value=(v >> 16) & 0xFFFF)
                return tuple(lanes)
            lane0 = _extract_word_lane(
                arg,
                anchor_ins=anchor_ins,
                root_ins=root_ins,
                word_mops=word_mops,
                counters=counters,
            )
            if lane0 is None:
                return None
            lanes = list(zero_vec)
            lanes[0] = lane0
            return tuple(lanes)
        if helper == "_mm_insert_epi16" and len(args) == 3:
            idx_mop = args[2]
            if idx_mop.t != ida_hexrays.mop_n or getattr(idx_mop, "nnn", None) is None:
                return None
            lane_idx = int(idx_mop.nnn.value) & 7
            base_lanes = _extract_word_vector(
                args[0],
                anchor_ins=anchor_ins,
                root_ins=root_ins,
                word_mops=word_mops,
                counters=counters,
                depth=depth + 1,
            )
            if base_lanes is None:
                return None
            val_lane = _extract_word_lane(
                args[1],
                anchor_ins=anchor_ins,
                root_ins=root_ins,
                word_mops=word_mops,
                counters=counters,
            )
            if val_lane is None:
                return None
            updated = list(base_lanes)
            updated[lane_idx] = val_lane
            return tuple(updated)
        return None

    if int(mop.size) == 16:
        key = _storage_key(mop)
        if key is None or key[0] == "glb":
            return None
        def_ins = _find_same_block_def(anchor_ins, key, counters)
        if def_ins is None:
            return None
        if def_ins.opcode == ida_hexrays.m_mov and def_ins.l is not None:
            return _extract_word_vector(
                def_ins.l,
                anchor_ins=def_ins,
                root_ins=root_ins,
                word_mops=word_mops,
                counters=counters,
                depth=depth + 1,
            )
        if (
            def_ins.opcode in {ida_hexrays.m_xds, ida_hexrays.m_xdu}
            and def_ins.l is not None
            and def_ins.l.t == ida_hexrays.mop_n
            and getattr(def_ins.l, "nnn", None) is not None
            and int(def_ins.l.nnn.value) == 0
        ):
            return zero_vec
    return None


def _wrap_sub_insn(sub: ida_hexrays.minsn_t, size_bytes: int) -> ida_hexrays.mop_t:
    sub.d = ida_hexrays.mop_t()
    sub.d.erase()
    sub.d.size = size_bytes
    wrapped = ida_hexrays.mop_t()
    wrapped.create_from_insn(sub)
    wrapped.size = size_bytes
    return wrapped


def _make_num(value: int, size_bytes: int, ea: int) -> ida_hexrays.mop_t:
    m = ida_hexrays.mop_t()
    m.make_number(int(value) & ((1 << (8 * size_bytes)) - 1), size_bytes, ea)
    return m


def _emit_scalar_store_mop(
    expr: ScalarStoreExpr,
    *,
    ea: int,
    word_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
) -> ida_hexrays.mop_t | None:
    size_bytes = expr.width_bits // 8
    op = expr.op
    if op == "const":
        assert expr.value is not None
        return _make_num(expr.value, size_bytes, ea)
    if op == "word_leaf":
        if expr.leaf_key is None or expr.leaf_key not in word_mops:
            return None
        return dup_mop(word_mops[expr.leaf_key])
    if op == "low8":
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_low
        ins.l = child
        ins.r = ida_hexrays.mop_t()
        ins.r.erase()
        return _wrap_sub_insn(ins, 1)
    if op == "setge_s16_zero":
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_setge
        ins.l = child
        ins.r = _make_num(0, 2, ea)
        return _wrap_sub_insn(ins, 1)
    if op == "setg_s16_255":
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_setg
        ins.l = child
        ins.r = _make_num(255, 2, ea)
        return _wrap_sub_insn(ins, 1)
    if op == "neg8":
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_neg
        ins.l = child
        ins.r = ida_hexrays.mop_t()
        ins.r.erase()
        return _wrap_sub_insn(ins, 1)
    if op in {"and8", "or8", "or"}:
        left = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        right = _emit_scalar_store_mop(expr.children[1], ea=ea, word_mops=word_mops)
        if left is None or right is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_and if op == "and8" else ida_hexrays.m_or
        ins.l = left
        ins.r = right
        return _wrap_sub_insn(ins, size_bytes)
    if op == "zext":
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_xdu
        ins.l = child
        ins.r = ida_hexrays.mop_t()
        ins.r.erase()
        return _wrap_sub_insn(ins, size_bytes)
    if op == "shl_const":
        if expr.shift_count is None:
            return None
        child = _emit_scalar_store_mop(expr.children[0], ea=ea, word_mops=word_mops)
        if child is None:
            return None
        ins = ida_hexrays.minsn_t(ea)
        ins.opcode = ida_hexrays.m_shl
        ins.l = child
        ins.r = _make_num(expr.shift_count, 1, ea)
        return _wrap_sub_insn(ins, size_bytes)
    return None


def _parse_emitted_store_mop(mop: ida_hexrays.mop_t | None) -> ScalarStoreExpr | None:
    """Re-parse the ACTUAL emitted ``stx.l`` operand into a ``ScalarStoreExpr``."""

    if mop is None or int(mop.size) <= 0:
        return None
    width_bits = int(mop.size) * 8
    if mop.t == ida_hexrays.mop_n and getattr(mop, "nnn", None) is not None:
        return ScalarStoreExpr(
            "const", width_bits, value=int(mop.nnn.value) & ((1 << width_bits) - 1)
        )
    if mop.t == ida_hexrays.mop_d and mop.d is not None:
        sub = mop.d
        opc = sub.opcode
        if opc == ida_hexrays.m_low and width_bits == 8:
            c = _parse_emitted_store_mop(sub.l)
            return None if c is None or c.width_bits != 16 else ScalarStoreExpr("low8", 8, children=(c,))
        if (
            opc == ida_hexrays.m_setge
            and width_bits == 8
            and sub.r is not None
            and sub.r.t == ida_hexrays.mop_n
            and int(sub.r.nnn.value) == 0
        ):
            c = _parse_emitted_store_mop(sub.l)
            return None if c is None or c.width_bits != 16 else ScalarStoreExpr("setge_s16_zero", 8, children=(c,))
        if (
            opc == ida_hexrays.m_setg
            and width_bits == 8
            and sub.r is not None
            and sub.r.t == ida_hexrays.mop_n
            and int(sub.r.nnn.value) == 255
        ):
            c = _parse_emitted_store_mop(sub.l)
            return None if c is None or c.width_bits != 16 else ScalarStoreExpr("setg_s16_255", 8, children=(c,))
        if opc == ida_hexrays.m_neg and width_bits == 8:
            c = _parse_emitted_store_mop(sub.l)
            return None if c is None or c.width_bits != 8 else ScalarStoreExpr("neg8", 8, children=(c,))
        if opc == ida_hexrays.m_and and width_bits == 8:
            l_expr = _parse_emitted_store_mop(sub.l)
            r_expr = _parse_emitted_store_mop(sub.r)
            if l_expr is None or r_expr is None:
                return None
            return ScalarStoreExpr("and8", 8, children=(l_expr, r_expr))
        if opc == ida_hexrays.m_or:
            l_expr = _parse_emitted_store_mop(sub.l)
            r_expr = _parse_emitted_store_mop(sub.r)
            if l_expr is None or r_expr is None:
                return None
            op_name = "or8" if width_bits == 8 else "or"
            return ScalarStoreExpr(op_name, width_bits, children=(l_expr, r_expr))
        if opc == ida_hexrays.m_xdu:
            c = _parse_emitted_store_mop(sub.l)
            return None if c is None else ScalarStoreExpr("zext", width_bits, children=(c,))
        if (
            opc == ida_hexrays.m_shl
            and sub.r is not None
            and sub.r.t == ida_hexrays.mop_n
            and getattr(sub.r, "nnn", None) is not None
        ):
            c = _parse_emitted_store_mop(sub.l)
            shift = int(sub.r.nnn.value)
            if c is None or not 0 <= shift < width_bits:
                return None
            return ScalarStoreExpr("shl_const", width_bits, children=(c,), shift_count=shift)
        return None

    if width_bits == 16:
        key = _storage_key(mop)
        if key is not None and key[0] != "glb":
            return ScalarStoreExpr("word_leaf", 16, leaf_key=key)
    return None


class PackedStorePackuswbRule(PeepholeSimplificationRule):
    """Opt-in M2 rule replacing saturating PACKUSWB+PSHUFB stores with scalar stores."""

    DESCRIPTION = (
        "Project bounded saturating PACKUSWB+PSHUFB stores into Z3-proved "
        "scalar stores with host-verified strict emission receipts"
    )
    strict_emission_proof = True
    rewrite_mode = "recover"
    semantic_rank_before = 0
    semantic_rank_after = 1

    def __init__(self, *args: typing.Any, **kwargs: typing.Any) -> None:
        super().__init__(*args, **kwargs)
        self.maturities = [
            getattr(ida_hexrays, "MMAT_GLBOPT1", ida_hexrays.MMAT_CALLS),
        ]
        self._pending_strict_emission_receipt: NativeMbaEmissionReceipt | None = None
        self._attempts_by_epoch: dict[tuple[int, int], int] = {}

    def consume_strict_emission_receipt(self) -> NativeMbaEmissionReceipt | None:
        receipt = self._pending_strict_emission_receipt
        self._pending_strict_emission_receipt = None
        return receipt

    def record_mutation_accepted(self) -> None:
        self._pending_strict_emission_receipt = None

    def record_mutation_rejected(self, reason: str) -> None:
        del reason
        self._pending_strict_emission_receipt = None

    @typing.override
    def check_and_replace(
        self,
        blk: ida_hexrays.mblock_t | None,
        ins: ida_hexrays.minsn_t,
    ) -> ida_hexrays.minsn_t | None:
        self._pending_strict_emission_receipt = None

        # O(1) hot-path guard: exit immediately on non-stx instructions.
        if (
            blk is None
            or ins is None
            or ins.opcode != ida_hexrays.m_stx
            or ins.l is None
            or int(ins.l.size) != 4
            or ins.l.t != ida_hexrays.mop_d
            or ins.l.d is None
            or ins.l.d.opcode != ida_hexrays.m_low
            or ins.l.d.l is None
            or ins.l.d.l.t != ida_hexrays.mop_d
            or ins.l.d.l.d is None
            or ins.l.d.l.d.opcode != ida_hexrays.m_call
        ):
            return None

        outer_call = ins.l.d.l.d
        outer_helper = _helper_name(outer_call)
        if outer_helper not in _PACKED_STORE_ROOT_HELPERS:
            return None

        seg_key = _storage_key(ins.r)
        ptr_key = _storage_key(ins.d)
        if seg_key is None or ptr_key is None:
            return None
        dest_identity = ("stx", seg_key, ptr_key, int(ins.l.size))

        try:
            lease = active_native_mba_lease()
        except Exception:
            return None
        mba = getattr(blk, "mba", None)
        if mba is None:
            return None
        epoch = lease.epoch if lease.epoch is not None else NativeEpoch.from_mba(mba)
        func_ea = int(
            getattr(epoch, "function_ea", 0) or getattr(mba, "entry_ea", 0) or 0
        )
        mba_id = int(getattr(epoch, "mba_identity", 0))
        epoch_key = (func_ea, mba_id)
        if len(self._attempts_by_epoch) > 64:
            self._attempts_by_epoch.clear()
        attempt_idx = self._attempts_by_epoch.get(epoch_key, 0)
        if attempt_idx >= MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION:
            return None
        self._attempts_by_epoch[epoch_key] = attempt_idx + 1

        counters = {"preds": 0, "defs": 0}
        word_mops: dict[tuple[object, ...], ida_hexrays.mop_t] = {}

        if outer_helper == "_mm_shuffle_epi8":
            outer_args = _call_args(outer_call)
            if outer_args is None or len(outer_args) != 2:
                return None
            mask_info = _read_readonly_mask(outer_args[1])
            if mask_info is None:
                return None
            shuffle_mask, mask_readonly = mask_info
            if not mask_readonly:
                return None
            pack_arg = outer_args[0]
            if (
                pack_arg.t != ida_hexrays.mop_d
                or pack_arg.d is None
                or _helper_name(pack_arg.d) != "_mm_packus_epi16"
            ):
                return None
            pack_call = pack_arg.d
        else:
            shuffle_mask = _IDENTITY_SHUFFLE_MASK
            mask_readonly = True
            pack_call = outer_call

        pack_args = _call_args(pack_call)
        if pack_args is None or len(pack_args) != 2:
            return None
        lo_words = _extract_word_vector(
            pack_args[0],
            anchor_ins=ins,
            root_ins=ins,
            word_mops=word_mops,
            counters=counters,
            depth=0,
        )
        hi_words = _extract_word_vector(
            pack_args[1],
            anchor_ins=ins,
            root_ins=ins,
            word_mops=word_mops,
            counters=counters,
            depth=0,
        )
        if lo_words is None or hi_words is None:
            return None

        slice_spec = PackedStorePackuswbSlice(
            lo_words=lo_words,
            hi_words=hi_words,
            shuffle_mask=shuffle_mask,
            mask_readonly=mask_readonly,
            store_size_bytes=4,
            has_live_high_lane_use=False,
            has_aliasing_reads=False,
            epoch_matches=True,
            attempt_index=attempt_idx,
            predecessor_insns=counters["preds"],
            definitions_visited=counters["defs"],
        )
        projection = project_packed_store_packuswb(slice_spec)
        if not projection.admitted or projection.scalar_expr is None:
            return None

        ea = int(ins.ea)
        emitted_value_mop = _emit_scalar_store_mop(
            projection.scalar_expr, ea=ea, word_mops=word_mops
        )
        if emitted_value_mop is None:
            return None

        emitted = ida_hexrays.minsn_t(ea)
        emitted.opcode = ida_hexrays.m_stx
        emitted.l = emitted_value_mop
        emitted.r = dup_mop(ins.r)
        emitted.d = dup_mop(ins.d)

        # Re-parse the ACTUAL emitted store value and check destination preservation.
        emitted_dest_identity = (
            "stx",
            _storage_key(emitted.r),
            _storage_key(emitted.d),
            int(emitted.l.size),
        )
        if emitted_dest_identity != dest_identity:
            return None
        parsed_emitted = _parse_emitted_store_mop(emitted.l)
        if parsed_emitted is None:
            return None

        source = NativeMbaEmissionSource(
            source_fingerprint=int(hash_minsn(ins, func_ea)),
            operand_width_bits=32,
            result_width_bits=32,
            destination_identity=dest_identity,
            epoch=epoch,
            lease=lease,
            has_side_effects=False,
        )
        deadline_ns = time.monotonic_ns() + _PROOF_DEADLINE_NS
        cancelled = lambda: False  # noqa: E731

        receipt = verify_native_mba_emission(
            source,
            emitted_fingerprint=int(hash_minsn(emitted, func_ea)),
            emitted_destination_identity=emitted_dest_identity,
            emitted_result_width_bits=32,
            deadline_ns=deadline_ns,
            cancelled=cancelled,
            emitted_has_side_effects=False,
            custom_prover=lambda timeout_ms: prove_packed_store_packuswb(
                slice_spec,
                parsed_emitted,
                deadline_ns=deadline_ns,
                cancelled=cancelled,
                timeout_ms=timeout_ms,
            ),
            proof_timeout_ms=_PROOF_TIMEOUT_MS,
            proof_kind="packed_store_packuswb_unsat",
        )
        if receipt is None:
            return None

        self._pending_strict_emission_receipt = receipt
        return emitted


__all__ = ["PackedStorePackuswbRule"]
