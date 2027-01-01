"""Opt-in Hex-Rays peephole rule for M1 low-64-bit packed-qword projection.

Connects the O(1) raw ``minsn_t`` pre-filter, local same-block zero-extended
input resolution, 64-bit :class:`~d810.mba.typed_term.TypedBvTerm` projection,
128-bit lane-wise Z3 equivalence proving, and host-verified
:class:`~d810.mba.emission_receipt.NativeMbaEmissionReceipt` gating.

Performance & safety invariants:
- Ordinary scalar instructions exit after one opcode comparison
  (``ins.opcode != ida_hexrays.m_low``), allocating zero AST/Z3 objects.
- Only ``m_low`` instructions with an 8-byte destination consuming a pure
  allowlisted packed-qword helper call are considered, guaranteeing the high
  64-bit lane of the root vector result is discarded.
- Same-block def resolution is strictly bounded (<= 64 predecessor
  instructions, <= 64 expression nodes, depth <= 16) and fails closed on any
  aliasing store, unallowlisted call, register clobber, or nonzero high lane.
- Every emitted scalar ``minsn_t`` is re-parsed into a ``TypedBvTerm`` and
  proved equivalent to the 128-bit packed slice under a 250 ms hard ceiling
  before a host-issued emission receipt authorizes ``HexRaysInstructionCommitter``
  to swap the instruction.
"""

from __future__ import annotations

import time

import ida_hexrays

from d810.backends.mba.native_emission import (
    NativeMbaEmissionReceipt,
    NativeMbaEmissionSource,
    verify_native_mba_emission,
)
from d810.backends.mba.packed_qword_projection import (
    PACKED_QWORD_HELPER_OPS,
    PackedQwordExpr,
    PackedQwordInput,
    PackedQwordOpKind,
    may_be_packed_qword_candidate,
    project_packed_qword_to_scalar,
    prove_packed_qword_projection,
)
from d810.core import typing
from d810.hexrays.hooks.optinsn_adapter import hash_minsn
from d810.hexrays.ir.native_identity import native_object_identity
from d810.hexrays.mutation.instruction_commit import NativeEpoch
from d810.hexrays.utils.hexrays_helpers import dup_mop
from d810.mba.native_callback_lease import active_native_mba_lease
from d810.mba.typed_term import TypedBvTerm, fixed_shift_term
from d810.optimizers.microcode.instructions.peephole.handler import (
    PeepholeSimplificationRule,
)


_MAX_BACKWARD_STEPS = 64
_MAX_EXPR_DEPTH = 16
_MAX_EXPR_NODES = 64
_PROOF_DEADLINE_NS = 250_000_000
_PROOF_TIMEOUT_MS = 100

_ZERO_EXTEND_LOAD_HELPERS = frozenset({"_mm_loadl_epi64"})
_ZERO_EXTEND_SCALAR_HELPERS = frozenset({"_mm_cvtsi64_si128"})
_ZERO_CONST_HELPERS = frozenset({"_mm_setzero_si128"})
_PURE_SSE_HELPERS = (
    frozenset(PACKED_QWORD_HELPER_OPS)
    | _ZERO_EXTEND_LOAD_HELPERS
    | _ZERO_EXTEND_SCALAR_HELPERS
    | _ZERO_CONST_HELPERS
)

_TERM_OP_TO_OPCODE: dict[str, int] = {
    "add": ida_hexrays.m_add,
    "sub": ida_hexrays.m_sub,
    "and": ida_hexrays.m_and,
    "or": ida_hexrays.m_or,
    "xor": ida_hexrays.m_xor,
    "shl": ida_hexrays.m_shl,
}
_OPCODE_TO_TERM_OP: dict[int, str] = {v: k for k, v in _TERM_OP_TO_OPCODE.items()}


def _helper_name_of_call(call_ins: ida_hexrays.minsn_t | None) -> str | None:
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


def _call_args_of(
    call_ins: ida_hexrays.minsn_t,
) -> tuple[ida_hexrays.mop_t, ...] | None:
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


def _is_pure_sse_instruction(ins: ida_hexrays.minsn_t) -> bool:
    if ins.opcode == ida_hexrays.m_call:
        return _helper_name_of_call(ins) in _PURE_SSE_HELPERS
    if (
        ins.l is not None
        and ins.l.t == ida_hexrays.mop_d
        and ins.l.d is not None
        and ins.l.d.opcode == ida_hexrays.m_call
    ):
        return _helper_name_of_call(ins.l.d) in _PURE_SSE_HELPERS
    return False


def _contains_impure_call(ins: ida_hexrays.minsn_t) -> bool:
    pending = [ins]
    visited = 0
    while pending and visited < _MAX_EXPR_NODES:
        cur = pending.pop()
        visited += 1
        if cur.opcode == ida_hexrays.m_call:
            if _helper_name_of_call(cur) not in _PURE_SSE_HELPERS:
                return True
            args = _call_args_of(cur)
            if args is not None:
                for arg in args:
                    if arg.t == ida_hexrays.mop_d and arg.d is not None:
                        pending.append(arg.d)
            continue
        for slot in (cur.l, cur.r):
            if slot is not None and slot.t == ida_hexrays.mop_d and slot.d is not None:
                pending.append(slot.d)
    return visited >= _MAX_EXPR_NODES


def _mop_storage_key(mop: ida_hexrays.mop_t | None) -> tuple[object, ...] | None:
    if mop is None or int(mop.size) <= 0:
        return None
    if mop.t == ida_hexrays.mop_r:
        return ("reg", int(mop.r), int(mop.size))
    if mop.t == ida_hexrays.mop_S and getattr(mop, "s", None) is not None:
        return ("stk", int(mop.s.off), int(mop.size))
    if mop.t == ida_hexrays.mop_l and getattr(mop, "l", None) is not None:
        return ("lvar", int(mop.l.idx), int(mop.l.off), int(mop.size))
    return None


def _ranges_overlap(start_a: int, size_a: int, start_b: int, size_b: int) -> bool:
    return start_a < start_b + size_b and start_b < start_a + size_a


def _destination_overlaps_target(
    dest: ida_hexrays.mop_t | None,
    target_key: tuple[object, ...],
) -> bool:
    if dest is None or dest.t == ida_hexrays.mop_z or int(dest.size) <= 0:
        return False
    kind = target_key[0]
    if dest.t == ida_hexrays.mop_r:
        if kind != "reg":
            return False
        return _ranges_overlap(
            int(dest.r), int(dest.size), int(target_key[1]), int(target_key[2])
        )
    if dest.t == ida_hexrays.mop_S and getattr(dest, "s", None) is not None:
        if kind != "stk":
            return False
        return _ranges_overlap(
            int(dest.s.off), int(dest.size), int(target_key[1]), int(target_key[2])
        )
    if dest.t == ida_hexrays.mop_l and getattr(dest, "l", None) is not None:
        if kind != "lvar":
            return False
        return int(dest.l.idx) == int(target_key[1]) and _ranges_overlap(
            int(dest.l.off), int(dest.size), int(target_key[2]), int(target_key[3])
        )
    # Any exotic destination (pair/scattered/etc.) fails closed.
    return True


def _same_insn(
    first: ida_hexrays.minsn_t | None, second: ida_hexrays.minsn_t | None
) -> bool:
    if first is None or second is None:
        return False
    return native_object_identity(first) == native_object_identity(second)


def _is_unclobbered_between(
    after_ins: ida_hexrays.minsn_t,
    stop_ins: ida_hexrays.minsn_t,
    target_key: tuple[object, ...],
) -> bool:
    """Confirm ``target_key`` is untouched strictly between ``after_ins`` and ``stop_ins``."""

    kind = target_key[0]
    cur = after_ins.next
    steps = 0
    while cur is not None and steps < _MAX_BACKWARD_STEPS:
        if _same_insn(cur, stop_ins):
            return True
        steps += 1
        if cur.opcode == ida_hexrays.m_stx and kind != "reg":
            return False
        if _contains_impure_call(cur):
            return False
        if _destination_overlaps_target(cur.d, target_key):
            return False
        cur = cur.next
    return _same_insn(cur, stop_ins)


def _find_same_block_def(
    before_ins: ida_hexrays.minsn_t,
    target_key: tuple[object, ...],
) -> ida_hexrays.minsn_t | None:
    """Find the unique same-block definition of ``target_key`` preceding ``before_ins``."""

    kind = target_key[0]
    cur = before_ins.prev
    steps = 0
    while cur is not None and steps < _MAX_BACKWARD_STEPS:
        steps += 1
        dest_key = _mop_storage_key(cur.d)
        if dest_key == target_key:
            return cur
        if _destination_overlaps_target(cur.d, target_key):
            return None
        if cur.opcode == ida_hexrays.m_stx and kind != "reg":
            return None
        if _contains_impure_call(cur):
            return None
        cur = cur.prev
    return None


def _capture_scalar_leaf(
    scalar_mop: ida_hexrays.mop_t,
    *,
    defined_at: ida_hexrays.minsn_t,
    root_ins: ida_hexrays.minsn_t,
    leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
) -> PackedQwordInput | None:
    if scalar_mop is None or int(scalar_mop.size) != 8:
        return None
    try:
        if scalar_mop.has_side_effects(False):
            return None
    except Exception:
        return None
    if (
        scalar_mop.t == ida_hexrays.mop_n
        and getattr(scalar_mop, "nnn", None) is not None
    ):
        val = int(scalar_mop.nnn.value) & 0xFFFFFFFFFFFFFFFF
        return PackedQwordInput(
            leaf_key=("const", val),
            zero_extended_high_lane=True,
            operand_version=0,
            expected_version=0,
            constant_value=val,
        )
    key = _mop_storage_key(scalar_mop)
    if key is None:
        return None
    if not _same_insn(defined_at, root_ins) and not _is_unclobbered_between(
        defined_at, root_ins, key
    ):
        return None
    if key not in leaf_mops:
        leaf_mops[key] = dup_mop(scalar_mop)
    return PackedQwordInput(
        leaf_key=key,
        zero_extended_high_lane=True,
        operand_version=1,
        expected_version=1,
    )


def _extract_packed_node(
    mop: ida_hexrays.mop_t | None,
    *,
    anchor_ins: ida_hexrays.minsn_t,
    root_ins: ida_hexrays.minsn_t,
    leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
    depth: int,
    budget: list[int],
) -> PackedQwordExpr | PackedQwordInput | None:
    if mop is None or depth > _MAX_EXPR_DEPTH or budget[0] <= 0:
        return None
    budget[0] -= 1

    # 1. Nested instruction operand: packed helper, zero-extending load/cvtsi64, or xdu/xds.
    if mop.t == ida_hexrays.mop_d and mop.d is not None:
        sub = mop.d
        if sub.opcode == ida_hexrays.m_call:
            return _extract_packed_call(
                sub,
                anchor_ins=anchor_ins,
                root_ins=root_ins,
                leaf_mops=leaf_mops,
                depth=depth,
                budget=budget,
            )
        if (
            sub.opcode == ida_hexrays.m_xdu
            and sub.l is not None
            and int(sub.l.size) == 8
        ):
            return _capture_scalar_leaf(
                sub.l,
                defined_at=anchor_ins,
                root_ins=root_ins,
                leaf_mops=leaf_mops,
            )
        if (
            sub.opcode == ida_hexrays.m_xds
            and sub.l is not None
            and sub.l.t == ida_hexrays.mop_n
            and getattr(sub.l, "nnn", None) is not None
            and int(sub.l.nnn.value) == 0
        ):
            return PackedQwordInput(
                leaf_key=("const", 0),
                zero_extended_high_lane=True,
                operand_version=0,
                expected_version=0,
                constant_value=0,
            )
        return None

    # 2. Same-block 16-byte temp register or stack slot (e.g. %var_50.16).
    if int(mop.size) == 16:
        key = _mop_storage_key(mop)
        if key is None:
            return None
        def_ins = _find_same_block_def(anchor_ins, key)
        if def_ins is None:
            return None
        if def_ins.opcode == ida_hexrays.m_mov and def_ins.l is not None:
            return _extract_packed_node(
                def_ins.l,
                anchor_ins=def_ins,
                root_ins=root_ins,
                leaf_mops=leaf_mops,
                depth=depth + 1,
                budget=budget,
            )
        if (
            def_ins.opcode == ida_hexrays.m_xds
            and def_ins.l is not None
            and def_ins.l.t == ida_hexrays.mop_n
            and getattr(def_ins.l, "nnn", None) is not None
            and int(def_ins.l.nnn.value) == 0
        ):
            return PackedQwordInput(
                leaf_key=("const", 0),
                zero_extended_high_lane=True,
                operand_version=0,
                expected_version=0,
                constant_value=0,
            )
        return None

    return None


def _extract_packed_call(
    call_ins: ida_hexrays.minsn_t,
    *,
    anchor_ins: ida_hexrays.minsn_t,
    root_ins: ida_hexrays.minsn_t,
    leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
    depth: int,
    budget: list[int],
) -> PackedQwordExpr | PackedQwordInput | None:
    helper = _helper_name_of_call(call_ins)
    if helper is None:
        return None
    args = _call_args_of(call_ins)
    if args is None:
        return None

    if helper in _ZERO_CONST_HELPERS and len(args) == 0:
        return PackedQwordInput(
            leaf_key=("const", 0),
            zero_extended_high_lane=True,
            operand_version=0,
            expected_version=0,
            constant_value=0,
        )

    if helper in _ZERO_EXTEND_SCALAR_HELPERS and len(args) == 1:
        return _capture_scalar_leaf(
            args[0],
            defined_at=anchor_ins,
            root_ins=root_ins,
            leaf_mops=leaf_mops,
        )

    if helper in _ZERO_EXTEND_LOAD_HELPERS and len(args) == 1:
        addr = args[0]
        if (
            addr.t != ida_hexrays.mop_a
            or getattr(addr, "a", None) is None
            or addr.a.t != ida_hexrays.mop_S
        ):
            return None
        slot_key = ("stk", int(addr.a.s.off), 8)
        def_ins = _find_same_block_def(anchor_ins, slot_key)
        if def_ins is None or def_ins.opcode != ida_hexrays.m_mov or def_ins.l is None:
            return None
        return _capture_scalar_leaf(
            def_ins.l,
            defined_at=def_ins,
            root_ins=root_ins,
            leaf_mops=leaf_mops,
        )

    op = PACKED_QWORD_HELPER_OPS.get(helper)
    if op is None:
        return None

    if op is PackedQwordOpKind.SHL_IMM:
        if len(args) != 2:
            return None
        shift_arg = args[1]
        if shift_arg.t != ida_hexrays.mop_n or getattr(shift_arg, "nnn", None) is None:
            return None
        shift_count = int(shift_arg.nnn.value)
        if not 0 <= shift_count < 64:
            return None
        child = _extract_packed_node(
            args[0],
            anchor_ins=anchor_ins,
            root_ins=root_ins,
            leaf_mops=leaf_mops,
            depth=depth + 1,
            budget=budget,
        )
        if child is None:
            return None
        return PackedQwordExpr(
            helper_name=helper,
            args=(child,),
            shift_count=shift_count,
            is_pure=True,
            swaps_lanes=False,
        )

    if len(args) != 2:
        return None
    left = _extract_packed_node(
        args[0],
        anchor_ins=anchor_ins,
        root_ins=root_ins,
        leaf_mops=leaf_mops,
        depth=depth + 1,
        budget=budget,
    )
    if left is None:
        return None
    right = _extract_packed_node(
        args[1],
        anchor_ins=anchor_ins,
        root_ins=root_ins,
        leaf_mops=leaf_mops,
        depth=depth + 1,
        budget=budget,
    )
    if right is None:
        return None
    return PackedQwordExpr(
        helper_name=helper,
        args=(left, right),
        is_pure=True,
        swaps_lanes=False,
    )


def _emit_scalar_mop(
    term: TypedBvTerm,
    *,
    ea: int,
    leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
) -> ida_hexrays.mop_t | None:
    if term.width != 64:
        return None
    if term.operation is None:
        if term.value is not None:
            num = ida_hexrays.mop_t()
            num.make_number(int(term.value) & 0xFFFFFFFFFFFFFFFF, 8, ea)
            return num
        if term.leaf_key is None or term.leaf_key not in leaf_mops:
            return None
        return dup_mop(leaf_mops[term.leaf_key])
    sub = _emit_scalar_minsn(term, ea=ea, dest=None, leaf_mops=leaf_mops)
    if sub is None:
        return None
    wrapped = ida_hexrays.mop_t()
    wrapped.create_from_insn(sub)
    wrapped.size = 8
    return wrapped


def _emit_scalar_minsn(
    term: TypedBvTerm,
    *,
    ea: int,
    dest: ida_hexrays.mop_t | None,
    leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t],
) -> ida_hexrays.minsn_t | None:
    if term.width != 64:
        return None
    if term.operation is None:
        src = _emit_scalar_mop(term, ea=ea, leaf_mops=leaf_mops)
        if src is None or dest is None:
            return None
        mov_ins = ida_hexrays.minsn_t(ea)
        mov_ins.opcode = ida_hexrays.m_mov
        mov_ins.l = src
        mov_ins.r = ida_hexrays.mop_t()
        mov_ins.r.erase()
        mov_ins.d = dup_mop(dest)
        return mov_ins

    opcode = _TERM_OP_TO_OPCODE.get(term.operation)
    if opcode is None:
        return None
    ins = ida_hexrays.minsn_t(ea)
    ins.opcode = opcode
    if term.operation == "shl":
        if len(term.children) != 1 or term.shift_count is None:
            return None
        left_mop = _emit_scalar_mop(term.children[0], ea=ea, leaf_mops=leaf_mops)
        if left_mop is None:
            return None
        shift_mop = ida_hexrays.mop_t()
        shift_mop.make_number(int(term.shift_count) & 0xFF, 1, ea)
        ins.l = left_mop
        ins.r = shift_mop
    else:
        if len(term.children) != 2:
            return None
        left_mop = _emit_scalar_mop(term.children[0], ea=ea, leaf_mops=leaf_mops)
        right_mop = _emit_scalar_mop(term.children[1], ea=ea, leaf_mops=leaf_mops)
        if left_mop is None or right_mop is None:
            return None
        ins.l = left_mop
        ins.r = right_mop

    if dest is None:
        ins.d = ida_hexrays.mop_t()
        ins.d.erase()
        ins.d.size = 8
    else:
        ins.d = dup_mop(dest)
    return ins


def _parse_emitted_scalar_mop(mop: ida_hexrays.mop_t | None) -> TypedBvTerm | None:
    if mop is None or int(mop.size) != 8:
        return None
    if mop.t == ida_hexrays.mop_n and getattr(mop, "nnn", None) is not None:
        return TypedBvTerm(None, 64, value=int(mop.nnn.value) & 0xFFFFFFFFFFFFFFFF)
    if mop.t == ida_hexrays.mop_d and mop.d is not None:
        return _parse_emitted_scalar_minsn(mop.d)
    key = _mop_storage_key(mop)
    if key is None:
        return None
    return TypedBvTerm(None, 64, leaf_key=key)


def _parse_emitted_scalar_minsn(ins: ida_hexrays.minsn_t) -> TypedBvTerm | None:
    if ins.opcode == ida_hexrays.m_mov:
        return _parse_emitted_scalar_mop(ins.l)
    op = _OPCODE_TO_TERM_OP.get(ins.opcode)
    if op is None:
        return None
    if op == "shl":
        if (
            ins.r is None
            or ins.r.t != ida_hexrays.mop_n
            or getattr(ins.r, "nnn", None) is None
        ):
            return None
        shift_count = int(ins.r.nnn.value)
        if not 0 <= shift_count < 64:
            return None
        child = _parse_emitted_scalar_mop(ins.l)
        if child is None:
            return None
        return fixed_shift_term("shl", 64, child, shift_count)
    left = _parse_emitted_scalar_mop(ins.l)
    right = _parse_emitted_scalar_mop(ins.r)
    if left is None or right is None:
        return None
    return TypedBvTerm(op, 64, children=(left, right))


class PackedQwordScalarProjectionRule(PeepholeSimplificationRule):
    """Opt-in M1 rule projecting pure low-64-bit packed-qword ops to scalar."""

    DESCRIPTION = (
        "Project verified low-64-bit packed-qword arithmetic/bitwise operations "
        "into scalar 64-bit microcode with host-verified Z3 emission proofs"
    )
    strict_emission_proof = True

    def __init__(self, *args: typing.Any, **kwargs: typing.Any) -> None:
        super().__init__(*args, **kwargs)
        self.maturities = [
            getattr(ida_hexrays, "MMAT_GLBOPT1", ida_hexrays.MMAT_CALLS),
        ]
        self._pending_strict_emission_receipt: NativeMbaEmissionReceipt | None = None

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

        # O(1) hot-path guard: exit immediately for all non-m_low scalar ops.
        if (
            blk is None
            or ins is None
            or ins.opcode != ida_hexrays.m_low
            or ins.d is None
            or int(ins.d.size) != 8
            or ins.l is None
            or ins.l.t != ida_hexrays.mop_d
            or ins.l.d is None
            or ins.l.d.opcode != ida_hexrays.m_call
        ):
            return None

        root_call = ins.l.d
        if not may_be_packed_qword_candidate(
            root_call,
            call_opcode=ida_hexrays.m_call,
            mop_h_type=ida_hexrays.mop_h,
            mop_d_type=ida_hexrays.mop_d,
            max_nodes=1,
        ):
            return None

        root_helper = _helper_name_of_call(root_call)
        if root_helper is None or root_helper not in PACKED_QWORD_HELPER_OPS:
            return None

        dest_identity = _mop_storage_key(ins.d)
        if dest_identity is None:
            return None
        try:
            if ins.d.has_side_effects(False):
                return None
        except Exception:
            return None

        # Require an active optinsn callback lease before any extraction/proof.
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

        # Extract the bounded local packed-qword slice and concrete leaf mops.
        leaf_mops: dict[tuple[object, ...], ida_hexrays.mop_t] = {}
        budget = [_MAX_EXPR_NODES]
        packed_root = _extract_packed_call(
            root_call,
            anchor_ins=ins,
            root_ins=ins,
            leaf_mops=leaf_mops,
            depth=0,
            budget=budget,
        )
        if not isinstance(packed_root, PackedQwordExpr):
            return None

        projection = project_packed_qword_to_scalar(
            packed_root,
            high_lane_live=False,
        )
        if not projection.admitted or projection.scalar_term is None:
            return None

        emitted = _emit_scalar_minsn(
            projection.scalar_term,
            ea=int(ins.ea),
            dest=ins.d,
            leaf_mops=leaf_mops,
        )
        if emitted is None:
            return None

        # Re-parse the ACTUAL emitted minsn_t and verify destination/width/effects.
        emitted_dest_identity = _mop_storage_key(emitted.d)
        if emitted_dest_identity is None or int(emitted.d.size) != 8:
            return None
        emitted_term = _parse_emitted_scalar_minsn(emitted)
        if emitted_term is None:
            return None
        try:
            emitted_side_effects = bool(emitted.has_side_effects(False))
        except Exception:
            return None

        source = NativeMbaEmissionSource(
            source_fingerprint=int(hash_minsn(ins, func_ea)),
            operand_width_bits=64,
            result_width_bits=64,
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
            emitted_result_width_bits=8 * int(emitted.d.size),
            deadline_ns=deadline_ns,
            cancelled=cancelled,
            emitted_has_side_effects=emitted_side_effects,
            custom_prover=lambda timeout_ms: prove_packed_qword_projection(
                packed_root,
                emitted_term,
                deadline_ns=deadline_ns,
                cancelled=cancelled,
                timeout_ms=timeout_ms,
            ),
            proof_timeout_ms=_PROOF_TIMEOUT_MS,
            proof_kind="packed_qword_low64_unsat",
        )
        if receipt is None:
            return None

        self._pending_strict_emission_receipt = receipt
        return emitted


__all__ = ["PackedQwordScalarProjectionRule"]
