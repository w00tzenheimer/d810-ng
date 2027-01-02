"""Opt-in Hex-Rays flow rule for M3c two-block sign implications.

When a unique predecessor block establishes a sign-clear left operand ``lhs``
and branches on an unsigned comparison whose edge into ``blk`` implies
``lhs >=u rhs``, and ``blk`` tests the sign of ``(lhs - rhs)`` against zero
with no intervening clobbers or side effects, ``(lhs - rhs)`` is provably
non-negative.

All semantic checks and Z3 bit-vector verification live in the portable
contract :mod:`d810.analyses.control_flow.two_block_sign_implication`.
CFG folds commit solely through D810's canonical ``ConvertToGoto`` path and
respect resolver-proven live predicates.
"""

from __future__ import annotations

from dataclasses import dataclass

import ida_hexrays

from d810.analyses.abstract_domains.known_bits import KnownBits
from d810.analyses.control_flow.two_block_sign_implication import (
    SignTestOp,
    TwoBlockSignImplicationCandidate,
    UnsignedCompareOp,
    qualify_two_block_sign_implication,
)
from d810.core import getLogger
from d810.hexrays.ir.block_instructions import iter_block_instructions
from d810.hexrays.ir_maturity import ir_maturity_to_ida
from d810.hexrays.mutation.cfg_verify import is_resolver_proven_live_predicate
from d810.ir.maturity import IRMaturity
from d810.optimizers.microcode.flow.handler import (
    FlowOptimizationRule,
    FlowRulePriority,
)
from d810.transforms.graph_modification import ConvertToGoto


logger = getLogger("d810.optimizer.two_block_sign_implication")

_MAX_BLOCK_INSNS = 256
_SUPPORTED_SIZES = frozenset({1, 2, 4, 8})
_UNSIGNED_BRANCH_MAP = {
    int(ida_hexrays.m_jb): UnsignedCompareOp.ULT,
    int(ida_hexrays.m_jae): UnsignedCompareOp.UGE,
    int(ida_hexrays.m_ja): UnsignedCompareOp.UGT,
    int(ida_hexrays.m_jbe): UnsignedCompareOp.ULE,
}
_SIGN_BRANCH_OPCODES = frozenset(
    {
        int(ida_hexrays.m_jge),
        int(ida_hexrays.m_jl),
        int(ida_hexrays.m_jle),
        int(ida_hexrays.m_jg),
        int(ida_hexrays.m_jcnd),
    }
)
_SETNS_OPCODE = getattr(ida_hexrays, "m_setns", None)


@dataclass(frozen=True, slots=True)
class _StorageLoc:
    """POD representation of one scalar storage location (never holds a live mop_t)."""

    kind: str  # "reg" | "stk" | "lvar"
    space_id: int  # 0 for reg/stk, lvar idx for lvar
    offset: int  # reg id, stkoff, or lvar off
    size: int

    def overlaps(self, other: _StorageLoc) -> bool:
        if self.kind != other.kind or self.space_id != other.space_id:
            return False
        return (
            self.offset < other.offset + other.size
            and other.offset < self.offset + self.size
        )

    def as_key(self) -> tuple[object, ...]:
        return (self.kind, self.space_id, self.offset, self.size)


def _extract_storage_loc(mop: ida_hexrays.mop_t | None) -> _StorageLoc | None:
    """Extract a pure POD storage descriptor, refusing unusual/volatile oprops."""
    if mop is None:
        return None
    try:
        size = int(mop.size)
        if size not in _SUPPORTED_SIZES:
            return None
        if int(getattr(mop, "oprops", 0)) != 0:
            return None
        mtype = int(mop.t)
        if mtype == int(ida_hexrays.mop_r):
            return _StorageLoc("reg", 0, int(mop.r), size)
        if mtype == int(ida_hexrays.mop_S):
            stk = mop.s
            if stk is None:
                return None
            return _StorageLoc("stk", 0, int(stk.off), size)
        if mtype == int(ida_hexrays.mop_l):
            lvar = mop.l
            if lvar is None:
                return None
            return _StorageLoc("lvar", int(lvar.idx), int(lvar.off), size)
    except Exception:
        return None
    return None


def _const_value(mop: ida_hexrays.mop_t | None) -> tuple[int, int] | None:
    """Return ``(value_masked, size_bytes)`` if ``mop`` is a pure constant literal."""
    if mop is None:
        return None
    try:
        if int(mop.t) != int(ida_hexrays.mop_n):
            return None
        size = int(mop.size)
        if size not in _SUPPORTED_SIZES:
            return None
        if int(getattr(mop, "oprops", 0)) != 0:
            return None
        nnn = mop.nnn
        if nnn is None:
            return None
        mask = (1 << (size * 8)) - 1
        return (int(nnn.value) & mask, size)
    except Exception:
        return None


def _is_zero_const(mop: ida_hexrays.mop_t | None, expected_size: int) -> bool:
    parsed = _const_value(mop)
    return parsed is not None and parsed[0] == 0 and parsed[1] == expected_size


class _BlockValueState:
    """Version-numbered, pure-POD same-block value & KnownBits tracker."""

    def __init__(self) -> None:
        self._versions: dict[_StorageLoc, int] = {}
        self._exprs: dict[_StorageLoc, tuple[object, ...]] = {}
        self._kbits: dict[_StorageLoc, KnownBits] = {}
        self._global_mem_epoch: int = 0

    def clone(self) -> _BlockValueState:
        copied = _BlockValueState()
        copied._versions = dict(self._versions)
        copied._exprs = dict(self._exprs)
        copied._kbits = dict(self._kbits)
        copied._global_mem_epoch = self._global_mem_epoch
        return copied

    def invalidate_overlapping(self, target: _StorageLoc) -> None:
        to_bump = [loc for loc in self._versions if loc.overlaps(target)]
        for loc in to_bump:
            self._versions[loc] = self._versions[loc] + 1
            self._exprs.pop(loc, None)
            self._kbits.pop(loc, None)
        if target not in self._versions:
            self._versions[target] = 1
        self._exprs.pop(target, None)
        self._kbits.pop(target, None)

    def invalidate_all_regs(self) -> None:
        for loc in list(self._versions):
            if loc.kind == "reg":
                self._versions[loc] = self._versions[loc] + 1
                self._exprs.pop(loc, None)
                self._kbits.pop(loc, None)

    def invalidate_all_memory(self) -> None:
        self._global_mem_epoch += 1
        for loc in list(self._versions):
            if loc.kind in {"stk", "lvar"}:
                self._versions[loc] = self._versions[loc] + 1
                self._exprs.pop(loc, None)
                self._kbits.pop(loc, None)

    def eval_operand(
        self,
        mop: ida_hexrays.mop_t | None,
        *,
        depth: int = 0,
    ) -> tuple[tuple[object, ...], KnownBits, int] | None:
        """Return ``(canonical_expr_key, known_bits, width_bits)`` or ``None``."""
        if mop is None or depth > 6:
            return None
        const = _const_value(mop)
        if const is not None:
            val, size = const
            width = size * 8
            return (("const", width, val), KnownBits.of(val, width), width)
        loc = _extract_storage_loc(mop)
        if loc is not None:
            width = loc.size * 8
            if loc in self._exprs:
                return (
                    self._exprs[loc],
                    self._kbits.get(loc, KnownBits.top(width)),
                    width,
                )
            ver = self._versions.setdefault(loc, 0)
            return (("loc", loc.as_key(), ver), KnownBits.top(width), width)
        try:
            if int(mop.t) != int(ida_hexrays.mop_d) or mop.d is None:
                return None
            if int(getattr(mop, "oprops", 0)) != 0:
                return None
            size = int(mop.size)
            if size not in _SUPPORTED_SIZES:
                return None
            return self.eval_expr_insn(mop.d, width=size * 8, depth=depth + 1)
        except Exception:
            return None

    def eval_expr_insn(
        self,
        ins: ida_hexrays.minsn_t,
        *,
        width: int,
        depth: int = 0,
    ) -> tuple[tuple[object, ...], KnownBits, int] | None:
        """Evaluate a pure side-effect-free microinstruction into POD key + KnownBits."""
        if depth > 6 or width not in {8, 16, 32, 64}:
            return None
        try:
            if int(getattr(ins, "iprops", 0)) != 0:
                return None
            opcode = int(ins.opcode)
        except Exception:
            return None

        if opcode in {int(ida_hexrays.m_mov), int(ida_hexrays.m_ldc)}:
            res = self.eval_operand(ins.l, depth=depth + 1)
            if res is None or res[2] != width:
                return None
            return res

        if opcode == int(ida_hexrays.m_and):
            left = self.eval_operand(ins.l, depth=depth + 1)
            right = self.eval_operand(ins.r, depth=depth + 1)
            if left is None or right is None or left[2] != width or right[2] != width:
                return None
            a, b = sorted((left[0], right[0]), key=str)
            return (("and", width, a, b), left[1].band(right[1]), width)

        if opcode == int(ida_hexrays.m_or):
            left = self.eval_operand(ins.l, depth=depth + 1)
            right = self.eval_operand(ins.r, depth=depth + 1)
            if left is None or right is None or left[2] != width or right[2] != width:
                return None
            a, b = sorted((left[0], right[0]), key=str)
            return (("or", width, a, b), left[1].bor(right[1]), width)

        if opcode == int(ida_hexrays.m_xor):
            left = self.eval_operand(ins.l, depth=depth + 1)
            right = self.eval_operand(ins.r, depth=depth + 1)
            if left is None or right is None or left[2] != width or right[2] != width:
                return None
            a, b = sorted((left[0], right[0]), key=str)
            return (("xor", width, a, b), left[1].bxor(right[1]), width)

        if opcode == int(ida_hexrays.m_shr):
            left = self.eval_operand(ins.l, depth=depth + 1)
            shift_const = _const_value(ins.r)
            if left is None or left[2] != width or shift_const is None:
                return None
            shift_amt = shift_const[0]
            if not (0 <= shift_amt < width):
                return None
            mask = (1 << width) - 1
            if shift_amt == 0:
                kb = left[1]
            else:
                top_zeros = mask ^ ((1 << (width - shift_amt)) - 1)
                kb = KnownBits(
                    width,
                    zero=((left[1].zero >> shift_amt) | top_zeros) & mask,
                    one=(left[1].one >> shift_amt) & mask,
                )
            return (("shr", width, left[0], shift_amt), kb, width)

        if opcode == int(ida_hexrays.m_xdu):
            src = self.eval_operand(ins.l, depth=depth + 1)
            if src is None or src[2] >= width:
                return None
            mask = (1 << width) - 1
            upper_zeros = mask ^ ((1 << src[2]) - 1)
            kb = KnownBits(
                width,
                zero=(src[1].zero | upper_zeros) & mask,
                one=src[1].one & mask,
            )
            return (("xdu", width, src[2], src[0]), kb, width)

        if opcode == int(ida_hexrays.m_sub):
            left = self.eval_operand(ins.l, depth=depth + 1)
            right = self.eval_operand(ins.r, depth=depth + 1)
            if left is None or right is None or left[2] != width or right[2] != width:
                return None
            return (("sub", width, left[0], right[0]), KnownBits.top(width), width)

        return None

    def step_instruction(self, ins: ida_hexrays.minsn_t) -> bool:
        """Advance state across one non-tail instruction.

        Returns ``False`` if the instruction has an effect (call/store/volatile)
        that should be treated conservatively as a barrier in the successor block.
        """
        try:
            opcode = int(ins.opcode)
        except Exception:
            return False

        if opcode == int(ida_hexrays.m_nop):
            return True

        if opcode in {int(ida_hexrays.m_call), int(ida_hexrays.m_icall)}:
            self.invalidate_all_regs()
            self.invalidate_all_memory()
            return False

        if opcode == int(ida_hexrays.m_stx):
            self.invalidate_all_memory()
            return False

        dst_loc = _extract_storage_loc(ins.d)
        if dst_loc is None:
            # Unknown or side-effecting destination; treat conservatively.
            try:
                if int(ins.d.t) == int(ida_hexrays.mop_z):
                    return True
            except Exception:
                pass
            self.invalidate_all_regs()
            self.invalidate_all_memory()
            return False

        evaluated = self.eval_expr_insn(ins, width=dst_loc.size * 8)
        self.invalidate_overlapping(dst_loc)
        if evaluated is not None:
            self._exprs[dst_loc] = evaluated[0]
            self._kbits[dst_loc] = evaluated[1]
        return True


def _extract_sign_test(
    tail: ida_hexrays.minsn_t,
) -> tuple[SignTestOp, ida_hexrays.mop_t, int] | None:
    """Return ``(sign_test_op, diff_mop, width_bits)`` if ``tail`` tests sign of a diff."""
    try:
        opcode = int(tail.opcode)
    except Exception:
        return None

    if opcode == int(ida_hexrays.m_jge):
        size = int(getattr(tail.l, "size", 0))
        if size in _SUPPORTED_SIZES and _is_zero_const(tail.r, size):
            return (SignTestOp.SGE_ZERO, tail.l, size * 8)
    elif opcode == int(ida_hexrays.m_jl):
        size = int(getattr(tail.l, "size", 0))
        if size in _SUPPORTED_SIZES and _is_zero_const(tail.r, size):
            return (SignTestOp.SLT_ZERO, tail.l, size * 8)
    elif opcode == int(ida_hexrays.m_jle):
        size = int(getattr(tail.r, "size", 0))
        if size in _SUPPORTED_SIZES and _is_zero_const(tail.l, size):
            return (SignTestOp.SGE_ZERO, tail.r, size * 8)
    elif opcode == int(ida_hexrays.m_jg):
        size = int(getattr(tail.r, "size", 0))
        if size in _SUPPORTED_SIZES and _is_zero_const(tail.l, size):
            return (SignTestOp.SLT_ZERO, tail.r, size * 8)
    elif opcode == int(ida_hexrays.m_jcnd):
        cond = tail.l
        if (
            cond is not None
            and int(cond.t) == int(ida_hexrays.mop_d)
            and cond.d is not None
        ):
            inner_op = int(cond.d.opcode)
            if inner_op == int(ida_hexrays.m_sets):
                size = int(getattr(cond.d.l, "size", 0))
                if size in _SUPPORTED_SIZES:
                    return (SignTestOp.SLT_ZERO, cond.d.l, size * 8)
            elif _SETNS_OPCODE is not None and inner_op == int(_SETNS_OPCODE):
                size = int(getattr(cond.d.l, "size", 0))
                if size in _SUPPORTED_SIZES:
                    return (SignTestOp.SGE_ZERO, cond.d.l, size * 8)
    return None


def _extract_branch_targets(
    blk: ida_hexrays.mblock_t,
    tail: ida_hexrays.minsn_t,
) -> tuple[int, int] | None:
    """Return ``(taken_serial, fallthrough_serial)`` for a conditional branch tail."""
    try:
        if tail.d is None or int(tail.d.t) != int(ida_hexrays.mop_b):
            return None
        if blk.nextb is None:
            return None
        return (int(tail.d.b), int(blk.nextb.serial))
    except Exception:
        return None


def _unwrap_sub_expression(
    expr_key: tuple[object, ...],
    width_bits: int,
) -> tuple[tuple[object, ...], tuple[object, ...]] | None:
    """Extract ``(lhs_key, rhs_key)`` from a canonical ``("sub", w, lhs, rhs)`` key."""
    if (
        len(expr_key) == 4
        and expr_key[0] == "sub"
        and expr_key[1] == width_bits
        and isinstance(expr_key[2], tuple)
        and isinstance(expr_key[3], tuple)
    ):
        return (expr_key[2], expr_key[3])
    return None


def _extract_sub_known_bits(
    diff_mop: ida_hexrays.mop_t,
    state: _BlockValueState,
    *,
    width_bits: int,
) -> tuple[tuple[object, ...], tuple[object, ...], KnownBits] | None:
    """Resolve ``diff_mop`` to ``(lhs_key, rhs_key, lhs_known_bits)`` if it is ``lhs - rhs``."""
    # Fast direct sub-instruction form: `jge (lhs - rhs), #0`.
    try:
        if (
            int(diff_mop.t) == int(ida_hexrays.mop_d)
            and diff_mop.d is not None
            and int(diff_mop.d.opcode) == int(ida_hexrays.m_sub)
            and int(getattr(diff_mop, "oprops", 0)) == 0
            and int(getattr(diff_mop.d, "iprops", 0)) == 0
        ):
            lhs_eval = state.eval_operand(diff_mop.d.l)
            rhs_eval = state.eval_operand(diff_mop.d.r)
            if (
                lhs_eval is not None
                and rhs_eval is not None
                and lhs_eval[2] == width_bits
                and rhs_eval[2] == width_bits
            ):
                return (lhs_eval[0], rhs_eval[0], lhs_eval[1])
    except Exception:
        return None

    # Unfolded local temporary form: `sub lhs, rhs, tmp; jge tmp, #0`.
    evaluated = state.eval_operand(diff_mop)
    if evaluated is None or evaluated[2] != width_bits:
        return None
    unwrapped = _unwrap_sub_expression(evaluated[0], width_bits)
    if unwrapped is None:
        return None
    lhs_key, rhs_key = unwrapped
    # Recover lhs KnownBits from any tracked location holding lhs_key or its AST shape.
    lhs_kb = _known_bits_from_expr_key(lhs_key, width_bits)
    return (lhs_key, rhs_key, lhs_kb)


def _known_bits_from_expr_key(
    key: tuple[object, ...],
    width_bits: int,
) -> KnownBits:
    """Derive sound KnownBits directly from a canonical POD expression key."""
    mask = (1 << width_bits) - 1
    if not key:
        return KnownBits.top(width_bits)
    tag = key[0]
    if (
        tag == "const"
        and len(key) == 3
        and key[1] == width_bits
        and type(key[2]) is int
    ):
        return KnownBits.of(key[2], width_bits)
    if tag == "and" and len(key) == 4 and key[1] == width_bits:
        left_kb = _known_bits_from_expr_key(key[2], width_bits)
        right_kb = _known_bits_from_expr_key(key[3], width_bits)
        return left_kb.band(right_kb)
    if tag == "shr" and len(key) == 4 and key[1] == width_bits and type(key[3]) is int:
        amt = key[3]
        if 0 < amt < width_bits:
            src_kb = _known_bits_from_expr_key(key[2], width_bits)
            top_zeros = mask ^ ((1 << (width_bits - amt)) - 1)
            return KnownBits(
                width_bits,
                zero=((src_kb.zero >> amt) | top_zeros) & mask,
                one=(src_kb.one >> amt) & mask,
            )
    if tag == "xdu" and len(key) == 4 and key[1] == width_bits and type(key[2]) is int:
        src_bits = key[2]
        if 0 < src_bits < width_bits:
            upper_zeros = mask ^ ((1 << src_bits) - 1)
            return KnownBits(width_bits, zero=upper_zeros, one=0)
    return KnownBits.top(width_bits)


class TwoBlockSignImplicationRule(FlowOptimizationRule):
    """Opt-in flow rule folding proven two-block unsigned->sign-diff branches."""

    DESCRIPTION = (
        "Fold a unique-predecessor sign test on (lhs - rhs) when the predecessor "
        "proves sign-clear lhs and unsigned lhs >=u rhs."
    )
    USES_DEFERRED_CFG = True
    SAFE_MATURITIES = None
    PRIORITY = int(FlowRulePriority.CLEANUP_JUMPS)

    def __init__(self) -> None:
        super().__init__()
        self.maturities = [
            ir_maturity_to_ida(IRMaturity.GLOBAL_ANALYZED),
            ir_maturity_to_ida(IRMaturity.GLOBAL_OPTIMIZED),
        ]

    def optimize(self, blk: ida_hexrays.mblock_t) -> bool:
        # O(1) fast-reject before touching any predecessor or allocating state.
        tail = getattr(blk, "tail", None)
        if tail is None:
            return False
        try:
            if int(tail.opcode) not in _SIGN_BRANCH_OPCODES:
                return False
            if int(blk.npred()) != 1:
                return False
        except Exception:
            return False

        sign_info = _extract_sign_test(tail)
        if sign_info is None:
            return False
        sign_test_op, diff_mop, width_bits = sign_info

        succ_targets = _extract_branch_targets(blk, tail)
        if succ_targets is None:
            return False
        taken_serial, fallthrough_serial = succ_targets

        mba = getattr(blk, "mba", None)
        if mba is None:
            return False

        pred_serial = int(blk.pred(0))
        succ_serial = int(blk.serial)
        if pred_serial == succ_serial:
            return False
        pred_blk = mba.get_mblock(pred_serial)
        if pred_blk is None or pred_blk.tail is None:
            return False

        pred_tail = pred_blk.tail
        compare_op = _UNSIGNED_BRANCH_MAP.get(int(pred_tail.opcode))
        if compare_op is None:
            return False
        pred_targets = _extract_branch_targets(pred_blk, pred_tail)
        if pred_targets is None:
            return False
        pred_taken_serial, pred_fallthrough_serial = pred_targets
        if pred_taken_serial == pred_fallthrough_serial:
            return False
        if succ_serial == pred_taken_serial:
            edge_is_taken = True
        elif succ_serial == pred_fallthrough_serial:
            edge_is_taken = False
        else:
            return False

        # Walk predecessor instructions to establish exact POD keys and KnownBits.
        pred_insns = tuple(iter_block_instructions(pred_blk))
        if not pred_insns or len(pred_insns) > _MAX_BLOCK_INSNS:
            return False
        pred_state = _BlockValueState()
        for ins in pred_insns[:-1]:
            pred_state.step_instruction(ins)

        cmp_left_eval = pred_state.eval_operand(pred_tail.l)
        cmp_right_eval = pred_state.eval_operand(pred_tail.r)
        if (
            cmp_left_eval is None
            or cmp_right_eval is None
            or cmp_left_eval[2] != width_bits
            or cmp_right_eval[2] != width_bits
        ):
            return False

        # Walk successor instructions strictly before tail; reject any barrier/clobber.
        succ_insns = tuple(iter_block_instructions(blk))
        if not succ_insns or len(succ_insns) > _MAX_BLOCK_INSNS:
            return False
        succ_state = pred_state.clone()
        has_barrier = False
        for ins in succ_insns[:-1]:
            if not succ_state.step_instruction(ins):
                has_barrier = True
                break
        if has_barrier:
            return False

        diff_info = _extract_sub_known_bits(diff_mop, succ_state, width_bits=width_bits)
        if diff_info is None:
            return False
        diff_lhs_key, diff_rhs_key, diff_lhs_kb = diff_info

        # Also intersect KnownBits inferred directly from the canonical POD key.
        lhs_kb = diff_lhs_kb.meet(_known_bits_from_expr_key(diff_lhs_key, width_bits))
        if lhs_kb.is_bottom():
            return False

        candidate = TwoBlockSignImplicationCandidate(
            width_bits=width_bits,
            pred_block_serial=pred_serial,
            succ_block_serial=succ_serial,
            successor_predecessor_count=int(blk.npred()),
            successor_unique_pred_serial=pred_serial,
            compare_op=compare_op,
            edge_is_taken=edge_is_taken,
            cmp_left_key=cmp_left_eval[0],
            cmp_right_key=cmp_right_eval[0],
            diff_lhs_key=diff_lhs_key,
            diff_rhs_key=diff_rhs_key,
            lhs_known_bits=lhs_kb,
            sign_test_op=sign_test_op,
            taken_target_serial=taken_serial,
            fallthrough_target_serial=fallthrough_serial,
            has_intervening_clobber_or_effect=False,
            operands_are_pure=True,
            is_unsigned_predecessor_compare=True,
        )
        decision = qualify_two_block_sign_implication(
            candidate, verify_z3=True, timeout_ms=100
        )
        if not decision.accepted or decision.target_block_serial is None:
            return False

        if is_resolver_proven_live_predicate(mba, int(tail.ea)):
            logger.debug(
                "TwoBlockSignImplicationRule skipped: resolver-proven live predicate "
                "blk%d@0x%X predicate=0x%X",
                succ_serial,
                int(blk.start),
                int(tail.ea),
            )
            return False

        logger.debug(
            "TwoBlockSignImplicationRule folding blk%d@0x%X -> blk%d (%s)",
            succ_serial,
            int(blk.start),
            int(decision.target_block_serial),
            decision.reason,
        )
        return (
            self.execute_graph_modifications(
                mba,
                (
                    ConvertToGoto(
                        block_serial=succ_serial,
                        goto_target=int(decision.target_block_serial),
                    ),
                ),
            )
            > 0
        )


__all__ = ["TwoBlockSignImplicationRule"]
