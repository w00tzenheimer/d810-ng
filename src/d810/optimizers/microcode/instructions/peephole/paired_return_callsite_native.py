"""Opt-in Hex-Rays hosted block rule for M3b paired RAX:RDX System-V returns.

Qualifies direct System-V AMD64 calls whose callee has no explicit user
prototype, defines both full 8-byte ``RAX`` and ``RDX`` on a single straight-line
return path, and whose caller immediately spills ``RAX`` and ``RDX`` into
adjacent 8-byte stack slots.

Widens ONLY that call site's local ``mcallinfo_t`` to 16-byte ``unsigned __int128``
(``return_regs += rdx.8``, ``spoiled += rdx.8``, destination ``%stk.16``) and
replaces the dangling ``mov rdx.8, %stk+8.8`` with ``nop`` via an atomic
hosted :class:`~d810.hexrays.mutation.block_instruction_commit.BlockInstructionBatchCandidate`.
Never mutates any global callee prototype in the IDB.
"""

from __future__ import annotations

from dataclasses import dataclass

import ida_funcs
import ida_gdl
import ida_hexrays
import ida_ida
import ida_idp
import ida_nalt
import ida_range
import ida_typeinf
import ida_ua

from d810.analyses.value_flow.paired_return_callsite import (
    PairedReturnCalleeEvidence,
    PairedReturnCallSiteCandidate,
    qualify_paired_return_callsite,
)
from d810.core import ida_compat
from d810.core.pass_ids import PassId
from d810.hexrays.ir.block_instructions import iter_block_instructions
from d810.hexrays.ir_maturity import ir_maturity_to_ida
from d810.hexrays.mutation.block_instruction_commit import (
    BlockInstructionAnchor,
    BlockInstructionBatchCandidate,
    BlockInstructionEditIntent,
    BlockInstructionMaterializationContext,
    MaterializedBlockInstructionEdit,
    fingerprint_minsn,
)
from d810.hexrays.mutation.instruction_commit import NativeEpoch
from d810.ir.maturity import IRMaturity
from d810.optimizers.microcode.instructions.block_handler import (
    HostedBlockInstructionRule,
)


_MAX_CALLEE_BYTES = 512
_MAX_CALLEE_INSNS = 64
_SAFE_STRAIGHT_LINE_MNEMS = frozenset(
    {
        "mov",
        "movzx",
        "movsx",
        "movsxd",
        "lea",
        "add",
        "sub",
        "xor",
        "and",
        "or",
        "not",
        "neg",
        "inc",
        "dec",
        "shl",
        "sal",
        "shr",
        "sar",
        "rol",
        "ror",
        "imul",
        "push",
        "pop",
        "nop",
        "endbr64",
        "retn",
        "ret",
    }
)
_PARTIAL_RAX_RDX_SUBREGS = frozenset({16, 18, 20, 22})


def _is_sysv_amd64_binary() -> bool:
    try:
        if int(ida_idp.ph_get_id()) != int(ida_idp.PLFM_386):
            return False
        if not ida_ida.inf_is_64bit():
            return False
        ftype = int(ida_ida.inf_get_filetype())
        return ftype in {int(ida_ida.f_ELF), int(ida_ida.f_MACHO)}
    except Exception:
        return False


def _rax_rdx_mregs() -> tuple[int, int] | None:
    try:
        rax_mreg = int(ida_hexrays.reg2mreg(0))
        rdx_mreg = int(ida_hexrays.reg2mreg(2))
        if rax_mreg < 0 or rdx_mreg < 0 or rax_mreg == rdx_mreg:
            return None
        return rax_mreg, rdx_mreg
    except Exception:
        return None


def _collect_callee_evidence(
    callee_ea: int,
    *,
    is_sysv_amd64: bool,
) -> PairedReturnCalleeEvidence:
    """Inspect a straight-line x86-64 callee via ``ida_ua`` without Hex-Rays re-entry."""

    has_explicit_user_type = bool(ida_nalt.is_userti(callee_ea))
    if not is_sysv_amd64 or has_explicit_user_type:
        return PairedReturnCalleeEvidence(
            callee_ea=callee_ea,
            is_sysv_amd64=is_sysv_amd64,
            has_explicit_user_type=has_explicit_user_type,
            is_straight_line_single_return=False,
            writes_full_rax=False,
            writes_full_rdx=False,
        )

    func_rec = ida_compat.get_func(ida_funcs, callee_ea)
    if (
        func_rec is None
        or int(func_rec.start_ea) != callee_ea
        or int(func_rec.end_ea) <= callee_ea
        or (int(func_rec.end_ea) - callee_ea) > _MAX_CALLEE_BYTES
    ):
        return PairedReturnCalleeEvidence(
            callee_ea=callee_ea,
            is_sysv_amd64=True,
            has_explicit_user_type=False,
            is_straight_line_single_return=False,
            writes_full_rax=False,
            writes_full_rdx=False,
        )

    try:
        chunks = list(ida_compat.func_chunks(ida_range, ida_funcs, func_rec))
    except Exception:
        chunks = []
    if len(chunks) != 1 or chunks[0] != (int(func_rec.start_ea), int(func_rec.end_ea)):
        return PairedReturnCalleeEvidence(
            callee_ea=callee_ea,
            is_sysv_amd64=True,
            has_explicit_user_type=False,
            is_straight_line_single_return=False,
            writes_full_rax=False,
            writes_full_rdx=False,
        )

    try:
        fc = list(
            ida_gdl.FlowChart(bounds=(int(func_rec.start_ea), int(func_rec.end_ea)))
        )
    except Exception:
        fc = []
    if (
        len(fc) != 1
        or int(fc[0].start_ea) != int(func_rec.start_ea)
        or int(fc[0].end_ea) != int(func_rec.end_ea)
        or len(list(fc[0].succs())) != 0
    ):
        return PairedReturnCalleeEvidence(
            callee_ea=callee_ea,
            is_sysv_amd64=True,
            has_explicit_user_type=False,
            is_straight_line_single_return=False,
            writes_full_rax=False,
            writes_full_rdx=False,
        )

    writes_full_rax = False
    writes_full_rdx = False
    has_partial_write = False
    has_unsupported = False
    saw_terminal_ret = False

    multi_write_mask = (
        int(ida_idp.CF_CHG2)
        | int(ida_idp.CF_CHG3)
        | int(ida_idp.CF_CHG4)
        | int(ida_idp.CF_CHG5)
        | int(ida_idp.CF_CHG6)
    )
    disallowed_flow_mask = int(ida_idp.CF_CALL) | int(ida_idp.CF_JUMP)

    cur = int(func_rec.start_ea)
    end = int(func_rec.end_ea)
    insn_count = 0
    while cur < end:
        insn_count += 1
        if insn_count > _MAX_CALLEE_INSNS:
            has_unsupported = True
            break
        insn = ida_ua.insn_t()
        size = int(ida_ua.decode_insn(insn, cur))
        if size <= 0 or cur + size > end:
            has_unsupported = True
            break
        mnem = str(insn.get_canon_mnem() or "").lower()
        feat = int(insn.get_canon_feature())
        is_last = (cur + size) == end

        if (feat & disallowed_flow_mask) != 0 or mnem not in _SAFE_STRAIGHT_LINE_MNEMS:
            has_unsupported = True
            break
        if mnem == "imul" and insn.ops[1].type == ida_ua.o_void:
            # 1-operand imul implicitly writes RDX:RAX; fail closed.
            has_unsupported = True
            break
        if mnem in {"retn", "ret"}:
            if not is_last or (feat & int(ida_idp.CF_STOP)) == 0:
                has_unsupported = True
                break
            saw_terminal_ret = True
            cur += size
            break
        if (feat & int(ida_idp.CF_STOP)) != 0 or is_last:
            has_unsupported = True
            break
        if (feat & multi_write_mask) != 0:
            has_unsupported = True
            break

        if (feat & int(ida_idp.CF_CHG1)) != 0 and insn.ops[0].type == ida_ua.o_reg:
            reg = int(insn.ops[0].reg)
            op_size = int(ida_ua.get_dtype_size(insn.ops[0].dtype))
            if mnem == "pop" and reg in {0, 2}:
                has_unsupported = True
                break
            if reg == 0:
                if op_size == 8:
                    writes_full_rax = True
                else:
                    has_partial_write = True
            elif reg == 2:
                if op_size == 8:
                    writes_full_rdx = True
                else:
                    has_partial_write = True
            elif reg in _PARTIAL_RAX_RDX_SUBREGS:
                has_partial_write = True

        cur += size

    return PairedReturnCalleeEvidence(
        callee_ea=callee_ea,
        is_sysv_amd64=True,
        has_explicit_user_type=False,
        is_straight_line_single_return=saw_terminal_ret and not has_unsupported,
        writes_full_rax=writes_full_rax,
        writes_full_rdx=writes_full_rdx,
        has_partial_return_write=has_partial_write,
        has_unsupported_ops=has_unsupported,
    )


def _uint128_tinfo() -> ida_typeinf.tinfo_t | None:
    t128 = ida_typeinf.tinfo_t()
    if t128.create_simple_type(ida_typeinf.BT_INT128 | ida_typeinf.BTMT_UNSIGNED):
        return t128
    if t128.parse("unsigned __int128;"):
        return t128
    return None


@dataclass(frozen=True, slots=True)
class _WidenCallSiteMaterializer:
    """Materialize a detached 16-byte paired-return copy of the call mov."""

    rdx_mreg: int

    def materialize(
        self,
        context: BlockInstructionMaterializationContext,
    ) -> MaterializedBlockInstructionEdit | None:
        t128 = _uint128_tinfo()
        if t128 is None:
            return None
        try:
            replacement = ida_hexrays.minsn_t(context.instruction)
        except Exception:
            return None
        if (
            replacement.opcode != ida_hexrays.m_mov
            or replacement.l is None
            or replacement.l.t != ida_hexrays.mop_d
            or replacement.l.d is None
            or replacement.l.d.opcode != ida_hexrays.m_call
            or replacement.l.d.d is None
            or replacement.l.d.d.t != ida_hexrays.mop_f
            or replacement.l.d.d.f is None
            or replacement.d is None
            or replacement.d.t != ida_hexrays.mop_S
            or int(replacement.d.size) != 8
        ):
            return None
        call_ins = replacement.l.d
        ci = call_ins.d.f
        ci.return_type = t128
        ci.return_regs.add(self.rdx_mreg, 8)
        ci.spoiled.add(self.rdx_mreg, 8)
        call_ins.d.size = 16
        replacement.l.size = 16
        replacement.d.size = 16
        return MaterializedBlockInstructionEdit(replacement=replacement)


@dataclass(frozen=True, slots=True)
class _NopRedundantRdxSpillMaterializer:
    """Materialize a detached ``m_nop`` replacing the redundant RDX spill."""

    def materialize(
        self,
        context: BlockInstructionMaterializationContext,
    ) -> MaterializedBlockInstructionEdit | None:
        try:
            nop_ins = ida_hexrays.minsn_t(int(context.instruction.ea))
            nop_ins.opcode = ida_hexrays.m_nop
            return MaterializedBlockInstructionEdit(replacement=nop_ins)
        except Exception:
            return None


class PairedReturnCallSiteBlockRule(HostedBlockInstructionRule):
    """Opt-in M3b hosted block rule for System-V AMD64 paired RAX:RDX calls."""

    DESCRIPTION = (
        "Widen qualified direct System-V AMD64 call sites with adjacent "
        "RAX/RDX stack spills to a local 16-byte paired return"
    )

    def __init__(self) -> None:
        super().__init__()
        self.maturities = [
            getattr(ida_hexrays, "MMAT_GLBOPT1", ida_hexrays.MMAT_CALLS),
        ]

    def configure(self, kwargs) -> None:
        config = dict(kwargs or {})
        maturity_names = config.pop("maturities", None)
        super().configure(config)
        if maturity_names is not None:
            try:
                self.maturities = [
                    ir_maturity_to_ida(IRMaturity[str(name)]) for name in maturity_names
                ]
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(
                    "PairedReturnCallSiteBlockRule maturities must be IRMaturity names"
                ) from exc

    def propose_instruction_batch(
        self,
        block: ida_hexrays.mblock_t,
        *,
        epoch: NativeEpoch,
    ) -> BlockInstructionBatchCandidate | None:
        if block is None or getattr(block, "mba", None) is None:
            return None
        if not isinstance(epoch, NativeEpoch):
            return None
        # O(1) ABI guard: zero work on non-System-V-AMD64 (e.g. PE/Win64) binaries.
        if not _is_sysv_amd64_binary():
            return None
        regs = _rax_rdx_mregs()
        if regs is None:
            return None
        rax_mreg, rdx_mreg = regs

        insns = tuple(iter_block_instructions(block))
        if len(insns) < 2:
            return None

        callee_cache: dict[int, PairedReturnCalleeEvidence] = {}
        edits: list[BlockInstructionEditIntent] = []
        used_ordinals: set[int] = set()

        for ordinal in range(len(insns) - 1):
            if ordinal in used_ordinals or (ordinal + 1) in used_ordinals:
                continue
            call_mov = insns[ordinal]
            rdx_mov = insns[ordinal + 1]
            if (
                call_mov.opcode != ida_hexrays.m_mov
                or call_mov.l is None
                or call_mov.l.t != ida_hexrays.mop_d
                or call_mov.l.d is None
                or call_mov.l.d.opcode != ida_hexrays.m_call
                or call_mov.l.d.l is None
                or call_mov.l.d.l.t != ida_hexrays.mop_v
                or call_mov.l.d.d is None
                or call_mov.l.d.d.t != ida_hexrays.mop_f
                or call_mov.l.d.d.f is None
                or int(call_mov.l.d.d.size) != 8
                or call_mov.d is None
                or call_mov.d.t != ida_hexrays.mop_S
                or int(call_mov.d.size) != 8
            ):
                continue
            if (
                rdx_mov.opcode != ida_hexrays.m_mov
                or rdx_mov.l is None
                or rdx_mov.l.t != ida_hexrays.mop_r
                or int(rdx_mov.l.r) != rdx_mreg
                or int(rdx_mov.l.size) != 8
                or rdx_mov.d is None
                or rdx_mov.d.t != ida_hexrays.mop_S
                or int(rdx_mov.d.size) != 8
            ):
                continue

            callee_ea = int(call_mov.l.d.l.g)
            if callee_ea == epoch.function_ea:
                continue

            evidence = callee_cache.get(callee_ea)
            if evidence is None:
                evidence = _collect_callee_evidence(
                    callee_ea,
                    is_sysv_amd64=True,
                )
                callee_cache[callee_ea] = evidence

            candidate = PairedReturnCallSiteCandidate(
                call_ea=int(call_mov.ea),
                callee_ea=callee_ea,
                rax_spill_offset=int(call_mov.d.s.off),
                rdx_spill_offset=int(rdx_mov.d.s.off),
                rax_size_bytes=int(call_mov.d.size),
                rdx_size_bytes=int(rdx_mov.d.size),
                rdx_source_is_full_rdx=(
                    int(rdx_mov.l.r) == rdx_mreg and int(rdx_mov.l.size) == 8
                ),
                rdx_clobbered_between=False,
            )
            qual = qualify_paired_return_callsite(evidence, candidate)
            if not qual.qualified:
                continue

            try:
                anchor_call = BlockInstructionAnchor(
                    block_serial=int(block.serial),
                    block_start_ea=int(block.start),
                    ordinal=ordinal,
                    instruction_ea=int(call_mov.ea),
                    opcode=int(call_mov.opcode),
                    before_fingerprint=fingerprint_minsn(call_mov, epoch.function_ea),
                )
                anchor_rdx = BlockInstructionAnchor(
                    block_serial=int(block.serial),
                    block_start_ea=int(block.start),
                    ordinal=ordinal + 1,
                    instruction_ea=int(rdx_mov.ea),
                    opcode=int(rdx_mov.opcode),
                    before_fingerprint=fingerprint_minsn(rdx_mov, epoch.function_ea),
                )
            except (AttributeError, TypeError, ValueError):
                return None

            edits.append(
                BlockInstructionEditIntent(
                    anchor=anchor_call,
                    materializer=_WidenCallSiteMaterializer(rdx_mreg=rdx_mreg),
                    description="widen System-V RAX:RDX paired return at call site",
                )
            )
            edits.append(
                BlockInstructionEditIntent(
                    anchor=anchor_rdx,
                    materializer=_NopRedundantRdxSpillMaterializer(),
                    description="remove redundant adjacent RDX spill after paired call",
                )
            )
            used_ordinals.add(ordinal)
            used_ordinals.add(ordinal + 1)

        if not edits:
            return None
        return BlockInstructionBatchCandidate(
            edits=tuple(edits),
            epoch_before=epoch,
            pass_id=PassId.MBA_SIMPLIFY.value,
            stage_id="paired-return-callsite",
            rule_id=self.name,
        )


__all__ = ["PairedReturnCallSiteBlockRule"]
