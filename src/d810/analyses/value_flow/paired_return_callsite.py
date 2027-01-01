"""Portable qualification contract for call-site-scoped paired RAX:RDX returns.

Evaluates whether a direct System-V AMD64 call site with adjacent ``RAX``/``RDX``
stack spills may be widened locally at that call site into a 16-byte paired
return without mutating the callee's global IDB prototype.

Refuses (fail closed) on:
- non-System-V-AMD64 ABIs (e.g. Win64/PE)
- explicit user-defined callee prototypes
- branching, multi-exit, or unsupported callees
- missing full 8-byte ``RAX`` or ``RDX`` definitions in the callee
- partial writes (e.g. 32-bit ``eax``/``edx`` sub-register writes)
- non-adjacent spill slots or wrong spill widths
- intervening clobbers of ``RDX`` between call and spill
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class PairedReturnRejectionReason(str, Enum):
    """Explicit fail-closed refusal reasons for M3b paired-return widening."""

    NON_SYSV_AMD64_ABI = "non_sysv_amd64_abi"
    EXPLICIT_USER_PROTOTYPE = "explicit_user_prototype"
    BRANCHING_OR_UNSUPPORTED_CALLEE = "branching_or_unsupported_callee"
    MISSING_FULL_PAIR_DEFS = "missing_full_pair_defs"
    PARTIAL_RETURN_WRITE = "partial_return_write"
    NON_ADJACENT_SPILL_SLOTS = "non_adjacent_spill_slots"
    INVALID_SPILL_WIDTH = "invalid_spill_width"
    RDX_CLOBBERED_BEFORE_SPILL = "rdx_clobbered_before_spill"
    INVALID_RDX_SOURCE = "invalid_rdx_source"


@dataclass(frozen=True, slots=True)
class PairedReturnCalleeEvidence:
    """Observed properties of a direct local callee from straight-line inspection."""

    callee_ea: int
    is_sysv_amd64: bool
    has_explicit_user_type: bool
    is_straight_line_single_return: bool
    writes_full_rax: bool
    writes_full_rdx: bool
    has_partial_return_write: bool = False
    has_unsupported_ops: bool = False


@dataclass(frozen=True, slots=True)
class PairedReturnCallSiteCandidate:
    """Observed caller-side properties of a direct call + adjacent RAX/RDX spills."""

    call_ea: int
    callee_ea: int
    rax_spill_offset: int
    rdx_spill_offset: int
    rax_size_bytes: int = 8
    rdx_size_bytes: int = 8
    rdx_source_is_full_rdx: bool = True
    rdx_clobbered_between: bool = False


@dataclass(frozen=True, slots=True)
class PairedReturnQualification:
    """Call-site-scoped paired-return decision (never mutates global prototypes)."""

    qualified: bool
    rejection_reason: PairedReturnRejectionReason | None = None
    pair_spill_offset: int | None = None
    pair_size_bytes: int = 16


def qualify_paired_return_callsite(
    callee: PairedReturnCalleeEvidence,
    callsite: PairedReturnCallSiteCandidate,
) -> PairedReturnQualification:
    """Decide whether one call site qualifies for local 16-byte RAX:RDX widening."""

    if not callee.is_sysv_amd64:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.NON_SYSV_AMD64_ABI,
        )
    if callee.has_explicit_user_type:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.EXPLICIT_USER_PROTOTYPE,
        )
    if not callee.is_straight_line_single_return or callee.has_unsupported_ops:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.BRANCHING_OR_UNSUPPORTED_CALLEE,
        )
    if callee.has_partial_return_write:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.PARTIAL_RETURN_WRITE,
        )
    if not (callee.writes_full_rax and callee.writes_full_rdx):
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.MISSING_FULL_PAIR_DEFS,
        )
    if callsite.rax_size_bytes != 8 or callsite.rdx_size_bytes != 8:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.INVALID_SPILL_WIDTH,
        )
    if not callsite.rdx_source_is_full_rdx:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.INVALID_RDX_SOURCE,
        )
    if callsite.rdx_clobbered_between:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.RDX_CLOBBERED_BEFORE_SPILL,
        )
    if callsite.rdx_spill_offset != callsite.rax_spill_offset + 8:
        return PairedReturnQualification(
            qualified=False,
            rejection_reason=PairedReturnRejectionReason.NON_ADJACENT_SPILL_SLOTS,
        )
    return PairedReturnQualification(
        qualified=True,
        rejection_reason=None,
        pair_spill_offset=callsite.rax_spill_offset,
        pair_size_bytes=16,
    )


__all__ = [
    "PairedReturnCallSiteCandidate",
    "PairedReturnCalleeEvidence",
    "PairedReturnQualification",
    "PairedReturnRejectionReason",
    "qualify_paired_return_callsite",
]
