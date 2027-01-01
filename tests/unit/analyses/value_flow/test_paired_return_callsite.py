"""Unit tests for M3b call-site-scoped System-V AMD64 paired RAX:RDX qualification."""

from __future__ import annotations

import pytest

from d810.analyses.value_flow.paired_return_callsite import (
    PairedReturnCallSiteCandidate,
    PairedReturnCalleeEvidence,
    PairedReturnRejectionReason,
    qualify_paired_return_callsite,
)


def _valid_callee(**overrides: object) -> PairedReturnCalleeEvidence:
    kwargs: dict[str, object] = {
        "callee_ea": 0x401000,
        "is_sysv_amd64": True,
        "has_explicit_user_type": False,
        "is_straight_line_single_return": True,
        "writes_full_rax": True,
        "writes_full_rdx": True,
        "has_partial_return_write": False,
        "has_unsupported_ops": False,
    }
    kwargs.update(overrides)
    return PairedReturnCalleeEvidence(**kwargs)


def _valid_callsite(**overrides: object) -> PairedReturnCallSiteCandidate:
    kwargs: dict[str, object] = {
        "call_ea": 0x401100,
        "callee_ea": 0x401000,
        "rax_spill_offset": 0x20,
        "rdx_spill_offset": 0x28,
        "rax_size_bytes": 8,
        "rdx_size_bytes": 8,
        "rdx_source_is_full_rdx": True,
        "rdx_clobbered_between": False,
    }
    kwargs.update(overrides)
    return PairedReturnCallSiteCandidate(**kwargs)


def test_qualified_sysv_amd64_paired_return_callsite_succeeds() -> None:
    result = qualify_paired_return_callsite(_valid_callee(), _valid_callsite())
    assert result.qualified is True
    assert result.rejection_reason is None
    assert result.pair_spill_offset == 0x20
    assert result.pair_size_bytes == 16


@pytest.mark.parametrize(
    ("callee_overrides", "callsite_overrides", "expected_reason"),
    [
        (
            {"is_sysv_amd64": False},
            {},
            PairedReturnRejectionReason.NON_SYSV_AMD64_ABI,
        ),
        (
            {"has_explicit_user_type": True},
            {},
            PairedReturnRejectionReason.EXPLICIT_USER_PROTOTYPE,
        ),
        (
            {"is_straight_line_single_return": False},
            {},
            PairedReturnRejectionReason.BRANCHING_OR_UNSUPPORTED_CALLEE,
        ),
        (
            {"has_unsupported_ops": True},
            {},
            PairedReturnRejectionReason.BRANCHING_OR_UNSUPPORTED_CALLEE,
        ),
        (
            {"has_partial_return_write": True},
            {},
            PairedReturnRejectionReason.PARTIAL_RETURN_WRITE,
        ),
        (
            {"writes_full_rax": False},
            {},
            PairedReturnRejectionReason.MISSING_FULL_PAIR_DEFS,
        ),
        (
            {"writes_full_rdx": False},
            {},
            PairedReturnRejectionReason.MISSING_FULL_PAIR_DEFS,
        ),
        (
            {},
            {"rax_size_bytes": 4},
            PairedReturnRejectionReason.INVALID_SPILL_WIDTH,
        ),
        (
            {},
            {"rdx_size_bytes": 4},
            PairedReturnRejectionReason.INVALID_SPILL_WIDTH,
        ),
        (
            {},
            {"rdx_source_is_full_rdx": False},
            PairedReturnRejectionReason.INVALID_RDX_SOURCE,
        ),
        (
            {},
            {"rdx_clobbered_between": True},
            PairedReturnRejectionReason.RDX_CLOBBERED_BEFORE_SPILL,
        ),
        (
            {},
            {"rdx_spill_offset": 0x30},
            PairedReturnRejectionReason.NON_ADJACENT_SPILL_SLOTS,
        ),
        (
            {},
            {"rdx_spill_offset": 0x18},
            PairedReturnRejectionReason.NON_ADJACENT_SPILL_SLOTS,
        ),
    ],
)
def test_paired_return_callsite_fails_closed(
    callee_overrides: dict[str, object],
    callsite_overrides: dict[str, object],
    expected_reason: PairedReturnRejectionReason,
) -> None:
    result = qualify_paired_return_callsite(
        _valid_callee(**callee_overrides),
        _valid_callsite(**callsite_overrides),
    )
    assert result.qualified is False
    assert result.rejection_reason is expected_reason
    assert result.pair_spill_offset is None
