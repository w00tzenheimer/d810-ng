"""Unit tests for M2 saturating packed-store (PACKUSWB + PSHUFB) projection."""

from __future__ import annotations

import time

import pytest

from d810.backends.mba.packed_store_projection import (
    MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION,
    MAX_PACKED_STORE_DEFINITIONS,
    MAX_PACKED_STORE_PREDECESSOR_INSNS,
    PackedStorePackuswbSlice,
    PackedStoreRejectionReason,
    PackedWordLane,
    ScalarStoreExpr,
    clamp_s16_to_u8,
    project_packed_store_packuswb,
    prove_packed_store_packuswb,
    validate_packed_store_slice,
)


_IDENTITY_MASK = bytes(range(16))
_ZERO_WORDS = tuple(PackedWordLane(constant_value=0) for _ in range(8))


def _symbolic_4lane_slice(
    *,
    shuffle_mask: bytes = _IDENTITY_MASK,
    mask_readonly: bool = True,
    store_size_bytes: int = 4,
    has_live_high_lane_use: bool = False,
    has_aliasing_reads: bool = False,
    epoch_matches: bool = True,
    attempt_index: int = 0,
    predecessor_insns: int = 0,
    definitions_visited: int = 0,
) -> PackedStorePackuswbSlice:
    lo = (
        PackedWordLane(leaf_key=("reg", 1, 2)),
        PackedWordLane(leaf_key=("reg", 2, 2)),
        PackedWordLane(leaf_key=("reg", 3, 2)),
        PackedWordLane(leaf_key=("reg", 4, 2)),
        *_ZERO_WORDS[:4],
    )
    return PackedStorePackuswbSlice(
        lo_words=lo,
        hi_words=_ZERO_WORDS,
        shuffle_mask=shuffle_mask,
        mask_readonly=mask_readonly,
        store_size_bytes=store_size_bytes,
        has_live_high_lane_use=has_live_high_lane_use,
        has_aliasing_reads=has_aliasing_reads,
        epoch_matches=epoch_matches,
        attempt_index=attempt_index,
        predecessor_insns=predecessor_insns,
        definitions_visited=definitions_visited,
    )


def test_clamp_s16_to_u8_boundary_values() -> None:
    expected = (
        (-32768, 0),
        (-256, 0),
        (-1, 0),
        (0, 0),
        (1, 1),
        (127, 127),
        (255, 255),
        (256, 255),
        (32767, 255),
    )
    for word, clamped in expected:
        assert clamp_s16_to_u8(word) == clamped


def test_constant_packuswb_with_shuffle_and_high_bit_zeroing_folds_and_proves() -> None:
    # Signed 16-bit lanes: -1 -> 0, 300 -> 255, 42 -> 42, -32768 -> 0, 255 -> 255
    lo = (
        PackedWordLane(constant_value=-1),
        PackedWordLane(constant_value=300),
        PackedWordLane(constant_value=42),
        PackedWordLane(constant_value=-32768),
        PackedWordLane(constant_value=255),
        *_ZERO_WORDS[:3],
    )
    # Shuffle selects byte 2 (42), byte 1 (255), 0x80 (zeroed), byte 4 (255).
    mask = bytes([2, 1, 0x80, 4, *([0x80] * 12)])
    spec = PackedStorePackuswbSlice(
        lo_words=lo,
        hi_words=_ZERO_WORDS,
        shuffle_mask=mask,
        mask_readonly=True,
        store_size_bytes=4,
    )
    proj = project_packed_store_packuswb(spec)
    assert proj.admitted and proj.scalar_expr is not None
    assert proj.scalar_expr == ScalarStoreExpr(
        "const", 32, value=(42 | (255 << 8) | (0 << 16) | (255 << 24))
    )
    deadline_ns = time.monotonic_ns() + 5_000_000_000
    assert prove_packed_store_packuswb(
        spec,
        proj.scalar_expr,
        deadline_ns=deadline_ns,
        cancelled=lambda: False,
        timeout_ms=250,
    )


def test_symbolic_packuswb_proves_unsat_and_rejects_naive_truncation() -> None:
    # Permuted shuffle: [3, 1, 0x80, 0]
    mask = bytes([3, 1, 0x80, 0, *([0x80] * 12)])
    spec = _symbolic_4lane_slice(shuffle_mask=mask)
    proj = project_packed_store_packuswb(spec)
    assert proj.admitted and proj.scalar_expr is not None

    deadline_ns = time.monotonic_ns() + 5_000_000_000
    assert prove_packed_store_packuswb(
        spec,
        proj.scalar_expr,
        deadline_ns=deadline_ns,
        cancelled=lambda: False,
        timeout_ms=250,
    )

    # Naive low8 truncation without saturation MUST fail Z3 proof.
    def _trunc_lane(key: tuple[object, ...], shift: int) -> ScalarStoreExpr:
        low = ScalarStoreExpr(
            "low8", 8, children=(ScalarStoreExpr("word_leaf", 16, leaf_key=key),)
        )
        widened = ScalarStoreExpr("zext", 32, children=(low,))
        return (
            widened
            if shift == 0
            else ScalarStoreExpr("shl_const", 32, children=(widened,), shift_count=shift)
        )

    naive_trunc = ScalarStoreExpr(
        "or",
        32,
        children=(
            ScalarStoreExpr(
                "or",
                32,
                children=(
                    _trunc_lane(("reg", 4, 2), 0),
                    _trunc_lane(("reg", 2, 2), 8),
                ),
            ),
            _trunc_lane(("reg", 1, 2), 24),
        ),
    )
    assert not prove_packed_store_packuswb(
        spec,
        naive_trunc,
        deadline_ns=deadline_ns,
        cancelled=lambda: False,
        timeout_ms=250,
    )


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"mask_readonly": False}, PackedStoreRejectionReason.WRITABLE_OR_UNVERIFIED_MASK),
        ({"shuffle_mask": b"\x00" * 8}, PackedStoreRejectionReason.INVALID_MASK_LENGTH),
        ({"store_size_bytes": 2}, PackedStoreRejectionReason.UNSUPPORTED_STORE_WIDTH),
        ({"has_live_high_lane_use": True}, PackedStoreRejectionReason.LIVE_HIGH_LANE_USE),
        ({"has_aliasing_reads": True}, PackedStoreRejectionReason.ALIASING_MEMORY_READ),
        ({"epoch_matches": False}, PackedStoreRejectionReason.STALE_EPOCH),
        (
            {"attempt_index": MAX_PACKED_STORE_ATTEMPTS_PER_FUNCTION},
            PackedStoreRejectionReason.ATTEMPT_LIMIT_EXCEEDED,
        ),
        (
            {"predecessor_insns": MAX_PACKED_STORE_PREDECESSOR_INSNS + 1},
            PackedStoreRejectionReason.PREDECESSOR_LIMIT_EXCEEDED,
        ),
        (
            {"definitions_visited": MAX_PACKED_STORE_DEFINITIONS + 1},
            PackedStoreRejectionReason.DEFINITION_LIMIT_EXCEEDED,
        ),
    ],
)
def test_fail_closed_slice_rejections(
    overrides: dict[str, object],
    expected_reason: PackedStoreRejectionReason,
) -> None:
    spec = _symbolic_4lane_slice(**overrides)
    assert validate_packed_store_slice(spec) is expected_reason
    proj = project_packed_store_packuswb(spec)
    assert not proj.admitted
    assert proj.scalar_expr is None
    assert proj.rejection_reason is expected_reason


def test_prover_fails_closed_on_cancellation_and_expired_deadline() -> None:
    spec = _symbolic_4lane_slice()
    proj = project_packed_store_packuswb(spec)
    assert proj.admitted and proj.scalar_expr is not None

    future_deadline = time.monotonic_ns() + 5_000_000_000
    assert not prove_packed_store_packuswb(
        spec,
        proj.scalar_expr,
        deadline_ns=future_deadline,
        cancelled=lambda: True,
        timeout_ms=250,
    )
    assert not prove_packed_store_packuswb(
        spec,
        proj.scalar_expr,
        deadline_ns=time.monotonic_ns() - 1,
        cancelled=lambda: False,
        timeout_ms=250,
    )
