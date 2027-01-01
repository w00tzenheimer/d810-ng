"""Unit tests for the strict MBA emitted-instruction proof receipt gate."""

from __future__ import annotations

import time
from types import SimpleNamespace

from d810.backends.mba.native_emission import (
    NativeMbaEmissionReceipt,
    NativeMbaEmissionSource,
    make_committer_strict_proof_validator,
    validate_native_mba_emission_receipt,
    verify_native_mba_emission,
)
from d810.mba.native_callback_lease import (
    active_native_mba_lease,
    native_mba_callback_scope,
)
from d810.mba.typed_term import TypedBvTerm


def _term_xor_add_mba(width: int = 64) -> tuple[TypedBvTerm, TypedBvTerm]:
    a = TypedBvTerm(None, width, leaf_key=("reg", 1))
    b = TypedBvTerm(None, width, leaf_key=("reg", 2))
    two = TypedBvTerm(None, width, value=2)
    mba = TypedBvTerm(
        "add",
        width,
        children=(
            TypedBvTerm("xor", width, children=(a, b)),
            TypedBvTerm(
                "mul",
                width,
                children=(two, TypedBvTerm("and", width, children=(a, b))),
            ),
        ),
    )
    simple = TypedBvTerm("add", width, children=(a, b))
    return mba, simple


def test_strict_emission_receipt_validates_same_frame_and_rejects_forgeries() -> None:
    mba, simple = _term_xor_add_mba(64)
    epoch = ("epoch", 0x401000, 1)
    deadline = time.monotonic_ns() + 5_000_000_000
    cancel_flag = False

    with native_mba_callback_scope():
        lease = active_native_mba_lease()
        source = NativeMbaEmissionSource(
            source_fingerprint=1001,
            operand_width_bits=64,
            result_width_bits=64,
            destination_identity=("reg", 0, 8),
            epoch=epoch,
            lease=lease,
            source_term=mba,
        )
        receipt = verify_native_mba_emission(
            source,
            emitted_fingerprint=2002,
            emitted_destination_identity=("reg", 0, 8),
            emitted_result_width_bits=64,
            deadline_ns=deadline,
            cancelled=lambda: cancel_flag,
            emitted_term=simple,
        )
        assert receipt is not None
        assert validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=2002,
            expected_epoch=epoch,
        )

        # Nonempty diagnostic proof script string must NEVER validate.
        assert not validate_native_mba_emission_receipt(
            "def prove(): return 'unsat'",
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=2002,
            expected_epoch=epoch,
        )

        # Hand-constructed foreign DTO with forged issuer must fail closed.
        forged = NativeMbaEmissionReceipt(
            _issuer=object(),
            source_fingerprint=1001,
            emitted_fingerprint=2002,
            operand_width_bits=64,
            result_width_bits=64,
            destination_identity=("reg", 0, 8),
            epoch=epoch,
            lease=lease,
            deadline_ns=deadline,
            cancelled=lambda: False,
            proof_kind="forged",
            verdict="unsat",
        )
        assert not validate_native_mba_emission_receipt(
            forged,
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=2002,
            expected_epoch=epoch,
        )

        # Post-proof mutation of emitted object or source or epoch fails closed.
        assert not validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=9999,
            expected_epoch=epoch,
        )
        assert not validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=1002,
            expected_emitted_fingerprint=2002,
            expected_epoch=epoch,
        )
        assert not validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=2002,
            expected_epoch=("epoch", 0x401000, 2),
        )

        # Late cancellation after UNSAT invalidates receipt before commit.
        cancel_flag = True
        assert not validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=1001,
            expected_emitted_fingerprint=2002,
            expected_epoch=epoch,
        )
        cancel_flag = False

    # Exiting callback scope invalidates the lease immediately.
    assert not validate_native_mba_emission_receipt(
        receipt,
        expected_source_fingerprint=1001,
        expected_emitted_fingerprint=2002,
        expected_epoch=epoch,
    )


def test_strict_emission_rejects_wrong_semantics_side_effects_widths_and_expiry() -> (
    None
):
    mba, simple = _term_xor_add_mba(32)
    wrong = TypedBvTerm(
        "sub",
        32,
        children=(
            TypedBvTerm(None, 32, leaf_key=("reg", 1)),
            TypedBvTerm(None, 32, leaf_key=("reg", 2)),
        ),
    )
    epoch = ("epoch", 0x401000, 1)
    future = time.monotonic_ns() + 5_000_000_000

    with native_mba_callback_scope():
        lease = active_native_mba_lease()
        base = NativeMbaEmissionSource(
            source_fingerprint=10,
            operand_width_bits=32,
            result_width_bits=32,
            destination_identity=("reg", 0, 4),
            epoch=epoch,
            lease=lease,
            source_term=mba,
        )
        # Non-equivalent replacement fails Z3 proof.
        assert (
            verify_native_mba_emission(
                base,
                emitted_fingerprint=20,
                emitted_destination_identity=("reg", 0, 4),
                emitted_result_width_bits=32,
                deadline_ns=future,
                cancelled=lambda: False,
                emitted_term=wrong,
            )
            is None
        )
        # Changed destination or width fails before proof.
        assert (
            verify_native_mba_emission(
                base,
                emitted_fingerprint=20,
                emitted_destination_identity=("reg", 3, 4),
                emitted_result_width_bits=32,
                deadline_ns=future,
                cancelled=lambda: False,
                emitted_term=simple,
            )
            is None
        )
        assert (
            verify_native_mba_emission(
                base,
                emitted_fingerprint=20,
                emitted_destination_identity=("reg", 0, 4),
                emitted_result_width_bits=64,
                deadline_ns=future,
                cancelled=lambda: False,
                emitted_term=simple,
            )
            is None
        )
        # Emitted side effects refused.
        assert (
            verify_native_mba_emission(
                base,
                emitted_fingerprint=20,
                emitted_destination_identity=("reg", 0, 4),
                emitted_result_width_bits=32,
                deadline_ns=future,
                cancelled=lambda: False,
                emitted_term=simple,
                emitted_has_side_effects=True,
            )
            is None
        )
        # Expired deadline refused.
        assert (
            verify_native_mba_emission(
                base,
                emitted_fingerprint=20,
                emitted_destination_identity=("reg", 0, 4),
                emitted_result_width_bits=32,
                deadline_ns=time.monotonic_ns() - 1,
                cancelled=lambda: False,
                emitted_term=simple,
            )
            is None
        )


def test_heterogeneous_root_and_committer_validator_adapter() -> None:
    # 32-bit unsigned comparison with 1-byte boolean result does not force TypedBvTerm.
    epoch = SimpleNamespace(function_ea=0x401000)
    future = time.monotonic_ns() + 5_000_000_000
    with native_mba_callback_scope():
        lease = active_native_mba_lease()
        cmp_source = NativeMbaEmissionSource(
            source_fingerprint=55,
            operand_width_bits=32,
            result_width_bits=8,
            destination_identity=("reg", 0, 1),
            epoch=epoch,
            lease=lease,
        )
        receipt = verify_native_mba_emission(
            cmp_source,
            emitted_fingerprint=66,
            emitted_destination_identity=("reg", 0, 1),
            emitted_result_width_bits=8,
            deadline_ns=future,
            cancelled=lambda: False,
            custom_prover=lambda timeout_ms: timeout_ms > 0,
            proof_kind="heterogeneous_cmp_unsat",
        )
        assert receipt is not None

        validator = make_committer_strict_proof_validator(
            lambda insn, _ea: int(insn.fp)
        )
        ctx = SimpleNamespace(epoch=epoch)
        cand_ok = SimpleNamespace(
            before_fingerprint=55, replacement=SimpleNamespace(fp=66)
        )
        cand_mutated = SimpleNamespace(
            before_fingerprint=55, replacement=SimpleNamespace(fp=67)
        )
        assert validator(receipt, ctx, cand_ok) is True
        assert validator(receipt, ctx, cand_mutated) is False
        assert validator("script", ctx, cand_ok) is False
