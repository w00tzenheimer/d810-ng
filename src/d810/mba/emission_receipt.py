"""Portable, host-owned emission proof receipt and validator for MBA rewrites.

Lives in ``d810.mba`` (below ``d810.hexrays`` and ``d810.backends``) with zero
IDA or Z3 imports so both the Hex-Rays instruction committer and backend
provers share one unforgeable receipt type without violating layer boundaries.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import time

from d810.core.typing import Any
from d810.mba.native_callback_lease import NativeMbaCallbackLease


_EMISSION_ISSUER = object()


@dataclass(frozen=True, slots=True)
class NativeMbaEmissionReceipt:
    """Unforgeable callback-local proof receipt bound to an emitted object."""

    _issuer: object
    source_fingerprint: int
    emitted_fingerprint: int
    operand_width_bits: int
    result_width_bits: int
    destination_identity: tuple[object, ...]
    epoch: object
    lease: NativeMbaCallbackLease
    deadline_ns: int
    cancelled: Callable[[], bool]
    proof_kind: str
    verdict: str

    def __post_init__(self) -> None:
        if self.verdict != "unsat":
            raise ValueError("only UNSAT verdicts can issue an emission receipt")
        if (
            type(self.source_fingerprint) is not int
            or type(self.emitted_fingerprint) is not int
        ):
            raise TypeError("fingerprints must be ints")
        if type(self.deadline_ns) is not int or self.deadline_ns <= 0:
            raise ValueError("deadline_ns must be a positive monotonic_ns timestamp")
        if not callable(self.cancelled):
            raise TypeError("cancelled must be callable")
        if not isinstance(self.lease, NativeMbaCallbackLease):
            raise TypeError("lease must be a NativeMbaCallbackLease")


def _issue_native_mba_emission_receipt(
    *,
    source_fingerprint: int,
    emitted_fingerprint: int,
    operand_width_bits: int,
    result_width_bits: int,
    destination_identity: tuple[object, ...],
    epoch: object,
    lease: NativeMbaCallbackLease,
    deadline_ns: int,
    cancelled: Callable[[], bool],
    proof_kind: str,
) -> NativeMbaEmissionReceipt:
    """Mint one host-issued UNSAT receipt (internal backend boundary only)."""

    return NativeMbaEmissionReceipt(
        _issuer=_EMISSION_ISSUER,
        source_fingerprint=int(source_fingerprint),
        emitted_fingerprint=int(emitted_fingerprint),
        operand_width_bits=int(operand_width_bits),
        result_width_bits=int(result_width_bits),
        destination_identity=destination_identity,
        epoch=epoch,
        lease=lease,
        deadline_ns=int(deadline_ns),
        cancelled=cancelled,
        proof_kind=proof_kind,
        verdict="unsat",
    )


def validate_native_mba_emission_receipt(
    receipt: object,
    *,
    expected_source_fingerprint: int,
    expected_emitted_fingerprint: int,
    expected_epoch: object,
) -> bool:
    """Validate a host-issued emission receipt immediately before swap.

    Rejects strings, foreign DTOs, stale leases/epochs, mutated source or
    emitted objects, cancelled callbacks, and expired monotonic deadlines.
    """

    if not isinstance(receipt, NativeMbaEmissionReceipt):
        return False
    if receipt._issuer is not _EMISSION_ISSUER:
        return False
    if receipt.verdict != "unsat":
        return False
    if not receipt.lease.active:
        return False
    if receipt.epoch != expected_epoch:
        return False
    if receipt.source_fingerprint != expected_source_fingerprint:
        return False
    if receipt.emitted_fingerprint != expected_emitted_fingerprint:
        return False
    try:
        if receipt.cancelled():
            return False
    except Exception:
        return False
    if time.monotonic_ns() > receipt.deadline_ns:
        return False
    return True


def make_committer_strict_proof_validator(
    fingerprint_fn: Callable[[object, int], int],
) -> Callable[[object, Any, Any], bool]:
    """Adapt receipt validation to ``HexRaysInstructionCommitter``'s boundary."""

    def _validate(receipt: object, context: Any, candidate: Any) -> bool:
        try:
            emitted_fp = int(
                fingerprint_fn(candidate.replacement, context.epoch.function_ea)
            )
        except Exception:
            return False
        return validate_native_mba_emission_receipt(
            receipt,
            expected_source_fingerprint=candidate.before_fingerprint,
            expected_emitted_fingerprint=emitted_fp,
            expected_epoch=context.epoch,
        )

    return _validate


__all__ = [
    "NativeMbaEmissionReceipt",
    "make_committer_strict_proof_validator",
    "validate_native_mba_emission_receipt",
]
