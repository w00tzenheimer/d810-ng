"""Strict emitted-instruction proof receipts for MBA rewrites.

Binds a real bounded SMT UNSAT verdict to the exact source snapshot, exact
emitted replacement fingerprint, destination identity, callback lease,
native epoch, monotonic deadline, and cooperative cancellation state.

Receipts can only be minted by this module's host-owned issuer sentinel;
arbitrary strings (such as diagnostic proof scripts) or hand-constructed DTOs
are rejected before any microcode swap occurs.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import time

from d810.backends.mba.native_z3 import prove_native_ast_equivalence
from d810.core.typing import Any
from d810.mba.native_callback_lease import NativeMbaCallbackLease
from d810.mba.typed_term import FIXED_SHIFT_OPERATIONS, TypedBvTerm


_MAX_STRICT_PROOF_TIMEOUT_MS = 250
_EMISSION_ISSUER = object()


def _remaining_timeout_ms(deadline_ns: int, requested_ms: int) -> int | None:
    remaining_ns = deadline_ns - time.monotonic_ns()
    if remaining_ns <= 0:
        return None
    remaining_ms = max(1, remaining_ns // 1_000_000)
    capped = min(int(requested_ms), _MAX_STRICT_PROOF_TIMEOUT_MS, remaining_ms)
    return capped if capped > 0 else None


@dataclass(frozen=True, slots=True)
class NativeMbaEmissionSource:
    """Host-owned snapshot of one source instruction prior to rewrite."""

    source_fingerprint: int
    operand_width_bits: int
    result_width_bits: int
    destination_identity: tuple[object, ...]
    epoch: object
    lease: NativeMbaCallbackLease
    source_ast: object | None = None
    source_term: TypedBvTerm | None = None
    has_side_effects: bool = False

    def __post_init__(self) -> None:
        if type(self.source_fingerprint) is not int:
            raise TypeError("source_fingerprint must be an int")
        for field_name in ("operand_width_bits", "result_width_bits"):
            val = getattr(self, field_name)
            if type(val) is not int or val not in {8, 16, 32, 64}:
                raise ValueError(f"{field_name} must be one of 8, 16, 32, 64")
        if (
            not isinstance(self.destination_identity, tuple)
            or not self.destination_identity
        ):
            raise ValueError("destination_identity must be a non-empty tuple")
        if not isinstance(self.lease, NativeMbaCallbackLease):
            raise TypeError("lease must be a NativeMbaCallbackLease")
        if type(self.has_side_effects) is not bool:
            raise TypeError("has_side_effects must be a bool")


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


def _prove_typed_terms_unsat(
    original: TypedBvTerm,
    replacement: TypedBvTerm,
    *,
    timeout_ms: int,
    known_constants: Mapping[tuple[object, ...], int] | None = None,
) -> bool:
    if original.width != replacement.width or original.width not in {8, 16, 32, 64}:
        return False
    import z3

    width = original.width
    assumptions = dict(known_constants or {})
    variables: dict[object, Any] = {}
    observed_leaves: set[object] = set()

    def visit(node: TypedBvTerm) -> Any:
        if node.width != width:
            raise ValueError("mixed width")
        if node.operation is None:
            if node.value is not None:
                return z3.BitVecVal(int(node.value), width)
            assert node.leaf_key is not None
            observed_leaves.add(node.leaf_key)
            if node.leaf_key in assumptions:
                return z3.BitVecVal(
                    int(assumptions[node.leaf_key]) & ((1 << width) - 1), width
                )
            return variables.setdefault(
                node.leaf_key, z3.BitVec(f"emit_leaf_{len(variables)}", width)
            )
        children = tuple(visit(c) for c in node.children)
        left = children[0]
        right = children[1] if len(children) == 2 else None
        ops = {
            "add": lambda: left + right,
            "sub": lambda: left - right,
            "mul": lambda: left * right,
            "and": lambda: left & right,
            "or": lambda: left | right,
            "xor": lambda: left ^ right,
            "neg": lambda: -left,
            "bnot": lambda: ~left,
            "shl": lambda: left << node.shift_count,
            "lshr": lambda: z3.LShR(left, node.shift_count),
            "rol": lambda: z3.RotateLeft(left, node.shift_count),
            "ror": lambda: z3.RotateRight(left, node.shift_count),
        }
        op = ops.get(node.operation)
        if op is None:
            raise ValueError(f"unsupported op: {node.operation}")
        if node.operation in FIXED_SHIFT_OPERATIONS and node.shift_count is None:
            raise ValueError("missing shift_count")
        return op()

    try:
        lhs = visit(original)
        rhs = visit(replacement)
    except Exception:
        return False
    if not set(assumptions).issubset(observed_leaves):
        return False
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    solver.add(lhs != rhs)
    return solver.check() == z3.unsat


def verify_native_mba_emission(
    source: NativeMbaEmissionSource,
    *,
    emitted_fingerprint: int,
    emitted_destination_identity: tuple[object, ...],
    emitted_result_width_bits: int,
    deadline_ns: int,
    cancelled: Callable[[], bool],
    emitted_ast: object | None = None,
    emitted_term: TypedBvTerm | None = None,
    emitted_has_side_effects: bool = False,
    custom_prover: Callable[[int], bool] | None = None,
    known_constants: Mapping[tuple[object, ...], int] | None = None,
    proof_timeout_ms: int = 50,
    proof_kind: str = "native_z3_unsat",
) -> NativeMbaEmissionReceipt | None:
    """Prove replacement equivalence and mint a callback-local emission receipt.

    Fails closed (returns ``None``) on expiry, cancellation, inactive lease,
    side effects, destination/width mismatch, or any non-UNSAT solver outcome.
    """

    if not isinstance(source, NativeMbaEmissionSource):
        return None
    if not source.lease.active:
        return None
    if source.has_side_effects or emitted_has_side_effects:
        return None
    if emitted_destination_identity != source.destination_identity:
        return None
    if emitted_result_width_bits != source.result_width_bits:
        return None
    if cancelled():
        return None
    timeout_ms = _remaining_timeout_ms(deadline_ns, proof_timeout_ms)
    if timeout_ms is None:
        return None

    proved = False
    if custom_prover is not None:
        try:
            proved = bool(custom_prover(timeout_ms)) is True
        except Exception:
            proved = False
    elif source.source_ast is not None and emitted_ast is not None:
        proved = prove_native_ast_equivalence(
            source.source_ast,
            emitted_ast,
            width=source.result_width_bits,
            known_constants=known_constants,
            timeout_ms=timeout_ms,
        )
    elif source.source_term is not None and emitted_term is not None:
        proved = _prove_typed_terms_unsat(
            source.source_term,
            emitted_term,
            timeout_ms=timeout_ms,
            known_constants=known_constants,
        )

    if not proved:
        return None
    if cancelled() or not source.lease.active or time.monotonic_ns() > deadline_ns:
        return None

    return NativeMbaEmissionReceipt(
        _issuer=_EMISSION_ISSUER,
        source_fingerprint=source.source_fingerprint,
        emitted_fingerprint=int(emitted_fingerprint),
        operand_width_bits=source.operand_width_bits,
        result_width_bits=source.result_width_bits,
        destination_identity=source.destination_identity,
        epoch=source.epoch,
        lease=source.lease,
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
    "NativeMbaEmissionSource",
    "make_committer_strict_proof_validator",
    "validate_native_mba_emission_receipt",
    "verify_native_mba_emission",
]
