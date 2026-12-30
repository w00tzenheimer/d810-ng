"""Hex-Rays diagnostic capture facade and event API.

The single command-style API is :func:`request_capture_mba_snapshot`
which builds a :class:`SnapshotRef`, publishes a
:class:`CaptureMbaSnapshotRequested` event on the
:mod:`d810.core.observability` bus, and returns the ref so subsequent
``observe_*`` calls can correlate. A diag subscriber resolves the
ref to a backend snapshot id; this module never imports a backend.

:func:`mba_to_block_snapshots` is re-exported from
:mod:`d810.hexrays.mba_serializer` (same layer) for callers that
already import from the facade.

See:
    docs/diag-observability-boundary.md
"""

from __future__ import annotations

from d810.analyses.control_flow.rewrite_lockstep import LockstepResult
from d810.analyses.value_flow.observation import FactObservation
from d810.core import logging

from d810.core.observability import (
    SnapshotRef,
    emit as _emit,
    has_subscribers as _has_subscribers,
    new_snapshot_key,
)

# Event dataclass lives under d810.core.observability_events so the
# SQLite sink can subscribe without an upward import. The hexrays
# facade re-exports it so call sites don't have to know where it lives.
from d810.core.observability_events import (
    CaptureMbaSnapshotRequested as CaptureMbaSnapshotRequested,
    FactObservationsForLatestSnapshot as FactObservationsForLatestSnapshot,
    OptblockCallbackExceptionObserved as OptblockCallbackExceptionObserved,
)
from d810.core.observability_models import (
    BlockSnapshot as BlockSnapshot,
    InstructionSnapshot as InstructionSnapshot,
)
from d810.core.observability_preanalysis import (
    observe_fact_observations_for_latest_snapshot,
)
from d810.hexrays.mba_serializer import (
    mba_to_block_snapshots as mba_to_block_snapshots,
)
from d810.transforms.cfg_transaction import TransactionAttemptId

_LOGGER = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Request/response command API (the one synchronous emit)
# ---------------------------------------------------------------------------


def request_capture_mba_snapshot(
    *,
    blocks,
    label: str,
    func_ea: int,
    maturity: str = "UNKNOWN",
    maturity_id: int | None = None,
    maturity_json: str | None = None,
    phase: str = "unknown",
) -> SnapshotRef | None:
    """Request a full MBA capture; return a :class:`SnapshotRef` or ``None``.

    Caller flow::

        snap = request_capture_mba_snapshot(
            blocks=mba_to_block_snapshots(mba),
            label="...",
            func_ea=...,
            maturity="MMAT_GLBOPT1",
            phase="post_d810",
        )
        if snap is not None:
            observe_dag(snap, nodes, edges)
            observe_modifications(snap, modifications)

    Returns ``None`` when no subscriber is installed for
    :class:`CaptureMbaSnapshotRequested` -- the caller should treat
    that as "diagnostics disabled" and skip subsequent ``observe_*``
    calls. This avoids constructing per-snapshot payloads that nobody
    will read.
    """
    if not _has_subscribers(CaptureMbaSnapshotRequested):
        return None
    if maturity_json is None:
        try:
            from d810.hexrays.ir_maturity import hexrays_maturity_envelope_json

            maturity_json = hexrays_maturity_envelope_json(
                int(maturity_id) if maturity_id is not None else str(maturity)
            )
        except Exception:
            maturity_json = None
    snap = SnapshotRef(
        key=new_snapshot_key(),
        func_ea=int(func_ea),
        label=str(label),
        maturity=str(maturity),
        phase=str(phase),
        maturity_json=maturity_json,
    )
    _emit(CaptureMbaSnapshotRequested(snapshot=snap, blocks=tuple(blocks)))
    return snap


def diagnostics_enabled() -> bool:
    """Cheap predicate: is the MBA-capture subscriber installed?"""
    return _has_subscribers(CaptureMbaSnapshotRequested)


def observe_optblock_callback_exception(
    *,
    func_ea: int,
    maturity: str,
    block_serial: int | None,
    block_ea: int | None,
    error_type: str,
    error_message: str,
    traceback_text: str,
) -> None:
    """Publish one top-level optblock callback failure for diagnostics."""
    _emit(
        OptblockCallbackExceptionObserved(
            func_ea=int(func_ea),
            maturity=str(maturity),
            block_serial=(int(block_serial) if block_serial is not None else None),
            block_ea=(int(block_ea) if block_ea is not None else None),
            error_type=str(error_type),
            error_message=str(error_message),
            traceback_text=str(traceback_text),
        )
    )


def observe_unflatten_authority_phase(
    *,
    mba: object,
    verdict: object,
    observations=(),
    observation_factory=None,
) -> None:
    """Publish one canonical authority-phase observation when subscribed."""
    try:
        if not _has_subscribers(FactObservationsForLatestSnapshot):
            return
        from d810.transforms.unflatten_authority.model import (
            UnflattenAuthorityVerdict,
        )

        if type(verdict) is not UnflattenAuthorityVerdict:
            raise TypeError("authority phase observer requires a canonical verdict")
        if observation_factory is not None:
            if not callable(observation_factory):
                raise TypeError("observation_factory must be callable")
            observations = tuple(observation_factory())
        else:
            observations = tuple(observations)
        if len(observations) != 1 or type(observations[0]) is not FactObservation:
            raise TypeError(
                "authority phase observer requires exactly one FactObservation"
            )
        observation = observations[0]
        payload = dict(observation.payload)
        payload.setdefault("canonical_fact_id", observation.fact_id)
        attempt_id = payload.get("attempt_id")
        if attempt_id is not None:
            from dataclasses import replace

            observation = replace(
                observation,
                fact_id=f"{observation.fact_id}:attempt:{attempt_id}",
                payload=payload,
            )
        elif payload != observation.payload:
            from dataclasses import replace

            observation = replace(observation, payload=payload)
        func_ea = observation.source_ea
        if func_ea is None:
            func_ea = getattr(mba, "entry_ea", None)
        if func_ea is None:
            raise ValueError("authority phase lacks a canonical function EA")
        observe_fact_observations_for_latest_snapshot(int(func_ea), (observation,))
    except Exception:
        _LOGGER.exception("unflatten authority diagnostics failed")


def observe_rewrite_comparison(
    *,
    func_ea: int,
    maturity: str,
    phase: str,
    result: LockstepResult,
    attempt: TransactionAttemptId,
) -> None:
    """Record how a rewrite compared with the original, when subscribed."""
    if not _has_subscribers(FactObservationsForLatestSnapshot):
        return
    observe_fact_observations_for_latest_snapshot(
        int(func_ea),
        (
            FactObservation(
                fact_id=f"rewrite-comparison:{phase}:attempt:{attempt.attempt_id}",
                kind="unflatten_rewrite_comparison",
                semantic_key=f"plan:{attempt.plan_id}",
                maturity=str(maturity),
                phase=phase,
                confidence=1.0,
                source_ea=int(func_ea),
                payload={
                    "phase": phase,
                    "accepted": result.accepted,
                    "comparable": result.comparable,
                    "reason": result.reason,
                    "visited": result.visited,
                    "plan_id": attempt.plan_id,
                    "attempt_id": attempt.attempt_id,
                    "session_id": attempt.session_id,
                },
            ),
        ),
    )


__all__ = [
    # Event dataclasses
    "CaptureMbaSnapshotRequested",
    "OptblockCallbackExceptionObserved",
    # Request/response command API
    "diagnostics_enabled",
    "observe_optblock_callback_exception",
    "observe_rewrite_comparison",
    "observe_unflatten_authority_phase",
    "request_capture_mba_snapshot",
    # Neutral models (kept here for callers that construct them)
    "BlockSnapshot",
    "InstructionSnapshot",
    # Live-MBA serializer (re-export from d810.hexrays.mba_serializer)
    "mba_to_block_snapshots",
]
