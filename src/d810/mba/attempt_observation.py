"""Shared notes about rule attempts, used to decide what may be skipped.

An attempt that found nothing can be skipped next time only if it depended on
the instruction alone. Code that breaks this, such as a lookup of surrounding
code, notes it here. While provider outcomes are being captured nothing may be
skipped, because the capture has to contain every attempt.
"""

from __future__ import annotations

__all__ = [
    "begin_outcome_capture",
    "end_outcome_capture",
    "note_unrepeatable_attempt",
    "outcome_capture_active",
    "unrepeatable_attempt_count",
]

_unrepeatable_attempts = 0
_active_captures = 0


def note_unrepeatable_attempt() -> None:
    """Record that the current attempt depended on more than its instruction."""
    global _unrepeatable_attempts
    _unrepeatable_attempts += 1


def unrepeatable_attempt_count() -> int:
    """Return a counter that changes when an attempt was unrepeatable."""
    return _unrepeatable_attempts


def begin_outcome_capture() -> None:
    """Record that one more rule captures its outcomes."""
    global _active_captures
    _active_captures += 1


def end_outcome_capture() -> None:
    """Record that one rule stopped capturing its outcomes."""
    global _active_captures
    _active_captures = max(0, _active_captures - 1)


def outcome_capture_active() -> bool:
    """Return whether any rule captures its outcomes."""
    return _active_captures > 0
