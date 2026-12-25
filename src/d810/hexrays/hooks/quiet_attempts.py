"""Remember rule attempts that found nothing, so they are not repeated.

Hex-Rays offers the same instruction many times. If an optimizer depends on
nothing but the instruction, and it found nothing the first time, it will find
nothing again while its rules stay the same.
"""

from __future__ import annotations

import os
from collections.abc import Hashable

from d810.core import typing
from d810.mba.attempt_observation import (
    outcome_capture_active,
    unrepeatable_attempt_count,
)

__all__ = ["QuietAttempts"]


class QuietAttempts:
    """Attempts that found nothing in one function at one maturity."""

    def __init__(self) -> None:
        self._scope: Hashable = None
        self._quiet: set[Hashable] = set()
        self._repeatable_rules: dict[int, bool] = {}
        self._enabled = True
        self.clear()

    def clear(self) -> None:
        """Forget everything, for a new session or a changed rule set."""
        self._scope = None
        self._quiet.clear()
        self._repeatable_rules.clear()
        # Shadow matching compares two matchers and needs every attempt.
        self._enabled = os.environ.get("D810_SHADOW_DSL_MATCHING", "0") != "1"

    def allows(self, optimizer: typing.Any, ins: typing.Any, maturity: int) -> bool:
        """Return whether this optimizer depends on nothing but ``ins`` here."""
        if not self._enabled or outcome_capture_active():
            return False
        depends_only_on = getattr(optimizer, "depends_only_on_instruction", None)
        if depends_only_on is None or not depends_only_on(ins, maturity):
            return False
        repeatable = self._repeatable_rules.get(id(optimizer))
        if repeatable is None:
            repeatable = bool(optimizer.rules_are_repeatable())
            self._repeatable_rules[id(optimizer)] = repeatable
        return repeatable

    def enter(self, scope: Hashable) -> None:
        """Start afresh when the function or maturity changes."""
        if scope != self._scope:
            self._scope = scope
            self._quiet.clear()

    def is_quiet(self, key: Hashable) -> bool:
        """Return whether this exact attempt already found nothing."""
        return key in self._quiet

    @staticmethod
    def mark() -> int:
        """Return a marker to pass to :meth:`remember` after the attempt."""
        return unrepeatable_attempt_count()

    def remember(self, key: Hashable, mark: int) -> None:
        """Remember an attempt that found nothing, if it can be repeated."""
        if unrepeatable_attempt_count() == mark:
            self._quiet.add(key)
