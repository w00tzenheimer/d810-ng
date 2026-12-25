"""Scan for garbage less often while D810 decompiles a function.

Python looks for unreachable object cycles after a fixed number of
allocations. D810 allocates millions of short-lived objects per function but
creates few cycles, so with the default limits most of those scans find
nothing. The limits belong to the whole process, so they are raised only for
one decompilation session and then put back. A session ends when Hex-Rays has
generated the pseudocode text, or at the latest when the next decompilation
starts or D810 stops.
"""

from __future__ import annotations

import gc

__all__ = ["DECOMPILATION_THRESHOLDS", "DecompilationGarbageCollection"]

DECOMPILATION_THRESHOLDS: tuple[int, int, int] = (50_000, 20, 100)


class DecompilationGarbageCollection:
    """Raise the collector limits for one decompilation and restore them."""

    def __init__(self) -> None:
        self._previous: tuple[int, int, int] | None = None
        self._raised: tuple[int, int, int] | None = None

    @property
    def is_active(self) -> bool:
        """Return whether the raised limits are in force."""
        return self._previous is not None

    def start(self) -> None:
        """Raise the limits, unless the collector is off or already raised.

        A limit that is already higher is kept.
        """
        if self.is_active or not gc.isenabled():
            return
        previous = gc.get_threshold()
        if previous[0] == 0:
            return
        raised = tuple(
            max(old, new)
            for old, new in zip(previous, DECOMPILATION_THRESHOLDS, strict=True)
        )
        gc.set_threshold(*raised)
        self._previous = previous
        # Read back: some Python versions ignore part of the setting.
        self._raised = gc.get_threshold()

    def stop(self) -> None:
        """Restore the earlier limits, unless other code changed them since."""
        previous, raised = self._previous, self._raised
        self._previous = self._raised = None
        if previous is not None and gc.get_threshold() == raised:
            gc.set_threshold(*previous)
