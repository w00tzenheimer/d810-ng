"""Results computed once per immutable snapshot while a scope is open.

Several analyses ask for the same projection, fingerprint or liveness of one
snapshot.  Inside ``shared_results`` the first answer is reused; outside of it
every call computes its own.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from d810.core import typing

__all__ = ["shared", "shared_results"]

T = typing.TypeVar("T")

_results: ContextVar[dict[Hashable, tuple[object, object]] | None] = ContextVar(
    "d810_shared_results", default=None,
)


@contextmanager
def shared_results() -> Iterator[None]:
    """Reuse results until the outermost scope ends, then drop them.

    Snapshots can own live IDA objects, which must not outlive their function.
    """

    if _results.get() is not None:
        yield
        return
    token = _results.set({})
    try:
        yield
    finally:
        _results.reset(token)


def shared(key: Hashable, owner: object, compute: Callable[[], T]) -> T:
    """Return ``compute()``, or its earlier result for ``key`` in this scope.

    ``key`` names the computation and the ``id`` of each snapshot it reads.
    ``owner`` keeps those snapshots alive, so no id is reused meanwhile.  Every
    caller gets the same object: the result must not be changed.
    """

    results = _results.get()
    if results is None:
        return compute()
    entry = results.get(key)
    if entry is None:
        entry = results[key] = (owner, compute())
    return typing.cast("T", entry[1])
