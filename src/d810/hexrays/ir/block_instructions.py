"""Walk the instructions of a live block."""

from __future__ import annotations

from collections.abc import Iterator

from d810.core.typing import Any


def iter_block_instructions(block: Any) -> Iterator[Any]:
    """Yield the top-level instructions of ``block`` in order.

    Do not guard this walk with a set of ``id()`` values. ``next`` returns a new
    wrapper on every read, and Python gives the id of a freed wrapper to a later
    one, so such a guard ends the walk early. IDA's list always ends.
    """
    instruction = getattr(block, "head", None)
    tail = getattr(block, "tail", None)
    while instruction is not None:
        yield instruction
        if instruction is tail:
            return
        instruction = getattr(instruction, "next", None)
