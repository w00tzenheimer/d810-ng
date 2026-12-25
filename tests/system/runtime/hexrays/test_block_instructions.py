"""A block walk must not lose instructions when wrappers are temporary."""

from __future__ import annotations

from types import SimpleNamespace

from d810.hexrays.ir.block_instructions import iter_block_instructions


class _Wrapper:
    """Like an IDA object: every ``next`` read makes a new, unshared wrapper."""

    def __init__(self, index: int, length: int) -> None:
        self.index, self.length = index, length

    @property
    def next(self) -> _Wrapper | None:
        following = self.index + 1
        return _Wrapper(following, self.length) if following < self.length else None


def test_every_instruction_is_returned():
    block = SimpleNamespace(head=_Wrapper(0, 500), tail=_Wrapper(499, 500))
    assert [item.index for item in iter_block_instructions(block)] == list(range(500))


def test_walk_stops_at_a_shared_tail_and_accepts_an_empty_block():
    last = SimpleNamespace(next=SimpleNamespace(next=None))
    block = SimpleNamespace(head=SimpleNamespace(next=last), tail=last)
    assert len(list(iter_block_instructions(block))) == 2
    assert not list(iter_block_instructions(SimpleNamespace(head=None, tail=None)))
