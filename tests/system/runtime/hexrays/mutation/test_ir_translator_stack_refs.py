"""Stack references must not depend on Python object identity."""

from __future__ import annotations

from types import SimpleNamespace

import ida_hexrays

from d810.hexrays.mutation.ir_translator import _stack_refs_from_mop


class _Sum:
    """An addition that, like SWIG, returns a new wrapper on each access."""

    d = None

    def __init__(self, offsets: tuple[int, ...]) -> None:
        self._offsets = offsets

    @property
    def l(self) -> SimpleNamespace:  # noqa: E743 -- Hex-Rays operand name
        return _operand(self._offsets[: len(self._offsets) // 2])

    @property
    def r(self) -> SimpleNamespace:
        return _operand(self._offsets[len(self._offsets) // 2 :])


def _operand(offsets: tuple[int, ...]) -> SimpleNamespace:
    if len(offsets) == 1:
        return SimpleNamespace(
            t=ida_hexrays.mop_S, s=SimpleNamespace(off=offsets[0])
        )
    return SimpleNamespace(t=ida_hexrays.mop_d, d=_Sum(offsets))


def test_operands_are_not_skipped_when_a_freed_wrapper_id_is_reused():
    offsets = tuple(range(8, 72, 8))

    assert [_stack_refs_from_mop(_operand(offsets)) for _ in range(50)] == [
        offsets
    ] * 50


def test_repeated_stack_operand_is_reported_once():
    assert _stack_refs_from_mop(_operand((8, 16, 8))) == (8, 16)
