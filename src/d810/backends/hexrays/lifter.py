"""Hex-Rays lifter — the unflatten ``lift_function`` boundary.

Snapshots a live ``mba_t`` into a portable ``FlowGraph`` and carries the live object opaquely as
``live_source`` for the mutation backend. This is the one place unflatten touches a live ``mba`` on the
read side; portable passes only ever see ``flow_graph``.

Structurally satisfies the ``FunctionSource`` protocol (``passes.pass_pipeline``) without importing
it (that would be an upward layer edge); duck-typing is enough.
"""

from __future__ import annotations

from dataclasses import dataclass

import idaapi

from d810.ir.flowgraph import FlowGraph
from d810.hexrays.mutation.ir_translator import IDAIRTranslator


@dataclass(frozen=True)
class HexRaysFunctionSource:
    """Portable handle to the function + its live backend object (the unflatten FunctionSource)."""

    _mba: object
    _flow_graph: FlowGraph

    @property
    def flow_graph(self) -> FlowGraph:
        return self._flow_graph

    @property
    def func_ea(self) -> int:
        return int(getattr(self._mba, "entry_ea", 0))

    @property
    def live_source(self) -> object:
        return self._mba


def lift_function(
    mba: idaapi.mba_t, maturity: object | None = None
) -> HexRaysFunctionSource:
    """Lift a live ``mba_t`` into a unflatten ``FunctionSource`` (portable FlowGraph + opaque live mba)."""
    translator = IDAIRTranslator()
    return HexRaysFunctionSource(_mba=mba, _flow_graph=translator.lift(mba))


class RepeatedLifter:
    """Lift one function repeatedly, copying it only after it has changed.

    Hex-Rays offers every block of a function in turn, and most of those calls
    see the same microcode. Serializing it is native and far cheaper than
    building a graph, and equal bytes mean an equal graph.
    """

    def __init__(self) -> None:
        self._content: tuple[int, int, bytes] | None = None
        self._flow_graph: FlowGraph | None = None

    def lift(self, mba: idaapi.mba_t) -> HexRaysFunctionSource:
        """Return the function as it is now, reusing the last graph if equal."""
        content = self._read_content(mba)
        if (
            content is None
            or self._flow_graph is None
            or content != self._content
        ):
            self._flow_graph = lift_function(mba).flow_graph
            self._content = content
        return HexRaysFunctionSource(_mba=mba, _flow_graph=self._flow_graph)

    def reset(self) -> None:
        """Forget the last graph."""
        self._content = None
        self._flow_graph = None

    @staticmethod
    def _read_content(mba: idaapi.mba_t) -> tuple[int, int, bytes] | None:
        """Return the microcode as bytes, or ``None`` if IDA cannot provide it."""
        try:
            data = mba.serialize()
        except (AttributeError, NotImplementedError, TypeError):
            return None
        if not isinstance(data, bytes) or not data:
            return None
        return int(mba.entry_ea), int(mba.maturity), data
