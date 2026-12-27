"""Find a state-to-register copy that sits in front of a comparison router.

An unoptimised dispatcher loads its state into a register before it compares
it.  Normally that load disappears, because the comparisons read the state
itself.  It stays when the register is still needed after the router, for
example because one leaf returns it::

    head:  r = state; if (state <= K1) goto a
    a:     if (state == K2) goto leave        # leave returns r
    ...

The router does not change ``state``, so ``r == state`` holds in every block
that only the router reaches.  The copy can therefore be made behind the leaves
that need it instead of in front of the comparisons.
"""

from __future__ import annotations

from dataclasses import dataclass

from d810.analyses.control_flow.graph_reachability import compute_reachable_blocks
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)

__all__ = [
    "RouterAccess",
    "RouterStateCopy",
    "copy_can_move_behind",
    "find_router_state_copies",
    "live_router_leaves",
]

MIN_ROUTER_BLOCKS = 3
"""Fewer comparisons than this are ordinary branches, not a dispatcher."""


@dataclass(frozen=True, slots=True)
class RouterStateCopy:
    """A register copy of the state, made once at the router head."""

    head_serial: int
    head_start_ea: int
    insn_ea: int
    ordinal: int
    opcode: int
    register: int
    size: int
    router: frozenset[int]
    leaves: tuple[int, ...]
    used_by_router: bool
    """Whether a comparison reads the register instead of the state."""


@dataclass(frozen=True, slots=True)
class RouterAccess:
    """What each block does with the copied register and with the state.

    ``may_read`` holds the blocks that may read the value the register has on
    entry, ``may_write`` those that may change any part of it, and
    ``must_write`` those that always overwrite all of it.
    ``state_may_change`` holds the blocks that may write the state cell.
    """

    may_read: frozenset[int]
    may_write: frozenset[int]
    must_write: frozenset[int]
    state_may_change: frozenset[int]


def _real_instructions(block: BlockSnapshot) -> list[tuple[int, InsnSnapshot]]:
    """Return numbered instructions without the decompiler's own value facts."""
    return [
        (ordinal, insn)
        for ordinal, insn in enumerate(block.insn_snapshots)
        if not insn.is_assert
    ]


def _compared_operand(block: BlockSnapshot, insn: InsnSnapshot) -> MopSnapshot | None:
    """Return ``x`` when ``insn`` ends ``block`` with ``if (x ? K)``."""
    if insn.kind not in {InsnKind.COND_JUMP, InsnKind.EQUALITY_JUMP}:
        return None
    if len(set(block.succs)) != 2 or insn.l is None or insn.r is None:
        return None
    if insn.r.kind is not OperandKind.NUMBER:
        return None
    return insn.l


def _is_state(operand: MopSnapshot, copy: InsnSnapshot) -> bool:
    return (
        operand.kind is OperandKind.STACK
        and operand.stkoff == copy.l.stkoff
        and operand.size == copy.l.size
    )


def _is_copied_state(operand: MopSnapshot, copy: InsnSnapshot) -> bool:
    """Match the register, or the low part that holds a widened state."""
    return (
        operand.kind is OperandKind.REGISTER
        and operand.reg == copy.d.reg
        and operand.size == copy.l.size
    )


def _is_state_copy(insn: InsnSnapshot) -> bool:
    """Match ``register = state``, plain or zero-extended."""
    if insn.l is None or insn.d is None:
        return False
    if insn.l.kind is not OperandKind.STACK or insn.l.stkoff is None:
        return False
    if insn.d.kind is not OperandKind.REGISTER or insn.d.reg is None:
        return False
    if insn.kind is InsnKind.MOV:
        return 0 < insn.l.size == insn.d.size
    return insn.kind is InsnKind.XDU and 0 < insn.l.size < insn.d.size


def _head_copy(block: BlockSnapshot) -> tuple[int, InsnSnapshot] | None:
    """Match ``register = state; if (state ? K)`` and nothing else."""
    instructions = _real_instructions(block)
    if len(instructions) != 2:
        return None
    (ordinal, copy), (_, jump) = instructions
    operand = _compared_operand(block, jump)
    if operand is None or not _is_state_copy(copy):
        return None
    if not (_is_state(operand, copy) or _is_copied_state(operand, copy)):
        return None
    return ordinal, copy


def _only_compares(block: BlockSnapshot, copy: InsnSnapshot) -> bool:
    instructions = _real_instructions(block)
    if len(instructions) != 1:
        return False
    operand = _compared_operand(block, instructions[0][1])
    return operand is not None and (
        _is_state(operand, copy) or _is_copied_state(operand, copy)
    )


def _grow_router(graph: FlowGraph, head: int, copy: InsnSnapshot) -> frozenset[int]:
    """Return the head and the comparisons that only the router reaches.

    Every path into such a block has passed the head's copy.
    """
    router = {head}
    worklist = [head]
    while worklist:
        for serial in graph.successors(worklist.pop()):
            block = graph.get_block(serial)
            if serial in router or block is None:
                continue
            if router.issuperset(block.preds) and _only_compares(block, copy):
                router.add(serial)
                worklist.append(serial)
    return frozenset(router)


def find_router_state_copies(graph: FlowGraph) -> tuple[RouterStateCopy, ...]:
    """Return every loop router whose head copies the state to a register."""
    found: list[RouterStateCopy] = []
    for serial in sorted(graph.blocks):
        block = graph.blocks[serial]
        match = _head_copy(block)
        if match is None:
            continue
        ordinal, copy = match
        router = _grow_router(graph, serial, copy)
        if len(router) < MIN_ROUTER_BLOCKS:
            continue
        leaves = tuple(
            sorted(
                {succ for inside in router for succ in graph.successors(inside)}
                - router
            )
        )
        if not any(
            serial in (compute_reachable_blocks(graph, start_serial=leaf) or ())
            for leaf in leaves
        ):
            continue
        found.append(
            RouterStateCopy(
                head_serial=int(serial),
                head_start_ea=int(block.start_ea),
                insn_ea=int(copy.ea),
                ordinal=ordinal,
                opcode=int(copy.opcode),
                register=int(copy.d.reg),
                size=int(copy.d.size),
                router=router,
                leaves=leaves,
                used_by_router=any(
                    _is_copied_state(graph.blocks[inside].insn_snapshots[-1].l, copy)
                    for inside in router
                ),
            )
        )
    return tuple(found)


def live_router_leaves(
    graph: FlowGraph, copy: RouterStateCopy, access: RouterAccess
) -> tuple[int, ...]:
    """Return the leaves from which the copied register may still be read.

    A block without successors counts as a read: the caller of the function may
    use the register.
    """
    live = {
        serial
        for serial in graph.blocks
        if serial in access.may_read
        or (serial not in access.must_write and not graph.successors(serial))
    }
    worklist = list(live)
    while worklist:
        for pred in graph.predecessors(worklist.pop()):
            if pred not in live and pred not in access.must_write:
                live.add(pred)
                worklist.append(pred)
    return tuple(leaf for leaf in copy.leaves if leaf in live)


def copy_can_move_behind(
    graph: FlowGraph, copy: RouterStateCopy, access: RouterAccess, leaf: int
) -> bool:
    """Return whether the copy gives the same value on the edge after ``leaf``.

    Only the router may lead to the leaf, and the leaf must neither use nor
    change the register, nor change the state.  A leaf that writes one byte of
    the register would lose that byte to the later copy.
    """
    return (
        copy.router.issuperset(graph.predecessors(leaf))
        and len(graph.successors(leaf)) == 1
        and leaf not in access.may_read
        and leaf not in access.may_write
        and leaf not in access.state_may_change
    )
