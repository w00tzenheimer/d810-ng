"""Prove a rewritten control-flow graph equivalent by walking it in lockstep.

The walk follows the original graph and its rewrite together from the entry.
Both sides must perform the same instructions in the same order, except that

* a branch may be missing on one side when constants known on the current path
  already decide it there, and
* a calculation without side effects may be missing on one side.  Its result
  is then marked as different, and the rewrite is rejected if a later branch,
  call, memory write or function result depends on it.

No notion of a dispatcher or state variable is needed: removed flattening code
is exactly the code whose results nothing depends on any more.

A rewrite may also replace ``flag = a < b; ...; if (flag)`` by ``if (a < b)``.
Both branches count as the same one if the operands have not changed in between.

One difference in the result register is allowed.  A dispatcher often uses that
register to compare the state, so a function that sets no result exits with an
old state number there.  The register is ignored at an exit only if the original
last wrote it inside a loop, from nothing but one variable and constants, and a
branch that the rewrite removed tested the register or that variable afterwards.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from d810.analyses.abstract_domains.operations import (
    BinaryOp,
    UnaryOp,
    eval_const_binary,
    eval_const_unary,
)
from d810.analyses.control_flow.instruction_semantics import (
    evaluate_branch_predicate,
)
from d810.analyses.control_flow.loops import loop_sccs
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.ir.semantics import PredicateKind, ValueOpKind

__all__ = ["LockstepResult", "walk_rewrite_in_lockstep"]

# A stack byte is its offset; a register byte is its number plus ``REGISTERS``.
# Plain numbers, because the walk looks up millions of them.
Byte = int
REGISTERS = 1 << 40
# One byte of the address of a local: its stack offset and the byte's position.
AddressByte = tuple[int, int]
Constants = dict[Byte, int | AddressByte]

POINTER_SIZE = 8
MAX_PATH_VARIANTS = 64
MAX_SILENT_STEPS = 4000
LOOKAHEAD = 400

_VALUE_NUMBER = re.compile(r"\{\d+(?:,\d+)*\}")
_STACK_NAME = re.compile(r"%\w+(@\w+)?")
_BLOCK_TARGET = re.compile(r"@\d+(?=$|[^\w.])")
_CASE_TARGET = re.compile(r"=> \d+")
_CONDITIONAL = (InsnKind.COND_JUMP, InsnKind.EQUALITY_JUMP)
_BINARY_KINDS = {
    InsnKind.ADD: BinaryOp.ADD, InsnKind.SUB: BinaryOp.SUB,
    InsnKind.MUL: BinaryOp.MUL, InsnKind.AND: BinaryOp.AND,
}


@dataclass(frozen=True, slots=True)
class LockstepResult:
    """Outcome of one lockstep walk; ``reason`` explains a rejection.

    ``comparable`` is false when the original graph lacks edges, so nothing can
    be said about the rewrite.
    """

    accepted: bool
    reason: str = ""
    comparable: bool = True
    original_ea: int | None = None
    rewritten_ea: int | None = None
    visited: int = 0


class _Mismatch(Exception):
    """The two sides differ, or their equality could not be shown."""


@dataclass(frozen=True, slots=True)
class _Facts:
    """What one instruction reads, writes and does."""

    text: str
    reads: frozenset[Byte]
    writes: frozenset[Byte]
    loads: bool
    effect: bool
    calls: bool


@dataclass(frozen=True, slots=True)
class _Point:
    block: int
    index: int


@dataclass(frozen=True, slots=True)
class _Condition:
    """A comparison of two plain values, where a value is a variable or number."""

    predicate: PredicateKind
    left: tuple[str, int, int]
    right: tuple[str, int, int]

    @property
    def reads(self) -> frozenset[Byte]:
        return frozenset(
            start + index
            for kind, start, size in (self.left, self.right) if kind == "variable"
            for index in range(size)
        )


@dataclass(slots=True)
class _State:
    original: _Point
    rewritten: _Point
    left: Constants
    right: Constants
    different: set[Byte]
    matched: bool = False
    # A result register and the variable the original last computed it from.
    compared: frozenset[Byte] = frozenset()
    # Whether a removed branch tested one of them.
    leftover: bool = False
    # Results of comparisons that the original stored and whose operands still
    # hold the compared values.
    conditions: dict[Byte, _Condition] = field(default_factory=dict)
    # Cached values of the deciding bytes, and how many bytes there were.
    decisive: tuple[int, tuple[object, ...]] = (-1, ())
    # Whether another state may hold the same dictionaries and set.
    shared: bool = False
    # The byte in ``left`` that last ruled out ``_covers``; likely to do it again.
    telling: Byte | None = None
    # Identities of the recorded states that were merged into this one.
    merged: frozenset[int] = frozenset()

    def copy(self) -> _State:
        """Return a copy that shares its contents until ``unshare`` is called."""

        self.shared = True
        return _State(
            self.original, self.rewritten,
            self.left, self.right, self.different,
            self.matched, self.compared, self.leftover, self.conditions,
            shared=True,
        )

    def unshare(self) -> None:
        """Prepare for changing the dictionaries or the set in place."""

        if self.shared:
            self.left = dict(self.left)
            self.right = dict(self.right)
            self.different = set(self.different)
            self.conditions = dict(self.conditions)
            self.shared = False


def _bytes_of(operand: MopSnapshot) -> frozenset[Byte]:
    size = max(1, operand.size)
    if operand.kind is OperandKind.REGISTER and operand.reg is not None:
        return frozenset(range(REGISTERS + operand.reg, REGISTERS + operand.reg + size))
    if operand.kind is OperandKind.STACK and operand.stkoff is not None:
        return frozenset(range(operand.stkoff, operand.stkoff + size))
    return frozenset()


def _walk(operand: MopSnapshot | None) -> Iterator[MopSnapshot]:
    """Yield every operand that is evaluated; ``&x`` does not evaluate ``x``."""

    if operand is None:
        return
    yield operand
    if operand.kind is OperandKind.ADDRESS:
        return
    yield from _walk(operand.sub_l)
    yield from _walk(operand.sub_r)
    for argument in operand.args:
        yield from _walk(argument)


def _stack_mentions(operand: MopSnapshot | None, starts: set[int]) -> list[int]:
    """List stack offsets in display order; add address-taken ones to ``starts``."""

    if operand is None:
        return []
    if operand.kind is OperandKind.ADDRESS:
        inner = operand.sub_l
        taken = (
            [inner.stkoff] if inner is not None and inner.stkoff is not None
            else list(operand.stack_refs)
        )
        starts.update(taken)
        return taken
    found = (
        [operand.stkoff]
        if operand.kind is OperandKind.STACK and operand.stkoff is not None else []
    )
    for child in (operand.sub_l, operand.sub_r, *operand.args):
        found.extend(_stack_mentions(child, starts))
    return found


_UNDERSTOOD = frozenset({
    OperandKind.EMPTY, OperandKind.REGISTER, OperandKind.NUMBER,
    OperandKind.STRING, OperandKind.SUBINSN, OperandKind.STACK,
    OperandKind.GLOBAL, OperandKind.BLOCK, OperandKind.ARG_LIST,
    OperandKind.ADDRESS, OperandKind.HELPER, OperandKind.CASE_LIST,
    OperandKind.PAIR,
})


def _pair_halves(pair: MopSnapshot) -> tuple[MopSnapshot, MopSnapshot]:
    """Return the low and high half of a value split over two places."""

    if pair.sub_l is None or pair.sub_r is None:
        raise _Mismatch("unsupported operand pair")
    return pair.sub_l, pair.sub_r


def _facts(insn: InsnSnapshot) -> _Facts:
    memory_write = insn.kind is InsnKind.STORE
    is_call = insn.is_call
    evaluated = [*_walk(insn.l), *_walk(insn.r)]
    writes: frozenset[Byte] = frozenset()
    effect = memory_write or is_call
    if insn.d is not None:
        if memory_write or is_call or insn.d.kind is OperandKind.SUBINSN:
            evaluated.extend(_walk(insn.d))
        elif insn.d.kind is OperandKind.PAIR:
            halves = _pair_halves(insn.d)
            writes = _bytes_of(halves[0]) | _bytes_of(halves[1])
            if any(not _bytes_of(half) for half in halves):
                raise _Mismatch("unsupported destination pair")
        else:
            writes = _bytes_of(insn.d)
            if insn.d.kind is OperandKind.GLOBAL:
                effect = True
    for operand in evaluated + ([insn.d] if insn.d is not None else []):
        if operand.kind not in _UNDERSTOOD:
            raise _Mismatch(f"unsupported operand {operand.kind.value}")
        if operand.kind is OperandKind.PAIR:
            _pair_halves(operand)
    nested = {operand.sub_kind for operand in evaluated}
    calls = is_call or InsnKind.CALL in nested
    loads = (
        insn.kind is InsnKind.LOAD or InsnKind.LOAD in nested or calls
    )
    text = _VALUE_NUMBER.sub("", insn.display_text)
    if insn.kind in _CONDITIONAL:
        text = _BLOCK_TARGET.sub("@", text)
    elif insn.kind is InsnKind.TABLE_JUMP:
        # The walk follows every case, and a rewrite may renumber its target.
        text = _CASE_TARGET.sub("=>", text)
    return _Facts(
        text=" ".join(text.split()),
        reads=frozenset().union(*(_bytes_of(item) for item in evaluated)),
        writes=writes,
        loads=loads,
        effect=effect or calls,
        calls=calls,
    )


def _uses_one_variable(insn: InsnSnapshot) -> bool:
    """Whether ``insn`` computes from constants and exactly one local variable."""

    variables: set[frozenset[Byte]] = set()
    for operand in (*_walk(insn.l), *_walk(insn.r)):
        if operand.kind in (OperandKind.REGISTER, OperandKind.STACK):
            variables.add(_bytes_of(operand))
        elif operand.kind not in (
            OperandKind.EMPTY, OperandKind.NUMBER, OperandKind.SUBINSN,
        ) or operand.sub_kind in (InsnKind.LOAD, InsnKind.CALL):
            return False
    return insn.kind is not InsnKind.LOAD and len(variables) == 1


def _load_constant(bytes_: Constants, operand: MopSnapshot) -> int | None:
    start = operand.stkoff
    if operand.kind is OperandKind.REGISTER:
        start = None if operand.reg is None else REGISTERS + operand.reg
    if start is None:
        return None
    value = 0
    for index in range(operand.size):
        byte = bytes_.get(start + index)
        if not isinstance(byte, int):
            return None
        value |= byte << (8 * index)
    return value


def _stack_address(operand: MopSnapshot | None, constants: Constants) -> int | None:
    """Return the stack offset that ``operand`` is known to point to."""

    if operand is None:
        return None
    if operand.kind is OperandKind.ADDRESS:
        inner = operand.sub_l
        if inner is None or inner.kind is not OperandKind.STACK:
            return None
        return inner.stkoff
    if operand.kind not in (OperandKind.REGISTER, OperandKind.STACK):
        return None
    found = [constants.get(byte) for byte in sorted(_bytes_of(operand))]
    first = found[0] if found else None
    if not isinstance(first, tuple) or operand.size < POINTER_SIZE:
        return None
    return first[0] if found == [(first[0], i) for i in range(len(found))] else None


def _plain_value(
    operand: MopSnapshot | None, constants: Constants,
) -> tuple[str, int, int] | None:
    """Name the variable or number that ``operand`` reads, if it is only that.

    A load through a pointer to a known local reads that local.
    """

    if operand is None or operand.size <= 0:
        return None
    if operand.kind is OperandKind.NUMBER and operand.value is not None:
        return "number", _constant(operand, constants), operand.size
    if operand.kind is OperandKind.REGISTER and operand.reg is not None:
        return "variable", REGISTERS + operand.reg, operand.size
    if operand.kind is OperandKind.STACK and operand.stkoff is not None:
        return "variable", operand.stkoff, operand.size
    if operand.kind is OperandKind.SUBINSN and operand.sub_kind is InsnKind.LOAD:
        address = _stack_address(operand.sub_r, constants)
        if address is not None:
            return "variable", address, operand.size
    return None


def _condition(insn: InsnSnapshot, constants: Constants) -> _Condition | None:
    """Return the comparison that ``insn`` stores or branches on."""

    predicate, first, second = insn.predicate_kind, insn.l, insn.r
    if (
        predicate is PredicateKind.NE
        and first is not None and first.kind is OperandKind.SUBINSN
        and first.sub_kind is InsnKind.SET
        and _constant(second, constants) == 0
    ):
        # "(a < b) is not zero" is the comparison "a < b".
        predicate = first.sub_predicate_kind
        first, second = first.sub_l, first.sub_r
    left = _plain_value(first, constants)
    right = _plain_value(second, constants)
    if predicate is None or left is None or right is None:
        return None
    return _Condition(predicate, left, right)


def _sign_extend(value: int, size: int) -> int:
    sign = 1 << (8 * size - 1)
    return (value & (2 * sign - 1)) - ((value & sign) << 1)


def _evaluate(
    kind: InsnKind | None,
    value_op: ValueOpKind | None,
    left: MopSnapshot | None,
    right: MopSnapshot | None,
    size: int,
    constants: Constants,
) -> int | None:
    a = _constant(left, constants)
    if a is None or left is None or size <= 0:
        return None
    mask = (1 << (8 * size)) - 1
    if kind in (InsnKind.MOV, InsnKind.XDU) or value_op is ValueOpKind.TRUNC:
        return a & mask
    if kind is InsnKind.XDS:
        return _sign_extend(a, left.size) & mask
    if value_op in (ValueOpKind.NOT, ValueOpKind.NEG):
        return eval_const_unary(UnaryOp[value_op.name], a, 8 * size)
    binary = _BINARY_KINDS.get(kind)
    if binary is None and value_op is not None:
        binary = {
            ValueOpKind.XOR: BinaryOp.XOR, ValueOpKind.OR: BinaryOp.OR,
            ValueOpKind.AND: BinaryOp.AND, ValueOpKind.ADD: BinaryOp.ADD,
            ValueOpKind.SUB: BinaryOp.SUB, ValueOpKind.MUL: BinaryOp.MUL,
        }.get(value_op)
    b = _constant(right, constants)
    if binary is None or b is None:
        return None
    return eval_const_binary(binary, a, b, 8 * size)


def _constant(operand: MopSnapshot | None, constants: Constants) -> int | None:
    if operand is None:
        return None
    if operand.kind is OperandKind.NUMBER and operand.value is not None:
        return operand.value & ((1 << (8 * max(1, operand.size))) - 1)
    if operand.kind in (OperandKind.REGISTER, OperandKind.STACK):
        return _load_constant(constants, operand)
    if operand.kind is OperandKind.SUBINSN:
        return _evaluate(
            operand.sub_kind, operand.sub_value_op_kind,
            operand.sub_l, operand.sub_r, operand.size, constants,
        )
    return None


class _Side:
    """One graph with its instruction facts."""

    def __init__(self, graph: FlowGraph) -> None:
        self.blocks: Mapping[int, BlockSnapshot] = graph.blocks
        self._facts: dict[_Point, _Facts] = {}

    def insn(self, point: _Point) -> InsnSnapshot | None:
        insns = self.blocks[point.block].insn_snapshots
        return insns[point.index] if point.index < len(insns) else None

    def facts(self, point: _Point) -> _Facts:
        found = self._facts.get(point)
        if found is None:
            found = self._facts[point] = _facts(self.insn(point))
        return found

    def settle(self, point: _Point) -> _Point | None:
        """Move past jumps and empty blocks; ``None`` at a function exit."""

        for _ in range(MAX_SILENT_STEPS):
            block = self.blocks[point.block]
            insn = self.insn(point)
            if insn is None:
                if not block.succs:
                    return None
                if len(block.succs) != 1:
                    raise _Mismatch(
                        f"block {point.block} has several successors but no branch"
                    )
                point = _Point(block.succs[0], 0)
            elif insn.is_assert or insn.kind in (InsnKind.NOP, InsnKind.GOTO):
                point = _Point(point.block, point.index + 1)
            else:
                return point
        raise _Mismatch("endless empty loop")

    def arms(self, point: _Point) -> tuple[tuple[object, int], ...]:
        """Return the labelled successors of the branch at ``point``."""

        block = self.blocks[point.block]
        insn = self.insn(point)
        if insn.kind in _CONDITIONAL:
            taken = insn.d.block_ref if insn.d is not None else None
            if len(block.succs) != 2 or taken not in block.succs:
                raise _Mismatch(f"branch in block {point.block} is inconsistent")
            other = block.succs[1] if block.succs[0] == taken else block.succs[0]
            return ((False, other), (True, taken))
        if insn.kind is InsnKind.TABLE_JUMP and insn.r is not None:
            cases = tuple(
                (values, target) for values, target in insn.r.switch_cases
            )
            if not cases or {target for _, target in cases} != set(block.succs):
                raise _Mismatch(f"switch in block {point.block} is inconsistent")
            return cases
        raise _Mismatch(f"unsupported branch {insn.kind.value}")

    def decided(self, point: _Point, constants: Constants) -> int | None:
        """Return the successor that known constants select, if any."""

        insn = self.insn(point)
        left = _constant(insn.l, constants)
        if left is None:
            return None
        if insn.kind is InsnKind.TABLE_JUMP:
            default = None
            for values, target in self.arms(point):
                if left in values:
                    return target
                if not values:
                    default = target
            return default
        taken = evaluate_branch_predicate(
            insn.predicate_kind, left, _constant(insn.r, constants),
            insn.compare_width,
        )
        return None if taken is None else dict(self.arms(point))[taken]


_BRANCHES = (*_CONDITIONAL, InsnKind.TABLE_JUMP)


class _Lockstep:
    def __init__(
        self, original: FlowGraph, rewritten: FlowGraph,
        result_registers: frozenset[int], spoiled_registers: frozenset[int] | None,
    ) -> None:
        self.spoiled = spoiled_registers
        self.results: frozenset[Byte] = frozenset(
            REGISTERS + item for item in result_registers
        )
        self.original = _Side(original)
        self.rewritten = _Side(rewritten)
        self.looping = frozenset().union(*loop_sccs({
            serial: tuple(block.succs) for serial, block in original.blocks.items()
        }))
        self.reachable_by_pointer = self._address_taken()
        self.at: _State | None = None
        # Bytes that decided a branch which only one side performs.
        self.deciding: dict[Byte, None] = {}

    def _address_taken(self) -> frozenset[Byte]:
        """Stack bytes a pointer may reach.

        A pointer to one local is assumed not to reach the next local, as the
        decompiler itself assumes.  An access into the middle of a local, shown
        as ``name@offset``, does not start another one.
        """

        starts: set[int] = set()
        accessed: set[int] = set()
        inside: set[int] = set()
        for side in (self.original, self.rewritten):
            for block in side.blocks.values():
                for insn in block.insn_snapshots:
                    offsets = [
                        item for operand in (insn.l, insn.r, insn.d)
                        for item in _stack_mentions(operand, starts)
                    ]
                    shown = _STACK_NAME.findall(insn.display_text)
                    if len(shown) != len(offsets):
                        inside.update(offsets)
                        continue
                    for offset, part in zip(offsets, shown):
                        (inside if part else accessed).add(offset)
        accessed -= inside
        result: set[Byte] = set()
        for start in starts:
            limit = min(
                (item for item in accessed | starts if item > start),
                default=start + 256,
            )
            result.update(range(start, limit))
        return frozenset(result)

    def _apply(
        self, side: _Side, point: _Point, constants: Constants,
    ) -> dict[Byte, int | AddressByte | None]:
        """Execute one instruction on ``constants``; return the bytes written."""

        insn, facts = side.insn(point), side.facts(point)
        value = None
        # The bytes of a pair are not next to each other, so they stay unknown.
        whole = insn.d is not None and insn.d.kind is not OperandKind.PAIR
        if whole and facts.writes and not facts.calls:
            value = _evaluate(
                insn.kind, insn.value_op_kind, insn.l, insn.r,
                insn.d.size, constants,
            )
        address = None
        if insn.kind is InsnKind.STORE and not facts.calls and insn.l is not None:
            address = _stack_address(insn.d, constants)
        if address is not None:
            stored = _constant(insn.l, constants)
            for index in range(insn.l.size):
                byte = address + index
                if stored is None:
                    constants.pop(byte, None)
                else:
                    constants[byte] = (stored >> (8 * index)) & 255
        elif facts.calls or insn.kind is InsnKind.STORE:
            for byte in list(constants):
                if byte in self.reachable_by_pointer or (
                    facts.calls and self._spoils(byte)
                ):
                    del constants[byte]
        written: dict[Byte, int | AddressByte | None] = {}
        base = min(facts.writes, default=0)
        pointer = (
            _stack_address(insn.l, constants)
            if whole and insn.kind is InsnKind.MOV
            and len(facts.writes) == POINTER_SIZE
            else None
        )
        for byte in facts.writes:
            index = byte - base
            if pointer is not None:
                written[byte] = (pointer, index)
            else:
                written[byte] = (
                    None if value is None else (value >> (8 * index)) & 255
                )
            if written[byte] is None:
                constants.pop(byte, None)
            else:
                constants[byte] = written[byte]
        return written

    def _spoils(self, byte: Byte) -> bool:
        """Whether a call may change the register ``byte``."""

        return byte >= REGISTERS and (
            self.spoiled is None or byte - REGISTERS in self.spoiled
        )

    def _result_differs(self, state: _State) -> bool:
        different = state.different & self.results
        return bool(different - state.compared if state.leftover else different)

    def _similar(self, state: _State, known: list[_State]) -> list[_State]:
        """Return the states that may be merged with ``state``.

        Merging keeps only what all paths agree on.  Paths that differ in a
        value that decides a removed branch would lose it, and paths with an
        equal and with a leftover result would describe neither.
        """

        def result(item: _State) -> tuple[bool, bool]:
            return item.leftover, bool(item.different & self.results)

        def decisive(item: _State) -> tuple[object, ...]:
            if item.decisive[0] != len(self.deciding):
                item.decisive = len(self.deciding), (
                    *map(item.left.get, self.deciding),
                    *map(item.right.get, self.deciding),
                )
            return item.decisive[1]

        alike = [item for item in known if result(item) == result(state)]
        if len({decisive(item) for item in alike}) >= 2 * MAX_PATH_VARIANTS:
            return alike
        own = decisive(state)
        return [item for item in alike if decisive(item) == own]

    def _track_result(self, state: _State, point: _Point) -> None:
        """Note whether the original just prepared a comparison in the result."""

        insn, facts = self.original.insn(point), self.original.facts(point)
        if facts.writes & self.results or (
            facts.calls and any(self._spoils(byte) for byte in self.results)
        ):
            prepares = (
                point.block in self.looping
                and not facts.effect
                and facts.writes <= self.results
                and _uses_one_variable(insn)
            )
            if prepares and not facts.reads & self.results:
                state.compared = facts.reads | facts.writes
            elif prepares and facts.reads <= state.compared:
                # Another step of the same comparison, such as "result -= 5".
                state.compared |= facts.writes
            else:
                state.compared = frozenset()
            state.leftover = False
        elif facts.writes & state.compared:
            # The variable changed; only the register still holds the value.
            state.compared &= self.results

    def _track_condition(
        self, state: _State, point: _Point, before: _Condition | None,
    ) -> None:
        """Forget comparisons that the original just made stale; note a new one.

        ``before`` is the comparison of the instruction at ``point``, read before
        the instruction ran.
        """

        insn, facts = self.original.insn(point), self.original.facts(point)
        changed = facts.writes
        if facts.calls or insn.kind is InsnKind.STORE:
            address = (
                None if facts.calls or insn.l is None
                else _stack_address(insn.d, state.left)
            )
            changed |= (
                self.reachable_by_pointer if address is None
                else frozenset(range(address, address + insn.l.size))
            )
        for byte, condition in list(state.conditions.items()):
            used = condition.reads | {byte}
            if used & changed or (
                facts.calls and any(self._spoils(item) for item in used)
            ):
                del state.conditions[byte]
        if (
            before is not None and insn.kind is InsnKind.SET
            and len(facts.writes) == 1 and not facts.writes & before.reads
        ):
            state.conditions[next(iter(facts.writes))] = before

    def _replaced_condition(
        self, state: _State, left: _Point, right: _Point,
    ) -> list[_State] | None:
        """Take a branch that tests a stored comparison on the original side
        and performs the same comparison itself on the rewritten side."""

        own, other = self.original.insn(left), self.rewritten.insn(right)
        if own.kind not in _CONDITIONAL or other.kind not in _CONDITIONAL:
            return None
        test = _condition(own, state.left)
        if (
            test is None or test.right != ("number", 0, 1)
            or test.left[0] != "variable" or test.left[2] != 1
            or test.predicate not in (PredicateKind.EQ, PredicateKind.NE)
        ):
            return None
        stored = state.conditions.get(test.left[1])
        if (
            stored is None or stored != _condition(other, state.right)
            or stored.reads & state.different
        ):
            return None
        holds_if_taken = test.predicate is PredicateKind.NE
        targets = dict(self.rewritten.arms(right))
        following = []
        for taken, target in self.original.arms(left):
            item = state.copy()
            item.original = _Point(target, 0)
            item.rewritten = _Point(targets[taken is holds_if_taken], 0)
            item.matched = True
            following.append(item)
        return following

    def _one_sided(self, state: _State, side: _Side, point: _Point) -> _Point | None:
        """Step over an instruction that only one side performs, if allowed."""

        insn, facts = side.insn(point), side.facts(point)
        if insn.kind in _BRANCHES:
            constants = state.left if side is self.original else state.right
            target = None if facts.effect else side.decided(point, constants)
            if target is not None:
                self.deciding.update(dict.fromkeys(sorted(facts.reads)))
            if side is self.original and facts.reads & state.compared:
                state.leftover = True
            return None if target is None else _Point(target, 0)
        if facts.effect or not facts.writes:
            return None
        state.unshare()
        constants = state.left if side is self.original else state.right
        compared = _condition(insn, constants)
        self._apply(side, point, constants)
        if side is self.original:
            self._track_result(state, point)
            self._track_condition(state, point, compared)
        for byte in facts.writes:
            known = state.left.get(byte)
            if known is not None and known == state.right.get(byte):
                state.different.discard(byte)
            else:
                state.different.add(byte)
        return _Point(point.block, point.index + 1)

    def _appears_ahead(
        self, state: _State, side: _Side, point: _Point, text: str,
    ) -> bool:
        """Whether ``text`` follows on ``side`` after skippable instructions."""

        trial = state.copy()
        for _ in range(LOOKAHEAD):
            following = self._one_sided(trial, side, point)
            if following is None:
                return False
            settled = side.settle(following)
            if settled is None:
                return False
            if side.facts(settled).text == text:
                return True
            point = settled
        return False

    def _both(self, state: _State) -> list[_State]:
        """Perform the same instruction on both sides."""

        left, right = state.original, state.rewritten
        insn, facts = self.original.insn(left), self.original.facts(left)
        depends = bool(facts.reads & state.different) or (
            facts.loads and bool(self.reachable_by_pointer & state.different)
        )
        if insn.kind in _BRANCHES or facts.effect:
            if depends:
                raise _Mismatch("depends on a value that differs")
        if insn.kind in _BRANCHES:
            arms = self.original.arms(left)
            other = dict(self.rewritten.arms(right))
            if {label for label, _ in arms} != set(other):
                raise _Mismatch("switch cases differ")
            chosen = self.original.decided(left, state.left)
            following = []
            for label, target in arms:
                if chosen is not None and target != chosen:
                    continue
                item = state.copy()
                item.original = _Point(target, 0)
                item.rewritten = _Point(other[label], 0)
                following.append(item)
            return following
        state.unshare()
        compared = _condition(insn, state.left)
        self._apply(self.original, left, state.left)
        self._track_result(state, left)
        self._track_condition(state, left, compared)
        self._apply(self.rewritten, right, state.right)
        for byte in facts.writes:
            if depends and state.left.get(byte) is None:
                state.different.add(byte)
            elif depends and state.left.get(byte) != state.right.get(byte):
                state.different.add(byte)
            else:
                state.different.discard(byte)
        state.original = _Point(left.block, left.index + 1)
        state.rewritten = _Point(right.block, right.index + 1)
        return [state]

    def advance(self, state: _State) -> list[_State]:
        """Walk until the rewritten side enters another block or both exit."""

        for _ in range(MAX_SILENT_STEPS):
            self.at = state
            left = self.original.settle(state.original)
            right = self.rewritten.settle(state.rewritten)
            if left is not None:
                state.original = left
            if right is not None:
                entered = right.block != state.rewritten.block or (
                    right.index < state.rewritten.index
                )
                state.rewritten = right
                if entered:
                    return [state]
            if left is None and right is None:
                if self._result_differs(state):
                    raise _Mismatch("the function result may differ")
                return []
            if left is not None and right is not None:
                wanted = self.rewritten.facts(right).text
                own = self.original.facts(left).text
                if wanted == own:
                    state.matched = True
                    branches = self.original.insn(left).kind in _BRANCHES
                    following = self._both(state)
                    if branches:
                        return following
                    state = following[0]
                    continue
                replaced = self._replaced_condition(state, left, right)
                if replaced is not None:
                    return replaced
                skip_original = self._appears_ahead(
                    state, self.original, left, wanted,
                ) or not self._appears_ahead(state, self.rewritten, right, own)
            else:
                skip_original = left is not None
            for side_is_original in (skip_original, not skip_original):
                side = self.original if side_is_original else self.rewritten
                point = left if side_is_original else right
                if point is None:
                    continue
                following = self._one_sided(state, side, point)
                if following is None:
                    continue
                if side_is_original:
                    state.original = following
                else:
                    state.rewritten = following
                    if following.index == 0:
                        return [state]
                break
            else:
                raise _Mismatch("the two sides do different things")
        raise _Mismatch("no progress")


def _reachable(graph: FlowGraph) -> set[int]:
    pending, reached = [graph.entry_serial], {graph.entry_serial}
    while pending:
        for target in graph.blocks[pending.pop()].succs:
            if target not in reached:
                reached.add(target)
                pending.append(target)
    return reached


def _revived_block(original: FlowGraph, rewritten: FlowGraph) -> int | None:
    """Return a block with code that only the rewrite can reach, if any.

    The decompiler drops the edges of an indirect jump that it cannot resolve.
    The handlers behind it are then unreachable until a rewrite connects them.
    """

    known = _reachable(original)
    for serial in sorted(_reachable(rewritten) - known):
        before = original.blocks.get(serial)
        if (
            before is not None and before.insn_snapshots
            and before.start_ea == rewritten.blocks[serial].start_ea
        ):
            return serial
    return None


def _describe(side: _Side, point: _Point) -> tuple[int | None, str]:
    settled = side.settle(point)
    if settled is None:
        return None, "exit"
    insn = side.insn(settled)
    return insn.ea, f"block {settled.block}: {insn.display_text[:120]}"


def walk_rewrite_in_lockstep(
    original: FlowGraph, rewritten: FlowGraph, *,
    result_registers: frozenset[int],
    spoiled_registers: frozenset[int] | None = None,
) -> LockstepResult:
    """Return whether ``rewritten`` provably behaves like ``original``.

    ``result_registers`` lists the register bytes that hold the function result.
    ``spoiled_registers`` lists those that a call may change; ``None`` means any.
    """

    revived = _revived_block(original, rewritten)
    if revived is not None:
        return LockstepResult(
            False, f"the original graph has no path to block {revived}",
            comparable=False,
        )
    lockstep = _Lockstep(original, rewritten, result_registers, spoiled_registers)
    queue = deque([(0, _State(
        _Point(original.entry_serial, 0), _Point(rewritten.entry_serial, 0),
        {}, {}, set(),
    ))])
    seen: dict[tuple[_Point, _Point], list[tuple[int, _State]]] = {}
    # Steps between recorded states that matched no instruction.
    idle: dict[int, list[int]] = {}
    visited = 0
    try:
        while queue:
            source, state = queue.popleft()
            known = seen.setdefault((state.original, state.rewritten), [])
            matched, state.matched = state.matched, False
            node = next(
                (number for number, item in known if _covers(item, state)), None,
            )
            if node is None:
                merged: frozenset[int] = frozenset()
                if len(known) >= MAX_PATH_VARIANTS:
                    state, merged = _join(
                        state,
                        lockstep._similar(state, [item for _, item in known]),
                    )
                visited += 1
                node = visited
                recorded = state.copy()
                recorded.merged = merged
                known.append((node, recorded))
                queue.extend((node, item) for item in lockstep.advance(state))
            if not matched:
                idle.setdefault(source, []).append(node)
        if _has_cycle(idle):
            raise _Mismatch("one side can loop without the other")
    except _Mismatch as mismatch:
        at = lockstep.at
        try:
            left_ea, left = _describe(lockstep.original, at.original)
            right_ea, right = _describe(lockstep.rewritten, at.rewritten)
        except _Mismatch:
            left_ea = right_ea = None
            left = right = "?"
        return LockstepResult(
            False, f"{mismatch} (original {left}; rewritten {right})",
            original_ea=left_ea, rewritten_ea=right_ea, visited=visited,
        )
    return LockstepResult(True, visited=visited)


def _has_cycle(edges: dict[int, list[int]]) -> bool:
    done: set[int] = set()
    for root in edges:
        path: list[tuple[int, Iterator[int]]] = [(root, iter(edges[root]))]
        active = {root}
        while path and root not in done:
            node, following = path[-1]
            target = next(following, None)
            if target is None:
                active.discard(node)
                done.add(node)
                path.pop()
            elif target in active:
                return True
            elif target not in done:
                active.add(target)
                path.append((target, iter(edges.get(target, ()))))
    return False


def _covers(known: _State, state: _State) -> bool:
    """Whether everything assumed at ``known`` also holds in ``state``."""

    telling = known.telling
    if telling is not None and state.left.get(telling) != known.left[telling]:
        return False
    if not (
        state.leftover >= known.leftover
        and state.compared >= known.compared
        and state.different <= known.different
        and known.conditions.items() <= state.conditions.items()
    ):
        return False
    if not known.left.items() <= state.left.items():
        known.telling = next(
            byte for byte, value in reversed(known.left.items())
            if state.left.get(byte) != value
        )
        return False
    return known.right.items() <= state.right.items()


def _common(first: dict, second: dict) -> dict:
    """Return the entries that both dictionaries have.  No value is ``None``."""

    if first is second:
        return first
    return {key: value for key, value in first.items() if second.get(key) == value}


def _join(state: _State, known: list[_State]) -> tuple[_State, frozenset[int]]:
    """Merge ``state`` with recorded states; also return which ones it includes.

    The newest go first: they often include most of the older ones already.
    """

    joined = state.copy()
    included: set[int] = set()
    for item in reversed(known):
        if id(item) in included:
            continue
        joined.left = _common(joined.left, item.left)
        joined.right = _common(joined.right, item.right)
        joined.different = joined.different | item.different
        joined.leftover &= item.leftover
        joined.compared &= item.compared
        joined.conditions = _common(joined.conditions, item.conditions)
        included.add(id(item))
        included |= item.merged
    return joined, frozenset(included)
