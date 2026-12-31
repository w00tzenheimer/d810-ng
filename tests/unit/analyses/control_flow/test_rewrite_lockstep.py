"""Tests for the side-by-side comparison of a graph with its rewrite."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from d810.analyses.control_flow import rewrite_lockstep
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.ir.semantics import PredicateKind

Blocks = dict[int, tuple[list[InsnSnapshot], tuple[int, ...]]]

STATE_OFFSET = 0x20


RESULT = frozenset(range(8, 16))


def walk_rewrite_in_lockstep(
    original: FlowGraph, rewritten: FlowGraph, *,
    result_registers: frozenset[int] = RESULT,
    spoiled_registers: frozenset[int] | None = None,
) -> rewrite_lockstep.LockstepResult:
    return rewrite_lockstep.walk_rewrite_in_lockstep(
        original, rewritten, result_registers=result_registers,
        spoiled_registers=spoiled_registers,
    )


def num(value: int, size: int = 4) -> MopSnapshot:
    return MopSnapshot(kind=OperandKind.NUMBER, value=value, size=size)


def var(offset: int, size: int = 4) -> MopSnapshot:
    return MopSnapshot(kind=OperandKind.STACK, stkoff=offset, size=size)


def reg(number: int, size: int = 8) -> MopSnapshot:
    return MopSnapshot(kind=OperandKind.REGISTER, reg=number, size=size)


STATE = var(STATE_OFFSET)
ARGUMENT = var(0x100)
RAX = reg(8)


def show(operand: MopSnapshot | None) -> str:
    if operand is None:
        return ""
    if operand.kind is OperandKind.NUMBER:
        return f"#{operand.value:#x}.{operand.size}"
    if operand.kind is OperandKind.STACK:
        return f"%var_{operand.stkoff:X}.{operand.size}"
    if operand.kind is OperandKind.REGISTER:
        return f"r{operand.reg}.{operand.size}"
    if operand.kind is OperandKind.BLOCK:
        return f"@{operand.block_ref}"
    if operand.kind is OperandKind.SUBINSN:
        return f"[ds:{show(operand.sub_r)}].{operand.size}"
    return ",".join(show(argument) for argument in operand.args)


def insn(
    kind: InsnKind, left: MopSnapshot, right: MopSnapshot | None = None,
    dest: MopSnapshot | None = None, name: str = "", **fields: object,
) -> InsnSnapshot:
    text = f"{name or kind.value} {show(left)}, {show(right)}, {show(dest)}"
    return InsnSnapshot(
        opcode=-1, ea=0x1000, operands=(), display_text=text,
        l=left, r=right, d=dest, kind=kind, **fields,
    )


def mov(source: MopSnapshot, dest: MopSnapshot) -> InsnSnapshot:
    kind = InsnKind.MOV if source.size == dest.size else InsnKind.XDU
    return insn(kind, source, dest=dest)


def add(left: MopSnapshot, right: MopSnapshot, dest: MopSnapshot) -> InsnSnapshot:
    return insn(InsnKind.ADD, left, right, dest)


def call(name: str, *arguments: MopSnapshot) -> InsnSnapshot:
    listed = MopSnapshot(kind=OperandKind.ARG_LIST, args=arguments)
    return insn(InsnKind.CALL, listed, name=f"call {name}", is_call=True)


def jump_if_equal(left: MopSnapshot, value: int, target: int) -> InsnSnapshot:
    return insn(
        InsnKind.EQUALITY_JUMP, left, num(value, left.size),
        MopSnapshot(kind=OperandKind.BLOCK, block_ref=target),
        predicate_kind=PredicateKind.EQ, compare_width=left.size,
        is_conditional_jump=True,
    )


def graph(blocks: Blocks) -> FlowGraph:
    return FlowGraph(
        blocks={
            serial: BlockSnapshot(
                serial=serial, block_type=1, succs=succs,
                preds=tuple(
                    other for other, (_, targets) in blocks.items()
                    if serial in targets
                ),
                flags=0, start_ea=0x1000 + serial, insn_snapshots=tuple(insns),
            )
            for serial, (insns, succs) in blocks.items()
        },
        entry_serial=0, func_ea=0x1000,
    )


def flattened(
    first: list[InsnSnapshot], second: list[InsnSnapshot],
    *, prepare: list[InsnSnapshot], last: list[InsnSnapshot] | None = None,
) -> FlowGraph:
    """``first; second; last`` behind a dispatcher that starts with ``prepare``."""

    return graph({
        0: ([mov(num(1), STATE)], (1,)),
        1: ([*prepare, jump_if_equal(STATE, 1, 3)], (2, 3)),
        2: ([jump_if_equal(STATE, 2, 4)], (5, 4)),
        3: ([*first, mov(num(2), STATE)], (1,)),
        4: ([*second, mov(num(3), STATE)], (1,)),
        5: (last or [], ()),
    })


def straight(*instructions: InsnSnapshot) -> FlowGraph:
    return graph({0: (list(instructions), (1,)), 1: ([], ())})


COPY = [mov(STATE, RAX)]


def test_removed_dispatcher_is_equal() -> None:
    result = walk_rewrite_in_lockstep(
        flattened([call("a")], [call("b")], prepare=[]),
        straight(call("a"), call("b")),
    )
    assert result.accepted, result.reason


@pytest.mark.parametrize(
    "rewritten",
    [
        straight(call("b"), call("a")),
        straight(call("a")),
        straight(call("a"), call("b"), call("b")),
        straight(call("a"), call("c")),
        straight(),
    ],
    ids=["swapped", "dropped", "repeated", "other", "empty"],
)
def test_changed_calls_are_found(rewritten: FlowGraph) -> None:
    original = flattened([call("a")], [call("b")], prepare=[])
    assert not walk_rewrite_in_lockstep(original, rewritten).accepted


def test_call_argument_that_lost_its_value_is_found() -> None:
    local = var(0x40)
    original = flattened(
        [add(ARGUMENT, num(1), local)], [call("use", local)], prepare=[],
    )
    kept = straight(add(ARGUMENT, num(1), local), call("use", local))
    lost = straight(call("use", local))
    assert walk_rewrite_in_lockstep(original, kept).accepted
    assert not walk_rewrite_in_lockstep(original, lost).accepted


def test_swapped_branch_targets_are_found() -> None:
    def choose(when_equal: int, otherwise: int) -> FlowGraph:
        return graph({
            0: ([jump_if_equal(ARGUMENT, 0, when_equal)], (otherwise, when_equal)),
            1: ([call("a")], (3,)),
            2: ([call("b")], (3,)),
            3: ([], ()),
        })

    assert walk_rewrite_in_lockstep(choose(1, 2), choose(1, 2)).accepted
    assert not walk_rewrite_in_lockstep(choose(1, 2), choose(2, 1)).accepted


def _switch(cases: dict[int, str], *, first: int = 1) -> FlowGraph:
    """Switch on the argument; each case calls a function in its own block."""

    targets = {value: first + number for number, value in enumerate(cases)}
    end = first + len(cases)
    listed = ", ".join(f"{value} => {target}" for value, target in targets.items())
    jump = InsnSnapshot(
        opcode=-1, ea=0x1000, operands=(),
        display_text=f"jtbl {show(ARGUMENT)}, {{{listed}, def => {end}}}",
        l=ARGUMENT, kind=InsnKind.TABLE_JUMP,
        r=MopSnapshot(kind=OperandKind.CASE_LIST, switch_cases=(
            *(((value,), target) for value, target in targets.items()), ((), end),
        )),
    )
    return graph({
        0: ([jump], (*targets.values(), end)),
        **{targets[value]: ([call(name)], (end,)) for value, name in cases.items()},
        end: ([], ()),
    })


def test_switch_may_have_renumbered_targets() -> None:
    result = walk_rewrite_in_lockstep(
        _switch({3: "a", 4: "b"}), _switch({3: "a", 4: "b"}, first=11),
    )
    assert result.accepted, result.reason


@pytest.mark.parametrize(
    "cases",
    [{3: "b", 4: "a"}, {3: "a", 5: "b"}, {3: "a"}, {3: "a", 4: "b", 5: "c"}],
    ids=["swapped", "other value", "lost case", "extra case"],
)
def test_changed_switch_is_found(cases: dict[int, str]) -> None:
    original = _switch({3: "a", 4: "b"})
    assert not walk_rewrite_in_lockstep(original, _switch(cases)).accepted


def test_graph_without_the_edges_of_an_indirect_jump_is_not_comparable() -> None:
    original = graph({
        0: ([mov(num(1), STATE)], (1,)),
        1: ([], (1,)),
        2: ([call("a")], (1,)),
        3: ([], ()),
    })
    rewritten = graph({
        0: ([mov(num(1), STATE)], (2,)),
        1: ([], (1,)),
        2: ([call("a")], (3,)),
        3: ([], ()),
    })
    result = walk_rewrite_in_lockstep(original, rewritten)
    assert not result.accepted and not result.comparable
    dropped = walk_rewrite_in_lockstep(rewritten, straight())
    assert not dropped.accepted and dropped.comparable


def test_endless_loop_must_stay() -> None:
    """A loop that never ends is behavior even if it does nothing."""

    original = graph({
        0: ([mov(num(1), STATE)], (1,)),
        1: ([jump_if_equal(STATE, 1, 2)], (3, 2)),
        2: ([mov(num(1), STATE)], (1,)),
        3: ([], ()),
    })
    assert not walk_rewrite_in_lockstep(original, straight()).accepted
    assert not walk_rewrite_in_lockstep(straight(), original).accepted


@pytest.mark.parametrize(
    "prepare",
    [COPY, [add(var(STATE_OFFSET, 8), num(0x1234, 8), RAX)]],
    ids=["copy", "subtraction"],
)
def test_old_state_in_the_result_register_is_ignored(
    prepare: list[InsnSnapshot],
) -> None:
    result = walk_rewrite_in_lockstep(
        flattened([call("a")], [call("b")], prepare=prepare),
        straight(call("a"), call("b")),
    )
    assert result.accepted, result.reason


def test_result_set_after_the_dispatcher_must_stay() -> None:
    """Returning the state on purpose is not a leftover."""

    original = flattened([call("a")], [call("b")], prepare=COPY, last=COPY)
    body = (call("a"), call("b"))
    assert not walk_rewrite_in_lockstep(original, straight(*body)).accepted
    kept = straight(*body, mov(num(3), STATE), *COPY)
    assert walk_rewrite_in_lockstep(original, kept).accepted


def test_dispatcher_value_built_from_an_argument_must_stay() -> None:
    """Only a value made from the state alone says nothing to a caller."""

    original = flattened(
        [call("a")], [call("b")], prepare=[add(STATE, ARGUMENT, RAX)],
    )
    rewritten = straight(call("a"), call("b"))
    assert not walk_rewrite_in_lockstep(original, rewritten).accepted


def test_result_tested_outside_a_loop_must_stay() -> None:
    """Without a loop there is no dispatcher, so the value is a real result."""

    original = graph({
        0: ([mov(num(1), STATE), *COPY, jump_if_equal(STATE, 1, 2)], (1, 2)),
        1: ([call("a")], (2,)),
        2: ([], ()),
    })
    assert not walk_rewrite_in_lockstep(original, straight()).accepted


@pytest.mark.parametrize(
    "value",
    [mov(num(7, 8), RAX), mov(ARGUMENT, RAX), add(ARGUMENT, STATE, RAX)],
    ids=["constant", "argument", "two-variables"],
)
def test_result_set_by_a_handler_must_stay(value: InsnSnapshot) -> None:
    original = flattened([call("a")], [value], prepare=[])
    assert walk_rewrite_in_lockstep(
        original, straight(call("a"), mov(num(2), STATE), value),
    ).accepted
    assert not walk_rewrite_in_lockstep(original, straight(call("a"))).accepted


def test_result_is_not_checked_for_a_function_without_one() -> None:
    original = flattened([call("a")], [mov(num(7, 8), RAX)], prepare=[])
    rewritten = straight(call("a"))
    assert walk_rewrite_in_lockstep(
        original, rewritten, result_registers=frozenset(),
    ).accepted


@pytest.mark.parametrize("real_result", [False, True])
def test_many_paths_with_and_without_an_old_state(real_result: bool) -> None:
    """Merging paths keeps equal results apart from leftover ones."""

    bits = 7

    def build(dispatcher: bool) -> FlowGraph:
        blocks: Blocks = {}
        for bit in range(bits):
            base = 3 * bit
            source, dest = var(0x200 + 8 * bit), var(0x300 + 8 * bit)
            blocks[base] = ([jump_if_equal(source, 0, base + 2)], (base + 1, base + 2))
            blocks[base + 1] = ([mov(num(1), dest)], (base + 3,))
            blocks[base + 2] = ([mov(num(2), dest)], (base + 3,))
        fork = 3 * bits
        # Every path ends with the same state, so only the result tells them apart.
        blocks[fork] = ([jump_if_equal(ARGUMENT, 0, 45)], (40, 45))
        blocks[45] = ([mov(num(2), STATE)], (50,))
        blocks[40] = ([mov(num(1 if dispatcher else 2), STATE)], (41,))
        if dispatcher:
            blocks[41] = ([*COPY, jump_if_equal(STATE, 1, 42)], (50, 42))
            blocks[42] = ([mov(num(2), STATE)], (41,))
        else:
            blocks[41] = ([], (50,))
        blocks[50] = ([call("end")], (51,))
        ending = [mov(ARGUMENT, RAX)] if real_result and dispatcher else []
        blocks[51] = ([call("later"), *ending], ())
        return graph(blocks)

    result = walk_rewrite_in_lockstep(
        build(True), build(False), spoiled_registers=frozenset(),
    )
    assert result.accepted is not real_result, result.reason


def test_every_result_register_is_checked() -> None:
    """A function may return a value outside the integer register."""

    other = reg(0x200)
    original = flattened([call("a")], [mov(ARGUMENT, other)], prepare=COPY)
    rewritten = straight(call("a"))
    assert walk_rewrite_in_lockstep(original, rewritten).accepted
    both = RESULT | frozenset(range(0x200, 0x208))
    assert not walk_rewrite_in_lockstep(
        original, rewritten, result_registers=both,
    ).accepted


def test_comparison_by_repeated_subtraction_is_ignored() -> None:
    steps = [mov(STATE, RAX), add(RAX, num(5, 8), RAX)]
    body = (call("a"), call("b"))
    original = flattened([call("a")], [call("b")], prepare=steps)
    assert walk_rewrite_in_lockstep(original, straight(*body)).accepted


def test_result_updated_in_a_loop_must_stay() -> None:
    """The register started with a real value, not with the state."""

    original = graph({
        0: ([mov(num(1), STATE), mov(num(9, 8), RAX)], (1,)),
        1: ([add(RAX, num(5, 8), RAX), jump_if_equal(RAX, 14, 2)], (3, 2)),
        2: ([call("a")], (1,)),
        3: ([], ()),
    })
    unspoiled = frozenset[int]()
    assert not walk_rewrite_in_lockstep(
        original, straight(call("a")), spoiled_registers=unspoiled,
    ).accepted


def test_state_in_a_register_survives_only_calls_that_keep_it() -> None:
    kept = reg(0x80, 4)

    original = graph({
        0: ([mov(num(1), kept)], (1,)),
        1: ([jump_if_equal(kept, 1, 2)], (3, 2)),
        2: ([mov(num(2), kept), call("a")], (1,)),
        3: ([call("b")], (4,)),
        4: ([], ()),
    })
    rewritten = straight(call("a"), call("b"))
    assert walk_rewrite_in_lockstep(
        original, rewritten, spoiled_registers=RESULT,
    ).accepted
    assert not walk_rewrite_in_lockstep(original, rewritten).accepted


def test_many_paths_keep_the_state_that_decides_the_next_step() -> None:
    """Two states reach the dispatcher on more paths than are kept apart."""

    bits = 7

    def build(dispatcher: bool) -> FlowGraph:
        blocks: Blocks = {}
        for bit in range(bits):
            base = 3 * bit
            source, dest = var(0x200 + 8 * bit), var(0x300 + 8 * bit)
            blocks[base] = ([jump_if_equal(source, 0, base + 2)], (base + 1, base + 2))
            blocks[base + 1] = ([mov(num(1), dest)], (base + 3,))
            blocks[base + 2] = ([mov(num(2), dest)], (base + 3,))
        blocks[3 * bits] = ([jump_if_equal(ARGUMENT, 0, 41)], (40, 41))
        # Both states lead to the same handler, through different comparisons.
        blocks[40] = ([mov(num(1), STATE)], (50,))
        blocks[41] = ([mov(num(2), STATE)], (50,))
        if dispatcher:
            blocks[50] = ([jump_if_equal(STATE, 1, 60)], (51, 60))
            blocks[51] = ([jump_if_equal(STATE, 2, 60)], (52, 60))
            blocks[52] = ([], ())
            blocks[60] = ([call("a"), mov(num(3), STATE)], (50,))
        else:
            blocks[50] = ([], (60,))
            blocks[60] = ([call("a"), mov(num(3), STATE)], (61,))
            blocks[61] = ([], ())
        return graph(blocks)

    result = walk_rewrite_in_lockstep(build(True), build(False))
    assert result.accepted, result.reason


COUNT = var(0x40)
FLAG = var(0x50, 1)
POINTER = var(0x60, 8)


def load(pointer: MopSnapshot, size: int = 4) -> MopSnapshot:
    return MopSnapshot(
        kind=OperandKind.SUBINSN, size=size, sub_kind=InsnKind.LOAD,
        sub_l=reg(200, 2), sub_r=pointer,
    )


def point_to(local: MopSnapshot) -> InsnSnapshot:
    address = MopSnapshot(kind=OperandKind.ADDRESS, size=8, sub_l=local)
    return insn(InsnKind.MOV, address, dest=POINTER, name=f"mov &{show(local)}")


def below(left: MopSnapshot, right: MopSnapshot) -> InsnSnapshot:
    return insn(
        InsnKind.SET, left, right, FLAG, name="setb",
        predicate_kind=PredicateKind.ULT, compare_width=left.size,
    )


def jump_if_below(left: MopSnapshot, right: MopSnapshot, target: int) -> InsnSnapshot:
    return insn(
        InsnKind.COND_JUMP, left, right,
        MopSnapshot(kind=OperandKind.BLOCK, block_ref=target), name="jb",
        predicate_kind=PredicateKind.ULT, compare_width=left.size,
        is_conditional_jump=True,
    )


def jump_if_nested_below(
    left: MopSnapshot, right: MopSnapshot, target: int, *,
    predicate: PredicateKind = PredicateKind.NE, value: int = 0,
) -> InsnSnapshot:
    """Compare the result of ``left < right`` with ``value`` and branch."""

    nested = MopSnapshot(
        kind=OperandKind.SUBINSN, size=1, sub_kind=InsnKind.SET,
        sub_predicate_kind=PredicateKind.ULT, sub_l=left, sub_r=right,
    )
    return insn(
        InsnKind.COND_JUMP, nested, num(value, 1),
        MopSnapshot(kind=OperandKind.BLOCK, block_ref=target), name="nested",
        predicate_kind=predicate, compare_width=1, is_conditional_jump=True,
    )


def store(value: MopSnapshot, pointer: MopSnapshot) -> InsnSnapshot:
    return insn(InsnKind.STORE, value, reg(200, 2), pointer)


def choose(*before: InsnSnapshot, jump: InsnSnapshot) -> FlowGraph:
    """Call ``small`` in block 2, the target of ``jump``, and ``big`` otherwise."""

    return graph({
        0: ([*before, jump], (1, 2)),
        1: ([call("big")], (3,)),
        2: ([call("small")], (3,)),
        3: ([], ()),
    })


def stored(*before: InsnSnapshot) -> FlowGraph:
    """Like ``choose``, but block 1, where the flag is clear, is the target."""

    return graph({
        0: ([*before, jump_if_equal(FLAG, 0, 1)], (2, 1)),
        1: ([call("big")], (3,)),
        2: ([call("small")], (3,)),
        3: ([], ()),
    })


SETUP = (mov(ARGUMENT, COUNT), point_to(COUNT))
IS_SMALL = below(COUNT, num(100))
IS_SMALL_BEHIND_POINTER = below(load(POINTER), num(100))


@pytest.mark.parametrize("test", [IS_SMALL, IS_SMALL_BEHIND_POINTER])
@pytest.mark.parametrize("jump", [jump_if_below, jump_if_nested_below])
def test_branch_may_replace_a_stored_comparison(
    test: InsnSnapshot,
    jump: Callable[[MopSnapshot, MopSnapshot, int], InsnSnapshot],
) -> None:
    original = stored(*SETUP, test, mov(num(7), STATE))
    direct = choose(*SETUP, jump=jump(COUNT, num(100), 2))
    result = walk_rewrite_in_lockstep(original, direct)
    assert result.accepted, result.reason


@pytest.mark.parametrize(
    "jump",
    [
        jump_if_below(COUNT, num(101), 2),
        jump_if_below(COUNT, num(100), 1),
        jump_if_below(POINTER, num(100), 2),
        jump_if_below(var(0x44), num(100), 2),
        jump_if_equal(COUNT, 100, 2),
        jump_if_nested_below(COUNT, num(101), 2),
        jump_if_nested_below(COUNT, num(100), 1),
        jump_if_nested_below(COUNT, num(100), 2, predicate=PredicateKind.EQ),
        jump_if_nested_below(COUNT, num(100), 2, value=1),
    ],
    ids=[
        "other bound", "swapped", "pointer itself", "other variable", "other test",
        "nested other bound", "nested swapped", "nested is zero", "nested is not one",
    ],
)
def test_branch_must_perform_the_stored_comparison(jump: InsnSnapshot) -> None:
    original = stored(*SETUP, IS_SMALL_BEHIND_POINTER)
    assert not walk_rewrite_in_lockstep(original, choose(*SETUP, jump=jump)).accepted


@pytest.mark.parametrize(
    "change",
    [
        add(COUNT, num(1), COUNT),
        store(num(5), POINTER),
        store(num(5), ARGUMENT),
        call("change", POINTER),
        mov(var(0x104, 1), FLAG),
    ],
    ids=["variable", "through pointer", "through unknown pointer", "call", "flag"],
)
def test_stored_comparison_is_stale_after_a_change(change: InsnSnapshot) -> None:
    original = stored(*SETUP, IS_SMALL, change)
    direct = choose(*SETUP, change, jump=jump_if_below(COUNT, num(100), 2))
    assert not walk_rewrite_in_lockstep(original, direct).accepted


def test_stored_comparison_needs_the_same_variable_value() -> None:
    original = stored(mov(ARGUMENT, COUNT), IS_SMALL)
    kept = choose(mov(ARGUMENT, COUNT), jump=jump_if_below(COUNT, num(100), 2))
    lost = choose(jump=jump_if_below(COUNT, num(100), 2))
    assert walk_rewrite_in_lockstep(original, kept).accepted
    assert not walk_rewrite_in_lockstep(original, lost).accepted


@pytest.mark.parametrize("keeps_register", [True, False])
def test_stored_comparison_of_a_register_and_a_call(keeps_register: bool) -> None:
    register = reg(16, 4)
    original = stored(below(register, num(100)), call("a"))
    direct = choose(call("a"), jump=jump_if_below(register, num(100), 2))
    result = walk_rewrite_in_lockstep(
        original, direct,
        spoiled_registers=RESULT if keeps_register else RESULT | {16},
    )
    assert result.accepted is keeps_register


@pytest.mark.parametrize("variants", [1, 64], ids=["paths merged", "paths apart"])
@pytest.mark.parametrize("changed", [False, True])
def test_stored_comparison_must_hold_on_every_path(
    monkeypatch: pytest.MonkeyPatch, variants: int, changed: bool,
) -> None:
    monkeypatch.setattr(rewrite_lockstep, "MAX_PATH_VARIANTS", variants)
    late = [add(COUNT, num(1), COUNT)] if changed else [call("other")]

    def program(before: list[InsnSnapshot], *test: InsnSnapshot, first: int) -> FlowGraph:
        return graph({
            0: ([*before, jump_if_equal(ARGUMENT, 0, 2)], (1, 2)),
            1: ([call("a")], (3,)),
            2: (late, (3,)),
            3: ([*test], (9 - first, first)),
            4: ([call("big")], (6,)),
            5: ([call("small")], (6,)),
            6: ([], ()),
        })

    original = program([IS_SMALL], jump_if_equal(FLAG, 0, 4), first=4)
    direct = program([], jump_if_below(COUNT, num(100), 5), first=5)
    result = walk_rewrite_in_lockstep(original, direct)
    assert result.accepted is not changed, result.reason


def _pair(low: MopSnapshot, high: MopSnapshot) -> MopSnapshot:
    return MopSnapshot(
        kind=OperandKind.PAIR, sub_l=low, sub_r=high, size=low.size + high.size,
    )


LOW, HIGH = var(0x40), var(0x60)


@pytest.mark.parametrize("half", [LOW, HIGH], ids=["low", "high"])
def test_both_halves_of_a_pair_are_read(half: MopSnapshot) -> None:
    use = call("use", _pair(LOW, HIGH))
    prepare = {
        item.stkoff: add(ARGUMENT, num(item.stkoff), item) for item in (LOW, HIGH)
    }
    original = flattened(list(prepare.values()), [use], prepare=[])
    kept = straight(*prepare.values(), use)
    lost = straight(*(
        item for offset, item in prepare.items() if offset != half.stkoff
    ), use)
    assert walk_rewrite_in_lockstep(original, kept).accepted
    assert not walk_rewrite_in_lockstep(original, lost).accepted


@pytest.mark.parametrize("half", [LOW, HIGH], ids=["low", "high"])
def test_both_halves_of_a_pair_are_written(half: MopSnapshot) -> None:
    split = mov(var(0x100, 8), _pair(LOW, HIGH))
    original = flattened([split], [call("use", half)], prepare=[])
    assert walk_rewrite_in_lockstep(
        original, straight(split, call("use", half)),
    ).accepted
    assert not walk_rewrite_in_lockstep(
        original, straight(call("use", half)),
    ).accepted


def test_constant_written_to_a_pair_does_not_decide_a_branch() -> None:
    # Both halves are 1. Reading the bytes as if they were adjacent says that
    # the high half is 0, and would skip the call.
    split = mov(num(0x1_0000_0001, 8), _pair(LOW, HIGH))

    def choose(target: int) -> FlowGraph:
        return graph({
            0: ([split, jump_if_equal(HIGH, 0, target)], (1, target)),
            1: ([call("a")], (2,)),
            2: ([], ()),
            3: ([call("b")], (2,)),
        })

    assert not walk_rewrite_in_lockstep(choose(2), choose(3)).accepted
    skipped = graph({0: ([split], (1,)), 1: ([], ())})
    assert not walk_rewrite_in_lockstep(choose(2), skipped).accepted


@pytest.mark.parametrize("pair", [
    MopSnapshot(kind=OperandKind.PAIR, size=8),
    _pair(LOW, MopSnapshot(kind=OperandKind.UNKNOWN, size=4)),
], ids=["halves unknown", "one half unknown"])
def test_pair_that_cannot_be_read_is_refused(pair: MopSnapshot) -> None:
    for instruction in (call("use", pair), mov(var(0x100, 8), pair)):
        side = straight(instruction)
        assert not walk_rewrite_in_lockstep(side, side).accepted


def _state(left, right=None, different=()):
    point = rewrite_lockstep._Point(0, 0)
    return rewrite_lockstep._State(
        point, point, dict(left), dict(right or {}), set(different),
    )


@pytest.mark.parametrize("changed", ["original", "copy"])
def test_changing_a_state_leaves_its_copy_alone(changed):
    first = _state({1: 5}, {2: 6}, {3})
    second = first.copy()
    target, other = (first, second) if changed == "original" else (second, first)

    target.unshare()
    target.left[1] = 7
    target.right.clear()
    target.different.add(4)
    target.conditions[1] = None

    assert (other.left, other.right, other.different, other.conditions) == (
        {1: 5}, {2: 6}, {3}, {},
    )


def test_a_remembered_mismatch_does_not_hide_a_later_match():
    known = _state({1: 5, 2: 6})

    assert not rewrite_lockstep._covers(known, _state({1: 5, 2: 7}))
    assert known.telling == 2
    assert not rewrite_lockstep._covers(known, _state({1: 5}))
    assert not rewrite_lockstep._covers(known, _state({1: 4, 2: 6}))
    assert rewrite_lockstep._covers(known, _state({1: 5, 2: 6, 3: 0}))


def test_joining_through_an_earlier_join_gives_the_same_state():
    items = [
        _state({1: 1, 2: 2, 3: 3, 4: 4}, {1: 1, 5: 5}, {7}),
        _state({1: 1, 2: 2, 3: 0, 4: 4}, {1: 1, 5: 5}, {8}),
    ]
    earlier, merged = rewrite_lockstep._join(items[0], [items[1]])
    earlier.merged = merged
    state = _state({1: 1, 3: 3, 4: 4}, {1: 1}, {9})

    joined, included = rewrite_lockstep._join(state, [*items, earlier])

    assert (joined.left, joined.right, joined.different) == (
        {1: 1, 4: 4}, {1: 1}, {7, 8, 9},
    )
    assert included == {id(items[0]), id(items[1]), id(earlier)}
    assert state.left == {1: 1, 3: 3, 4: 4}


def test_register_and_stack_bytes_with_the_same_number_differ():
    register = MopSnapshot(kind=OperandKind.REGISTER, reg=8, size=4)
    stack = MopSnapshot(kind=OperandKind.STACK, stkoff=8, size=4)

    assert not (
        rewrite_lockstep._bytes_of(register) & rewrite_lockstep._bytes_of(stack)
    )
