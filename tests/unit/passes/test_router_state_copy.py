"""Moving a state-to-register copy out of a comparison router."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from d810.analyses.value_flow.router_state_copy import (
    RouterAccess,
    find_router_state_copies,
    live_router_leaves,
)
from d810.ir.flowgraph import (
    BlockSnapshot,
    FlowGraph,
    InsnKind,
    InsnSnapshot,
    MopSnapshot,
    OperandKind,
)
from d810.passes.router_state_copy import (
    ROUTER_STATE_COPY_EVIDENCE_METADATA_KEY,
    RouterStateCopyEvidence,
    RouterStateCopyStrategy,
)
from d810.transforms.graph_modification import InsertBlock, RemoveInstruction
from d810.transforms.materialization_payload import (
    CapturedBlockBody,
    CapturedBlockBodySummary,
)

STATE = 0x28
RESULT = 8

ENTRY, INIT, HEAD, LOW, HIGH, WORK, STEP, FINISH, LEAVE, STOP = range(10)


def _reg(register: int, size: int = 4) -> MopSnapshot:
    return MopSnapshot(t=1, size=size, reg=register, kind=OperandKind.REGISTER)


def _stack(offset: int, size: int = 4) -> MopSnapshot:
    return MopSnapshot(t=5, size=size, stkoff=offset, kind=OperandKind.STACK)


def _number(value: int, size: int = 4) -> MopSnapshot:
    return MopSnapshot(t=2, size=size, value=value, kind=OperandKind.NUMBER)


def _mov(ea: int, source: MopSnapshot, target: MopSnapshot, **extra) -> InsnSnapshot:
    return InsnSnapshot(
        opcode=4, ea=ea, operands=(), l=source, d=target, kind=InsnKind.MOV, **extra
    )


def _jump(ea: int, left: MopSnapshot, value: int, taken: int) -> InsnSnapshot:
    return InsnSnapshot(
        opcode=43,
        ea=ea,
        operands=(),
        l=left,
        r=_number(value),
        d=MopSnapshot(t=7, block_ref=taken, kind=OperandKind.BLOCK),
        kind=InsnKind.EQUALITY_JUMP,
        is_conditional_jump=True,
    )


def _graph(
    instructions: dict[int, tuple[InsnSnapshot, ...]] | None = None,
    edges: dict[int, tuple[int, ...]] | None = None,
) -> FlowGraph:
    """A three-way router whose leaves are three loop bodies and one way out.

    ``FINISH`` picks the final state.  The way out returns ``RESULT``, which
    only the copy in ``HEAD`` defines.
    """
    state = _stack(STATE)
    code = {
        ENTRY: (),
        INIT: (_mov(0x10, _number(0x11), state),),
        HEAD: (_mov(0x20, state, _reg(RESULT)), _jump(0x24, state, 0x30, HIGH)),
        LOW: (_jump(0x34, state, 0x22, LEAVE),),
        HIGH: (_jump(0x44, state, 0x44, STEP),),
        WORK: (_mov(0x50, _number(0x44), state),),
        STEP: (_mov(0x60, _number(0x55), state),),
        FINISH: (_mov(0x70, _number(0x22), state),),
        LEAVE: (),
        STOP: (),
    }
    successors = {
        ENTRY: (INIT,),
        INIT: (HEAD,),
        HEAD: (LOW, HIGH),
        LOW: (WORK, LEAVE),
        HIGH: (FINISH, STEP),
        WORK: (HEAD,),
        STEP: (HEAD,),
        FINISH: (HEAD,),
        LEAVE: (STOP,),
        STOP: (),
    }
    code.update(instructions or {})
    successors.update(edges or {})
    predecessors: dict[int, list[int]] = {serial: [] for serial in successors}
    for source, targets in successors.items():
        for target in targets:
            predecessors[target].append(source)
    return FlowGraph(
        blocks={
            serial: BlockSnapshot(
                serial=serial,
                block_type=1,
                succs=successors[serial],
                preds=tuple(predecessors[serial]),
                flags=0,
                start_ea=0x1000 + serial * 0x10,
                insn_snapshots=code[serial],
            )
            for serial in successors
        },
        entry_serial=ENTRY,
        func_ea=0x1000,
    )


def _access(
    reads=(), writes=(), partial_writes=(), state_changes=()
) -> RouterAccess:
    return RouterAccess(
        may_read=frozenset(reads),
        may_write=frozenset(writes) | frozenset(partial_writes) | {HEAD},
        must_write=frozenset(writes) | {HEAD},
        state_may_change=frozenset(state_changes) | {INIT, WORK, STEP, FINISH},
    )


HANDLERS_OVERWRITE = _access(writes={WORK, STEP, FINISH})


def _only(graph: FlowGraph):
    copies = find_router_state_copies(graph)
    assert len(copies) == 1
    return copies[0]


def test_finds_the_copy_the_router_and_its_leaves():
    copy = _only(_graph())
    assert copy.head_serial == HEAD
    assert copy.ordinal == 0
    assert copy.register == RESULT
    assert copy.size == 4
    assert copy.router == frozenset({HEAD, LOW, HIGH})
    assert copy.leaves == (WORK, STEP, FINISH, LEAVE)


def _widened_graph(compared: MopSnapshot) -> FlowGraph:
    """The same router with a zero-extending copy, comparing ``compared``."""
    state = _stack(STATE)
    widen = InsnSnapshot(
        opcode=9, ea=0x20, operands=(), l=state, d=_reg(RESULT, 8), kind=InsnKind.XDU
    )
    return _graph(
        {
            HEAD: (widen, _jump(0x24, state, 0x30, HIGH)),
            LOW: (_jump(0x34, compared, 0x22, LEAVE),),
            HIGH: (_jump(0x44, compared, 0x44, STEP),),
        }
    )


@pytest.mark.parametrize(
    ("compared", "used"), [(_stack(STATE), False), (_reg(RESULT), True)]
)
def test_finds_a_zero_extending_copy(compared, used):
    copy = _only(_widened_graph(compared))
    assert copy.router == frozenset({HEAD, LOW, HIGH})
    assert copy.size == 8
    assert copy.used_by_router is used


def test_a_copy_that_the_router_compares_stays_in_the_head():
    graph = _widened_graph(_reg(RESULT))
    assert _plan(graph, HANDLERS_OVERWRITE) == [
        InsertBlock(
            pred_serial=LEAVE,
            succ_serial=STOP,
            old_target_serial=STOP,
            captured_body=BODY,
        )
    ]
    assert _plan(graph, _access(writes={LEAVE})) is None


def test_register_is_live_only_where_it_reaches_the_function_end():
    graph = _graph()
    assert live_router_leaves(graph, _only(graph), HANDLERS_OVERWRITE) == (LEAVE,)


def test_going_around_the_loop_does_not_make_the_register_live():
    """The head writes the register again before anything can read it."""
    graph = _graph()
    assert live_router_leaves(graph, _only(graph), _access()) == (LEAVE,)


def test_a_possible_read_in_a_loop_body_is_live():
    graph = _graph()
    leaves = live_router_leaves(graph, _only(graph), _access(reads={STEP}))
    assert leaves == (STEP, LEAVE)


def test_an_overwritten_register_is_dead_at_the_function_end():
    graph = _graph()
    assert live_router_leaves(graph, _only(graph), _access(writes={LEAVE})) == ()


def _state(size: int = 4) -> MopSnapshot:
    return _stack(STATE, size)


@pytest.mark.parametrize(
    ("instructions", "edges"),
    [
        pytest.param(
            {LOW: (_jump(0x34, _reg(RESULT + 8), 0x22, LEAVE),)},
            {},
            id="router-reads-another-register",
        ),
        pytest.param(
            {LOW: (_mov(0x30, _number(1), _state()), _jump(0x34, _state(), 2, LEAVE))},
            {},
            id="router-changes-the-state",
        ),
        pytest.param({}, {INIT: (LOW,)}, id="router-entered-past-the-copy"),
        pytest.param(
            {
                HEAD: (
                    _mov(0x20, _stack(STATE, 8), _reg(RESULT, 8)),
                    _jump(0x24, _state(), 0x30, HIGH),
                )
            },
            {},
            id="copy-is-wider-than-the-comparison",
        ),
        pytest.param(
            {
                HEAD: (
                    _mov(0x20, _stack(STATE + 4), _reg(RESULT)),
                    _jump(0x24, _state(), 0x30, HIGH),
                )
            },
            {},
            id="copy-of-another-cell",
        ),
        pytest.param(
            {
                HEAD: (
                    _mov(0x1C, _number(1), _stack(0x80)),
                    _mov(0x20, _state(), _reg(RESULT)),
                    _jump(0x24, _state(), 0x30, HIGH),
                )
            },
            {},
            id="head-does-something-else",
        ),
        pytest.param(
            {},
            {WORK: (STOP,), STEP: (STOP,), FINISH: (STOP,)},
            id="no-loop",
        ),
    ],
)
def test_other_shapes_are_not_router_copies(instructions, edges):
    assert find_router_state_copies(_graph(instructions, edges)) == ()


def test_a_compiler_fact_in_the_router_is_not_an_instruction():
    fact = _mov(0x30, _number(1), _reg(RESULT), is_assert=True)
    graph = _graph({LOW: (fact, _jump(0x34, _state(), 0x22, LEAVE))})
    assert _only(graph).router == frozenset({HEAD, LOW, HIGH})


BODY = CapturedBlockBody(
    backend_id="test",
    capture_id="copy",
    summary=CapturedBlockBodySummary(source_blocks=(HEAD,), instruction_count=1),
    payload=("copy",),
)


def _plan(graph: FlowGraph, access: RouterAccess, body=BODY):
    copy = _only(graph)
    evidence = RouterStateCopyEvidence(copy=copy, access=access, body=body)
    with_evidence = FlowGraph(
        blocks=graph.blocks,
        entry_serial=graph.entry_serial,
        func_ea=graph.func_ea,
        metadata={ROUTER_STATE_COPY_EVIDENCE_METADATA_KEY: (evidence,)},
    )
    strategy = RouterStateCopyStrategy()
    snapshot = SimpleNamespace(flow_graph=with_evidence)
    fragment = strategy.plan(snapshot)
    assert strategy.is_applicable(snapshot) == (fragment is not None)
    return None if fragment is None else fragment.modifications


def test_a_live_register_is_first_written_behind_the_live_leaf():
    """The head keeps its copy, so this step is correct on its own."""
    assert _plan(_graph(), HANDLERS_OVERWRITE) == [
        InsertBlock(
            pred_serial=LEAVE,
            succ_serial=STOP,
            old_target_serial=STOP,
            captured_body=BODY,
        )
    ]


def test_a_dead_copy_is_removed():
    assert _plan(_graph(), _access(writes={LEAVE})) == [
        RemoveInstruction(
            block_serial=HEAD,
            block_start_ea=0x1000 + HEAD * 0x10,
            insn_ea=0x20,
            ordinal=0,
            opcode=4,
            destination_kind="register",
            destination_id=RESULT,
            destination_size=4,
        )
    ]


@pytest.mark.parametrize(
    ("access", "edges"),
    [
        pytest.param(_access(reads={LEAVE}), {}, id="leaf-reads-the-register"),
        pytest.param(
            _access(partial_writes={LEAVE}), {}, id="leaf-writes-part-of-the-register"
        ),
        pytest.param(_access(state_changes={LEAVE}), {}, id="leaf-changes-the-state"),
        pytest.param(
            _access(), {INIT: (HEAD, LEAVE)}, id="leaf-also-reached-around-the-router"
        ),
        pytest.param(_access(), {LEAVE: (STOP, WORK)}, id="leaf-branches"),
        pytest.param(_access(), {LEAVE: ()}, id="leaf-ends-the-function"),
        pytest.param(_access(reads={STEP}), {}, id="one-live-leaf-of-two-is-unusable"),
    ],
)
def test_a_live_copy_that_cannot_move_everywhere_stays(access, edges):
    assert _plan(_graph(edges=edges), access) is None


def test_a_live_register_needs_a_captured_copy():
    assert _plan(_graph(), HANDLERS_OVERWRITE, body=None) is None


def test_no_evidence_means_no_plan():
    strategy = RouterStateCopyStrategy()
    snapshot = SimpleNamespace(flow_graph=_graph())
    assert not strategy.is_applicable(snapshot)
    assert strategy.plan(snapshot) is None
