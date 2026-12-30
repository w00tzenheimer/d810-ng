"""Compare a planned rewrite with the live function it is meant to replace."""

from __future__ import annotations

import ida_hexrays
import ida_ida
import ida_typeinf

from d810.analyses.control_flow.rewrite_lockstep import (
    LockstepResult,
    walk_rewrite_in_lockstep,
)
from d810.ir.flowgraph import FlowGraph, InsnKind
from d810.ir.semantics import CallKind
from d810.transforms.edit_simulator import project_instruction_edits
from d810.transforms.plan import PatchNopInstructions, PatchPlan

__all__ = [
    "compare_applied_rewrite",
    "compare_planned_rewrite",
    "registers_spoiled_by_calls",
    "result_registers",
]


def result_registers() -> frozenset[int]:
    """Return the micro-register bytes that may hold a function result.

    The declared type is often missing, so this covers integer and floating
    point results of the default calling convention.
    """

    # An 8-byte integer takes two registers on a 32-bit processor.
    found: set[int] = set()
    for base_type, size in (
        (ida_typeinf.BT_INT64, 8),
        (ida_typeinf.BT_FLOAT | ida_typeinf.BTMT_DOUBLE, 8),
    ):
        details = ida_typeinf.func_type_data_t()
        details.rettype = ida_typeinf.tinfo_t(base_type)
        details.set_cc(ida_ida.inf_get_callcnv())
        if not ida_typeinf.calc_retloc(details):
            continue
        location = details.retloc
        if location.is_reg1():
            start = ida_hexrays.reg2mreg(location.reg1())
            if start >= 0:
                start += location.regoff()
                found.update(range(start, start + size))
        elif location.is_reg2():
            for register in (location.reg1(), location.reg2()):
                start = ida_hexrays.reg2mreg(register)
                if start >= 0:
                    found.update(range(start, start + size // 2))
    return frozenset(found)


class _SpoiledRegisters(ida_hexrays.minsn_visitor_t):
    def __init__(self) -> None:
        super().__init__()
        self.registers: set[int] = set()
        self.complete = True

    def visit_minsn(self) -> int:
        instruction = self.curins
        if instruction.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
            if instruction.d.t == ida_hexrays.mop_f:
                self.registers.update(int(item) for item in instruction.d.f.spoiled.reg)
            else:
                self.complete = False
        return 0


def registers_spoiled_by_calls(mba: ida_hexrays.mba_t) -> frozenset[int] | None:
    """Return the register bytes that any call in ``mba`` may change.

    ``None`` means unknown: the calls have not been analyzed yet.
    """

    visitor = _SpoiledRegisters()
    mba.for_all_insns(visitor)
    return frozenset(visitor.registers) if visitor.complete else None


def _removes_indirect_transfer(original: FlowGraph, plan: PatchPlan) -> bool:
    """Whether ``plan`` drops an indirect jump, which may be shown as a call.

    The original graph then has no edge to the code behind that jump.
    """

    removed = {
        ea for step in plan.steps if type(step) is PatchNopInstructions
        for ea in step.insn_eas
    }
    return any(
        item.ea in removed and (
            item.call_kind is CallKind.INDIRECT or item.kind is InsnKind.INDIRECT_JUMP
        )
        for block in original.blocks.values() for item in block.insn_snapshots
    )


def compare_planned_rewrite(
    mba: ida_hexrays.mba_t, original: FlowGraph, planned: FlowGraph,
    plan: PatchPlan,
) -> LockstepResult:
    """Return whether ``plan`` keeps the behavior of ``original``.

    ``original`` was captured from ``mba``; ``planned`` is its projection.
    """

    results = result_registers()
    if not results:
        return LockstepResult(False, "the function result register is unknown")
    if _removes_indirect_transfer(original, plan):
        return LockstepResult(
            False, "the plan replaces an indirect jump", comparable=False,
        )
    try:
        planned = project_instruction_edits(planned, plan)
    except ValueError as error:
        return LockstepResult(False, str(error))
    return walk_rewrite_in_lockstep(
        original, planned, result_registers=results,
        spoiled_registers=registers_spoiled_by_calls(mba),
    )


def compare_applied_rewrite(
    mba: ida_hexrays.mba_t, original: FlowGraph, applied: FlowGraph,
) -> LockstepResult:
    """Return whether ``applied`` keeps the behavior of ``original``.

    ``applied`` was captured from ``mba`` after the rewrite.
    """

    results = result_registers()
    if not results:
        return LockstepResult(False, "the function result register is unknown")
    return walk_rewrite_in_lockstep(
        original, applied, result_registers=results,
        spoiled_registers=registers_spoiled_by_calls(mba),
    )
