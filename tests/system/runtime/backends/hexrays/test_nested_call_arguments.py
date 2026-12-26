"""Lifted snapshots must carry the arguments of calls nested in expressions."""

import pytest

from d810.ir.flowgraph import InsnKind, OperandKind
from d810.ir.insn_projection import InstructionProjection
from tests.system.runtime.conftest import gen_microcode_at_maturity, get_func_ea


def _nested_calls(operand):
    """Yield every nested CALL operand below ``operand``."""
    if operand is None:
        return
    if operand.sub_kind is InsnKind.CALL:
        yield operand
    for child in (operand.sub_l, operand.sub_r, *operand.args):
        yield from _nested_calls(child)


def _stack_offsets(operand):
    if operand is None:
        return set()
    offsets = set(operand.stack_refs)
    for child in (operand.sub_l, operand.sub_r, *operand.args):
        offsets |= _stack_offsets(child)
    return offsets


@pytest.mark.ida_required
class TestNestedCallArguments:
    binary_name = "libobfuscated.dll"

    def test_nested_call_argument_stack_reads_are_recorded(
        self, libobfuscated_setup
    ) -> None:
        import ida_hexrays

        from d810.hexrays.mutation.ir_translator import lift

        mba = gen_microcode_at_maturity(
            get_func_ea("approov_real_pattern"), ida_hexrays.MMAT_GLBOPT1
        )
        assert mba is not None

        found = []
        for block in lift(mba).blocks.values():
            for insn in block.insn_snapshots:
                if insn.kind is not InsnKind.COND_JUMP and insn.r is None:
                    continue
                for call in _nested_calls(insn.l):
                    if "%var_28" in insn.display_text:
                        found.append((block, insn, call))
        assert found, "expected a branch on a nested call that reads var_28"
        block, insn, call = found[0]

        # The expected offsets come from the live mcallinfo of the same call.
        live = mba.get_mblock(block.serial).head
        while str(live.dstr()) != insn.display_text:
            live = live.next
        inner = live.l
        while inner.d.opcode != ida_hexrays.m_call:
            inner = inner.d.l
        expected = [
            {int(mop.s.off)} if mop.t == ida_hexrays.mop_S else None
            for mop in (
                arg.d.l if arg.t == ida_hexrays.mop_d else arg
                for arg in inner.d.d.f.args
            )
        ]
        assert len(expected) == 4 and all(expected), insn.display_text

        assert [_stack_offsets(arg) for arg in call.args] == expected
        read_offsets = set().union(*expected)
        projected = InstructionProjection.from_block(block)
        projected_offsets = {
            int(value.offset)
            for row in projected
            for value in row.inputs
            if value.space.name == "STACK"
        }
        assert read_offsets <= projected_offsets
