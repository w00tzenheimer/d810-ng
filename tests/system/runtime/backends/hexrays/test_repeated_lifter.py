"""The unflattener reuses its graph copy only while the microcode is unchanged."""

import ida_funcs
import ida_hexrays
import pytest

from d810.backends.hexrays.lifter import RepeatedLifter, lift_function

FUNCTION_EA = 0x18002D350


class _WithoutSerialize:
    """A live function whose IDA cannot serialize microcode."""

    def __init__(self, mba: ida_hexrays.mba_t) -> None:
        self._mba = mba

    def __getattr__(self, name: str) -> object:
        if name == "serialize":
            raise AttributeError(name)
        return getattr(self._mba, name)


@pytest.mark.ida_required
class TestRepeatedLifter:
    binary_name = "libobfuscated.dll"

    @pytest.fixture
    def mba(self, ida_database, configure_hexrays) -> ida_hexrays.mba_t:
        failure = ida_hexrays.hexrays_failure_t()
        mba = ida_hexrays.gen_microcode(
            ida_hexrays.mba_ranges_t(ida_funcs.get_func(FUNCTION_EA)),
            failure,
            None,
            ida_hexrays.DECOMP_NO_CACHE,
            ida_hexrays.MMAT_GLBOPT1,
        )
        assert mba is not None, failure.desc()
        return mba

    def test_unchanged_microcode_keeps_the_graph(self, mba):
        lifter = RepeatedLifter()
        first = lifter.lift(mba).flow_graph
        assert lifter.lift(mba).flow_graph is first
        assert first.blocks == lift_function(mba).flow_graph.blocks

        lifter.reset()
        assert lifter.lift(mba).flow_graph is not first

    @pytest.mark.parametrize("change", ["operand", "address", "flags", "edge"])
    def test_changed_microcode_is_copied_again(self, mba, change):
        lifter = RepeatedLifter()
        before = lifter.lift(mba).flow_graph
        block, instruction = next(
            (block, block.head)
            for block in map(mba.get_mblock, range(1, mba.qty - 1))
            if block.head is not None
            and block.head.opcode == ida_hexrays.m_mov
            and block.head.l.t == ida_hexrays.mop_n
        )
        if change == "operand":
            instruction.l.nnn.value ^= 1
        elif change == "address":
            instruction.ea += 1
        elif change == "flags":
            block.flags ^= ida_hexrays.MBL_KEEP
        else:
            block.succset.push_back(mba.qty - 1)

        after = lifter.lift(mba).flow_graph

        assert after is not before
        assert after.blocks == lift_function(mba).flow_graph.blocks
        assert after.blocks != before.blocks

    def test_without_serialization_every_lift_is_a_copy(self, mba):
        lifter = RepeatedLifter()
        live = _WithoutSerialize(mba)
        first = lifter.lift(live).flow_graph
        second = lifter.lift(live).flow_graph
        assert second is not first
        assert second.blocks == first.blocks
