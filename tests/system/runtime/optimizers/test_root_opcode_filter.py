"""Rules skip instructions by root opcode only when no pattern can match."""

from __future__ import annotations

import pytest

import ida_hexrays

from d810.hexrays.expr.ast import AstLeaf, AstNode
from d810.optimizers.microcode.instructions import handler
from d810.optimizers.microcode.instructions.handler import GenericPatternRule

pytestmark = pytest.mark.ida_required


class _Rule(GenericPatternRule):
    """Match any of the given patterns; never registered as a D810 rule."""

    PATTERN = None
    REPLACEMENT_PATTERN = None
    registrant_name = "_RootOpcodeFilterTestRule"

    def __init__(self, *patterns):
        super().__init__()
        self.pattern_candidates = list(patterns)

    def check_candidate(self, candidate) -> bool:
        return True


def _binary(opcode: int) -> ida_hexrays.minsn_t:
    ins = ida_hexrays.minsn_t(0x1000)
    ins.opcode = opcode
    ins.l.make_reg(8, 4)
    ins.r.make_reg(16, 4)
    ins.d.make_reg(24, 4)
    return ins


def _call_without_arguments(computation) -> ida_hexrays.minsn_t:
    ins = ida_hexrays.minsn_t(0x1000)
    ins.opcode = ida_hexrays.m_call
    # minsn_to_ast accepts only rotate helpers; it rejects every other call.
    ins.l.make_helper("__ROL4__")
    ins.d.create_from_insn(computation)
    ins.d.size = 4
    return ins


def _pattern(opcode: int) -> AstNode:
    return AstNode(opcode, AstLeaf("x_0"), AstLeaf("x_1"))


@pytest.fixture
def built(monkeypatch):
    """Record the instructions for which an AST is built."""
    seen = []
    real = handler.minsn_to_ast

    def record(instruction):
        seen.append(instruction.opcode)
        return real(instruction)

    monkeypatch.setattr(handler, "minsn_to_ast", record)
    return seen


@pytest.mark.usefixtures("ida_database")
class TestRootOpcodeFilter:
    binary_name = "libobfuscated.dll"

    def test_other_opcode_is_skipped_without_building_an_ast(self, built):
        rule = _Rule(_pattern(ida_hexrays.m_xor), _pattern(ida_hexrays.m_or))

        assert rule.get_valid_candidates(_binary(ida_hexrays.m_add)) == []
        assert built == []

    def test_any_pattern_with_the_opcode_is_tried(self, built):
        rule = _Rule(_pattern(ida_hexrays.m_xor), _pattern(ida_hexrays.m_add))

        assert len(rule.get_valid_candidates(_binary(ida_hexrays.m_add))) == 1
        assert built == [ida_hexrays.m_add]

    def test_leaf_pattern_can_match_any_opcode(self, built):
        rule = _Rule(AstLeaf("x_0"))

        assert len(rule.get_valid_candidates(_binary(ida_hexrays.m_add))) == 1
        assert built == [ida_hexrays.m_add]

    def test_rotate_call_that_wraps_a_computation_is_not_skipped(self, built):
        rule = _Rule(_pattern(ida_hexrays.m_add))
        call = _call_without_arguments(_binary(ida_hexrays.m_add))

        matches = rule.get_valid_candidates(call)

        assert built == [ida_hexrays.m_call]
        assert [match.opcode for match in matches] == [ida_hexrays.m_add]

    def test_rule_without_patterns_builds_nothing(self, built):
        assert _Rule().get_valid_candidates(_binary(ida_hexrays.m_add)) == []
        assert built == []
