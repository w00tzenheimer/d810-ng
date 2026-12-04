"""Regression coverage for reusable constants in both AST implementations."""

import importlib

import ida_hexrays
import pytest

from d810.hexrays.ir.mop_snapshot import MopSnapshot


@pytest.fixture(params=["d810.hexrays.expr.p_ast", "d810.speedups.expr.c_ast"])
def ast_impl(request):
    if request.param == "d810.speedups.expr.c_ast":
        return pytest.importorskip(request.param)
    return importlib.import_module(request.param)


@pytest.mark.parametrize("with_mop", [False, True], ids=["computed", "mop-snapshot"])
def test_placeholder_matches_different_values_on_successive_attempts(ast_impl, with_mop):
    pattern = ast_impl.AstConstant("constant")
    first = ast_impl.AstConstant("first", 8, 4)
    second = ast_impl.AstConstant("second", 9, 8)
    if with_mop:
        for leaf in (first, second):
            leaf.mop = MopSnapshot(
                t=ida_hexrays.mop_n, size=leaf.expected_size, value=leaf.expected_value
            )

    assert pattern.check_pattern_and_copy_mops(first)
    assert pattern.check_pattern_and_copy_mops(second)
    assert (pattern.expected_value, pattern.expected_size) == (9, 8)


def test_reset_restores_size_on_a_width_constrained_placeholder(ast_impl):
    pattern = ast_impl.AstConstant("constant", expected_size=4)

    assert pattern.check_pattern_and_copy_mops(ast_impl.AstConstant("first", 8, 8))
    pattern.reset_mops()

    assert (pattern.expected_value, pattern.expected_size) == (None, 4)


def test_reset_preserves_an_explicit_value_assigned_after_construction(ast_impl):
    pattern = ast_impl.AstConstant("constant")
    pattern.expected_value = 7
    pattern.expected_size = 4

    assert pattern.check_pattern_and_copy_mops(ast_impl.AstConstant("first", 7, 4))
    assert not pattern.check_pattern_and_copy_mops(ast_impl.AstConstant("second", 9, 4))
    assert (pattern.expected_value, pattern.expected_size) == (7, 4)


def test_cloned_placeholder_keeps_its_independent_reset_baseline(ast_impl):
    pattern = ast_impl.AstConstant("constant")
    assert pattern.check_pattern_and_copy_mops(ast_impl.AstConstant("first", 8, 4))

    clone = pattern.clone()
    assert (clone.expected_value, clone.expected_size) == (8, 4)
    assert clone.check_pattern_and_copy_mops(ast_impl.AstConstant("second", 9, 8))
    assert (pattern.expected_value, pattern.expected_size) == (8, 4)


def test_replacement_binding_is_cleared_on_reset(ast_impl):
    replacement = ast_impl.AstConstant("constant", expected_size=4)
    match = ast_impl.AstNode()
    match.leafs_by_name = {"constant": ast_impl.AstConstant("constant", 8, 8)}

    assert replacement.update_leafs_mop(match)
    assert replacement.expected_value == 8
    replacement.reset_mops()

    assert (replacement.expected_value, replacement.expected_size) == (None, 4)


def test_read_only_match_does_not_bind_placeholder(ast_impl):
    pattern = ast_impl.AstConstant("constant", expected_size=4)

    assert pattern.check_pattern_and_copy_mops(
        ast_impl.AstConstant("first", 8, 8), read_only=True
    )
    assert (pattern.expected_value, pattern.expected_size) == (None, 4)
