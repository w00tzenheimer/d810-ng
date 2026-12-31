"""The Z3 constant rule skips only instructions it would reject anyway."""

import ida_funcs
import ida_hexrays
import pytest

from d810.hexrays.ir.minsn_utils import minsn_to_ast
from d810.optimizers.microcode.instructions.z3.cst import may_have_operations

FUNCTION_EAS = (0x180018480, 0x18002D350)


class _Collect(ida_hexrays.minsn_visitor_t):
    """Compare the size check with the real tree of every instruction."""

    def __init__(self) -> None:
        super().__init__()
        self.wrongly_skipped: list[str] = []
        self.skipped = 0
        self.kept_at_limit = 0

    def visit_minsn(self) -> int:
        instruction = self.curins
        tree = minsn_to_ast(instruction)
        operations = 0 if tree is None else len(tree.get_information()[2])
        for minimum in range(1, 8):
            if may_have_operations(instruction, minimum):
                self.kept_at_limit += operations == minimum
            else:
                self.skipped += 1
                if operations >= minimum:
                    self.wrongly_skipped.append(instruction.dstr())
        return 0


@pytest.mark.ida_required
class TestZ3ConstantSizeCheck:
    binary_name = "libobfuscated.dll"

    @pytest.mark.parametrize("function_ea", FUNCTION_EAS)
    def test_never_skips_a_large_enough_tree(
        self, ida_database, configure_hexrays, function_ea
    ):
        failure = ida_hexrays.hexrays_failure_t()
        mba = ida_hexrays.gen_microcode(
            ida_hexrays.mba_ranges_t(ida_funcs.get_func(function_ea)),
            failure,
            None,
            ida_hexrays.DECOMP_NO_CACHE,
            ida_hexrays.MMAT_GLBOPT1,
        )
        assert mba is not None, failure.desc()

        seen = _Collect()
        mba.for_all_insns(seen)

        assert seen.wrongly_skipped == []
        assert seen.skipped > 0
        assert seen.kept_at_limit > 0
