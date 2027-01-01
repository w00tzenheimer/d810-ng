"""The Z3 constant rule skips only instructions it would reject anyway."""

import ida_funcs
import ida_hexrays
import pytest

from d810.hexrays.ir.minsn_utils import minsn_to_ast
from d810.optimizers.microcode.instructions.z3.cst import may_be_constant

FUNCTION_EAS = (0x180018480, 0x18002D350)
MATURITIES = (
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
)


class _Collect(ida_hexrays.minsn_visitor_t):
    """Compare the check with the real tree of every instruction."""

    def __init__(self) -> None:
        super().__init__()
        self.wrongly_skipped: list[str] = []
        self.skipped = 0
        self.accepted = 0

    def visit_minsn(self) -> int:
        instruction = self.curins
        tree = minsn_to_ast(instruction)
        variables, constants, operations = (
            ([], [], []) if tree is None else tree.get_information()
        )
        for min_operations in range(1, 6):
            for min_constants in range(0, 5):
                accepted = (
                    tree is not None
                    and len(variables) <= 1
                    and len(operations) >= min_operations
                    and len(constants) >= min_constants
                )
                self.accepted += accepted
                if not may_be_constant(instruction, min_operations, min_constants):
                    self.skipped += 1
                    if accepted:
                        self.wrongly_skipped.append(instruction.dstr())
        return 0


@pytest.mark.ida_required
class TestZ3ConstantSizeCheck:
    binary_name = "libobfuscated.dll"

    @pytest.mark.parametrize("maturity", MATURITIES)
    @pytest.mark.parametrize("function_ea", FUNCTION_EAS)
    def test_never_skips_an_acceptable_tree(
        self, ida_database, configure_hexrays, function_ea, maturity
    ):
        failure = ida_hexrays.hexrays_failure_t()
        mba = ida_hexrays.gen_microcode(
            ida_hexrays.mba_ranges_t(ida_funcs.get_func(function_ea)),
            failure,
            None,
            ida_hexrays.DECOMP_NO_CACHE,
            maturity,
        )
        assert mba is not None, failure.desc()

        seen = _Collect()
        mba.for_all_insns(seen)

        assert seen.wrongly_skipped == []
        assert seen.skipped > 0
        assert seen.accepted > 0
