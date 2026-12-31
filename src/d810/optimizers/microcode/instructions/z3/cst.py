import ida_hexrays

from d810.core import typing
from d810.core import getLogger
from d810.errors import AstEvaluationException
from d810.hexrays.expr.ast import AstConstant, AstNode, AstProxy
from d810.hexrays.ir.minsn_utils import minsn_to_ast
from d810.backends.ast.z3 import Z3MopProver
from d810.core.z3_proof import Z3ProofStatus
from d810.hexrays.utils.hexrays_formatters import format_minsn_t
from d810.optimizers.microcode.instructions.z3.handler import Z3Rule
from d810.hexrays.ir.number_operand import safe_make_number

logger = getLogger(__name__)


def may_have_operations(instruction: ida_hexrays.minsn_t, minimum: int) -> bool:
    """Return False only if ``instruction`` nests fewer than ``minimum`` operations.

    Every operation in an instruction's tree is the instruction itself or one
    nested in its operands, so counting those is an upper bound that needs no
    tree. Call arguments are not counted: their presence returns True.
    """
    remaining = minimum
    pending = [instruction]
    while pending:
        remaining -= 1
        if remaining <= 0:
            return True
        current = pending.pop()
        for operand in (current.l, current.r, current.d):
            operand_type = operand.t
            if operand_type == ida_hexrays.mop_d:
                pending.append(operand.d)
            elif operand_type == ida_hexrays.mop_f:
                return True
    return False


class Z3ConstantOptimization(Z3Rule):
    DESCRIPTION = "Detect and replace obfuscated constants"
    PROOF_TRANSFORM_ID = "z-3-constant-optimization"

    def __init__(self):
        super().__init__()
        self.min_nb_opcode = 3
        self.min_nb_constant = 3

    @property
    def PATTERN(self) -> AstNode | None:
        """Return the pattern to match."""
        return

    @property
    def REPLACEMENT_PATTERN(self) -> AstNode:
        return AstNode(ida_hexrays.m_mov, AstConstant("c_res"))

    @typing.override
    def configure(self, kwargs):
        super().configure(kwargs)
        if "min_nb_opcode" in kwargs.keys():
            self.min_nb_opcode = kwargs["min_nb_opcode"]
        if "min_nb_constant" in kwargs.keys():
            self.min_nb_constant = kwargs["min_nb_constant"]

    @typing.override
    def check_and_replace(
        self,
        blk: ida_hexrays.mblock_t,
        instruction: ida_hexrays.minsn_t,
        *,
        contextual_anchor_ins: ida_hexrays.minsn_t | None = None,
    ) -> ida_hexrays.minsn_t | None:
        """Evaluate a patternless candidate under the shared Z3 owner context."""
        self._current_blk = blk
        self._current_ins = instruction
        self._definition_search_ins = (
            instruction if contextual_anchor_ins is None else contextual_anchor_ins
        )
        try:
            return self._check_constant_candidate(instruction)
        finally:
            self._current_blk = None
            self._current_ins = None
            self._definition_search_ins = None

    def _check_constant_candidate(
        self, instruction: ida_hexrays.minsn_t
    ) -> ida_hexrays.minsn_t | None:
        # Most instructions are too small, and building a tree to learn that is
        # far slower than counting.
        if not may_have_operations(instruction, self.min_nb_opcode):
            return None
        tmp = minsn_to_ast(instruction)
        if tmp is None:
            return None
        leaf_info_list, cst_leaf_values, opcodes = tmp.get_information()
        leaf_num = len(leaf_info_list)

        if (
            leaf_num > 1
            or len(opcodes) < self.min_nb_opcode
            or len(cst_leaf_values) < self.min_nb_constant
        ):
            return None

        if logger.debug_on:
            logger.debug("Found candidate: %s", format_minsn_t(instruction))
        try:
            from d810.evaluator.evaluators import probe_is_constant

            is_const, val_0 = probe_is_constant(tmp, leaf_info_list)
            if logger.debug_on:
                logger.debug("  is_const: %s, val_0: %s", is_const, val_0)
            if not is_const or tmp.mop is None:
                return None

            # TODO(w00tzenheimer): if we're evaluating (evaluate_with_leaf_info) and the results are equal,
            #   why do we need to run the z3 equality check?
            #   why can't this simply be:
            #   if val_0 != val_1 or tmp.mop is None:
            #       return None
            #   tmp.add_constant_leaf("c_res", val_0, tmp.mop.size)
            #   tmp.compute_sub_ast()
            #   new_instruction = self.get_replacement(typing.cast(AstNode, tmp))
            #   return new_instruction
            c_res_mop = ida_hexrays.mop_t()
            safe_make_number(c_res_mop, val_0, tmp.mop.size or 1)
            proof_result = self.make_z3_mop_prover(
                prover_cls=Z3MopProver
            ).prove_equal(tmp.mop, c_res_mop)
            if self.observe_z3_proof("prove_equal", proof_result) and (
                proof_result.status is Z3ProofStatus.PROVED
            ):
                if logger.debug_on:
                    logger.debug("  Z3MopProver.are_equal confirmed equality")

                tmp.add_constant_leaf("c_res", val_0, tmp.mop.size)
                # TODO(w00tzenheimer): should we recompute caches so that leafs_by_name contains the new constant leaf?
                # tmp.compute_sub_ast()
                candidate_ast = tmp._target if isinstance(tmp, AstProxy) else tmp
                new_instruction = self.get_replacement(
                    typing.cast(AstNode, candidate_ast)
                )
                return new_instruction
        except ZeroDivisionError:
            logger.error("ZeroDivisionError while evaluating %s", tmp, exc_info=True)
        except AstEvaluationException as e:
            logger.error("Error while evaluating %s: %s", tmp, e, exc_info=True)

    @typing.override
    def check_candidate(self, candidate: AstNode) -> bool:
        """Return True if the candidate matches the rule, otherwise False."""
        return True
