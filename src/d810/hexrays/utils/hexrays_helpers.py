"""
Modern Pythonic representation of IDA Hex-Rays microcode primitives.
Provides type-safe, high-performance dataclasses with IntEnum support and structural pattern matching.
Enhanced with readable property names for operands.
"""

from __future__ import annotations

import dataclasses
import enum

import ida_hexrays
import idaapi

from d810.core import getLogger, typing

# Import constant tables from d810.core (IDA-independent)
from d810.core.bits import AND_TABLE, MSB_TABLE
from d810.core.cymode import CythonMode
from d810.core.logging import configure_loggers
from d810.core.typing import TYPE_CHECKING, Optional, Tuple, TypedDict, Union
from d810.hexrays.ir.number_operand import safe_make_number

# Try to import Cython hash_mop if CythonMode is enabled
cy_hash_mop = None
if CythonMode().is_enabled():
    try:
        from d810.speedups.cythxr._chexrays_api import hash_mop as cy_hash_mop
    except ImportError:
        pass

logger = getLogger(__name__)


class OpcodeInfo(TypedDict, total=False):
    name: str
    nb_operands: int
    is_commutative: bool
    symbol: Optional[str]


OPCODES_INFO: dict[int, OpcodeInfo] = {
    ida_hexrays.m_nop: OpcodeInfo(name="nop", nb_operands=0, is_commutative=True),
    ida_hexrays.m_stx: OpcodeInfo(name="stx", nb_operands=2, is_commutative=False),
    ida_hexrays.m_ldx: OpcodeInfo(name="ldx", nb_operands=2, is_commutative=False),
    ida_hexrays.m_ldc: OpcodeInfo(name="ldc", nb_operands=1, is_commutative=False),
    ida_hexrays.m_mov: OpcodeInfo(
        name="mov", nb_operands=1, is_commutative=False, symbol=""
    ),
    ida_hexrays.m_neg: OpcodeInfo(
        name="neg", nb_operands=1, is_commutative=False, symbol="-"
    ),
    ida_hexrays.m_lnot: OpcodeInfo(
        name="lnot", nb_operands=1, is_commutative=False, symbol="!"
    ),
    ida_hexrays.m_bnot: OpcodeInfo(
        name="bnot", nb_operands=1, is_commutative=False, symbol="~"
    ),
    ida_hexrays.m_xds: OpcodeInfo(
        name="xds", nb_operands=1, is_commutative=False, symbol="xds"
    ),
    ida_hexrays.m_xdu: OpcodeInfo(
        name="xdu", nb_operands=1, is_commutative=False, symbol="xdu"
    ),
    ida_hexrays.m_low: OpcodeInfo(
        name="low", nb_operands=1, is_commutative=False, symbol="low"
    ),
    ida_hexrays.m_high: OpcodeInfo(
        name="high", nb_operands=1, is_commutative=False, symbol="high"
    ),
    ida_hexrays.m_add: OpcodeInfo(
        name="add", nb_operands=2, is_commutative=True, symbol="+"
    ),
    ida_hexrays.m_sub: OpcodeInfo(
        name="sub", nb_operands=2, is_commutative=False, symbol="-"
    ),
    ida_hexrays.m_mul: OpcodeInfo(
        name="mul", nb_operands=2, is_commutative=True, symbol="*"
    ),
    ida_hexrays.m_udiv: OpcodeInfo(
        name="udiv", nb_operands=2, is_commutative=False, symbol="UDiv"
    ),
    ida_hexrays.m_sdiv: OpcodeInfo(
        name="sdiv", nb_operands=2, is_commutative=False, symbol="/"
    ),
    ida_hexrays.m_umod: OpcodeInfo(
        name="umod", nb_operands=2, is_commutative=False, symbol="URem"
    ),
    ida_hexrays.m_smod: OpcodeInfo(
        name="smod", nb_operands=2, is_commutative=False, symbol="%"
    ),
    ida_hexrays.m_or: OpcodeInfo(
        name="or", nb_operands=2, is_commutative=True, symbol="|"
    ),
    ida_hexrays.m_and: OpcodeInfo(
        name="and", nb_operands=2, is_commutative=True, symbol="&"
    ),
    ida_hexrays.m_xor: OpcodeInfo(
        name="xor", nb_operands=2, is_commutative=True, symbol="^"
    ),
    ida_hexrays.m_shl: OpcodeInfo(
        name="shl", nb_operands=2, is_commutative=False, symbol="<<"
    ),
    ida_hexrays.m_shr: OpcodeInfo(
        name="shr", nb_operands=2, is_commutative=False, symbol="LShR"
    ),
    ida_hexrays.m_sar: OpcodeInfo(
        name="sar", nb_operands=2, is_commutative=False, symbol=">>"
    ),
    ida_hexrays.m_cfadd: OpcodeInfo(name="cfadd", nb_operands=2, is_commutative=True),
    ida_hexrays.m_ofadd: OpcodeInfo(name="ofadd", nb_operands=2, is_commutative=True),
    ida_hexrays.m_cfshl: OpcodeInfo(name="cfshl", nb_operands=2, is_commutative=False),
    ida_hexrays.m_cfshr: OpcodeInfo(name="cfshr", nb_operands=2, is_commutative=False),
    ida_hexrays.m_sets: OpcodeInfo(name="sets", nb_operands=2, is_commutative=False),
    ida_hexrays.m_seto: OpcodeInfo(name="seto", nb_operands=2, is_commutative=False),
    ida_hexrays.m_setp: OpcodeInfo(name="setp", nb_operands=2, is_commutative=False),
    ida_hexrays.m_setnz: OpcodeInfo(
        name="setnz", nb_operands=2, is_commutative=True, symbol="!="
    ),
    ida_hexrays.m_setz: OpcodeInfo(
        name="setz", nb_operands=2, is_commutative=True, symbol="=="
    ),
    ida_hexrays.m_seta: OpcodeInfo(
        name="seta", nb_operands=2, is_commutative=False, symbol=">"
    ),
    ida_hexrays.m_setae: OpcodeInfo(
        name="setae", nb_operands=2, is_commutative=False, symbol=">="
    ),
    ida_hexrays.m_setb: OpcodeInfo(
        name="setb", nb_operands=2, is_commutative=False, symbol="<"
    ),
    ida_hexrays.m_setbe: OpcodeInfo(
        name="setbe", nb_operands=2, is_commutative=False, symbol="<="
    ),
    ida_hexrays.m_setg: OpcodeInfo(
        name="setg", nb_operands=2, is_commutative=False, symbol="UGT"
    ),
    ida_hexrays.m_setge: OpcodeInfo(
        name="setge", nb_operands=2, is_commutative=False, symbol="UGE"
    ),
    ida_hexrays.m_setl: OpcodeInfo(
        name="setl", nb_operands=2, is_commutative=False, symbol="ULT"
    ),
    ida_hexrays.m_setle: OpcodeInfo(
        name="setle", nb_operands=2, is_commutative=False, symbol="ULE"
    ),
    ida_hexrays.m_jcnd: OpcodeInfo(name="jcnd", nb_operands=1, is_commutative=False),
    ida_hexrays.m_jnz: OpcodeInfo(name="jnz", nb_operands=2, is_commutative=True),
    ida_hexrays.m_jz: OpcodeInfo(name="jz", nb_operands=2, is_commutative=True),
    ida_hexrays.m_jae: OpcodeInfo(name="jae", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jb: OpcodeInfo(name="jb", nb_operands=2, is_commutative=False),
    ida_hexrays.m_ja: OpcodeInfo(name="ja", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jbe: OpcodeInfo(name="jbe", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jg: OpcodeInfo(name="jg", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jge: OpcodeInfo(name="jge", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jl: OpcodeInfo(name="jl", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jle: OpcodeInfo(name="jle", nb_operands=2, is_commutative=False),
    ida_hexrays.m_jtbl: OpcodeInfo(name="jtbl", nb_operands=2, is_commutative=False),
    ida_hexrays.m_ijmp: OpcodeInfo(name="ijmp", nb_operands=2, is_commutative=False),
    ida_hexrays.m_goto: OpcodeInfo(name="goto", nb_operands=1, is_commutative=False),
    ida_hexrays.m_call: OpcodeInfo(name="call", nb_operands=2, is_commutative=False),
    ida_hexrays.m_icall: OpcodeInfo(name="icall", nb_operands=2, is_commutative=False),
    ida_hexrays.m_ret: OpcodeInfo(name="ret", nb_operands=0, is_commutative=False),
    ida_hexrays.m_push: OpcodeInfo(name="push", nb_operands=0, is_commutative=False),
    ida_hexrays.m_pop: OpcodeInfo(name="pop", nb_operands=0, is_commutative=False),
    ida_hexrays.m_und: OpcodeInfo(name="und", nb_operands=0, is_commutative=False),
    ida_hexrays.m_ext: OpcodeInfo(name="ext", nb_operands=0, is_commutative=False),
    ida_hexrays.m_f2i: OpcodeInfo(name="f2i", nb_operands=2, is_commutative=False),
    ida_hexrays.m_f2u: OpcodeInfo(name="f2u", nb_operands=2, is_commutative=False),
    ida_hexrays.m_i2f: OpcodeInfo(name="i2f", nb_operands=2, is_commutative=False),
    ida_hexrays.m_u2f: OpcodeInfo(name="u2f", nb_operands=2, is_commutative=False),
    ida_hexrays.m_f2f: OpcodeInfo(name="f2f", nb_operands=2, is_commutative=False),
    ida_hexrays.m_fneg: OpcodeInfo(name="fneg", nb_operands=2, is_commutative=False),
    ida_hexrays.m_fadd: OpcodeInfo(name="fadd", nb_operands=2, is_commutative=True),
    ida_hexrays.m_fsub: OpcodeInfo(name="fsub", nb_operands=2, is_commutative=False),
    ida_hexrays.m_fmul: OpcodeInfo(name="fmul", nb_operands=2, is_commutative=True),
    ida_hexrays.m_fdiv: OpcodeInfo(name="fdiv", nb_operands=2, is_commutative=False),
}

MOP_INFO = {
    ida_hexrays.mop_z: {
        "name": "mop_z",
        "description": "none",
    },
    ida_hexrays.mop_r: {
        "name": "mop_r",
        "description": "register (they exist until MMAT_LVARS)",
    },
    ida_hexrays.mop_n: {
        "name": "mop_n",
        "description": "immediate number constant",
    },
    ida_hexrays.mop_str: {
        "name": "mop_str",
        "description": "immediate string constant (user representation)",
    },
    ida_hexrays.mop_d: {
        "name": "mop_d",
        "description": "result of another instruction",
    },
    ida_hexrays.mop_S: {
        "name": "mop_S",
        "description": "local stack variable (they exist until MMAT_LVARS)",
    },
    ida_hexrays.mop_v: {
        "name": "mop_v",
        "description": "global variable",
    },
    ida_hexrays.mop_b: {
        "name": "mop_b",
        "description": "micro basic block (mblock_t)",
    },
    ida_hexrays.mop_f: {
        "name": "mop_f",
        "description": "list of arguments",
    },
    ida_hexrays.mop_l: {
        "name": "mop_l",
        "description": "local variable",
    },
    ida_hexrays.mop_a: {
        "name": "mop_a",
        "description": "mop_addr_t: address of operand (mop_l, mop_v, mop_S, mop_r)",
    },
    ida_hexrays.mop_h: {
        "name": "mop_h",
        "description": "helper function",
    },
    ida_hexrays.mop_c: {
        "name": "mop_c",
        "description": "mcases",
    },
    ida_hexrays.mop_fn: {
        "name": "mop_fn",
        "description": "floating point constant",
    },
    ida_hexrays.mop_p: {
        "name": "mop_p",
        "description": "operand pair",
    },
    ida_hexrays.mop_sc: {
        "name": "mop_sc",
        "description": "scattered",
    },
    ida_hexrays.NOSIZE: {
        "name": "NOSIZE",
        "description": "wrong or unexisting operand size",
    },
}


MATURITY_TO_STRING_DICT: dict[int, str] = {
    ida_hexrays.MMAT_ZERO: "MMAT_ZERO",
    ida_hexrays.MMAT_GENERATED: "MMAT_GENERATED",
    ida_hexrays.MMAT_PREOPTIMIZED: "MMAT_PREOPTIMIZED",
    ida_hexrays.MMAT_LOCOPT: "MMAT_LOCOPT",
    ida_hexrays.MMAT_CALLS: "MMAT_CALLS",
    ida_hexrays.MMAT_GLBOPT1: "MMAT_GLBOPT1",
    ida_hexrays.MMAT_GLBOPT2: "MMAT_GLBOPT2",
    ida_hexrays.MMAT_GLBOPT3: "MMAT_GLBOPT3",
    ida_hexrays.MMAT_LVARS: "MMAT_LVARS",
}
STRING_TO_MATURITY_DICT: dict[str, int] = {
    v: k for k, v in MATURITY_TO_STRING_DICT.items()
}
STRING_TO_MATURITY_DICT.update(
    {v.replace("MMAT_", ""): k for k, v in MATURITY_TO_STRING_DICT.items()}
)

MOP_TYPE_TO_STRING_DICT: dict[int, str] = {
    ida_hexrays.mop_z: "mop_z",
    ida_hexrays.mop_r: "mop_r",
    ida_hexrays.mop_n: "mop_n",
    ida_hexrays.mop_str: "mop_str",
    ida_hexrays.mop_d: "mop_d",
    ida_hexrays.mop_S: "mop_S",
    ida_hexrays.mop_v: "mop_v",
    ida_hexrays.mop_b: "mop_b",
    ida_hexrays.mop_f: "mop_f",
    ida_hexrays.mop_l: "mop_l",
    ida_hexrays.mop_a: "mop_a",
    ida_hexrays.mop_h: "mop_h",
    ida_hexrays.mop_c: "mop_c",
    ida_hexrays.mop_fn: "mop_fn",
    ida_hexrays.mop_p: "mop_p",
    ida_hexrays.mop_sc: "mop_sc",
}

Z3_SPECIAL_OPERANDS: list[str] = ["UDiv", "URem", "LShR", "UGT", "UGE", "ULT", "ULE"]

BOOLEAN_OPCODES: list[int] = [
    ida_hexrays.m_lnot,
    ida_hexrays.m_bnot,
    ida_hexrays.m_or,
    ida_hexrays.m_and,
    ida_hexrays.m_xor,
]
ARITHMETICAL_OPCODES: list[int] = [
    ida_hexrays.m_neg,
    ida_hexrays.m_add,
    ida_hexrays.m_sub,
    ida_hexrays.m_mul,
    ida_hexrays.m_udiv,
    ida_hexrays.m_sdiv,
    ida_hexrays.m_umod,
    ida_hexrays.m_smod,
]
BIT_OPERATIONS_OPCODES: list[int] = [
    ida_hexrays.m_shl,
    ida_hexrays.m_shr,
    ida_hexrays.m_sar,
    ida_hexrays.m_mov,
    ida_hexrays.m_xds,
    ida_hexrays.m_xdu,
    ida_hexrays.m_low,
    ida_hexrays.m_high,
]
CHECK_OPCODES: list[int] = [
    # Flag-producing instructions: destination is a 1-byte flag while
    # operands are typically full-width integers (e.g., 4/8 bytes).
    # Treat them as check-like opcodes so size validation does not
    # incorrectly require d.size == l.size == r.size.
    ida_hexrays.m_cfadd,
    ida_hexrays.m_ofadd,
    ida_hexrays.m_cfshl,
    ida_hexrays.m_cfshr,
    ida_hexrays.m_sets,
    ida_hexrays.m_seto,
    ida_hexrays.m_setp,
    ida_hexrays.m_setnz,
    ida_hexrays.m_setz,
    ida_hexrays.m_seta,
    ida_hexrays.m_setae,
    ida_hexrays.m_setb,
    ida_hexrays.m_setbe,
    ida_hexrays.m_setg,
    ida_hexrays.m_setge,
    ida_hexrays.m_setl,
    ida_hexrays.m_setle,
]

MBA_RELATED_OPCODES: list[int] = (
    BOOLEAN_OPCODES + ARITHMETICAL_OPCODES + BIT_OPERATIONS_OPCODES + CHECK_OPCODES
)

CONDITIONAL_JUMP_OPCODES: list[int] = [
    ida_hexrays.m_jcnd,
    ida_hexrays.m_jnz,
    ida_hexrays.m_jz,
    ida_hexrays.m_jae,
    ida_hexrays.m_ja,
    ida_hexrays.m_jb,
    ida_hexrays.m_jbe,
    ida_hexrays.m_jg,
    ida_hexrays.m_jge,
    ida_hexrays.m_jl,
    ida_hexrays.m_jle,
    ida_hexrays.m_jtbl,
]
UNCONDITIONAL_JUMP_OPCODES: list[int] = [ida_hexrays.m_goto, ida_hexrays.m_ijmp]
CONTROL_FLOW_OPCODES: list[int] = CONDITIONAL_JUMP_OPCODES + UNCONDITIONAL_JUMP_OPCODES

MINSN_TO_AST_FORBIDDEN_OPCODES: list[int] = CONTROL_FLOW_OPCODES + [
    ida_hexrays.m_ret,
    ida_hexrays.m_nop,
    ida_hexrays.m_stx,
    ida_hexrays.m_push,
    ida_hexrays.m_pop,
    ida_hexrays.m_und,
    ida_hexrays.m_ext,
]


class BlockType(enum.IntEnum):
    """Basic block type constants for Hex-Rays decompiler."""

    NONE = ida_hexrays.BLT_NONE
    """unknown block type"""

    STOP = ida_hexrays.BLT_STOP
    """stops execution regularly (must be the last block)"""

    WAY0 = ida_hexrays.BLT_0WAY
    """does not have successors (tail is a noret function)"""

    WAY1 = ida_hexrays.BLT_1WAY
    """passes execution to one block (regular or goto block)"""

    WAY2 = ida_hexrays.BLT_2WAY
    """passes execution to two blocks (conditional jump)"""

    NWAY = ida_hexrays.BLT_NWAY
    """passes execution to many blocks (switch idiom)"""

    XTRN = ida_hexrays.BLT_XTRN
    """external block (out of function address)"""

    @property
    def display_name(self) -> str:
        mapping = {
            BlockType.WAY0: "0WAY",
            BlockType.WAY1: "1WAY",
            BlockType.WAY2: "2WAY",
        }
        return mapping.get(self, self.name)


BLT_NAMES: dict[int, str] = {
    BlockType.NONE: "BLT_NONE",
    BlockType.STOP: "BLT_STOP",
    BlockType.WAY0: "BLT_0WAY",
    BlockType.WAY1: "BLT_1WAY",
    BlockType.WAY2: "BLT_2WAY",
    BlockType.NWAY: "BLT_NWAY",
    BlockType.XTRN: "BLT_XTRN",
}
STRING_TO_BLT_DICT: dict[str, int] = {v: k for k, v in BLT_NAMES.items()}
STRING_TO_BLT_DICT.update({v.replace("BLT_", ""): k for k, v in BLT_NAMES.items()})


class ShowInstructionsFlags(enum.IntEnum):
    """Flags for showing instructions in the microcode dump."""

    SHINS_NUMADDR = idaapi.SHINS_NUMADDR
    """display definition addresses for numbers"""

    SHINS_VALNUM = idaapi.SHINS_VALNUM
    """display value numbers"""

    SHINS_SHORT = idaapi.SHINS_SHORT
    """do not display use-def chains and other attrs"""

    SHINS_LDXEA = idaapi.SHINS_LDXEA
    """display address of ldx expressions (not used)"""


class SideEffectFlags(enum.IntEnum):
    """Flags for side effects in the microcode dump.

    These enums are used during the Microcode transformation phase, specifically
    when you are using functions like handle_new_size() or modifying the width
    of an operand (e.g., changing a 32-bit mov to an 8-bit mov).

    Side Effect Handling - When you change the size of an operation, it might affect other things
                           (like CPU flags or high bits of a register). These flags tell Hex-Rays
                           how to manage those "side effects."

        - NO_SIDEFF: You are changing the size, but you're telling the engine:
                     "Ignore any consequences for now." If you use this, you are responsible for
                     manually calling handle_new_size() later to clean up the logic.

        - WITH_SIDEFF: This is the "standard" way. It changes the size and immediately
                       instructs the engine to update all related logic (like zero-extensions
                       or sign-extensions) caused by that change.

        - ONLY_SIDEFF: This doesn't change the size of the operand itself; it only triggers the logic
                       that handles the consequences of a size change that presumably already happened.

    Permissive Sizing - used during the Type Recovery or De-optimization phases when the decompiler is trying
                        to decide if a specific micro-instruction is valid.
        - ANY_REGSIZE: Normally, instructions have strict requirements (e.g., a 4-byte addition needs 4-byte registers).
                       This flag tells the decompiler to relax and allow any register size for that specific operation.
        - ANY_FPSIZE: Similar to the above, but specifically for Floating Point operations. It allows
                      the engine to be flexible with float/double/long double widths during analysis.
    """

    NO_SIDEFF = idaapi.NO_SIDEFF
    """change operand size but ignore side effects if you decide to keep the changed operand, handle_new_size() must be called"""

    WITH_SIDEFF = idaapi.WITH_SIDEFF
    """change operand size and handle side effects"""

    ONLY_SIDEFF = idaapi.ONLY_SIDEFF
    """only handle side effects"""

    ANY_REGSIZE = idaapi.ANY_REGSIZE
    """any register size is permitted"""

    ANY_FPSIZE = idaapi.ANY_FPSIZE
    """any size of floating operand is permitted"""


class MicrocodeBasicBlockFlag(enum.IntEnum):
    """Flags for microcode basic blocks (mblock_t).

    These flags describe the state and type of a microcode basic block during
    decompilation phases in Hex-Rays. Each bit flag corresponds to a particular
    property, transformation requirement, or role of the basic block.

    """

    PRIV = idaapi.MBL_PRIV
    """private block - no instructions except the specified are accepted (used in patterns)"""

    NONFAKE = idaapi.MBL_NONFAKE
    """regular block"""

    FAKE = idaapi.MBL_FAKE
    """fake block"""

    GOTO = idaapi.MBL_GOTO
    """this block is a goto target"""

    TCAL = idaapi.MBL_TCAL
    """artificial call block for tail calls"""

    PUSH = idaapi.MBL_PUSH
    """needs 'convert push/pop instructions'"""

    DMT64 = idaapi.MBL_DMT64
    """needs 'demote 64bits'"""

    COMB = idaapi.MBL_COMB
    """needs 'combine' pass"""

    PROP = idaapi.MBL_PROP
    """needs 'propagation' pass"""

    DEAD = idaapi.MBL_DEAD
    """needs 'eliminate deads' pass"""

    LIST = idaapi.MBL_LIST
    """use/def lists are ready (not dirty)"""

    INCONST = idaapi.MBL_INCONST
    """inconsistent lists: we are building them"""

    CALL = idaapi.MBL_CALL
    """call information has been built"""

    BACKPROP = idaapi.MBL_BACKPROP
    """performed backprop_cc"""

    NORET = idaapi.MBL_NORET
    """dead end block: doesn't return execution control"""

    DSLOT = idaapi.MBL_DSLOT
    """block for delay slot"""

    VALRANGES = idaapi.MBL_VALRANGES
    """should optimize using value ranges"""

    KEEP = idaapi.MBL_KEEP
    """do not remove even if unreachable"""

    INLINED = idaapi.MBL_INLINED
    """block was inlined, not originally part of mbr"""

    EXTFRAME = idaapi.MBL_EXTFRAME
    """an inlined block with an external frame"""

    @classmethod
    def block_header_flags_str(cls, flags: int) -> str:
        """Return the flag suffix string for a block header, matching C++ order.

        Example::

            >>> MicrocodeBasicBlockFlag.block_header_flags_str(0x0084)
            ' TAILCALL FAKE'
        """

        _HEADER_FLAGS: list = [
            ("DSLOT", "DSLOT"),
            ("NORET", "NORET"),
            ("PROP", "PROP"),
            ("COMB", "COMB"),
            ("PUSH", "PUSH"),
            ("TCAL", "TAILCALL"),
            ("FAKE", "FAKE"),
            ("KEEP", "KEEP"),
            ("INLINED", "INLINED"),
            ("EXTFRAME", "EXTFRAME"),
            # print? MBL_GOTO MBL_DMT64 MBL_DEAD MBL_BACKPROP
        ]
        return "".join(
            f" {display}"
            for member_name, display in _HEADER_FLAGS
            if flags & getattr(cls, member_name)
        )


class FuncFlags(enum.IntFlag):
    """
    Flags used to describe properties of functions.
    """

    NORET = 0x00000001
    """Function doesn't return"""

    FAR = 0x00000002
    """Far function"""

    LIB = 0x00000004
    """Library function"""

    STATICDEF = 0x00000008
    """Static function"""

    FRAME = 0x00000010
    """Function uses frame pointer (BP)"""

    USERFAR = 0x00000020
    """User has specified far-ness of the function"""

    HIDDEN = 0x00000040
    """A hidden function chunk"""

    THUNK = 0x00000080
    """Thunk (jump) function"""

    BOTTOMBP = 0x00000100
    """BP points to the bottom of the stack frame"""

    NORET_PENDING = 0x00000200
    """Function 'non-return' analysis must be performed.
    This flag is verified upon func_does_return()
    """

    SP_READY = 0x00000400
    """SP-analysis has been performed.
    If this flag is on, the stack change points should not be modified anymore.
    Currently this analysis is performed only for PC.
    """

    FUZZY_SP = 0x00000800
    """Function changes SP in untraceable way, for example: and esp, 0FFFFFFF0h"""

    PROLOG_OK = 0x00001000
    """Prolog analysis has been performed by last SP-analysis"""

    PURGED_OK = 0x00004000
    """'argsize' field has been validated.
    If this bit is clear and 'argsize' is 0, then we do not know the real number
    of bytes removed from the stack. This bit is handled by the processor module.
    """

    TAIL = 0x00008000
    """This is a function tail.
    Other bits must be clear (except FUNC_HIDDEN).
    """

    LUMINA = 0x00010000
    """Function info is provided by Lumina."""

    OUTLINE = 0x00020000
    """Outlined code, not a real function."""

    REANALYZE = 0x00040000
    """Function frame changed, request to reanalyze the function after the last insn is analyzed."""

    UNWIND = 0x00080000
    """Function is an exception unwind handler"""

    CATCH = 0x00100000
    """Function is an exception catch handler"""

    RESERVED = 0x8000000000000000
    """Reserved (for internal usage)"""


class UseDefFlags(enum.IntEnum):
    """
    Are we looking for 'must access' or 'may access' information?
    'must access' means that the code will always access the specified location(s).
    'may access' means that the code may in some cases access the specified location(s).

    Example:
        ldx cs.2, r0.4, r1.4
        MUST_ACCESS: r0.4 and r1.4, usually displayed as r0.8 because r0 and r1 are adjacent
        MAY_ACCESS: r0.4 and r1.4, and all aliasable memory, because ldx may access any part of the aliasable memory

    """

    MUST_ACCESS = idaapi.MUST_ACCESS
    """Access information we can count on."""

    MAY_ACCESS = idaapi.MAY_ACCESS
    """Access information we should take into account."""

    MAYMUST_ACCESS_MASK = idaapi.MAYMUST_ACCESS_MASK
    """Masks MUST_ACCESS and MAY_ACCESS."""

    ONE_ACCESS_TYPE = idaapi.ONE_ACCESS_TYPE
    """For find_first_use(): use only the specified maymust access type (by default it inverts the access type for def-lists)."""

    INCLUDE_SPOILED_REGS = idaapi.INCLUDE_SPOILED_REGS
    """For build_def_list() with MUST_ACCESS: include spoiled registers in the list."""

    EXCLUDE_PASS_REGS = idaapi.EXCLUDE_PASS_REGS
    """For build_def_list() with MAY_ACCESS: exclude pass_regs from the list."""

    FULL_XDSU = idaapi.FULL_XDSU
    """For build_def_list(): if xds/xdu source and targets are the same, treat it as if xdsu redefines the entire destination."""

    WITH_ASSERTS = idaapi.WITH_ASSERTS
    """For find_first_use(): do not ignore assertions."""

    EXCLUDE_VOLATILE = idaapi.EXCLUDE_VOLATILE
    """For build_def_list(): exclude volatile memory from the list."""

    INCLUDE_UNUSED_SRC = idaapi.INCLUDE_UNUSED_SRC
    """For build_use_list(): do not exclude unused source bytes for m_and/m_or insns."""

    INCLUDE_DEAD_RETREGS = idaapi.INCLUDE_DEAD_RETREGS
    """For build_def_list(): include dead returned registers in the list."""

    INCLUDE_RESTRICTED = idaapi.INCLUDE_RESTRICTED
    """For MAY_ACCESS: include restricted memory."""

    CALL_SPOILS_ONLY_ARGS = idaapi.CALL_SPOILS_ONLY_ARGS
    """For build_def_list() & MAY_ACCESS: do not include global memory into the spoiled list of a call."""


# Hex-Rays mop equality checking.
#
# There is deliberately NO memoization keyed on ``structural_mop_hash`` here.
# Without the Cython hasher that function degrades to
# ``mop_quick_key_ignore_size``, which documents itself as a *bucketing* key:
# every ``mop_d`` collapses to ``d:<opcode>``.  Memoizing an equality answer
# under a key that does not imply equality let the first comparison of any two
# same-opcode expressions in the process decide every later one, across
# instructions, functions, projects and tests (d81-jvtp).  Callers that need
# the speedup must bucket by the hash and still verify with these predicates,
# the way ``ChainSimplification.get_simplified_non_constant`` does.


def _mop_cache_key(op: ida_hexrays.mop_t) -> str:
    """Stable, cheap key for caching equality checks without using dstr()."""
    t = op.t
    sz = op.size
    # Constants: include value
    if t == ida_hexrays.mop_n:
        try:
            return f"n:{sz}:{op.nnn.value}"
        except Exception:
            return f"n:{sz}:?"
    # Global address
    if t == ida_hexrays.mop_v:
        try:
            return f"v:{sz}:{op.g}"
        except Exception:
            return f"v:{sz}:?"
    # Symbolic reference; prefer start_ea when available (exclude stkvars)
    if t == ida_hexrays.mop_S:
        start_ea = getattr(op.s, "start_ea", None)
        if start_ea is not None:
            return f"S:{sz}:{start_ea}"
        off = getattr(op.s, "off", -1)
        return f"Sstk:{sz}:{off}"
    # Nested instruction: use opcode + identity of the inner instruction
    if t == ida_hexrays.mop_d and op.d is not None:
        try:
            return f"d:{sz}:{op.d.opcode}:{id(op.d)}"
        except Exception:
            return f"d:{sz}:{id(op)}"
    # Register
    if t == ida_hexrays.mop_r:
        return f"r:{sz}:{getattr(op, 'r', '?')}"
    # Memory b form: capture base type; avoid non-existent fields access
    if t == ida_hexrays.mop_b:
        bt = getattr(op.b, "t", -1)
        return f"b:{sz}:{bt}:{id(op)}"
    # Pair
    if t == ida_hexrays.mop_p:
        return f"p:{sz}:{id(op)}"
    # Fallback to type+size+identity
    return f"{t}:{sz}:{id(op)}"


def mop_quick_key_ignore_size(op: ida_hexrays.mop_t) -> str:
    """Cheap signature for grouping operands under ignore-size equality.

    This intentionally ignores the operand size and uses structural fields that
    are compared in equal_mops_ignore_size. It is not a perfect hash: keys may
    collide across non-equal operands, so callers must still verify equality
    within a bucket using equal_mops_ignore_size.
    """
    # Validate SWIG object before accessing attributes
    if not hasattr(op, "t"):
        return f"invalid:{id(op)}"
    t = op.t
    if t == ida_hexrays.mop_n:
        try:
            return f"n:{op.nnn.value}"
        except Exception:
            return "n:?"
    if t == ida_hexrays.mop_v:
        try:
            return f"v:{op.g}"
        except Exception:
            return "v:?"
    if t == ida_hexrays.mop_S:
        start_ea = getattr(op.s, "start_ea", None)
        if start_ea is not None:
            return f"S:{start_ea}"
        off = getattr(op.s, "off", -1)
        return f"Soff:{off}"
    if t == ida_hexrays.mop_r:
        return f"r:{getattr(op, 'r', '?')}"
    if t == ida_hexrays.mop_b:
        bt = getattr(op.b, "t", -1)
        return f"b:{bt}"
    if t == ida_hexrays.mop_d and op.d is not None:
        # Group by opcode only; detailed check is done later
        return f"d:{op.d.opcode}"
    if t == ida_hexrays.mop_p:
        return "p"
    return f"t:{t}"


# Operand kinds whose quick key identifies the operand rather than a bucket.
_EXACT_QUICK_KEY_TYPES = frozenset(
    {
        ida_hexrays.mop_n,
        ida_hexrays.mop_v,
        ida_hexrays.mop_S,
        ida_hexrays.mop_r,
    }
)


def structural_mop_hash(op: ida_hexrays.mop_t, func_entry_ea: int = 0) -> int:
    """Use Cython fast hasher if available; fallback to Python quick key.

    This returns a 64-bit int when Cython is present. The Python fallback uses
    the quick key when it is exact and otherwise includes ``dstr()``.
    """
    # Validate mop_t object before attempting to hash it
    # Check if the object has the essential 't' attribute to detect invalid SWIG objects
    if not hasattr(op, "t") or not hasattr(op, "size"):
        # Invalid or freed SWIG object - return a sentinel hash
        return hash(("invalid_mop", id(op)))

    # The native hasher accepts only real operands. AST leaves carry a
    # MopSnapshot, so hash the operand it owns; otherwise every nested
    # expression with the same opcode would share the bucket key below.
    owned = getattr(op, "owned_mop", None)
    if owned is not None:
        op = owned

    if cy_hash_mop is not None:
        try:
            return int(cy_hash_mop(op, func_entry_ea))
        except Exception:
            # Fall through to Python implementation
            pass
    if op.t in _EXACT_QUICK_KEY_TYPES:
        return hash(mop_quick_key_ignore_size(op))

    # The quick key is only a bucket for the remaining kinds. Callers use this
    # hash as an identity, so add the operand's full structure.
    to_cache_key = getattr(op, "to_cache_key", None)
    if callable(to_cache_key) and op.t in (ida_hexrays.mop_b, ida_hexrays.mop_h):
        return hash(to_cache_key())
    try:
        return hash((mop_quick_key_ignore_size(op), op.size, op.dstr()))
    except Exception:
        return hash(("opaque_mop", id(op)))


def equal_bnot_cst(lo: ida_hexrays.mop_t, ro: ida_hexrays.mop_t, mop_size=None) -> bool:
    if (lo.t != ida_hexrays.mop_n) or (ro.t != ida_hexrays.mop_n):
        return False
    if lo.size != ro.size:
        return False
    if mop_size is None:
        mop_size = lo.size
    return lo.nnn.value ^ ro.nnn.value == AND_TABLE[mop_size]


def equal_bnot_mop(
    lo: ida_hexrays.mop_t, ro: ida_hexrays.mop_t, test_two_sides=True
) -> bool:
    result = False
    if lo.t == ida_hexrays.mop_n:
        result = equal_bnot_cst(lo, ro)
    else:
        # Direct ~x pattern
        if (lo.t == ida_hexrays.mop_d) and lo.d.opcode == ida_hexrays.m_bnot:
            if equal_mops_ignore_size(lo.d.l, ro):
                result = True
        # Hex-Rays: ~(-x) == x - 1
        if (
            not result
            and (lo.t == ida_hexrays.mop_d)
            and lo.d.opcode == ida_hexrays.m_neg
        ):
            if (ro.t == ida_hexrays.mop_d) and ro.d.opcode == ida_hexrays.m_sub:
                if ro.d.r.t == ida_hexrays.mop_n and ro.d.r.nnn.value == 1:
                    if equal_mops_ignore_size(ro.d.l, lo.d.l):
                        result = True
        # Unsigned extend wrapper
        if (
            not result
            and (lo.t == ida_hexrays.mop_d)
            and lo.d.opcode == ida_hexrays.m_xds
        ):
            if equal_bnot_mop(lo.d.l, ro):
                result = True
        # Symmetry
        if not result and test_two_sides:
            result = equal_bnot_mop(ro, lo, test_two_sides=False)

    return result


def equal_ignore_msb_cst(lo: ida_hexrays.mop_t, ro: ida_hexrays.mop_t) -> bool:
    if (lo.t != ida_hexrays.mop_n) or (ro.t != ida_hexrays.mop_n):
        return False
    if lo.size != ro.size:
        return False
    mask = AND_TABLE[lo.size] ^ MSB_TABLE[lo.size]
    return lo.nnn.value & mask == ro.nnn.value & mask


def equal_mops_bypass_xdu(lo: ida_hexrays.mop_t, ro: ida_hexrays.mop_t) -> bool:
    if (lo is None) or (ro is None):
        return False
    if (lo.t == ida_hexrays.mop_d) and (lo.d.opcode == ida_hexrays.m_xdu):
        return equal_mops_bypass_xdu(lo.d.l, ro)
    if (ro.t == ida_hexrays.mop_d) and (ro.d.opcode == ida_hexrays.m_xdu):
        return equal_mops_bypass_xdu(lo, ro.d.l)
    return equal_mops_ignore_size(lo, ro)


def equal_mops_ignore_size(lo: ida_hexrays.mop_t, ro: ida_hexrays.mop_t) -> bool:
    if (lo is None) or (ro is None):
        return False
    # Exact same SWIG object -> equal
    if lo is ro:
        return True
    # Cheap type check first
    if lo.t != ro.t:
        return False
    if lo.t == ida_hexrays.mop_z:
        result = True
    elif lo.t == ida_hexrays.mop_fn:
        result = lo.fpc == ro.fpc
    elif lo.t == ida_hexrays.mop_n:
        result = lo.nnn.value == ro.nnn.value
    elif lo.t == ida_hexrays.mop_S:
        if lo.s == ro.s:
            result = True
        elif lo.s.off == ro.s.off:
            result = True
        else:
            result = False
    elif lo.t == ida_hexrays.mop_v:
        result = lo.g == ro.g
    elif lo.t == ida_hexrays.mop_d:
        result = lo.d.equal_insns(ro.d, ida_hexrays.EQ_IGNSIZE)
        # return lo.d.equal_insns(ro.d, ida_hexrays.EQ_IGNSIZE | ida_hexrays.EQ_IGNCODE)
    elif lo.t == ida_hexrays.mop_b:
        result = lo.b == ro.b
    elif lo.t == ida_hexrays.mop_r:
        result = lo.r == ro.r
    elif lo.t == ida_hexrays.mop_f:
        result = False
    elif lo.t == ida_hexrays.mop_l:
        result = lo.l == ro.l
    elif lo.t == ida_hexrays.mop_a:
        if lo.a.insize != ro.a.insize:
            result = False
        elif lo.a.outsize != ro.a.outsize:
            result = False
        else:
            result = equal_mops_ignore_size(lo.a, ro.a)
        return result
    elif lo.t == ida_hexrays.mop_h:
        result = ro.helper == lo.helper
    elif lo.t == ida_hexrays.mop_str:
        result = ro.cstr == lo.cstr
    elif lo.t == ida_hexrays.mop_c:
        result = ro.c == lo.c
    elif lo.t == ida_hexrays.mop_p:
        result = equal_mops_ignore_size(
            lo.pair.lop, ro.pair.lop
        ) and equal_mops_ignore_size(lo.pair.hop, ro.pair.hop)
    elif lo.t == ida_hexrays.mop_sc:
        result = False
    else:
        result = False

    return result


def is_check_mop(lo: ida_hexrays.mop_t) -> bool:
    if lo.t != ida_hexrays.mop_d:
        return False
    if lo.d.opcode in CHECK_OPCODES:
        return True
    if lo.d.opcode in [ida_hexrays.m_xds, ida_hexrays.m_xdu]:
        return is_check_mop(lo.d.l)
    return False


def extract_num_mop(
    ins: ida_hexrays.minsn_t,
) -> tuple[ida_hexrays.mop_t | None, ida_hexrays.mop_t | None]:
    num_mop: ida_hexrays.mop_t | None = None
    other_mop: ida_hexrays.mop_t | None = None

    if ins.l.t == ida_hexrays.mop_n:
        num_mop: ida_hexrays.mop_t = ins.l
        other_mop: ida_hexrays.mop_t = ins.r
    if ins.r.t == ida_hexrays.mop_n:
        num_mop: ida_hexrays.mop_t = ins.r
        other_mop: ida_hexrays.mop_t = ins.l
    return num_mop, other_mop


def check_ins_mop_size_are_ok(ins: ida_hexrays.minsn_t) -> bool:
    """Return *True* when the operand sizes are *semantically* consistent.

    The helper is intentionally conservative (it prefers returning *False* rather
    than letting an inconsistent instruction slip through).  However, for some
    micro-instructions such as *ida_hexrays.m_call* / *m_icall* the operand sizes are not
    required to match the result size  a function can legitimately take
    1-byte, 2-byte ... arguments and still return a 4-byte (or 8-byte) value.  In
    that case the previous implementation rejected perfectly valid instructions
    created by the peephole optimizers and the optimiser framework would
    subsequently complain with the misleading message "Invalid original
    instruction".

    In practice we can safely trust Hex-Rays here, therefore any *call*
    instruction is now considered size-OK and short-circuits the rest of the
    checks.  Likewise for control-flow instructions: the destination operand is
    a branch target (block label), not a typed result value, so strict
    destination-size matching does not apply.

    Usage: This function can be used to check if a created instruction has consistent mop size
    Use it to avoid Hex-Rays decompilation errors when replacing instructions
    """
    # Calls / indirect calls: argument sizes may legitimately differ from the
    # destination size - skip the strict size checks for them.
    if ins.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall, ida_hexrays.m_ret):
        return True

    # Control-flow opcodes carry jump targets in `d`; its size is unrelated to
    # condition operand widths. Only recurse into embedded micro-instructions.
    if ins.opcode in CONTROL_FLOW_OPCODES:
        if ins.l.t == ida_hexrays.mop_d and (not check_ins_mop_size_are_ok(ins.l.d)):
            return False
        if ins.r.t == ida_hexrays.mop_d and (not check_ins_mop_size_are_ok(ins.r.d)):
            return False
        return True

    ins_dest_size = ins.d.size
    if ins.opcode in [ida_hexrays.m_stx, ida_hexrays.m_ldx]:
        if ins.r.t == ida_hexrays.mop_d:
            if not check_ins_mop_size_are_ok(ins.r.d):
                return False
        return True

    if ins.opcode in [
        ida_hexrays.m_xdu,
        ida_hexrays.m_xds,
        ida_hexrays.m_low,
        ida_hexrays.m_high,
    ]:
        # Hex-Rays verify.cpp requires extension sources to be strictly
        # narrower than their destination (INTERR 50837).  This guard runs
        # before ``InstructionOptimizerManager`` swaps a candidate into the
        # live MBA, so accepting equal-width xdu/xds here corrupts the
        # decompilation irreversibly.
        if (
            ins.opcode in (ida_hexrays.m_xdu, ida_hexrays.m_xds)
            and ins.l.size >= ins_dest_size
        ):
            return False
        if (ins.l.t == ida_hexrays.mop_d) and (not check_ins_mop_size_are_ok(ins.l.d)):
            return False
        return True

    if ins.opcode in [ida_hexrays.m_sar, ida_hexrays.m_shr, ida_hexrays.m_shl]:
        if ins.l.size != ins_dest_size:
            return False
        if (ins.l.t == ida_hexrays.mop_d) and (not check_ins_mop_size_are_ok(ins.l.d)):
            return False
        if (ins.r.t == ida_hexrays.mop_d) and (not check_ins_mop_size_are_ok(ins.r.d)):
            return False
        return True

    if ins.opcode in CHECK_OPCODES:
        # Every CHECK_OPCODE (set*/cf*/of* family) is a binary op: a missing
        # (mop_z) operand is malformed microcode that trips Hex-Rays verify
        # (INTERR 50815). A comparison replacement template (e.g. the Tigress
        # ``(x != y)`` sign-bit fold) instantiated on a *nested value* position
        # can drop its right operand, yielding ``setnz l`` with no ``r``; reject
        # it here before commit instead of letting optimize_global crash on it.
        # (llr-kdaf)
        if ins.l is None or ins.l.t == ida_hexrays.mop_z:
            return False
        # ...except m_sets, which is UNARY.  hexrays.hpp declares it
        # ``m_sets = 0x1D, // sets l, d=byte SF=1`` -- operand ``l`` and
        # destination only -- and ships a dedicated ``is_mcode_set1()``
        # predicate that matches m_sets alone.  ``verify.cpp`` agrees: every
        # other flag opcode is checked with ``l.size != r.size`` (INTERR 50832)
        # while m_sets is the fallthrough label that only ever reaches the
        # ``d.size != 1`` check.  Demanding a non-mop_z ``r`` here rejected
        # perfectly valid microcode, so any rewrite touching a ``sets`` was
        # discarded and logged as "Invalid original instruction" -- which is how
        # a folded global (``sets ($dword_X + eax), sf.1``) never landed.
        is_unary_set = ins.opcode == ida_hexrays.m_sets
        if not is_unary_set and (ins.r is None or ins.r.t == ida_hexrays.mop_z):
            return False
        if (ins.l.t == ida_hexrays.mop_d) and (not check_ins_mop_size_are_ok(ins.l.d)):
            return False
        if (
            ins.r is not None
            and ins.r.t == ida_hexrays.mop_d
            and not check_ins_mop_size_are_ok(ins.r.d)
        ):
            return False
        return True

    if ins.l is not None:
        if ins.l.size != ins_dest_size:
            return False
        if ins.l.t == ida_hexrays.mop_d and (not check_ins_mop_size_are_ok(ins.l.d)):
            return False

    if ins.r is not None and ins.r.t != ida_hexrays.mop_z:
        if ins.r.size != ins_dest_size:
            return False
        if ins.r.t == ida_hexrays.mop_d and (not check_ins_mop_size_are_ok(ins.r.d)):
            return False
    return True


def check_mop_is_result_of(lo: ida_hexrays.mop_t, mc) -> bool:
    if lo.t != ida_hexrays.mop_d:
        return False
    return lo.d.opcode == mc


def extract_by_opcode_type(
    ins: ida_hexrays.minsn_t, mc
) -> tuple[ida_hexrays.mop_t, ida_hexrays.mop_t]:
    if check_mop_is_result_of(ins.l, mc):
        return (ins.l, ins.r)
    if check_mop_is_result_of(ins.r, mc):
        return (ins.r, ins.l)
    return (typing.cast(ida_hexrays.mop_t, None), typing.cast(ida_hexrays.mop_t, None))


def check_ins_have_same_operands(
    ins1: ida_hexrays.minsn_t, ins2: ida_hexrays.minsn_t, ignore_order=False
) -> bool:
    if equal_mops_ignore_size(ins1.l, ins2.l) and equal_mops_ignore_size(
        ins1.r, ins2.r
    ):
        return True
    if not ignore_order:
        return False
    return equal_mops_ignore_size(ins1.l, ins2.r) and equal_mops_ignore_size(
        ins1.r, ins2.l
    )


def get_mop_index(searched_mop: ida_hexrays.mop_t, mop_list) -> int:
    for i, test_mop in enumerate(mop_list):
        if equal_mops_ignore_size(searched_mop, test_mop):
            return i
    return -1


def append_mop_if_not_in_list(mop: ida_hexrays.mop_t, mop_list) -> bool:
    mop_index = get_mop_index(mop, mop_list)
    if mop_index == -1:
        mop_list.append(mop)
        return True
    return False


def get_blk_index(
    searched_blk: ida_hexrays.mblock_t, blk_list: list[ida_hexrays.mblock_t]
) -> int:
    blk_serial_list = [blk.serial for blk in blk_list]
    try:
        return blk_serial_list.index(searched_blk.serial)
    except ValueError:
        return -1


class MicrocodeHelper:
    """Helper class for working with IDA Hex-Rays microcode operations and maturity levels."""

    # Static class variables
    MMAT: list[tuple[int, str]] = sorted(
        [
            (getattr(ida_hexrays, x), x)
            for x in filter(lambda y: y.startswith("MMAT_"), dir(ida_hexrays))
        ]
    )[1:]
    MOPT: list[tuple[int, str]] = [
        (getattr(ida_hexrays, x), x)
        for x in filter(lambda y: y.startswith("mop_"), dir(ida_hexrays))
    ]
    MCODE: list[tuple[int, str]] = sorted(
        [
            (getattr(ida_hexrays, x), x)
            for x in filter(lambda y: y.startswith("m_"), dir(ida_hexrays))
        ]
    )

    class MatDelta:
        """Enum-like class for maturity level changes."""

        INCREASING = 1
        NEUTRAL = 0
        DECREASING = -1

    @classmethod
    def get_mcode_name(cls, mcode: int) -> typing.Optional[str]:
        """Return the name of the given mcode_t."""
        for value, name in cls.MCODE:
            if mcode == value:
                return name
        return None

    @classmethod
    def get_mopt_name(cls, mopt: int) -> typing.Optional[str]:
        """Return the name of the given mopt_t."""
        for value, name in cls.MOPT:
            if mopt == value:
                return name
        return None

    @classmethod
    def get_mmat(cls, mmat_name: str) -> typing.Optional[int]:
        """Return the mba_maturity_t for the given maturity name."""
        for value, name in cls.MMAT:
            if name == mmat_name:
                return value
        return None

    @classmethod
    def get_mmat_name(cls, mmat: int) -> typing.Optional[str]:
        """Return the maturity name of the given mba_maturity_t."""
        for value, name in cls.MMAT:
            if value == mmat:
                return name
        return None

    @classmethod
    def get_mmat_levels(cls) -> list[int]:
        """Return a list of the microcode maturity levels."""
        return [x[0] for x in cls.MMAT]

    @classmethod
    def diff_mmat(cls, mmat_src: int, mmat_dst: int) -> int:
        """Return an enum indicating maturity growth."""
        direction = mmat_dst - mmat_src
        if direction > 0:
            return cls.MatDelta.INCREASING
        if direction < 0:
            return cls.MatDelta.DECREASING
        return cls.MatDelta.NEUTRAL


# @dataclasses.dataclass
# class MicrocodeOpcode:
#     name: str
#     nb_operands: int
#     is_commutative: bool
#     symbol: typing.Optional[str] = None

#     @property
#     def hexrays_code(self) -> int:
#         return getattr(ida_hexrays, f"m_{self.name}")


# @dataclasses.dataclass(repr=False)
# class MicrocodeInstruction:
#     minsn: ida_hexrays.minsn_t
#     opcode: MicrocodeOpcode

#     @classmethod
#     def from_minsn(cls, minsn: ida_hexrays.minsn_t) -> "MicrocodeInstruction":
#         return cls(minsn, OPCODES_LOOKUP[minsn.opcode])

#     def __repr__(self) -> str:
#         return self.repr(self.minsn)

#     __str__ = __repr__

#     @classmethod
#     def repr(cls, minsn: ida_hexrays.minsn_t) -> str:
#         opcode = OPCODES_LOOKUP[minsn.opcode]
#         if not opcode:
#             return "???"

#         if opcode.nb_operands == 0:
#             return f"m_{opcode.name}"
#         elif opcode.nb_operands == 1:
#             return f"m_{opcode.name}(%s,%s)" % (
#                 MicrocodeHelper.get_mopt_name(minsn.l.t),
#                 MicrocodeHelper.get_mopt_name(minsn.d.t),
#             )
#         elif opcode.nb_operands == 2:
#             return f"m_{opcode.name}(%s,%s,%s)" % (
#                 MicrocodeHelper.get_mopt_name(minsn.l.t),
#                 MicrocodeHelper.get_mopt_name(minsn.r.t),
#                 MicrocodeHelper.get_mopt_name(minsn.d.t),
#             )
#         return "???"


# OPCODES_LOOKUP: dict[int, MicrocodeOpcode] = {
#     ida_hexrays.m_nop: MicrocodeOpcode("nop", 0, True),
#     ida_hexrays.m_stx: MicrocodeOpcode("stx", 2, False),
#     ida_hexrays.m_ldx: MicrocodeOpcode("ldx", 2, False),
#     ida_hexrays.m_ldc: MicrocodeOpcode("ldc", 1, False),
#     ida_hexrays.m_mov: MicrocodeOpcode("mov", 1, False, ""),
#     ida_hexrays.m_neg: MicrocodeOpcode("neg", 1, False, "-"),
#     ida_hexrays.m_lnot: MicrocodeOpcode("lnot", 1, False, "!"),
#     ida_hexrays.m_bnot: MicrocodeOpcode("bnot", 1, False, "~"),
#     ida_hexrays.m_xds: MicrocodeOpcode("xds", 1, False, "xds"),
#     ida_hexrays.m_xdu: MicrocodeOpcode("xdu", 1, False, "xdu"),
#     ida_hexrays.m_low: MicrocodeOpcode("low", 1, False, "low"),
#     ida_hexrays.m_high: MicrocodeOpcode("high", 1, False, "high"),
#     ida_hexrays.m_add: MicrocodeOpcode("add", 2, True, "+"),
#     ida_hexrays.m_sub: MicrocodeOpcode("sub", 2, False, "-"),
#     ida_hexrays.m_mul: MicrocodeOpcode("mul", 2, True, "*"),
#     ida_hexrays.m_udiv: MicrocodeOpcode("udiv", 2, False, "UDiv"),
#     ida_hexrays.m_sdiv: MicrocodeOpcode("sdiv", 2, False, "/"),
#     ida_hexrays.m_umod: MicrocodeOpcode("umod", 2, False, "URem"),
#     ida_hexrays.m_smod: MicrocodeOpcode("smod", 2, False, "%"),
#     ida_hexrays.m_or: MicrocodeOpcode("or", 2, True, "|"),
#     ida_hexrays.m_and: MicrocodeOpcode("and", 2, True, "&"),
#     ida_hexrays.m_xor: MicrocodeOpcode("xor", 2, True, "^"),
#     ida_hexrays.m_shl: MicrocodeOpcode("shl", 2, False, "<<"),
#     ida_hexrays.m_shr: MicrocodeOpcode("shr", 2, False, "LShR"),
#     ida_hexrays.m_sar: MicrocodeOpcode("sar", 2, False, ">>"),
#     ida_hexrays.m_cfadd: MicrocodeOpcode("cfadd", 2, True),
#     ida_hexrays.m_ofadd: MicrocodeOpcode("ofadd", 2, True),
#     ida_hexrays.m_cfshl: MicrocodeOpcode("cfshl", 2, False),
#     ida_hexrays.m_cfshr: MicrocodeOpcode("cfshr", 2, False),
#     ida_hexrays.m_sets: MicrocodeOpcode("sets", 2, False),
#     ida_hexrays.m_seto: MicrocodeOpcode("seto", 2, False),
#     ida_hexrays.m_setp: MicrocodeOpcode("setp", 2, False),
#     ida_hexrays.m_setnz: MicrocodeOpcode("setnz", 2, True, "!="),
#     ida_hexrays.m_setz: MicrocodeOpcode("setz", 2, True, "=="),
#     ida_hexrays.m_seta: MicrocodeOpcode("seta", 2, False, ">"),
#     ida_hexrays.m_setae: MicrocodeOpcode("setae", 2, False, ">="),
#     ida_hexrays.m_setb: MicrocodeOpcode("setb", 2, False, "<"),
#     ida_hexrays.m_setbe: MicrocodeOpcode("setbe", 2, False, "<="),
#     ida_hexrays.m_setg: MicrocodeOpcode("setg", 2, False, "UGT"),
#     ida_hexrays.m_setge: MicrocodeOpcode("setge", 2, False, "UGE"),
#     ida_hexrays.m_setl: MicrocodeOpcode("setl", 2, False, "ULT"),
#     ida_hexrays.m_setle: MicrocodeOpcode("setle", 2, False, "ULE"),
#     ida_hexrays.m_jcnd: MicrocodeOpcode("jcnd", 1, False),
#     ida_hexrays.m_jnz: MicrocodeOpcode("jnz", 2, True),
#     ida_hexrays.m_jz: MicrocodeOpcode("jz", 2, True),
#     ida_hexrays.m_jae: MicrocodeOpcode("jae", 2, False),
#     ida_hexrays.m_jb: MicrocodeOpcode("jb", 2, False),
#     ida_hexrays.m_ja: MicrocodeOpcode("ja", 2, False),
#     ida_hexrays.m_jbe: MicrocodeOpcode("jbe", 2, False),
#     ida_hexrays.m_jg: MicrocodeOpcode("jg", 2, False),
#     ida_hexrays.m_jge: MicrocodeOpcode("jge", 2, False),
#     ida_hexrays.m_jl: MicrocodeOpcode("jl", 2, False),
#     ida_hexrays.m_jle: MicrocodeOpcode("jle", 2, False),
#     ida_hexrays.m_jtbl: MicrocodeOpcode("jtbl", 2, False),
#     ida_hexrays.m_ijmp: MicrocodeOpcode("ijmp", 2, False),
#     ida_hexrays.m_goto: MicrocodeOpcode("goto", 1, False),
#     ida_hexrays.m_call: MicrocodeOpcode("call", 2, False),
#     ida_hexrays.m_icall: MicrocodeOpcode("icall", 2, False),
#     ida_hexrays.m_ret: MicrocodeOpcode("ret", 0, False),
#     ida_hexrays.m_push: MicrocodeOpcode("push", 0, False),
#     ida_hexrays.m_pop: MicrocodeOpcode("pop", 0, False),
#     ida_hexrays.m_und: MicrocodeOpcode("und", 0, False),
#     ida_hexrays.m_ext: MicrocodeOpcode("ext", 0, False),
#     ida_hexrays.m_f2i: MicrocodeOpcode("f2i", 2, False),
#     ida_hexrays.m_f2u: MicrocodeOpcode("f2u", 2, False),
#     ida_hexrays.m_i2f: MicrocodeOpcode("i2f", 2, False),
#     ida_hexrays.m_u2f: MicrocodeOpcode("u2f", 2, False),
#     ida_hexrays.m_f2f: MicrocodeOpcode("f2f", 2, False),
#     ida_hexrays.m_fneg: MicrocodeOpcode("fneg", 2, False),
#     ida_hexrays.m_fadd: MicrocodeOpcode("fadd", 2, True),
#     ida_hexrays.m_fsub: MicrocodeOpcode("fsub", 2, False),
#     ida_hexrays.m_fmul: MicrocodeOpcode("fmul", 2, True),
#     ida_hexrays.m_fdiv: MicrocodeOpcode("fdiv", 2, False),
# }


def is_rotate_helper_call(ins: ida_hexrays.minsn_t) -> bool:
    """Return True if *ins* is a call to one of Hex-Rays' synthetic rotate
    helpers (`__ROL*` / `__ROR*`).  Thin wrapper so multiple modules can
    share the same definition without import cycles.
    """

    if (
        ins is None
        or ins.opcode != ida_hexrays.m_call
        or ins.l is None
        or ins.l.t != ida_hexrays.mop_h
    ):
        return False

    helper: str = (ins.l.helper or "").lstrip("!")
    return helper.startswith("__ROL") or helper.startswith("__ROR")


def dup_mop(src: ida_hexrays.mop_t) -> ida_hexrays.mop_t:
    """Return a detached copy of a `ida_hexrays.mop_t`.

    Using `ida_hexrays.mop_t.assign` duplicates the underlying C++ object so the new
    operand is safe to attach to another micro-instruction without
    dangling-pointer risks.
    """
    dst = ida_hexrays.mop_t()
    dst.assign(src)
    return dst


def extract_literal_from_mop(
    mop: ida_hexrays.mop_t | None,
) -> list[tuple[int, int]] | None:
    """Return (value, size_bytes) if *mop* ultimately encodes a numeric constant."""

    if mop is None:
        return None
    if mop.t == ida_hexrays.mop_n:
        return [(mop.nnn.value, mop.size)]

    # ida_hexrays.m_ldc wrapper (ida_hexrays.mop_d -> ida_hexrays.minsn_t(ldc ...))
    if (
        mop.t == ida_hexrays.mop_d
        and mop.d is not None
        and mop.d.opcode == ida_hexrays.m_ldc
        and mop.d.l is not None
        and mop.d.l.t == ida_hexrays.mop_n
    ):
        return [(mop.d.l.nnn.value, mop.d.l.size)]

    # typed-immediate ida_hexrays.mop_f
    if mop.t == ida_hexrays.mop_f and mop.f is not None:
        args = mop.f.args
        if args:
            rval: list[tuple[int, int]] = []
            for arg in args:
                if arg is not None and arg.t == ida_hexrays.mop_n:
                    rval.append((arg.nnn.value, arg.size))
                else:
                    break
            else:
                # for else here means *every* arg is a literal
                # and there was no early break in the for loop
                # which means all the args are literals
                return rval

    return None


# ============================================================================
# Enums for Type Safety
# ============================================================================


class MicrocodeOpcode(enum.IntEnum):
    """Type-safe enumeration of microcode opcodes."""

    NOP = 0x00
    STX = 0x01  # store register to memory
    LDX = 0x02  # load register from memory
    LDC = 0x03  # load constant
    MOV = 0x04  # move
    NEG = 0x05  # negate
    LNOT = 0x06  # logical not
    BNOT = 0x07  # bitwise not
    XDS = 0x08  # extend (signed)
    XDU = 0x09  # extend (unsigned)
    LOW = 0x0A  # take low part
    HIGH = 0x0B  # take high part
    ADD = 0x0C  # addition
    SUB = 0x0D  # subtraction
    MUL = 0x0E  # multiplication
    UDIV = 0x0F  # unsigned division
    SDIV = 0x10  # signed division
    UMOD = 0x11  # unsigned modulo
    SMOD = 0x12  # signed modulo
    OR = 0x13  # bitwise or
    AND = 0x14  # bitwise and
    XOR = 0x15  # bitwise xor
    SHL = 0x16  # shift logical left
    SHR = 0x17  # shift logical right
    SAR = 0x18  # shift arithmetic right
    CFADD = 0x19  # calculate carry bit of (l+r)
    OFADD = 0x1A  # calculate overflow bit of (l+r)
    CFSHL = 0x1B  # calculate carry bit of (l<<r)
    CFSHR = 0x1C  # calculate carry bit of (l>>r)
    SETS = 0x1D  # set sign flag
    SETO = 0x1E  # set overflow flag
    SETP = 0x1F  # set parity flag
    SETNZ = 0x20  # set not zero
    SETZ = 0x21  # set zero
    SETA = 0x22  # set above
    SETAE = 0x23  # set above or equal
    SETB = 0x24  # set below
    SETBE = 0x25  # set below or equal
    SETG = 0x26  # set greater
    SETGE = 0x27  # set greater or equal
    SETL = 0x28  # set less
    SETLE = 0x29  # set less or equal
    JCND = 0x2A  # conditional jump
    JNZ = 0x2B  # jump if not zero
    JZ = 0x2C  # jump if zero
    JAE = 0x2D  # jump if above or equal
    JB = 0x2E  # jump if below
    JA = 0x2F  # jump if above
    JBE = 0x30  # jump if below or equal
    JG = 0x31  # jump if greater
    JGE = 0x32  # jump if greater or equal
    JL = 0x33  # jump if less
    JLE = 0x34  # jump if less or equal
    # Add more opcodes as needed...

    @property
    def name(self) -> str:
        """Get human-readable name for the opcode."""
        return self._name_.lower()

    @property
    def num_operands(self) -> int:
        """Get expected number of operands for this opcode."""
        return _OPCODE_INFO[self].num_operands

    @property
    def is_commutative(self) -> bool:
        """Check if the operation is commutative."""
        return _OPCODE_INFO[self].is_commutative

    @property
    def symbol(self) -> Optional[str]:
        """Get symbol representation (e.g., '+', '-', etc.)."""
        return _OPCODE_INFO[self].symbol

    @property
    def description(self) -> Optional[str]:
        """Get description of the operation."""
        return _OPCODE_INFO[self].description

    @property
    def is_binary_operation(self) -> bool:
        """Check if this is a binary operation (takes two operands)."""
        return self.num_operands == 2

    @property
    def is_unary_operation(self) -> bool:
        """Check if this is a unary operation (takes one operand)."""
        return self.num_operands == 1

    @property
    def is_jump_operation(self) -> bool:
        """Check if this is a jump/branch operation."""
        return self in (
            MicrocodeOpcode.JCND,
            MicrocodeOpcode.JNZ,
            MicrocodeOpcode.JZ,
            MicrocodeOpcode.JAE,
            MicrocodeOpcode.JB,
            MicrocodeOpcode.JA,
            MicrocodeOpcode.JBE,
            MicrocodeOpcode.JG,
            MicrocodeOpcode.JGE,
            MicrocodeOpcode.JL,
            MicrocodeOpcode.JLE,
        )

    @property
    def is_comparison_operation(self) -> bool:
        """Check if this is a comparison operation."""
        return self in (
            MicrocodeOpcode.SETS,
            MicrocodeOpcode.SETO,
            MicrocodeOpcode.SETP,
            MicrocodeOpcode.SETNZ,
            MicrocodeOpcode.SETZ,
            MicrocodeOpcode.SETA,
            MicrocodeOpcode.SETAE,
            MicrocodeOpcode.SETB,
            MicrocodeOpcode.SETBE,
            MicrocodeOpcode.SETG,
            MicrocodeOpcode.SETGE,
            MicrocodeOpcode.SETL,
            MicrocodeOpcode.SETLE,
        )


@dataclasses.dataclass(frozen=True)
class OpcodeInfo:
    """Information about a microcode opcode."""

    num_operands: int
    is_commutative: bool
    symbol: Optional[str] = None
    description: Optional[str] = None


# Opcode information database with descriptions
_OPCODE_INFO = {
    MicrocodeOpcode.NOP: OpcodeInfo(0, True, None, "No operation"),
    MicrocodeOpcode.STX: OpcodeInfo(2, False, None, "Store register to memory"),
    MicrocodeOpcode.LDX: OpcodeInfo(2, False, None, "Load register from memory"),
    MicrocodeOpcode.LDC: OpcodeInfo(1, False, None, "Load constant"),
    MicrocodeOpcode.MOV: OpcodeInfo(1, False, "", "Move/copy value"),
    MicrocodeOpcode.NEG: OpcodeInfo(1, False, "-", "Negate (arithmetic)"),
    MicrocodeOpcode.LNOT: OpcodeInfo(1, False, "!", "Logical NOT"),
    MicrocodeOpcode.BNOT: OpcodeInfo(1, False, "~", "Bitwise NOT"),
    MicrocodeOpcode.XDS: OpcodeInfo(1, False, "xds", "Extend signed"),
    MicrocodeOpcode.XDU: OpcodeInfo(1, False, "xdu", "Extend unsigned"),
    MicrocodeOpcode.LOW: OpcodeInfo(1, False, "low", "Take low part"),
    MicrocodeOpcode.HIGH: OpcodeInfo(1, False, "high", "Take high part"),
    MicrocodeOpcode.ADD: OpcodeInfo(2, True, "+", "Addition"),
    MicrocodeOpcode.SUB: OpcodeInfo(2, False, "-", "Subtraction"),
    MicrocodeOpcode.MUL: OpcodeInfo(2, True, "*", "Multiplication"),
    MicrocodeOpcode.UDIV: OpcodeInfo(2, False, "UDiv", "Unsigned division"),
    MicrocodeOpcode.SDIV: OpcodeInfo(2, False, "/", "Signed division"),
    MicrocodeOpcode.UMOD: OpcodeInfo(2, False, "URem", "Unsigned modulo"),
    MicrocodeOpcode.SMOD: OpcodeInfo(2, False, "%", "Signed modulo"),
    MicrocodeOpcode.OR: OpcodeInfo(2, True, "|", "Bitwise OR"),
    MicrocodeOpcode.AND: OpcodeInfo(2, True, "&", "Bitwise AND"),
    MicrocodeOpcode.XOR: OpcodeInfo(2, True, "^", "Bitwise XOR"),
    MicrocodeOpcode.SHL: OpcodeInfo(2, False, "<<", "Shift left logical"),
    MicrocodeOpcode.SHR: OpcodeInfo(2, False, "LShR", "Shift right logical"),
    MicrocodeOpcode.SAR: OpcodeInfo(2, False, ">>", "Shift right arithmetic"),
    MicrocodeOpcode.CFADD: OpcodeInfo(
        2, True, None, "Calculate carry flag for addition"
    ),
    MicrocodeOpcode.OFADD: OpcodeInfo(
        2, True, None, "Calculate overflow flag for addition"
    ),
    MicrocodeOpcode.CFSHL: OpcodeInfo(
        2, False, None, "Calculate carry flag for shift left"
    ),
    MicrocodeOpcode.CFSHR: OpcodeInfo(
        2, False, None, "Calculate carry flag for shift right"
    ),
    MicrocodeOpcode.SETS: OpcodeInfo(2, False, None, "Set sign flag"),
    MicrocodeOpcode.SETO: OpcodeInfo(2, False, None, "Set overflow flag"),
    MicrocodeOpcode.SETP: OpcodeInfo(2, False, None, "Set parity flag"),
    MicrocodeOpcode.SETNZ: OpcodeInfo(2, True, "!=", "Set if not zero"),
    MicrocodeOpcode.SETZ: OpcodeInfo(2, True, "==", "Set if zero"),
    MicrocodeOpcode.SETA: OpcodeInfo(2, False, ">", "Set if above (unsigned)"),
    MicrocodeOpcode.SETAE: OpcodeInfo(
        2, False, ">=", "Set if above or equal (unsigned)"
    ),
    MicrocodeOpcode.SETB: OpcodeInfo(2, False, "<", "Set if below (unsigned)"),
    MicrocodeOpcode.SETBE: OpcodeInfo(
        2, False, "<=", "Set if below or equal (unsigned)"
    ),
    MicrocodeOpcode.SETG: OpcodeInfo(2, False, "UGT", "Set if greater (signed)"),
    MicrocodeOpcode.SETGE: OpcodeInfo(
        2, False, "UGE", "Set if greater or equal (signed)"
    ),
    MicrocodeOpcode.SETL: OpcodeInfo(2, False, "ULT", "Set if less (signed)"),
    MicrocodeOpcode.SETLE: OpcodeInfo(2, False, "ULE", "Set if less or equal (signed)"),
    MicrocodeOpcode.JCND: OpcodeInfo(1, False, None, "Conditional jump"),
    MicrocodeOpcode.JNZ: OpcodeInfo(2, True, None, "Jump if not zero"),
    MicrocodeOpcode.JZ: OpcodeInfo(2, True, None, "Jump if zero"),
    MicrocodeOpcode.JAE: OpcodeInfo(2, False, None, "Jump if above or equal"),
    MicrocodeOpcode.JB: OpcodeInfo(2, False, None, "Jump if below"),
    MicrocodeOpcode.JA: OpcodeInfo(2, False, None, "Jump if above"),
    MicrocodeOpcode.JBE: OpcodeInfo(2, False, None, "Jump if below or equal"),
    MicrocodeOpcode.JG: OpcodeInfo(2, False, None, "Jump if greater"),
    MicrocodeOpcode.JGE: OpcodeInfo(2, False, None, "Jump if greater or equal"),
    MicrocodeOpcode.JL: OpcodeInfo(2, False, None, "Jump if less"),
    MicrocodeOpcode.JLE: OpcodeInfo(2, False, None, "Jump if less or equal"),
}


class MaturityLevel(enum.IntEnum):
    """Type-safe enumeration of microcode maturity levels."""

    GENERATED = 0  # ida_hexrays.MMAT_GENERATED: immediately after generation
    PREOPTIMIZED = 1  # ida_hexrays.MMAT_PREOPTIMIZED
    LOCOPT = 2  # ida_hexrays.MMAT_LOCOPT: after local optimizations
    CALLS = 3  # ida_hexrays.MMAT_CALLS: after analysis of function calls
    GLBOPT1 = 4  # ida_hexrays.MMAT_GLBOPT1
    GLBOPT2 = 5  # ida_hexrays.MMAT_GLBOPT2
    GLBOPT3 = 6  # ida_hexrays.MMAT_GLBOPT3
    LVARS = 7  # ida_hexrays.MMAT_LVARS

    @property
    def name(self) -> str:
        """Get human-readable name for the maturity level."""
        names = {
            self.GENERATED: "generated",
            self.PREOPTIMIZED: "preoptimized",
            self.LOCOPT: "locopt",
            self.CALLS: "calls",
            self.GLBOPT1: "glbopt1",
            self.GLBOPT2: "glbopt2",
            self.GLBOPT3: "glbopt3",
            self.LVARS: "lvars",
        }
        return names[self]

    @property
    def description(self) -> str:
        """Get description of what happens at this maturity level."""
        descriptions = {
            self.GENERATED: "Raw microcode generated from assembly",
            self.PREOPTIMIZED: "After dead code elimination and basic propagation",
            self.LOCOPT: "After local optimizations and stack variable naming",
            self.CALLS: "After function call analysis and ABI retrieval",
            self.GLBOPT1: "After global optimizations and block merging",
            self.GLBOPT2: "Further global optimizations",
            self.GLBOPT3: "Final global optimizations",
            self.LVARS: "After SSA analysis and local variable renaming",
        }
        return descriptions[self]


class OperandType(enum.IntEnum):
    """Type-safe enumeration of microcode operand types."""

    EMPTY = 0
    REG = 1
    MEM = 2
    GVAR = 3
    STKVAR = 4
    FNUM = 5
    STR = 6
    INS = 7
    FLIST = 8
    SCATTER = 9
    COMMON = 10
    ADDR = 11
    CPTR = 12
    CASES = 13
    HELPER = 14
    CALLINFO = 15
    PAIR = 16

    @property
    def description(self) -> str:
        """Get human-readable description of the operand type."""
        descriptions = {
            self.EMPTY: "Empty/undefined operand",
            self.REG: "Register operand",
            self.MEM: "Memory reference",
            self.GVAR: "Global variable",
            self.STKVAR: "Stack variable",
            self.FNUM: "Floating-point number",
            self.STR: "String literal",
            self.INS: "Nested instruction",
            self.FLIST: "Function argument list",
            self.SCATTER: "Scattered operand",
            self.COMMON: "Common subexpression",
            self.ADDR: "Address operand",
            self.CPTR: "Code pointer",
            self.CASES: "Switch cases",
            self.HELPER: "Helper function",
            self.CALLINFO: "Function call information",
            self.PAIR: "Register pair",
        }
        return descriptions[self]


# ============================================================================
# Core Dataclasses with Enhanced Readability
# ============================================================================


@dataclasses.dataclass
class MicroOperand:
    """
    Modern, type-safe representation of IDA Hex-Rays ida_hexrays.mop_t.
    Supports structural pattern matching and provides friendly representations.
    """

    _internal_mop: ida_hexrays.mop_t

    def __post_init__(self):
        """Initialize after the internal ida_hexrays.mop_t is set."""
        if not isinstance(self._internal_mop, ida_hexrays.mop_t):
            raise TypeError("Internal operand must be an ida_hexrays.mop_t")

    @property
    def t(self) -> OperandType:
        """Get operand type."""
        return OperandType(self._internal_mop._get_t())

    def dstr(self) -> str:
        """Get destination operand."""
        return self._internal_mop.dstr()

    @property
    def size(self) -> int:
        """Get operand size in bytes."""
        return self._internal_mop.size

    # Readable property aliases for common operand types
    @property
    def operand_type(self) -> OperandType:
        """Get operand type (more readable alias for 't')."""
        return self.t

    @property
    def operand_size(self) -> int:
        """Get operand size in bytes (more readable alias for 'size')."""
        return self.size

    @property
    def is_constant(self) -> bool:
        """Check if operand is a constant."""
        return self._internal_mop.is_constant()

    @property
    def is_register(self) -> bool:
        """Check if operand is a register."""
        return self._internal_mop.is_reg()

    @property
    def is_memory_reference(self) -> bool:
        """Check if operand is a memory reference."""
        return self._internal_mop.is_glbaddr()

    @property
    def is_stack_variable(self) -> bool:
        """Check if operand is a stack variable."""
        return self._internal_mop.is_stkaddr()

    @property
    def is_instruction(self) -> bool:
        """Check if operand is a nested instruction."""
        return self._internal_mop.is_insn()

    @property
    def is_floating_point(self) -> bool:
        """Check if operand is a floating-point number."""
        return self._internal_mop.probably_floating()

    @property
    def is_condition_code(self) -> bool:
        """Check if operand is a condition code (flags)."""
        return self._internal_mop.is_cc()

    def value(self, signed: bool = True) -> Union[int, float, None]:
        """Get operand value if it's a constant."""
        if self.is_constant:
            if self.t == OperandType.FNUM:
                return self._internal_mop._get_fpc().value
            else:
                return (
                    self._internal_mop.signed_value()
                    if signed
                    else self._internal_mop.unsigned_value()
                )
        return None

    @property
    def constant_value(self) -> Union[int, float, None]:
        """Get constant value (more readable alias)."""
        return self.value()

    def get_instruction(self) -> Optional["MicroInstruction"]:
        """Get nested instruction if operand is an instruction."""
        if self.is_instruction:
            internal_insn = self._internal_mop._get_d()
            return MicroInstruction(internal_insn) if internal_insn else None
        return None

    @property
    def nested_instruction(self) -> Optional["MicroInstruction"]:
        """Get nested instruction (more readable alias)."""
        return self.get_instruction()

    def equal_mops(self, other: "MicroOperand|ida_hexrays.mop_t", flags: int) -> bool:
        """Check if operands are equal."""
        if isinstance(other, ida_hexrays.mop_t):
            return self._internal_mop.equal_mops(other, flags)
        else:
            return self._internal_mop.equal_mops(other._internal_mop, flags)

    def __str__(self) -> str:
        """Get string representation of the operand."""
        if self.is_constant:
            val = self.value()
            if isinstance(val, float):
                return f"#{val:.6f}"
            else:
                return f"#{val:#x}"
        elif self.is_register:
            return f"reg_{self.size}"
        elif self.is_stack_variable:
            return f"stk_{self.size}"
        elif self.is_memory_reference:
            return f"mem_{self.size}"
        elif self.is_instruction:
            insn = self.get_instruction()
            return f"({insn})" if insn else "(insn)"
        elif self.is_condition_code:
            return f"flags_{self.size}"
        elif self.is_floating_point:
            return f"fp_{self.size}"
        else:
            return f"op_{self.t.name}_{self.size}"

    def __repr__(self) -> str:
        """Get detailed representation."""
        return (
            f"MicroOperand(type={self.t.name}, size={self.size}, "
            f"const={self.is_constant}, reg={self.is_register}, "
            f"mem={self.is_memory_reference}, str='{self}')"
        )

    # Support for structural pattern matching
    def __match_args__(self):
        """Enable pattern matching on key attributes."""
        return ("t", "size", "is_constant", "is_register", "is_memory_reference")


@dataclasses.dataclass
class MicroInstruction:
    """
    Modern, type-safe representation of IDA Hex-Rays ida_hexrays.minsn_t.
    Supports structural pattern matching and provides friendly representations.
    Enhanced with readable operand property names.
    """

    _internal_minsn: ida_hexrays.minsn_t

    def __post_init__(self):
        """Initialize after the internal ida_hexrays.minsn_t is set."""
        if not isinstance(self._internal_minsn, ida_hexrays.minsn_t):
            raise TypeError("Internal instruction must be an ida_hexrays.minsn_t")

    @property
    def opcode(self) -> MicrocodeOpcode:
        """Get instruction opcode."""
        return MicrocodeOpcode(self._internal_minsn.opcode)

    @property
    def ea(self) -> int:
        """Get instruction address."""
        return self._internal_minsn.ea

    # Original properties (for backward compatibility)
    @property
    def l(self) -> Optional[MicroOperand]:
        """Get left operand (original name)."""
        internal_l = self._internal_minsn.l
        return (
            MicroOperand(internal_l) if internal_l and not internal_l.empty() else None
        )

    @property
    def r(self) -> Optional[MicroOperand]:
        """Get right operand (original name)."""
        internal_r = self._internal_minsn.r
        return (
            MicroOperand(internal_r) if internal_r and not internal_r.empty() else None
        )

    @property
    def d(self) -> Optional[MicroOperand]:
        """Get destination operand (original name)."""
        internal_d = self._internal_minsn.d
        return (
            MicroOperand(internal_d) if internal_d and not internal_d.empty() else None
        )

    # Enhanced readable property names
    @property
    def left_operand(self) -> Optional[MicroOperand]:
        """Get left operand (readable name)."""
        return self.l

    @property
    def right_operand(self) -> Optional[MicroOperand]:
        """Get right operand (readable name)."""
        return self.r

    @property
    def destination_operand(self) -> Optional[MicroOperand]:
        """Get destination operand (readable name)."""
        return self.d

    # Context-aware operand access based on opcode type
    @property
    def source_operand(self) -> Optional[MicroOperand]:
        """Get source operand for unary operations like MOV, NEG, etc."""
        if self.opcode.is_unary_operation:
            return self.l
        return None

    @property
    def target_operand(self) -> Optional[MicroOperand]:
        """Get target operand for unary operations like MOV, NEG, etc."""
        if self.opcode.is_unary_operation:
            return self.d
        return None

    @property
    def first_operand(self) -> Optional[MicroOperand]:
        """Get first operand (for binary operations)."""
        if self.opcode.is_binary_operation:
            return self.l
        return None

    @property
    def second_operand(self) -> Optional[MicroOperand]:
        """Get second operand (for binary operations)."""
        if self.opcode.is_binary_operation:
            return self.r
        return None

    @property
    def result_operand(self) -> Optional[MicroOperand]:
        """Get result operand (for binary operations)."""
        if self.opcode.is_binary_operation:
            return self.d
        return None

    # Specialized properties for different instruction types
    @property
    def condition_operand(self) -> Optional[MicroOperand]:
        """Get condition operand for jump operations."""
        if self.opcode.is_jump_operation:
            return self.l
        return None

    @property
    def jump_target(self) -> Optional[MicroOperand]:
        """Get jump target for jump operations."""
        if self.opcode.is_jump_operation:
            return self.r
        return None

    @property
    def comparison_left(self) -> Optional[MicroOperand]:
        """Get left side of comparison for comparison operations."""
        if self.opcode.is_comparison_operation:
            return self.l
        return None

    @property
    def comparison_right(self) -> Optional[MicroOperand]:
        """Get right side of comparison for comparison operations."""
        if self.opcode.is_comparison_operation:
            return self.r
        return None

    @property
    def comparison_result(self) -> Optional[MicroOperand]:
        """Get result of comparison for comparison operations."""
        if self.opcode.is_comparison_operation:
            return self.d
        return None

    # Instruction properties
    @property
    def is_call(self) -> bool:
        """Check if instruction is a call."""
        return (
            self._internal_minsn.is_unknown_call()
            or self._internal_minsn.contains_call()
        )

    @property
    def is_jump(self) -> bool:
        """Check if instruction is a jump."""
        return self.opcode.is_jump_operation

    @property
    def is_comparison(self) -> bool:
        """Check if instruction is a comparison."""
        return self.opcode.is_comparison_operation

    @property
    def is_arithmetic(self) -> bool:
        """Check if instruction is an arithmetic operation."""
        return self.opcode in (
            MicrocodeOpcode.ADD,
            MicrocodeOpcode.SUB,
            MicrocodeOpcode.MUL,
            MicrocodeOpcode.UDIV,
            MicrocodeOpcode.SDIV,
            MicrocodeOpcode.UMOD,
            MicrocodeOpcode.SMOD,
        )

    @property
    def is_logical(self) -> bool:
        """Check if instruction is a logical operation."""
        return self.opcode in (
            MicrocodeOpcode.OR,
            MicrocodeOpcode.AND,
            MicrocodeOpcode.XOR,
            MicrocodeOpcode.LNOT,
            MicrocodeOpcode.BNOT,
        )

    @property
    def is_shift(self) -> bool:
        """Check if instruction is a shift operation."""
        return self.opcode in (
            MicrocodeOpcode.SHL,
            MicrocodeOpcode.SHR,
            MicrocodeOpcode.SAR,
        )

    @property
    def has_side_effects(self) -> bool:
        """Check if instruction has side effects."""
        return self._internal_minsn.has_side_effects()

    def get_all_operands(self) -> Tuple[Optional[MicroOperand], ...]:
        """Get all non-None operands in order."""
        operands = []
        if self.l:
            operands.append(self.l)
        if self.r:
            operands.append(self.r)
        if self.d:
            operands.append(self.d)
        return tuple(operands)

    def __str__(self) -> str:
        """Get string representation of the instruction."""
        op_name = self.opcode.name
        op_sym = self.opcode.symbol

        # Use readable operand names based on instruction type
        if self.opcode.is_unary_operation:
            # Unary operations: source -> target
            if self.source_operand and self.target_operand:
                if op_sym:
                    return f"{self.target_operand} = {op_sym}{self.source_operand}"
                else:
                    return f"{self.target_operand} = {op_name}({self.source_operand})"
            elif self.source_operand:
                return f"{op_name} {self.source_operand}"

        elif self.opcode.is_binary_operation:
            # Binary operations: first OP second -> result
            if self.first_operand and self.second_operand and self.result_operand:
                if op_sym:
                    return f"{self.result_operand} = {self.first_operand} {op_sym} {self.second_operand}"
                else:
                    return f"{self.result_operand} = {op_name}({self.first_operand}, {self.second_operand})"
            elif self.first_operand and self.second_operand:
                if op_sym:
                    return f"{self.first_operand} {op_sym} {self.second_operand}"
                else:
                    return f"{op_name}({self.first_operand}, {self.second_operand})"

        elif self.opcode.is_jump_operation:
            # Jump operations: condition ? target
            if self.condition_operand and self.jump_target:
                return f"if {self.condition_operand} jump to {self.jump_target}"
            elif self.condition_operand:
                return f"jump if {self.condition_operand}"

        elif self.opcode.is_comparison_operation:
            # Comparison operations: left OP right -> result
            if (
                self.comparison_left
                and self.comparison_right
                and self.comparison_result
            ):
                if op_sym:
                    return f"{self.comparison_result} = {self.comparison_left} {op_sym} {self.comparison_right}"
                else:
                    return f"{self.comparison_result} = {op_name}({self.comparison_left}, {self.comparison_right})"

        # Fallback to generic representation
        operands = []
        if self.l:
            operands.append(str(self.l))
        if self.r:
            operands.append(str(self.r))
        if self.d and self.opcode not in (
            MicrocodeOpcode.MOV,
            MicrocodeOpcode.NEG,
            MicrocodeOpcode.LNOT,
            MicrocodeOpcode.BNOT,
        ):
            operands.append(str(self.d))

        if operands:
            return f"{op_name} {', '.join(operands)}"
        else:
            return op_name

    def __repr__(self) -> str:
        """Get detailed representation."""
        return (
            f"MicroInstruction(opcode={self.opcode.name}, ea={self.ea:#x}, "
            f"left={self.left_operand}, right={self.right_operand}, "
            f"destination={self.destination_operand})"
        )

    # Support for structural pattern matching
    def __match_args__(self):
        """Enable pattern matching on key attributes."""
        return ("opcode", "ea", "left_operand", "right_operand", "destination_operand")


# ============================================================================
# Factory Functions and Utilities
# ============================================================================


def create_operand_from_internal(internal_mop: ida_hexrays.mop_t) -> MicroOperand:
    """Create a MicroOperand from an internal ida_hexrays.mop_t."""
    return MicroOperand(internal_mop)


def create_instruction_from_internal(
    internal_minsn: ida_hexrays.minsn_t,
) -> MicroInstruction:
    """Create a MicroInstruction from an internal ida_hexrays.minsn_t."""
    return MicroInstruction(internal_minsn)


def create_constant_operand(value: Union[int, float], size: int = 4) -> MicroOperand:
    """Create a constant operand."""
    mop = ida_hexrays.mop_t()
    if isinstance(value, float):
        # For floating point, we'd need to handle it differently
        # This is a simplified version
        safe_make_number(mop, int(value), size)
    else:
        safe_make_number(mop, value, size)
    return MicroOperand(mop)


def create_register_operand(reg: int, size: int = 4) -> MicroOperand:
    """Create a register operand."""
    mop = ida_hexrays.mop_t()
    mop.make_reg(reg)
    return MicroOperand(mop)


def create_instruction(
    opcode: MicrocodeOpcode,
    ea: int = 0,
    left: Optional[MicroOperand] = None,
    right: Optional[MicroOperand] = None,
    destination: Optional[MicroOperand] = None,
) -> MicroInstruction:
    """Create a microinstruction with the given operands using readable names.

    .. warning::

        The default ``ea=0`` is only valid for offline analysis / pattern
        matching.  When inserting an instruction into an MBA, callers **must**
        pass ``mba.entry_ea`` (or another address within the decompiled
        function) to avoid INTERR 50863.
    """
    minsn = ida_hexrays.minsn_t(ea)
    minsn.opcode = opcode.value

    if left:
        minsn.l = left._internal_mop
    if right:
        minsn.r = right._internal_mop
    if destination:
        minsn.d = destination._internal_mop

    return MicroInstruction(minsn)


# ============================================================================
# Enhanced Pattern Matching Examples
# ============================================================================


def analyze_instruction_enhanced(insn: MicroInstruction) -> str:
    """
    Enhanced example function showing how to use structural pattern matching
    with readable property names.
    """
    match insn:
        # Arithmetic operations with readable names
        case MicroInstruction(
            opcode=MicrocodeOpcode.ADD,
            first_operand=first,
            second_operand=second,
            result_operand=result,
        ):
            return f"Addition: {result} = {first} + {second}"

        case MicroInstruction(
            opcode=MicrocodeOpcode.SUB,
            first_operand=first,
            second_operand=second,
            result_operand=result,
        ):
            return f"Subtraction: {result} = {first} - {second}"

        # Unary operations with readable names
        case MicroInstruction(
            opcode=MicrocodeOpcode.MOV, source_operand=source, target_operand=target
        ):
            return f"Move: {target} = {source}"

        case MicroInstruction(
            opcode=MicrocodeOpcode.NEG, source_operand=source, target_operand=target
        ):
            return f"Negate: {target} = -{source}"

        # Jump operations with readable names
        case MicroInstruction(
            opcode=MicrocodeOpcode.JZ, condition_operand=condition, jump_target=target
        ):
            return f"Jump if zero: if {condition} == 0 jump to {target}"

        # Comparison operations with readable names
        case MicroInstruction(
            opcode=MicrocodeOpcode.SETZ,
            comparison_left=left,
            comparison_right=right,
            comparison_result=result,
        ):
            return f"Set zero: {result} = ({left} == {right})"

        # Call operations
        case MicroInstruction(is_call=True):
            return "Function call instruction"

        # Generic patterns
        case MicroInstruction(is_arithmetic=True, first_operand=op) if (
            op and op.is_constant
        ):
            return f"Arithmetic with constant: {insn.opcode.name} with constant {op.value()}"

        case MicroInstruction(is_jump=True):
            return "Jump instruction"

        case _:
            return f"Unknown instruction: {insn}"


def analyze_operand_enhanced(op: MicroOperand) -> str:
    """
    Enhanced example function showing how to use structural pattern matching
    with readable property names.
    """
    match op:
        case MicroOperand(is_constant=True, operand_size=size):
            val = op.constant_value
            return f"Constant {size}-byte value: {val}"

        case MicroOperand(is_register=True, operand_size=size):
            return f"Register operand, size: {size} bytes"

        case MicroOperand(is_memory_reference=True, operand_size=size):
            return f"Memory reference, size: {size} bytes"

        case MicroOperand(is_stack_variable=True, operand_size=size):
            return f"Stack variable, size: {size} bytes"

        case MicroOperand(is_instruction=True):
            nested_insn = op.nested_instruction
            return f"Nested instruction: {nested_insn}"

        case MicroOperand(is_condition_code=True, operand_size=size):
            return f"Condition code (flags), size: {size} bytes"

        case MicroOperand(is_floating_point=True, operand_size=size):
            return f"Floating-point operand, size: {size} bytes"

        case _:
            return f"Unknown operand type: {op.operand_type.name}"


# ============================================================================
# Performance Optimization
# ============================================================================


@dataclasses.dataclass(frozen=True, slots=True)
class CachedOpcodeInfo:
    """Frozen dataclass for cached opcode information to improve performance."""

    num_operands: int
    is_commutative: bool
    symbol: Optional[str] = None
    description: Optional[str] = None


# Cache for frequently accessed opcode information
_OPCODE_CACHE: dict[MicrocodeOpcode, CachedOpcodeInfo] = {
    opcode: CachedOpcodeInfo(
        info.num_operands, info.is_commutative, info.symbol, info.description
    )
    for opcode, info in _OPCODE_INFO.items()
}


def get_opcode_info(opcode: MicrocodeOpcode) -> CachedOpcodeInfo:
    """Get cached opcode information for better performance."""
    return _OPCODE_CACHE.get(opcode, CachedOpcodeInfo(0, False))


# ============================================================================
# Example Usage
# ============================================================================

if __name__ == "__main__":
    configure_loggers(".tmp/logs/hexrays_helpers_demo")

    # Example usage of the enhanced microcode representation

    # Create some operands
    const_op = create_constant_operand(42, 4)
    reg_op = create_register_operand(1, 4)  # Assuming register 1 exists

    # Create an instruction using readable parameter names
    add_insn = create_instruction(
        MicrocodeOpcode.ADD, ea=0x1000, left=const_op, right=reg_op, destination=reg_op
    )

    # Use enhanced pattern matching to analyze the instruction
    result = analyze_instruction_enhanced(add_insn)
    logger.info("Enhanced analysis result: %s", result)

    # Analyze operands with enhanced function
    logger.info("Constant operand analysis: %s", analyze_operand_enhanced(const_op))
    logger.info("Register operand analysis: %s", analyze_operand_enhanced(reg_op))

    # Demonstrate enhanced string representations
    logger.info("Instruction: %s", add_insn)
    logger.info("Instruction repr: %r", add_insn)
    logger.info("Constant operand: %s", const_op)
    logger.info("Register operand: %s", reg_op)

    # Demonstrate readable property access
    logger.info("Instruction opcode: %s", add_insn.opcode.name)
    logger.info("Is arithmetic: %s", add_insn.is_arithmetic)
    logger.info("First operand: %s", add_insn.first_operand)
    logger.info("Second operand: %s", add_insn.second_operand)
    logger.info("Result operand: %s", add_insn.result_operand)

    # Demonstrate opcode properties
    logger.info(
        "ADD opcode info: operands=%s, commutative=%s, symbol=%r, description=%r",
        MicrocodeOpcode.ADD.num_operands,
        MicrocodeOpcode.ADD.is_commutative,
        MicrocodeOpcode.ADD.symbol,
        MicrocodeOpcode.ADD.description,
    )

    # Example of different instruction types
    logger.info("--- Different Instruction Types ---")

    # Move instruction
    mov_insn = create_instruction(
        MicrocodeOpcode.MOV, ea=0x1004, left=const_op, right=reg_op, destination=reg_op
    )
    logger.info("Move instruction: %s", mov_insn)
    logger.info(
        "Source: %s, Target: %s",
        mov_insn.source_operand,
        mov_insn.target_operand,
    )

    # Comparison instruction
    cmp_insn = create_instruction(
        MicrocodeOpcode.SETZ, ea=0x1008, left=const_op, right=reg_op, destination=reg_op
    )
    logger.info("Comparison instruction: %s", cmp_insn)
    logger.info(
        "Comparison left: %s, Comparison right: %s, Comparison result: %s",
        cmp_insn.comparison_left,
        cmp_insn.comparison_right,
        cmp_insn.comparison_result,
    )
