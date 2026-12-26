"""Decide whether the code that writes a global can change its initial value."""

from __future__ import annotations

import ida_regfinder
import ida_ua
import ida_xref
import idaapi

from d810.backends.hexrays.evidence.global_constness import (
    capture_hexrays_global_const_evidence,
)

__all__ = ["initial_value_survives_direct_writes"]


def _direct_writers(target_ea: int) -> set[int]:
    writers: set[int] = set()
    references = ida_xref.xrefblk_t()
    found = references.first_to(target_ea, ida_xref.XREF_ALL)
    while found:
        if references.type == ida_xref.dr_W:
            writers.add(int(references.frm))
        found = references.next_to()
    return writers


def _stored_value(writer_ea: int, address: int, size: int) -> int | None:
    """Return the constant that ``writer_ea`` stores to exactly this global.

    ``None`` means the store has another width, an address that is not fixed,
    or a value that is not known.
    """
    instruction = ida_ua.insn_t()
    if ida_ua.decode_insn(instruction, writer_ea) <= 0:
        return None
    operands = [op for op in instruction.ops if op.type != ida_ua.o_void]
    if len(operands) != 2:
        return None
    memory = [op for op in operands if op.type == ida_ua.o_mem]
    sources = [op for op in operands if op.type in (ida_ua.o_reg, ida_ua.o_imm)]
    if len(memory) != 1 or len(sources) != 1:
        return None
    if int(memory[0].addr) != address:
        return None
    if ida_ua.get_dtype_size(memory[0].dtype) != size:
        return None
    # A plain move only: an add or exchange also has one memory operand and one
    # register, but it stores something else.
    if idaapi.print_insn_mnem(writer_ea) != "mov":
        return None
    if sources[0].type == ida_ua.o_imm:
        value = int(sources[0].value)
    else:
        found = ida_regfinder.find_reg_value(writer_ea, sources[0].reg)
        if found is None:
            return None
        value = int(found)
    return value & ((1 << (size * 8)) - 1)


def initial_value_survives_direct_writes(address: int, size: int) -> bool:
    """Return whether the initial value is the only one this read can see.

    That holds when nothing writes the item that contains the read, or when
    every direct writer stores the value the database already holds.  Any other
    writer makes the value unknown.
    """
    address = int(address)
    size = int(size)
    evidence = capture_hexrays_global_const_evidence(address, size)
    if not evidence.has_direct_write:
        return True
    if evidence.value is None:
        return False
    for target_ea in range(evidence.item_head, evidence.item_end):
        for writer_ea in _direct_writers(target_ea):
            if _stored_value(writer_ea, address, size) != evidence.value:
                return False
    return True
