"""One spelling for IDA functions that IDA 9.4 renamed.

IDA 9.4 marks the functions that take or return ``func_t`` and ``segment_t``
pointers as deprecated, and adds replacements that take an address or fill a
value object. D-810 also supports 9.0 to 9.3, which only have the old ones.

Each helper takes the IDA module to use as ``ida``, calls the new function when the
module has it, and the old one otherwise. This module therefore imports no IDA
code.

The new value objects have no ``flags`` or ``perm`` fields, only getters, so
``getattr(segment, "perm", 0)`` would quietly read 0. The helpers return records
with the field names of the old pointers instead. A record is a copy: use it to
read, not to change the database.
"""

from __future__ import annotations

from collections.abc import Iterator

from d810.core.typing import Any, NamedTuple


class FunctionRecord(NamedTuple):
    """The ``func_t`` fields D-810 reads."""

    start_ea: int
    end_ea: int
    flags: int
    frsize: int
    frregs: int
    argsize: int
    fpd: int


class SegmentRecord(NamedTuple):
    """The ``segment_t`` fields D-810 reads."""

    start_ea: int
    end_ea: int
    perm: int
    type: int
    sel: int
    bitness: int


def _segment_record(info: Any) -> SegmentRecord:
    return SegmentRecord(
        info.start_ea,
        info.end_ea,
        info.get_perm(),
        info.get_type(),
        info.get_sel(),
        info.get_bitness(),
    )


def get_func(ida: Any, ea: int) -> Any | None:
    """Return the entry chunk of the function that owns ``ea``, or ``None``."""
    read = getattr(ida, "get_func_entry_info", None)
    if read is None:
        return ida.get_func(ea)
    info = ida.func_entry_info_t()
    if not read(info, ea):
        return None
    return FunctionRecord(
        info.start_ea,
        info.end_ea,
        info.get_flags(),
        info.get_frsize(),
        info.get_frregs(),
        info.get_argsize(),
        info.get_fpd(),
    )


def get_func_pointer(ida: Any, ea: int) -> Any | None:
    """Return the ``func_t`` for ``ea``, for IDA calls that accept nothing else.

    ``ida_gdl.FlowChart`` has no form that takes an address, so IDA 9.4 leaves no
    way to avoid ``get_func`` there. This calls the function below its warning.
    """
    find = ida.get_func
    return getattr(find, "__wrapped__", find)(ea)


def get_next_func(ida: Any, ea: int) -> Any | None:
    """Return the first function that starts after ``ea``, or ``None``."""
    find = getattr(ida, "get_next_func_ea", None)
    if find is None:
        return ida.get_next_func(ea)
    # At the end this is BADADDR, which no function owns.
    return get_func(ida, find(ea))


def get_func_bits(ida: Any, func: Any) -> int:
    """Return the bitness of ``func``."""
    read = getattr(ida, "get_func_bits_ea", None)
    return ida.get_func_bits(func) if read is None else read(func.start_ea)


def func_contains(ida: Any, func: Any, ea: int) -> bool:
    """Return whether any chunk of ``func`` contains ``ea``."""
    test = getattr(ida, "function_contains", None)
    if test is None:
        return bool(ida.func_contains(func, ea))
    return bool(test(func.start_ea, ea))


def func_chunks(ida_range: Any, ida: Any, func: Any) -> Iterator[tuple[int, int]]:
    """Yield the ``(start, end)`` of each chunk of ``func``, entry chunk first."""
    new_iterator = getattr(ida, "function_tail_iterator_t", None)
    if new_iterator is None:
        for chunk in ida.func_tail_iterator_t(func):
            yield int(chunk.start_ea), int(chunk.end_ea)
        return
    iterator = new_iterator(func.start_ea)
    found = iterator.main()
    while found:
        chunk = ida_range.range_t()
        iterator.chunk(chunk)
        yield int(chunk.start_ea), int(chunk.end_ea)
        found = next(iterator)


def func_items(utils: Any, ida: Any, func_ea: int) -> Iterator[int]:
    """Yield the code items of a function, as ``idautils.FuncItems`` does."""
    new_iterator = getattr(ida, "function_item_iterator_t", None)
    if new_iterator is None:
        yield from utils.FuncItems(func_ea)
        return
    iterator = new_iterator(func_ea)
    found = iterator.first()
    while found:
        yield iterator.current()
        found = iterator.next_code()


def reanalyze_function(ida: Any, func: Any) -> None:
    """Ask IDA to analyze ``func`` again."""
    run = getattr(ida, "reanalyze_function_ea", None)
    if run is None:
        ida.reanalyze_function(func)
    else:
        run(func.start_ea)


def append_func_tail(ida: Any, func: Any, start_ea: int, end_ea: int) -> bool:
    """Add a tail chunk to ``func``."""
    run = getattr(ida, "append_func_tail_ea", None)
    if run is None:
        return bool(ida.append_func_tail(func, start_ea, end_ea))
    return bool(run(func.start_ea, start_ea, end_ea))


def remove_func_tail(ida: Any, func: Any, tail_ea: int) -> bool:
    """Remove the tail chunk at ``tail_ea`` from ``func``."""
    run = getattr(ida, "remove_func_tail_ea", None)
    if run is None:
        return bool(ida.remove_func_tail(func, tail_ea))
    return bool(run(func.start_ea, tail_ea))


def get_spd(ida: Any, func: Any, ea: int) -> int:
    """Return the stack-pointer change between the start of ``func`` and ``ea``."""
    read = getattr(ida, "get_func_spd", None)
    return ida.get_spd(func, ea) if read is None else read(func.start_ea, ea)


def get_sp_delta(ida: Any, func: Any, ea: int) -> int:
    """Return the stack-pointer change recorded at ``ea`` itself."""
    read = getattr(ida, "get_func_sp_delta", None)
    return ida.get_sp_delta(func, ea) if read is None else read(func.start_ea, ea)


def set_auto_spd(ida: Any, func: Any, ea: int, spd: int) -> bool:
    """Set the stack-pointer change between the start of ``func`` and ``ea``."""
    run = getattr(ida, "set_func_auto_spd", None)
    if run is None:
        return bool(ida.set_auto_spd(func, ea, spd))
    return bool(run(func.start_ea, ea, spd))


def del_stkpnt(ida: Any, func: Any, ea: int) -> bool:
    """Delete the stack-pointer change point at ``ea``."""
    run = getattr(ida, "del_func_stkpnt", None)
    return bool(ida.del_stkpnt(func, ea) if run is None else run(func.start_ea, ea))


def calc_stkvar_struc_offset(
    ida: Any, func: Any, instruction: Any, operand_index: int
) -> int:
    """Return where a stack-variable operand lies in the frame, or ``BADADDR``."""
    read = getattr(ida, "calc_stkvar_struc_offset_ea", None)
    if read is None:
        return ida.calc_stkvar_struc_offset(func, instruction, operand_index)
    return read(func.start_ea, instruction, operand_index)


def get_segment(ida: Any, ea: int) -> Any | None:
    """Return the segment that contains ``ea``, or ``None``."""
    read = getattr(ida, "get_segment_info", None)
    if read is None:
        return ida.getseg(ea)
    info = ida.segment_info_t()
    return _segment_record(info) if read(info, ea) else None


def get_segment_by_num(ida: Any, number: int) -> Any | None:
    """Return segment ``number``, or ``None``."""
    read = getattr(ida, "get_segment_info_by_num", None)
    if read is None:
        return ida.getnseg(number)
    info = ida.segment_info_t()
    return _segment_record(info) if read(info, number) else None


def microcode_ranges(ida: Any, func: Any | None = None) -> Any:
    """Return empty ranges for ``gen_microcode``, or those of one function."""
    new_ranges = getattr(ida, "decomp_ranges_t", None)
    if new_ranges is None:
        old_ranges = ida.mba_ranges_t
        return old_ranges() if func is None else old_ranges(func)
    return new_ranges() if func is None else new_ranges(func.start_ea)


def decompile_func(ida: Any, func: Any, failure: Any, flags: int = 0) -> Any:
    """Decompile ``func``, reporting an error in ``failure``."""
    run = getattr(ida, "decompile_function", None)
    if run is None:
        return ida.decompile_func(func, failure, flags)
    return run(func.start_ea, failure, flags)
