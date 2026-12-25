"""Hide the functions IDA 9.4 added, so that code takes the IDA 9.0 to 9.3 path."""

from __future__ import annotations

import ida_frame
import ida_funcs
import ida_hexrays
import ida_segment
import idaapi
import pytest

NEW_NAMES = (
    "append_func_tail_ea",
    "calc_stkvar_struc_offset_ea",
    "decomp_ranges_t",
    "decompile_function",
    "del_func_stkpnt",
    "function_contains",
    "function_item_iterator_t",
    "function_tail_iterator_t",
    "get_func_bits_ea",
    "get_func_entry_info",
    "get_func_sp_delta",
    "get_func_spd",
    "get_next_func_ea",
    "get_segment_info",
    "get_segment_info_by_num",
    "reanalyze_function_ea",
    "remove_func_tail_ea",
    "set_func_auto_spd",
)


def hide_new_ida_functions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove the IDA 9.4 names until the test ends."""
    for module in (ida_frame, ida_funcs, ida_hexrays, ida_segment, idaapi):
        for name in NEW_NAMES:
            monkeypatch.delattr(module, name, raising=False)
