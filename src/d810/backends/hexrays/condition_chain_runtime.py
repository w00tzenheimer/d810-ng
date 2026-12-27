"""Hex-Rays runtime helpers for legacy condition-chain microcode analysis."""

from __future__ import annotations

from functools import lru_cache


@lru_cache(maxsize=1)
def _idaapi():
    import idaapi

    return idaapi


def is_available() -> bool:
    try:
        _idaapi()
    except (ImportError, ModuleNotFoundError):
        return False
    return True


def build_opcode_map() -> dict[int, str]:
    try:
        idaapi = _idaapi()
    except (ImportError, ModuleNotFoundError):
        return {}
    opcode_map: dict[int, str] = {}
    for name in dir(idaapi):
        if not name.startswith("m_"):
            continue
        try:
            value = getattr(idaapi, name)
        except Exception:
            continue
        if isinstance(value, int):
            opcode_map[value] = name
    return opcode_map


def build_mop_type_map() -> dict[int, str]:
    try:
        idaapi = _idaapi()
    except (ImportError, ModuleNotFoundError):
        return {}
    mop_type_map: dict[int, str] = {}
    for name in dir(idaapi):
        if not name.startswith("mop_"):
            continue
        try:
            value = getattr(idaapi, name)
        except Exception:
            continue
        if isinstance(value, int):
            mop_type_map[value] = name
    return mop_type_map


def opcode_value(name: str, default: int | None = None) -> int | None:
    try:
        return getattr(_idaapi(), name, default)
    except (ImportError, ModuleNotFoundError):
        return default


def mop_type_value(name: str, default: int | None = None) -> int | None:
    try:
        return getattr(_idaapi(), name, default)
    except (ImportError, ModuleNotFoundError):
        return default


def fetch_idb_value(address: int, size: int) -> int | None:
    try:
        idaapi = _idaapi()
    except (ImportError, ModuleNotFoundError):
        return None
    readers = {
        1: getattr(idaapi, "get_byte", None),
        2: getattr(idaapi, "get_word", None),
        4: getattr(idaapi, "get_dword", None),
        8: getattr(idaapi, "get_qword", None),
    }
    reader = readers.get(size)
    if reader is None:
        return None
    return int(reader(address))


def is_never_written_var(address: int, size: int = 1) -> bool:
    """Return whether no code writes the data item holding a read.

    Same rule as ``d810.hexrays.utils.ida_utils.is_never_written_var``.  This
    module must stay importable without IDA, so it cannot import that one.
    """
    try:
        idaapi = _idaapi()
    except (ImportError, ModuleNotFoundError):
        return False
    start = min(idaapi.get_item_head(address), address)
    end = max(start + idaapi.get_item_size(start), address + max(size, 1))
    for ea in range(start, end):
        ref_finder = idaapi.xrefblk_t()
        is_ok = ref_finder.first_to(ea, idaapi.XREF_DATA)
        while is_ok:
            if ref_finder.type == idaapi.dr_W:
                return False
            is_ok = ref_finder.next_to()
    return True
