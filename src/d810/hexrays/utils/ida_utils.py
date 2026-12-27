"""Low-level IDA utility helpers for cross-reference and segment queries.

These functions wrap IDA SDK calls (xrefblk_t, segment permissions, is_loaded)
and live in the ``d810.hexrays`` layer so that both ``d810.hexrays.expr`` and
``d810.optimizers`` can use them without creating circular dependencies.
"""

import idaapi
from idaapi import (
    SEGPERM_READ,
    SEGPERM_WRITE,
    XREF_DATA,
    dr_W,
    get_byte,
    get_dword,
    get_item_head,
    get_item_size,
    get_qword,
    get_word,
    is_loaded,
    xrefblk_t,
)

from d810.core import ida_compat
from d810.hexrays.decompiler import (
    ALL_DECOMPILERS as ALL_DECOMPILERS,
    decompiler_for_current_arch as decompiler_for_current_arch,
    ensure_hexrays_available as ensure_hexrays_available,
)


def fetch_idb_value(address: int, size: int) -> int | None:
    """Read a value from the IDA database at the given address.

    Only sizes 1, 2, 4, and 8 bytes are supported. Returns None for any
    other size (including zero or negative values, which can occur for
    function-reference mops with size == -1).

    Args:
        address: Linear address to read from.
        size: Size in bytes. Must be one of {1, 2, 4, 8}.

    Returns:
        The integer value read from the database, or None if *size* is not
        in the supported set.
    """
    if size <= 0:
        return None
    if size == 1:
        return get_byte(address)
    elif size == 2:
        return get_word(address)
    elif size == 4:
        return get_dword(address)
    elif size == 8:
        return get_qword(address)
    return None


def segment_is_read_only(addr: int) -> bool:
    """Check if address is in a read-only segment based on segment permissions.

    Returns True if segment has READ but not WRITE permission.
    This is a fast check based on IDA's segment metadata.
    """
    s = ida_compat.get_segment(idaapi, addr)
    if s is None:
        return False
    return (s.perm & SEGPERM_READ) != 0 and (s.perm & SEGPERM_WRITE) == 0


def never_written_item_end(address: int, size: int = 1) -> int | None:
    """Return the end of the data item holding a read, or None if code writes it.

    A global that anything writes is not a constant: the database holds only its
    initial value, and the global keeps whatever was stored last between calls.
    The whole item counts, so one written element bars its table.  Segment
    permissions are not consulted; a never-written global in a writable segment
    (for example a volatile OLLVM opaque constant) still qualifies.

    Table readers use the returned end to check each item once.

    Args:
        address: Linear address of the read.
        size: Width of the read in bytes.

    Returns:
        The first address after the checked bytes, or None when a direct write
        to any of them is known.
    """
    start = min(get_item_head(address), address)
    end = max(start + get_item_size(start), address + max(size, 1))
    for ea in range(start, end):
        ref_finder = xrefblk_t()
        is_ok = ref_finder.first_to(ea, XREF_DATA)
        while is_ok:
            if ref_finder.type == dr_W:
                return None
            is_ok = ref_finder.next_to()
    return end


def is_never_written_var(address: int, size: int = 1) -> bool:
    """Return whether no code writes the global read at *address*.

    See :func:`never_written_item_end`.
    """
    return never_written_item_end(address, size) is not None


def fetch_constant_global(address: int, size: int) -> int | None:
    """Read a global from the database, or None when code writes it."""
    if not is_never_written_var(address, size):
        return None
    return fetch_idb_value(address, size)


def is_read_only_inited_var(address: int) -> bool:
    """Stricter check for truly read-only initialized variables.

    Returns True only if ALL of:
    1. Address is in a read-only segment (segment_is_read_only)
    2. Address is NOT a loaded (imported) symbol
    3. No write xrefs point to this address (static analysis)

    Use this for optimization passes where we need to be certain
    the value cannot change at runtime.
    """
    if not segment_is_read_only(address):
        return False
    if is_loaded(address):
        return False
    return is_never_written_var(address)
