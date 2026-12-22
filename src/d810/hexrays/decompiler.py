"""Shared IDA loader. Opening a database must never force a plugin load."""

import ida_hexrays
import idaapi

# Home plugin names contributed by GeoSn0w in D-810 ng PR #42.
_CANDIDATES = {
    idaapi.PLFM_386: ("hexx64", "hexcx64"),
    idaapi.PLFM_ARM: ("hexarm", "hexcarm"),
    idaapi.PLFM_PPC: ("hexppc", "hexcppc"),
    idaapi.PLFM_MIPS: ("hexmips", "hexcmips"),
    idaapi.PLFM_RISCV: ("hexrv", "hexcrv"),
}
ALL_DECOMPILERS = {cpu: names[0] for cpu, names in _CANDIDATES.items()}


def decompiler_for_current_arch() -> str | None:
    """Return the standard plugin name, preserving the original helper API."""
    return ALL_DECOMPILERS.get(idaapi.ph.id)


def ensure_hexrays_available(force_load: bool = False) -> bool:
    """Prefer an initialized decompiler, then try Pro and Home on demand."""
    candidates = _CANDIDATES.get(idaapi.ph.id)
    if not candidates:
        return False
    if ida_hexrays.init_hexrays_plugin():
        return True
    if not force_load:
        return False
    for name in candidates:
        if idaapi.load_plugin(name) and ida_hexrays.init_hexrays_plugin():
            return True
    return False
