"""Decompile function action.

Decompile the current function with D810ng active (from disassembly view).
"""

from __future__ import annotations

from d810.core import ida_compat
from d810.core import typing

from d810.core.logging import getLogger
from d810.ui.actions.base import D810ActionHandler

logger = getLogger("d810.ui")


class DecompileFunction(D810ActionHandler):
    """Decompile the current function with d810-ng active (from disassembly view)."""

    ACTION_ID = "d810ng:decompile_function"
    ACTION_TEXT = "Decompile function"
    ACTION_TOOLTIP = "Decompile the current function with d810-ng optimizations"
    SUPPORTED_VIEWS = frozenset({"disasm"})
    MENU_ORDER = 10

    def execute(self, ctx: typing.Any) -> int:
        """Execute the decompile function action.

        Args:
            ctx: IDA action context

        Returns:
            1 on success, 0 on failure
        """
        # Get the current function from the disassembly cursor
        idaapi_shim = self.ida_module("idaapi")
        if idaapi_shim is None:
            return 0

        ea = idaapi_shim.get_screen_ea()
        func = ida_compat.get_func(idaapi_shim, ea)
        if func is None:
            logger.warning("DecompileFunction: no function at cursor (%s)", hex(ea))
            idaapi_shim.warning("No function at cursor")
            return 0

        func_ea = func.start_ea

        logger.info("Decompiling function at %s from disassembly view", hex(func_ea))

        # Trigger decompilation (D810ng hooks will run automatically).
        #
        # ``open_pseudocode`` IS a decompilation request, so it has to be the
        # callable the controller drives rather than a follow-up call. Doing
        # both decompiles the function twice: ``decompile()`` requests flags
        # 0x0 while ``open_pseudocode`` requests DECOMP_WARNINGS (0x8), so the
        # view never reuses the first cfunc -- it rebuilds and re-unflattens
        # from scratch and the first result is discarded without ever being
        # rendered. Measured on a 219-block flattened function: two identical
        # 25 s passes, each applying the same 65 graph modifications.
        try:
            self._state.manager.decompile_with_native_preanalysis(
                int(func_ea),
                lambda: idaapi_shim.open_pseudocode(func_ea, 0),
                lambda: idaapi_shim.mark_cfunc_dirty(func_ea, False),
            )
        except Exception as exc:
            logger.error("Failed to decompile function: %s", exc)
            idaapi_shim.warning(f"Failed to decompile function:\n{exc}")
            return 0

        return 1

    def is_available(self, ctx: typing.Any) -> bool:
        """Enable only in disassembly view when cursor is in a function.

        Args:
            ctx: IDA action context

        Returns:
            True if in disassembly view and cursor is in a function
        """
        idaapi_shim = self.ida_module("idaapi")
        if idaapi_shim is None:
            return False

        # Check if we're in a disassembly view
        widget_type = idaapi_shim.get_widget_type(ctx.widget)
        if widget_type != idaapi_shim.BWN_DISASM:
            return False

        # Check if cursor is in a function
        ea = idaapi_shim.get_screen_ea()
        func = ida_compat.get_func(idaapi_shim, ea)
        if func is None:
            return False

        return True
