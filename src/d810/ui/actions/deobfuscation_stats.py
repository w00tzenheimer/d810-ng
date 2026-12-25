"""Compatibility action for the function-centric deobfuscation workbench.

The stable Stats action ID now opens the workbench focused on evidence.
"""

from __future__ import annotations

from d810.core import ida_compat
from d810.core import typing

from d810.core.logging import getLogger
from d810.ui.actions.base import D810ActionHandler
from d810.ui.actions_logic import (
    format_stats_for_display,
    get_deobfuscation_stats,
)

logger = getLogger("d810.ui")


def _get_current_func_ea(ctx: typing.Any, idaapi_shim: typing.Any) -> int | None:
    """Extract the entry-point EA of the function from the context.

    Args:
        ctx: IDA action context

    Returns:
        Function entry EA, or None if not in a function
    """
    vdui = idaapi_shim.get_widget_vdui(ctx.widget)
    if vdui is not None:
        return vdui.cfunc.entry_ea

    return None


class DeobfuscationStats(D810ActionHandler):
    """Open the deobfuscation workbench through the stable Stats action ID."""

    ACTION_ID = "d810ng:deobfuscation_stats"
    ACTION_TEXT = "Deobfuscation workbench..."
    ACTION_TOOLTIP = "Inspect function pipeline, outcomes, and evidence"
    SUPPORTED_VIEWS = frozenset({"pseudocode"})
    MENU_ORDER = 20

    # Singleton panel instance
    _panel: typing.Any = None

    def term(self) -> None:
        """Close the persistent workbench before action-module teardown."""
        cls = DeobfuscationStats
        panel = cls._panel
        cls._panel = None
        if panel is not None:
            panel.close()

    def execute(self, ctx: typing.Any) -> int:
        """Execute the stats action.

        Args:
            ctx: IDA action context

        Returns:
            1 on success, 0 on failure
        """
        idaapi_shim = self.ida_module("idaapi")
        if idaapi_shim is None:
            return 0

        # Check if plugin is ready (manager initialized)
        if not hasattr(self._state, "manager") or self._state.manager is None:
            idaapi_shim.warning("d810-ng manager is not initialized.")
            return 0

        # Get the current function EA and name
        func_ea = _get_current_func_ea(ctx, idaapi_shim)
        func = None
        func_name = None
        if func_ea is not None:
            func = ida_compat.get_func(idaapi_shim, func_ea)
            if func is not None:
                func_name = idaapi_shim.get_func_name(func_ea)

        # Get stats from manager
        stats = get_deobfuscation_stats(self._state.manager)

        # Log stats in old text format for debugging
        formatted = format_stats_for_display(
            stats, func_ea=func_ea, func_name=func_name
        )
        logger.debug("Stats:\n%s", formatted)

        # Show the workbench in its evidence-focused compatibility mode.
        try:
            from d810.ui.workbench_comparison import (
                compute_ida_function_fingerprint,
                create_ida_comparison_adapter,
            )
            from d810.ui.workbench_commands import WorkbenchCommandAdapter
            from d810.ui.workbench_panel import DeobfuscationWorkbenchPanel

            # If panel was closed by IDA, discard it and create fresh
            cls = DeobfuscationStats
            if cls._panel is not None and getattr(cls._panel, "_closed", False):
                cls._panel = None

            # Create panel on first use
            if cls._panel is None:
                cls._panel = DeobfuscationWorkbenchPanel(self._state)

            # Update function context and retain the historical evidence focus.
            comparison_adapter = create_ida_comparison_adapter(
                state=self._state,
                idaapi_shim=idaapi_shim,
            )
            function_fingerprint = (
                compute_ida_function_fingerprint(func, idaapi_shim)
                if func is not None
                else None
            )
            cls._panel.set_command_adapter(
                WorkbenchCommandAdapter(
                    self._state,
                    idaapi_shim,
                    ctx,
                    comparison_adapter=comparison_adapter,
                )
            )
            cls._panel.set_function(
                func_ea,
                func_name,
                function_fingerprint,
            )
            cls._panel.show(focus_section="evidence")
        except ImportError:
            # Fallback to simple message if IDA not available
            idaapi_shim.info(formatted)

        return 1

    def is_available(self, ctx: typing.Any) -> bool:
        """Check if action is available in current context.

        Args:
            ctx: IDA action context

        Returns:
            True if in pseudocode view, False otherwise
        """
        idaapi_shim = self.ida_module("idaapi")
        if idaapi_shim is None:
            return False

        return idaapi_shim.get_widget_vdui(ctx.widget) is not None
