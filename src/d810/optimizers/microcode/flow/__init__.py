"""Flow optimizer package.

Import rule modules here so their FlowOptimizationRule subclasses register
eagerly via Registrant metaclass side effects.
"""

try:
    import ida_hexrays  # noqa: F401
except ImportError:
    # Allow package import in non-IDA environments.
    pass
else:
    # Registration side-effects for commonly used flow rules.
    from d810.optimizers.microcode.flow.flattening import mba_state_preconditioner  # noqa: F401
    from d810.optimizers.microcode.flow.flattening import unflattener_cleanup_family  # noqa: F401

    # NOTE: the standalone ``EmulatedDispatcherUnflattener`` RULE has been
    # retired and its source module deleted (tickets llr-i80t / llr-qbqb): no
    # production conf/*.json activated it, and the concolic reduced-product leg
    # (ConcolicEmulationEngine) plus the private state-machine runtime host cover
    # its cases. Nothing here re-registers the host as a project-selectable rule.
    from d810.optimizers.microcode.flow.flattening import state_machine_cff_unflattener  # noqa: F401  (unflatten, flag-gated)
    from d810.optimizers.microcode.flow.jumps import indirect_branch  # noqa: F401
    from d810.optimizers.microcode.flow.jumps import indirect_call  # noqa: F401
    from d810.optimizers.microcode.flow import identity_call  # noqa: F401
    from d810.optimizers.microcode.flow import single_trip_loop_peel  # noqa: F401
    from d810.optimizers.microcode.flow import two_block_sign_implication_native  # noqa: F401
