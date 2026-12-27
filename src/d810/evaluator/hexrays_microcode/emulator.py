from __future__ import annotations

import dataclasses
import functools
import importlib
import weakref
from d810.core import ida_compat
from d810.hexrays.ir.native_identity import native_object_identity
from d810.core import typing
from d810.core.typing import Protocol, runtime_checkable
import ida_hexrays
import idaapi

from d810.core import getLogger
from d810.core import bits as rotate_helpers
from d810.core.bits import (
    get_add_cf,
    get_add_of,
    get_parity_flag,
    get_sub_of,
    signed_to_unsigned,
    unsigned_to_signed,
)
from d810.core.cymode import CythonMode
from d810.core.maturity_labels import MaturityNumbering, mmat_name
from d810.core.observability_emulator import (
    CAUSE_HELPER_NOT_IMPLEMENTED,
    CAUSE_NO_SEGMENT,
    CAUSE_NULL_DEREF,
    CAUSE_STX_OPERANDS_UNRESOLVED,
    CAUSE_UNCLASSIFIED,
    CAUSE_UNDEFINED_VARIABLE,
    CAUSE_UNSUPPORTED_CALL_OPERAND,
    EmulatorGapScope,
    active_gap_db_path,
    format_emulator_gap,
    is_stack_slot_in_aliased_memory,
    record_emulator_gap,
)
from d810.core.observability_state_write import (
    CAUSE_GLOBAL_NOT_SEEDED,
    CAUSE_NO_REACHING_DEFS,
    CAUSE_PHI_MULTI_DEF,
    CAUSE_SINGLE_DEF_EVAL_FAILED,
    CAUSE_STACK_SLOT_IN_ALIASED_MEMORY,
    CAUSE_SYNTHETIC_TAINT,
    AbstainCauseLog,
)
from .chains import (
    find_reaching_defs_for_reg,
    find_reaching_defs_for_stkvar,
)
from .p_multi_def import agreed_value, select_def_index_for_predecessor
from .p_taint import (
    EvalResult,
    any_tainted,
    taint_location_key,
    taint_result,
)

# Gap-warning dedupe lives in ``d810.core.observability_emulator``, keyed on
# ``(function, attempt, cause, site)``.  The pipeline builds a FRESH interpreter
# for nearly every evaluation (one per tracked path, one per block consult), so
# an instance-scoped set emitted ~1100 warnings for 3 distinct call sites
# (ticket d81-0xzp); a module-scoped one fixed the count but never reset, so a
# second function or a retry silently lost its warnings (ticket d81-c6n7).

#: Upper bound on the reaching definitions the path-INSENSITIVE agreement leg
#: will evaluate at one merge.  A merge with more incoming definitions than this
#: abstains without evaluating any of them, so the historical "give up" cost is
#: preserved for wide merges (ticket d81-yrkv).
_MAX_AGREEMENT_DEFS = 4

# Try to import Cython speedups if CythonMode is enabled
get_stack_or_reg_name = None
cy_hash_mop = None
if CythonMode().is_enabled():
    try:
        from d810.speedups.cythxr._chexrays_api import get_stack_or_reg_name
        from d810.speedups.cythxr._chexrays_api import hash_mop as cy_hash_mop
    except ImportError:
        pass

# Pure Python fallback when Cython is disabled or failed to import
if get_stack_or_reg_name is None:
    from d810.hexrays.ir.mop_utils import get_stack_var_name as get_stack_or_reg_name
from d810.errors import (
    EmulationException,
    EmulationIndirectJumpException,
    TaintedOperandException,
    UnresolvedMopException,
    WritableMemoryReadException,
)
from d810.hexrays.expr.p_ast import get_mop_key
from d810.hexrays.ir.cfg_queries import get_block_serials_by_address
from d810.hexrays.utils.hexrays_formatters import (
    format_minsn_t,
    format_mop_t,
    mop_type_to_string,
    opcode_to_string,
)
from d810.hexrays.utils.hexrays_helpers import (
    AND_TABLE,
    CONDITIONAL_JUMP_OPCODES,
    CONTROL_FLOW_OPCODES,
    equal_mops_ignore_size,
    get_mop_index,
)
from d810.hexrays.utils.ida_utils import fetch_constant_global, is_never_written_var

emulator_log = getLogger(__name__)


def mop_taint_key(mop: ida_hexrays.mop_t | None) -> tuple | None:
    """The location key taint is tracked on, or ``None`` for a non-location.

    Deliberately NOT ``get_mop_key``: that key carries the operand SIZE, while
    the value store matches locations with ``equal_mops_ignore_size``.  Keying
    taint by size therefore laundered every widening/narrowing copy -- a
    tainted ``rax.8`` read back as ``rax.4`` came out clean (ticket d81-1t9x).
    """
    if mop is None:
        return None
    t = mop.t
    if t == ida_hexrays.mop_r:
        return taint_location_key(t, mop.r)
    if t == ida_hexrays.mop_S and mop.s is not None:
        return taint_location_key(t, mop.s.off)
    return None


@runtime_checkable
class MopResolutionStrategy(Protocol):
    """Strategy for resolving undefined mop_r/mop_S operands.

    Strategies are tried in order after environment lookup fails and before
    def-use chain resolution.  Each strategy receives the operand, the MBA,
    the current block serial, and the emulator environment.  It must return
    a concrete integer constant or ``None`` to defer to the next strategy.
    """

    def resolve(
        self, mop: object, mba: object, blk_serial: int, environment: object
    ) -> int | None:
        """Return constant value or None."""
        ...


class SCCPStrategy:
    """Resolve via SCCP lattice (per-MBA cached)."""

    def __init__(self) -> None:
        self._cache: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
        # Fallback plain dict when mba_t is not weakly referenceable.
        self._plain_fallback: dict | None = None

    def _get_cache(self) -> weakref.WeakKeyDictionary | dict:
        if self._plain_fallback is not None:
            return self._plain_fallback
        return self._cache

    def resolve(
        self, mop: object, mba: object, blk_serial: int, environment: object
    ) -> int | None:
        cache = self._get_cache()
        try:
            in_cache = mba in cache
        except TypeError:
            # mba_t not weakly referenceable — downgrade to plain dict
            cache = {}
            self._plain_fallback = cache
            in_cache = False

        if not in_cache:
            try:
                _mod = importlib.import_module("d810.evaluator.hexrays_microcode.sccp")
                cache[mba] = _mod.run_sccp(mba)
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "SCCP: computed %d lattice entries for mba",
                        len(cache[mba]),
                    )
            except TypeError:
                cache = {}
                self._plain_fallback = cache
            except Exception:
                try:
                    cache[mba] = {}
                except TypeError:
                    cache = {}
                    self._plain_fallback = cache

        result = cache.get(mba, {})
        if result:
            from d810.hexrays.expr.p_ast import get_mop_key

            val = result.get(get_mop_key(mop))
            if val is not None:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "SCCP-HIT: blk=%d var=%s -> 0x%x",
                        blk_serial,
                        get_mop_key(mop),
                        val,
                    )
                return val
        return None


class DemandDrivenStrategy:
    """Resolve via demand-driven worklist."""

    def __init__(self) -> None:
        self._memo: dict[tuple, int | None] = {}

    def resolve(
        self, mop: object, mba: object, blk_serial: int, environment: object
    ) -> int | None:
        try:
            _mod = importlib.import_module(
                "d810.evaluator.hexrays_microcode.demand_eval"
            )
            import ida_hexrays as _ihr

            if mop.t == _ihr.mop_r:
                return _mod.resolve_variable_demand(
                    mba, blk_serial, mop.t, mop.r, mop.size, self._memo
                )
            elif mop.t == _ihr.mop_S and mop.s is not None:
                return _mod.resolve_variable_demand(
                    mba, blk_serial, mop.t, mop.s.off, mop.size, self._memo
                )
        except Exception:
            pass
        return None

    def clear(self) -> None:
        self._memo.clear()


class TopoEvalStrategy:
    """Resolve via topological block environment pre-pass."""

    def __init__(self) -> None:
        self._cache: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
        self._plain_fallback: dict | None = None

    def _get_cache(self) -> weakref.WeakKeyDictionary | dict:
        if self._plain_fallback is not None:
            return self._plain_fallback
        return self._cache

    def resolve(
        self, mop: object, mba: object, blk_serial: int, environment: object
    ) -> int | None:
        cache = self._get_cache()
        try:
            in_cache = mba in cache
        except TypeError:
            cache = {}
            self._plain_fallback = cache
            in_cache = False

        if not in_cache:
            try:
                _mod = importlib.import_module(
                    "d810.evaluator.hexrays_microcode.topo_eval"
                )
                cache[mba] = _mod.compute_block_environments(mba)
            except TypeError:
                cache = {}
                self._plain_fallback = cache
            except Exception:
                try:
                    cache[mba] = {}
                except TypeError:
                    cache = {}
                    self._plain_fallback = cache

        block_env = cache.get(mba, {}).get(blk_serial)
        if block_env:
            from d810.hexrays.expr.p_ast import get_mop_key

            return block_env.get(get_mop_key(mop))
        return None


# Extracted class
class SyntheticCallReturnCache:
    """
    Provides stable, synthetic return values for calls based on (EA, dest_size).

    Also tracks provenance: chained synthetic values can be traced back to their origin.
    """

    DEFAULT_TAG = 0xD810000000000000
    DEFAULT_MASK = 0xFFFFFFFFFFFF

    def __init__(self, tag: int = DEFAULT_TAG, mask: int = DEFAULT_MASK):
        self.tag = tag
        self.mask = mask
        self._cache: dict[tuple[int, ...], int] = {}
        # Track provenance: maps synthetic value -> origin synthetic value
        self._provenance: dict[int, int] = {}

    def _ensure_nonzero(self, value: int, dest_size: int) -> int:
        """Ensure value is non-zero after masking to dest_size."""
        mask = AND_TABLE.get(dest_size, AND_TABLE[8])
        val = value & mask
        if val == 0:
            val = (value | 1) & mask
            if val == 0:
                val = 1  # final fallback
        return val

    def _get_or_create(
        self,
        key: tuple[int, ...],
        dest_size: int,
        base_value: int,
        origin: int,
    ) -> int:
        """Common caching logic: check cache, compute if needed, track provenance."""
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        val = self._ensure_nonzero(base_value, dest_size)
        self._cache[key] = val
        self._provenance[val] = origin
        return val

    @functools.singledispatchmethod
    def get(self, ins: ida_hexrays.minsn_t) -> int:
        """Return a stable, non-zero synthetic value for a call result.

        Keyed by (EA, dest_size). Ensures non-zero after masking to dest size.
        """
        dest_size = getattr(ins.d, "size", 0) or 8
        ea = getattr(ins, "ea", 0) or native_object_identity(ins).value
        key = (ea, dest_size)

        # Construct a high-tagged synthetic pointer-like value
        base = self.tag ^ (ea & self.mask)
        # Root synthetic values are their own origin (pass base as origin placeholder)
        val = self._get_or_create(key, dest_size, base, origin=0)
        # Update origin after creation for root values
        if val not in self._provenance or self._provenance[val] == 0:
            self._provenance[val] = val
        return val

    @get.register(ida_hexrays.mop_t)
    def _(self, mop: ida_hexrays.mop_t) -> int:
        """Return a stable, non-zero synthetic value for an unresolved mop.

        Uses structural info when available to keep values stable across runs.
        """
        try:
            if cy_hash_mop is not None:
                h = int(cy_hash_mop(mop, 0)) & self.mask
            else:
                h = hash(format_mop_t(mop)) & self.mask
        except Exception:
            h = native_object_identity(mop).value & self.mask
        dest_size = getattr(mop, "size", 0) or 8
        key = (h, dest_size)
        tag = self.tag
        base = tag ^ h
        val = self._get_or_create(key, dest_size, base, origin=0)
        # Update origin after creation for root values
        if val not in self._provenance or self._provenance[val] == 0:
            self._provenance[val] = val
        return val

    def chain(self, ins: ida_hexrays.minsn_t, from_address: int) -> int:
        """Return a cached, stable synthetic value derived from from_address.

        This allows symbolic propagation through pointer chains while maintaining
        provenance tracking back to the original synthetic value.

        Args:
            ins: The instruction (used for dest_size and optional EA)
            from_address: The synthetic address being dereferenced

        Returns:
            A new synthetic value that is tracked and cacheable
        """
        dest_size = ins.d.size
        origin = getattr(ins, "ea", 0) or native_object_identity(ins).value
        key = (from_address, dest_size, origin)

        # Compute a new synthetic value based on the address + dest size
        base = from_address ^ (dest_size << 48)
        if (base & AND_TABLE[dest_size]) == 0:
            base = (from_address & 0xFFFFFFFF) | self.tag

        # Track provenance: find the origin of from_address and propagate it
        origin = self._provenance.get(from_address, from_address)

        val = self._get_or_create(key, dest_size, base, origin)

        if emulator_log.debug_on:
            emulator_log.debug(
                "ldx %x (synthetic sentinel -> chained %x, origin %x)",
                from_address,
                val,
                origin,
            )
        return val

    def get_origin(self, synthetic_value: int) -> int | None:
        """Return the original synthetic value that this value was derived from.

        Args:
            synthetic_value: A synthetic value (either root or chained)

        Returns:
            The original synthetic value, or None if not tracked
        """
        return self._provenance.get(synthetic_value)

    def is_synthetic_address(self, addr: int) -> bool:
        """
        Returns True if 'addr' matches the synthetic call/TEB/PEB sentinel pattern.
        this is used to avoid spurious MEMORY[0] issues, rather than erroring out.
        """
        # TODO: make the mask configurable or derived from the passed in tag
        if (addr & 0xFFF0000000000000) == self.tag:
            emulator_log.debug("ldx %x (synthetic sentinel, skip deref)", addr)
            return True
        return False


class MicroCodeInterpreter(object):
    """MicroCodeInterpreter - Abstract interpretation of HexRays microcode.

    Supports two interpretation modes:

    **Concrete mode** (symbolic_mode=False): Tracks actual values as microcode
    executes (e.g., `eax = 0x10`). Used for standard emulation and value
    propagation.

    **Symbolic mode** (symbolic_mode=True): Tracks expressions symbolically
    (e.g., `eax = arg1 + 5`). Enables analysis without knowing runtime values:
    - Opaque predicate detection - identifying predicates that always evaluate
      the same way regardless of input
    - State variable tracking - following control flow flattening state
      variables through the CFG
    - Constant propagation - without needing concrete values

    The tracker caches are invalidated on mode switch because symbolic and
    concrete states are not interchangeable.
    """

    def __init__(
        self,
        global_environment=None,
        symbolic_mode=False,
        const_in_states=None,
        strategies: list[MopResolutionStrategy] | None = None,
        mask_subreg_reads: bool = False,
    ):
        self.global_environment = (
            MicroCodeEnvironment() if global_environment is None else global_environment
        )
        # Stable synthetic return values for calls (per EA, per size)
        self.synthetic_call = SyntheticCallReturnCache()
        # Enable symbolic fallback for unresolved variables
        self.symbolic_mode: bool = symbolic_mode
        # Opt-in: mask environment-resolved reads to the READ operand's size, so a
        # sub-register read (``var_C.1``) of a wider stored value (``var_C.4``) yields the
        # low byte. DEFAULT OFF so every existing consumer is byte-identical; only the
        # emulation dispatcher resolver (XOR-masked selectors) enables it (ticket llr-a93i).
        self.mask_subreg_reads: bool = mask_subreg_reads
        # Cache for def-use chain resolutions during the current emulation pass
        self._def_use_cache: dict[tuple, int] = {}
        self._active_def_sites: set[tuple] = set()
        # ``(ea, opcode)`` of every instruction whose result this interpreter
        # INVENTED (a modeled call return, a dereference of a synthetic pointer).
        # Values derived from these are not proven -- see ``p_taint`` (d81-0xzp).
        self._synthetic_result_sites: set[tuple[int, int]] = set()
        # (gap-warning dedupe lives in ``core.observability_emulator``, keyed on
        # ``(function, attempt, cause, site)``)
        # ``(block_serial, path)``: the incoming edge -- or the whole incoming
        # PATH, nearest block first -- a consumer declared it is evaluating, so a
        # phi-like merge read in that block resolves to the definition arriving
        # along it (tickets d81-yrkv, d81-182q).  ``None`` -> the historical
        # path-insensitive behaviour.
        self._merge_pred_context: tuple[int, tuple[int, ...]] | None = None
        # WHY the last evaluation could not prove a value (ticket d81-qt4v).
        # Purely additive: nothing reads it back during evaluation, and a
        # consumer that ignores it sees byte-identical behaviour.
        self.abstain_causes = AbstainCauseLog()
        # Resolution strategies (tried in order after env lookup, before def-use chains)
        if strategies is not None:
            self._strategies: list[MopResolutionStrategy] = strategies
        # # Auto-enable SCCP when debug logging is on — disabled because it
        # # changes deobfuscation behavior (different handler resolution paths).
        # elif emulator_log.debug_on:
        #     self._strategies = [SCCPStrategy()]
        else:
            self._strategies = []

    def set_merge_predecessor_context(
        self,
        block_serial: int | None,
        pred_serial: int | typing.Sequence[int] | None,
    ) -> None:
        """Declare which incoming edge -- or path -- of *block_serial* is evaluated.

        A consumer that steps one block once per immediate predecessor (the
        reduced-product concrete leg does exactly that) can name the edge; a
        phi-like merge read inside that block then resolves to the definition
        arriving along it.  When the immediate predecessor is a pass-through /
        glue block the consumer may name the whole path instead, NEAREST block
        first (``(355, 398)`` = "arrived at 330 from 398 through 355"), and the
        definition is taken from the first block on that path that defines the
        operand (ticket d81-182q).  Pass ``None`` to clear.
        """
        if block_serial is None or pred_serial is None:
            self._merge_pred_context = None
            return
        if isinstance(pred_serial, int):
            path: tuple[int, ...] = (int(pred_serial),)
        else:
            path = tuple(int(serial) for serial in pred_serial)
        if not path:
            self._merge_pred_context = None
            return
        self._merge_pred_context = (int(block_serial), path)

    # -- synthetic-return taint (ticket d81-0xzp) --------------------------
    @staticmethod
    def _site_of(ins: ida_hexrays.minsn_t) -> tuple[int, int]:
        """``(ea, opcode)`` identity of an instruction."""
        return (int(getattr(ins, "ea", 0) or 0), int(getattr(ins, "opcode", -1)))

    def _note_synthetic_result(self, ins: ida_hexrays.minsn_t) -> None:
        """Record that *ins*'s result was invented, not computed."""
        self._synthetic_result_sites.add(self._site_of(ins))

    @staticmethod
    def _gap_context(
        environment: "MicroCodeEnvironment | None" = None,
        blk: ida_hexrays.mblock_t | None = None,
        ins: ida_hexrays.minsn_t | None = None,
    ) -> tuple[int, int, str, int]:
        """``(func_ea, block_serial, maturity, site_ea)`` for a gap record.

        Best effort by design: an unknown function or block anchors the gap at
        ``0`` / ``-1`` rather than dropping it, because a gap the operator
        cannot locate is still a gap the operator must see.
        """
        block = blk
        if block is None and environment is not None:
            block = environment.cur_blk
        func_ea = 0
        maturity = ""
        block_serial = -1
        if block is not None:
            block_serial = int(getattr(block, "serial", -1))
            mba = getattr(block, "mba", None)
            if mba is not None:
                func_ea = int(getattr(mba, "entry_ea", 0) or 0)
                maturity = mmat_name(
                    int(getattr(mba, "maturity", 0) or 0),
                    numbering=MaturityNumbering.WITH_ZERO,
                )
        site = ins
        if site is None and environment is not None:
            site = environment.cur_ins
        site_ea = 0 if site is None else int(getattr(site, "ea", 0) or 0)
        return func_ea, block_serial, maturity, site_ea

    def _warn_gap(
        self,
        cause: str,
        *,
        environment: "MicroCodeEnvironment | None" = None,
        blk: ida_hexrays.mblock_t | None = None,
        ins: ida_hexrays.minsn_t | None = None,
        detail_fn: typing.Callable[[], str] | None = None,
        def_sites: typing.Sequence[tuple[int, int]] = (),
    ) -> bool:
        """Warn ONCE per ``(function, attempt, cause, site)`` about a gap.

        The emulator's gap warnings are a worklist, not noise (plan 5.5), so
        the level stays WARNING; what changes is that the line names a stable
        cause token, the site, the block, the maturity and the command to run
        next -- and that a retry no longer triples it.

        ``detail_fn`` is called only on a FIRST sighting, so the expensive
        ``format_minsn_t`` render is skipped for every deduped repeat.
        """
        func_ea, block_serial, maturity, site_ea = self._gap_context(
            environment, blk, ins
        )
        recorded = record_emulator_gap(
            func_ea,
            cause,
            site_ea=site_ea,
            block_serial=block_serial,
            maturity=maturity,
            def_sites=def_sites,
        )
        if recorded is None:
            return False
        if detail_fn is not None:
            try:
                recorded.gap.detail = str(detail_fn())[: EmulatorGapScope.MAX_DETAIL]
            except Exception:  # noqa: BLE001 — a render must never break a run
                recorded.gap.detail = ""
        # A PHI abstention may be superseded later in this same attempt by the
        # predecessor-partitioned transition evaluator.  Delay only that cause
        # until attempt flush so complete stronger evidence can retract it;
        # every other gap remains an immediate worklist warning.
        if cause != CAUSE_PHI_MULTI_DEF:
            emulator_log.warning(
                "%s",
                format_emulator_gap(
                    recorded.scope,
                    recorded.gap,
                    db_path=active_gap_db_path(func_ea),
                ),
            )
        return True

    def _collect_mop_keys(self, mop: ida_hexrays.mop_t | None, keys: set) -> None:
        """Collect the register/stack keys *mop* reads, descending into sub-insns."""
        if mop is None:
            return
        t = mop.t
        if t in (ida_hexrays.mop_r, ida_hexrays.mop_S):
            key = mop_taint_key(mop)
            if key is not None:
                keys.add(key)
        elif t == ida_hexrays.mop_d and mop.d is not None:
            self._collect_mop_keys(mop.d.l, keys)
            self._collect_mop_keys(mop.d.r, keys)
        elif t == ida_hexrays.mop_f and mop.f is not None:
            try:
                for arg in mop.f.args:
                    self._collect_mop_keys(arg, keys)
            except (AttributeError, TypeError):  # defensive: unusable arg list
                pass

    def _has_synthetic_result(self, ins: ida_hexrays.minsn_t | None) -> bool:
        """``True`` when *ins* (or a nested sub-instruction) invented its result."""
        if ins is None:
            return False
        if self._site_of(ins) in self._synthetic_result_sites:
            return True
        for mop in (ins.l, ins.r):
            if mop is not None and mop.t == ida_hexrays.mop_d and mop.d is not None:
                if self._has_synthetic_result(mop.d):
                    return True
        return False

    def is_tainted_mop(
        self, mop: ida_hexrays.mop_t | None, environment: MicroCodeEnvironment
    ) -> bool:
        """``True`` when *mop*'s value derives from an invented (synthetic) result.

        A consumer that needs a PROVEN value -- a dispatcher state write, a
        fake-jump path comparison -- must treat this as "cannot prove" and
        abstain, exactly as it did when the call evaluated to ``None``.

        Two ways to be tainted: the operand READS a location holding an
        invention, or the operand IS the invention -- a bare ``jz call(...),
        #0`` names no location at all, so the nested synthetic site is the only
        evidence (ticket d81-1t9x).
        """
        if mop is None:
            return False
        if mop.t == ida_hexrays.mop_d and self._has_synthetic_result(mop.d):
            return True
        if not environment.tainted_keys:
            return False
        keys: set = set()
        self._collect_mop_keys(mop, keys)
        return any_tainted(keys, environment.tainted_keys)

    def _require_exact(
        self, mop: ida_hexrays.mop_t, environment: MicroCodeEnvironment
    ) -> int:
        """Evaluate *mop* for a DECISION: proven value, or refuse.

        The single chokepoint every control-flow read goes through.  An
        unmodeled call hands out a stable synthetic integer so the enclosing
        ``mov call(...), dst`` still evaluates (ticket d81-0xzp); comparing that
        integer would pick an arbitrary-but-stable branch, so it raises here
        instead (ticket d81-1t9x).
        """
        value = self._eval(mop, environment)
        if self.is_tainted_mop(mop, environment):
            self.abstain_causes.note(CAUSE_SYNTHETIC_TAINT)
            raise TaintedOperandException(
                "operand derives from a synthetic call return: {0}".format(
                    format_mop_t(mop)
                )
            )
        return value

    def _resolve_segment_register(self, mreg: int) -> int | None:
        """Resolve a segment register to its selector value.

        On x86-64 flat model, data/stack segment selectors (ds, es, ss) have
        a base of 0, so the effective address equals the linear address.
        Returns the selector value or None if the register is not a known
        segment register or the binary is not 64-bit.
        """
        try:
            import ida_idaapi
        except ImportError:
            return None

        # Build map from micro-register number to segment name
        _SEG_ATTRS = ("mr_cs", "mr_ds", "mr_ss", "mr_es", "mr_fs", "mr_gs")
        seg_map: dict[int, str] = {}
        for attr in _SEG_ATTRS:
            mr_val = getattr(ida_hexrays, attr, None)
            if mr_val is not None:
                seg_map[mr_val] = attr[3:]  # e.g. "ds"

        seg_name = seg_map.get(mreg)
        if seg_name is None:
            return None

        # On x86-64 flat model, ds/es/ss bases are 0
        inf = ida_idaapi.get_inf_structure()
        if inf.is_64bit() and seg_name in ("ds", "es", "ss"):
            return 0

        # Unknown architecture or segment — don't guess
        return None

    def _resolve_mop_via_def_use(
        self, mop: ida_hexrays.mop_t, environment: MicroCodeEnvironment
    ) -> int | None:
        if environment.cur_blk is None or environment.cur_ins is None:
            return None
        # Storage identity is not value identity: a read-modify-write reads
        # the PREVIOUS definition of the same register (d81-w2u9).
        mop_key = (
            environment.cur_blk.serial, environment.cur_ins.ea,
            get_mop_key(mop), self._merge_pred_context,
        )
        if mop_key in self._def_use_cache:
            return self._def_use_cache[mop_key]

        # We only handle mop_r and mop_S for now
        if mop.t not in (ida_hexrays.mop_r, ida_hexrays.mop_S):
            return None

        # Get the MBA from the environment's current block
        # (minsn_t does not have .mba — only mblock_t does)
        if environment.cur_blk is None:
            return None
        mba = environment.cur_blk.mba
        if mba is None:
            return None

        blk_serial = (
            environment.cur_blk.serial if environment.cur_blk is not None else 0
        )
        defs = self._reaching_defs_at(
            mba, blk_serial, mop, use_ea=environment.cur_ins.ea
        )

        # Handle multiple definitions (phi-node situations)
        if len(defs) == 0:
            cause = self._no_reaching_defs_cause(mba, mop)
            self.abstain_causes.note(cause)
            if emulator_log.debug_on:
                emulator_log.debug(
                    "DEF-USE-DIAG: blk=%d var=%s ndefs=0 (%s)",
                    blk_serial,
                    get_mop_key(mop),
                    cause,
                )
            return None
        elif len(defs) > 1:
            # Multiple reaching definitions (a phi-like merge).
            if self.symbolic_mode:
                # In symbolic mode, return a synthetic value that represents the merge
                value = self.synthetic_call.get(mop)
                self._def_use_cache[mop_key] = value
                return value
            # Concrete mode: resolve the merge only when it is PROVEN -- along the
            # known incoming edge, or by every reaching def agreeing.  Never
            # fabricate a merge value (ticket d81-yrkv).
            merged = self._resolve_multi_def(mop, defs, mba, environment, blk_serial)
            if merged is not None:
                self._def_use_cache[mop_key] = merged
            return merged

        def_site = defs[0]
        value = self._eval_def_site(def_site, mop, mba, environment)
        if value is not None:
            self._def_use_cache[mop_key] = value
        return value

    @staticmethod
    def _no_reaching_defs_cause(mba: object, mop: ida_hexrays.mop_t) -> str:
        """Why ``ndefs=0``: a real seeding gap, or no CHAIN at all.

        ``find_reaching_defs_for_stkvar`` asks Hex-Rays for
        ``get_ud(GC_REGS_AND_STKVARS)[blk].get_stk_chain(off, size)``, which is
        restricted memory only.  A slot at or above ``mba.minstkref`` lies in
        ALIASED memory, where that call returns ``None`` for a slot that is
        demonstrably defined -- both ``ndefs=0`` stack slots in
        ``sub_7FFB0EB06E50`` (0xD30, 0x1020, ``minstkref`` 0x9A0) have a live
        def in every snapshot (plan section 6.5).  Naming the coverage gap
        keeps the worklist honest; closing it is ticket d81-cor5.
        """
        if mop.t != ida_hexrays.mop_S or mop.s is None:
            return CAUSE_NO_REACHING_DEFS
        if is_stack_slot_in_aliased_memory(
            getattr(mop.s, "off", None), getattr(mba, "minstkref", None)
        ):
            return CAUSE_STACK_SLOT_IN_ALIASED_MEMORY
        return CAUSE_NO_REACHING_DEFS

    def _reaching_defs_at(
        self, mba: object, blk_serial: int, mop: ida_hexrays.mop_t,
        *, use_ea: int | None = None,
    ) -> list:
        """Query a block, or the value read at an instruction when anchored."""
        if mop.t == ida_hexrays.mop_r:
            return find_reaching_defs_for_reg(
                mba, blk_serial, mop.r, mop.size, use_ea=use_ea
            )
        if mop.t == ida_hexrays.mop_S and mop.s is not None:
            return find_reaching_defs_for_stkvar(
                mba, blk_serial, mop.s.off, mop.size, use_ea=use_ea
            )
        return []

    def _select_predecessor_def(
        self, mop: ida_hexrays.mop_t, defs: list, mba: object, blk_serial: int
    ):
        """The single reaching def of *mop* that arrives along the known edge.

        Only fires when a consumer declared WHICH incoming edge of *blk_serial* it
        is evaluating (:meth:`set_merge_predecessor_context`); returns ``None``
        (abstain) for any other block, or when the edge does not single out one
        definition.
        """
        context = self._merge_pred_context
        if context is None:
            return None
        context_blk, pred_path = context
        if context_blk != blk_serial:
            return None
        pred_serial = pred_path[0]
        pred_defs = self._reaching_defs_at(mba, pred_serial, mop)
        index = select_def_index_for_predecessor(
            [(d.block_serial, d.ins_ea) for d in defs],
            pred_path,
            {(d.block_serial, d.ins_ea) for d in pred_defs},
        )
        if index is None and emulator_log.debug_on:
            # WHY the named edge did not single out a definition: an empty
            # ``pred_defs`` means the edge carries none of them (look one block
            # further up the corridor), several means the predecessor is itself a
            # merge.
            pred_blk = mba.get_mblock(pred_serial)
            emulator_log.debug(
                "DEF-USE-DIAG: blk=%d var=%s pred=%s pred_preds=%s pred_defs=%s "
                "(edge did not single out a def)",
                blk_serial,
                get_mop_key(mop),
                pred_path if len(pred_path) > 1 else pred_serial,
                (
                    sorted(int(p) for p in pred_blk.predset)
                    if pred_blk is not None
                    else None
                ),
                [(d.block_serial, hex(d.ins_ea)) for d in pred_defs],
            )
        return None if index is None else defs[index]

    def _resolve_multi_def(
        self,
        mop: ida_hexrays.mop_t,
        defs: list,
        mba: object,
        environment: MicroCodeEnvironment,
        blk_serial: int,
    ) -> int | None:
        """Prove the value of a phi-like merge read, or abstain.

        Path-sensitive first (the def reaching along the consumer's incoming
        edge), then path-insensitive (every reaching def evaluates to the same
        concrete value).  Otherwise ``None``, logged as ``phi_multi_def`` with the
        def sites and the values that differed.
        """
        chosen = self._select_predecessor_def(mop, defs, mba, blk_serial)
        if chosen is not None:
            value = self._eval_def_site(chosen, mop, mba, environment)
            if emulator_log.debug_on:
                context_path = self._merge_pred_context[1]
                emulator_log.debug(
                    "DEF-USE-DIAG: blk=%d var=%s ndefs=%d pred=%s def_site=blk%d@%#x "
                    "eval=%s (predecessor-selected)",
                    blk_serial,
                    get_mop_key(mop),
                    len(defs),
                    context_path if len(context_path) > 1 else context_path[0],
                    chosen.block_serial,
                    chosen.ins_ea,
                    "None" if value is None else hex(value),
                )
            if value is not None:
                return value
        values: list[int | None] = []
        if len(defs) <= _MAX_AGREEMENT_DEFS:
            values = [
                self._eval_def_site(def_site, mop, mba, environment)
                for def_site in defs
            ]
        merged = agreed_value(values)
        if merged is None:
            self.abstain_causes.note(
                CAUSE_PHI_MULTI_DEF,
                def_sites=[(d.block_serial, d.ins_ea) for d in defs],
            )
        if merged is None and emulator_log.debug_on:
            emulator_log.debug(
                "DEF-USE-DIAG: blk=%d var=%s ndefs=%d defs=%s values=%s "
                "(phi_multi_def, abstain)",
                blk_serial,
                get_mop_key(mop),
                len(defs),
                [(d.block_serial, hex(d.ins_ea)) for d in defs],
                ["None" if v is None else hex(v) for v in values],
            )
        return merged

    def _eval_def_site(
        self,
        def_site,
        mop: ida_hexrays.mop_t,
        mba: object,
        environment: MicroCodeEnvironment,
    ) -> int | None:
        """Evaluate ONE definition site of *mop*, or ``None``.

        Caching of the resolved value is the caller's job; this only installs (and
        removes) the recursion sentinel keyed on the definition site.
        """
        site_key = (def_site.block_serial, def_site.ins_ea, get_mop_key(mop))
        if site_key in self._active_def_sites:
            return None
        blk_serial = (
            environment.cur_blk.serial if environment.cur_blk is not None else 0
        )
        # Get the defining instruction from the block
        blk = mba.get_mblock(def_site.block_serial)
        if blk is None:
            return None
        ins = blk.head
        matches = []
        while ins is not None:
            if ins.ea == def_site.ins_ea:
                matches.append(ins)
            ins = ins.next

        if len(matches) != 1:
            return None
        def_insn = matches[0]
        # MAY clobbers (partial stores, indirect stores, calls) are not scalar
        # definitions of this cell and must never supply their result as it.
        if get_mop_key(def_insn.d) != get_mop_key(mop):
            return None

        # Insert cycle detection sentinel before recursive evaluation
        self._active_def_sites.add(site_key)

        # Save current environment flow context to restore later
        saved_cur_blk = environment.cur_blk
        saved_cur_ins = environment.cur_ins
        saved_next_blk = environment.next_blk
        saved_next_ins = environment.next_ins
        saved_context = self._merge_pred_context

        try:
            # Set the environment context to the defining instruction's block
            environment.set_cur_flow(blk, def_insn)
            # Carry only the remaining prefix of the declared incoming path
            # when recursively evaluating a definition in that corridor.
            if saved_context is not None:
                context_block, path = saved_context
                if context_block != blk.serial:
                    self._merge_pred_context = None
                    if path.count(blk.serial) == 1:
                        remainder = path[path.index(blk.serial) + 1:]
                        if remainder:
                            self._merge_pred_context = (blk.serial, remainder)

            # Evaluate the defining instruction using the existing evaluator
            # This enables recursive constant folding through arbitrary def-use chains
            value = self._eval_instruction(def_insn, environment)

            if value is not None:
                # Mask the result to the destination size
                res_mask = (
                    AND_TABLE[def_insn.d.size]
                    if def_insn.d and def_insn.d.size
                    else AND_TABLE[mop.size]
                )
                value = value & res_mask
                # The def-use walk evaluates the DEFINING instruction outside
                # ``_eval_instruction_and_update_environment``, so its taint was
                # never recorded: a ``mov call(...), reg`` reached through a
                # chain used to come back clean (ticket d81-1t9x).
                self._propagate_taint(def_insn, environment)
                if environment.is_location_tainted(def_insn.d):
                    environment.mark_tainted(mop)
                return value
            else:
                # Evaluation failed, remove from cache
                self.abstain_causes.note(
                    CAUSE_SINGLE_DEF_EVAL_FAILED,
                    def_sites=((def_site.block_serial, def_site.ins_ea),),
                )
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "DEF-USE-DIAG: blk=%d var=%s def_site=blk%d@%#x eval=None (def eval failed)",
                        blk_serial,
                        get_mop_key(mop),
                        def_site.block_serial,
                        def_site.ins_ea,
                    )
                return None
        except Exception as e:
            # Evaluation failed due to an exception, remove from cache
            self.abstain_causes.note(
                CAUSE_SINGLE_DEF_EVAL_FAILED,
                def_sites=((def_site.block_serial, def_site.ins_ea),),
            )
            if emulator_log.debug_on:
                emulator_log.debug(
                    "DEF-USE-DIAG: blk=%d var=%s def_site=blk%d@%#x exc=%s",
                    blk_serial,
                    get_mop_key(mop),
                    def_site.block_serial,
                    def_site.ins_ea,
                    e,
                )
            return None
        finally:
            self._active_def_sites.discard(site_key)
            self._merge_pred_context = saved_context
            # Restore environment flow context
            environment.cur_blk = saved_cur_blk
            environment.cur_ins = saved_cur_ins
            environment.next_blk = saved_next_blk
            environment.next_ins = saved_next_ins

    def _eval_instruction_and_update_environment(
        self,
        blk: ida_hexrays.mblock_t,
        ins: ida_hexrays.minsn_t,
        environment: MicroCodeEnvironment,
    ) -> int | None:
        environment.set_cur_flow(blk, ins)
        res = self._eval_instruction(ins, environment)
        if res is not None:
            if (ins.d is not None) and ins.d.t != ida_hexrays.mop_z:
                environment.assign(ins.d, res, auto_define=True)
                self._propagate_taint(ins, environment)
        return res

    def _propagate_taint(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> None:
        """Mark or clear the destination's taint after *ins* was evaluated.

        The masked value carries no usable tag of its own (see ``p_taint``), so
        provenance is tracked per destination LOCATION and refreshed on every
        write: a location overwritten with a proven value becomes clean again.
        """
        source_keys: set = set()
        self._collect_mop_keys(ins.l, source_keys)
        self._collect_mop_keys(ins.r, source_keys)
        tainted = taint_result(
            produces_synthetic=self._has_synthetic_result(ins),
            source_keys=source_keys,
            tainted_keys=environment.tainted_keys,
        )
        if tainted:
            environment.mark_tainted(ins.d)
        else:
            environment.clear_taint(ins.d)

    def _eval_instruction(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        is_flow_instruction = self._eval_control_flow_instruction(ins, environment)
        if is_flow_instruction:
            return None
        call_helper_res = self._eval_call_helper(ins, environment)
        if call_helper_res is not None:
            return call_helper_res
        if ins.opcode == ida_hexrays.m_call:
            return self._eval_call(ins, environment)
        elif ins.opcode == ida_hexrays.m_icall:
            return self._eval_call(ins, environment)
        elif ins.opcode == ida_hexrays.m_nop:
            return None
        res_mask = AND_TABLE[ins.d.size]
        if ins.opcode == ida_hexrays.m_ldx:
            return self._eval_load(ins, environment)
        elif ins.opcode == ida_hexrays.m_stx:
            return self._eval_store(ins, environment)
        elif ins.opcode == ida_hexrays.m_mov:
            return (self._eval(ins.l, environment)) & res_mask
        elif ins.opcode == ida_hexrays.m_neg:
            return (-self._eval(ins.l, environment)) & res_mask
        elif ins.opcode == ida_hexrays.m_lnot:
            # Logical NOT: returns 1 when operand is zero, 0 otherwise (!x in C).
            return int(self._eval(ins.l, environment) == 0) & res_mask
        elif ins.opcode == ida_hexrays.m_bnot:
            return (self._eval(ins.l, environment) ^ res_mask) & res_mask
        elif ins.opcode == ida_hexrays.m_xds:
            left_value_signed = unsigned_to_signed(
                self._eval(ins.l, environment), ins.l.size
            )
            return signed_to_unsigned(left_value_signed, ins.d.size) & res_mask
        elif ins.opcode == ida_hexrays.m_xdu:
            return (self._eval(ins.l, environment)) & res_mask
        elif ins.opcode == ida_hexrays.m_low:
            return (self._eval(ins.l, environment)) & res_mask
        elif ins.opcode == ida_hexrays.m_high:
            # Extract the upper half of the operand. We shift by the size
            # of the destination (in bytes) converted to bits, then mask.
            shift_bits = ins.d.size * 8 if ins.d and ins.d.size else 0
            return (self._eval(ins.l, environment) >> shift_bits) & res_mask
        elif ins.opcode == ida_hexrays.m_add:
            return (
                self._eval(ins.l, environment) + self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_sub:
            return (
                self._eval(ins.l, environment) - self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_mul:
            return (
                self._eval(ins.l, environment) * self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_udiv:
            return (
                self._eval(ins.l, environment) // self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_sdiv:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            quotient = (abs(left_value) // abs(right_value)) * (
                -1 if (left_value < 0) ^ (right_value < 0) else 1
            )
            return signed_to_unsigned(quotient, ins.d.size) & res_mask
        elif ins.opcode == ida_hexrays.m_umod:
            return (
                self._eval(ins.l, environment) % self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_smod:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            quotient = (abs(left_value) // abs(right_value)) * (
                -1 if (left_value < 0) ^ (right_value < 0) else 1
            )
            remainder = left_value - (quotient * right_value)
            return signed_to_unsigned(remainder, ins.d.size) & res_mask
        elif ins.opcode == ida_hexrays.m_or:
            return (
                self._eval(ins.l, environment) | self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_and:
            return (
                self._eval(ins.l, environment) & self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_xor:
            return (
                self._eval(ins.l, environment) ^ self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_shl:
            return (
                self._eval(ins.l, environment) << self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_shr:
            return (
                self._eval(ins.l, environment) >> self._eval(ins.r, environment)
            ) & res_mask
        elif ins.opcode == ida_hexrays.m_sar:
            res_signed = unsigned_to_signed(
                self._eval(ins.l, environment), ins.l.size
            ) >> self._eval(ins.r, environment)
            return signed_to_unsigned(res_signed, ins.d.size) & res_mask
        elif ins.opcode == ida_hexrays.m_cfadd:
            tmp = get_add_cf(
                self._eval(ins.l, environment), self._eval(ins.r, environment), ins.l.size
            )
            return tmp & res_mask
        elif ins.opcode == ida_hexrays.m_ofadd:
            tmp = get_add_of(
                self._eval(ins.l, environment), self._eval(ins.r, environment), ins.l.size
            )
            return tmp & res_mask
        elif ins.opcode == ida_hexrays.m_sets:
            left_value_signed = unsigned_to_signed(
                self._eval(ins.l, environment), ins.l.size
            )
            res = 1 if left_value_signed < 0 else 0
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_seto:
            left_value_signed = unsigned_to_signed(
                self._eval(ins.l, environment), ins.l.size
            )
            right_value_signed = unsigned_to_signed(
                self._eval(ins.r, environment), ins.r.size
            )
            sub_overflow = get_sub_of(left_value_signed, right_value_signed, ins.l.size)
            return sub_overflow & res_mask
        elif ins.opcode == ida_hexrays.m_setnz:
            res = (
                1
                if self._eval(ins.l, environment) != self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setz:
            res = (
                1
                if self._eval(ins.l, environment) == self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setae:
            res = (
                1
                if self._eval(ins.l, environment) >= self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setb:
            res = (
                1
                if self._eval(ins.l, environment) < self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_seta:
            res = (
                1
                if self._eval(ins.l, environment) > self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setbe:
            res = (
                1
                if self._eval(ins.l, environment) <= self._eval(ins.r, environment)
                else 0
            )
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setg:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            res = 1 if left_value > right_value else 0
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setge:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            res = 1 if left_value >= right_value else 0
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setl:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            res = 1 if left_value < right_value else 0
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setle:
            left_value = unsigned_to_signed(self._eval(ins.l, environment), ins.l.size)
            right_value = unsigned_to_signed(self._eval(ins.r, environment), ins.r.size)
            res = 1 if left_value <= right_value else 0
            return res & res_mask
        elif ins.opcode == ida_hexrays.m_setp:
            res = get_parity_flag(
                self._eval(ins.l, environment), self._eval(ins.r, environment), ins.l.size
            )
            return res & res_mask
        raise EmulationException(
            "Unsupported instruction opcode '{0}': '{1}'".format(
                opcode_to_string(ins.opcode), format_minsn_t(ins)
            )
        )

    @staticmethod
    def _get_blk_serial(mop: ida_hexrays.mop_t) -> int:
        if mop.t == ida_hexrays.mop_b:
            return mop.b
        raise EmulationException(
            "Get block serial with an unsupported mop type '{0}': '{1}'".format(
                mop_type_to_string(mop.t), format_mop_t(mop)
            )
        )

    def _eval_conditional_jump(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        if ins.opcode not in CONDITIONAL_JUMP_OPCODES:
            return None
        if ins.opcode == ida_hexrays.m_jtbl:
            # This is not handled the same way
            return None
        cur_blk = environment.cur_blk
        if cur_blk is None:
            raise EmulationException(
                "Can't evaluate conditional jump with null block:  '{0}'".format(
                    format_minsn_t(ins)
                )
            )
        direct_child_serial = cur_blk.nextb.serial
        # ``_require_exact``, never ``_eval``: a synthetic call return is a
        # concrete integer, so comparing it silently picks an
        # arbitrary-but-stable branch (ticket d81-1t9x).
        if ins.opcode == ida_hexrays.m_jcnd:
            jump_taken = self._require_exact(ins.l, environment) != 0
        elif ins.opcode == ida_hexrays.m_jnz:
            jump_taken = self._require_exact(ins.l, environment) != self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_jz:
            jump_taken = self._require_exact(ins.l, environment) == self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_jae:
            jump_taken = self._require_exact(ins.l, environment) >= self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_jb:
            jump_taken = self._require_exact(ins.l, environment) < self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_ja:
            jump_taken = self._require_exact(ins.l, environment) > self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_jbe:
            jump_taken = self._require_exact(ins.l, environment) <= self._require_exact(
                ins.r, environment
            )
        elif ins.opcode == ida_hexrays.m_jg:
            left_value = unsigned_to_signed(
                self._require_exact(ins.l, environment), ins.l.size
            )
            right_value = unsigned_to_signed(
                self._require_exact(ins.r, environment), ins.r.size
            )
            jump_taken = left_value > right_value
        elif ins.opcode == ida_hexrays.m_jge:
            left_value = unsigned_to_signed(
                self._require_exact(ins.l, environment), ins.l.size
            )
            right_value = unsigned_to_signed(
                self._require_exact(ins.r, environment), ins.r.size
            )
            jump_taken = left_value >= right_value
        elif ins.opcode == ida_hexrays.m_jl:
            left_value = unsigned_to_signed(
                self._require_exact(ins.l, environment), ins.l.size
            )
            right_value = unsigned_to_signed(
                self._require_exact(ins.r, environment), ins.r.size
            )
            jump_taken = left_value < right_value
        elif ins.opcode == ida_hexrays.m_jle:
            left_value = unsigned_to_signed(
                self._require_exact(ins.l, environment), ins.l.size
            )
            right_value = unsigned_to_signed(
                self._require_exact(ins.r, environment), ins.r.size
            )
            jump_taken = left_value <= right_value
        else:
            # This should never happen
            raise EmulationException(
                "Unhandled conditional jump:  '{0}'".format(format_minsn_t(ins))
            )
        return self._get_blk_serial(ins.d) if jump_taken else direct_child_serial

    def _eval_control_flow_instruction(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> bool:
        if ins.opcode not in CONTROL_FLOW_OPCODES:
            return False
        cur_blk = environment.cur_blk
        if cur_blk is None:
            raise EmulationException(
                "Can't evaluate control flow instruction with null block:  '{0}'".format(
                    format_minsn_t(ins)
                )
            )

        try:
            return self._resolve_next_flow(ins, cur_blk, environment)
        except TaintedOperandException:
            # No branch may be inherited from an invented value: publish UNKNOWN
            # flow so a consumer reading ``next_blk`` cannot fall through to the
            # textually-next block as if it had been proven (ticket d81-1t9x).
            environment.set_unknown_flow()
            raise

    def _resolve_next_flow(
        self,
        ins: ida_hexrays.minsn_t,
        cur_blk: ida_hexrays.mblock_t,
        environment: MicroCodeEnvironment,
    ) -> bool:
        next_blk_serial = self._eval_conditional_jump(ins, environment)
        if next_blk_serial is not None:
            next_blk = cur_blk.mba.get_mblock(next_blk_serial)
            next_ins = next_blk.head
            environment.set_next_flow(next_blk, next_ins)
            return True

        if ins.opcode == ida_hexrays.m_goto:
            next_blk_serial = self._get_blk_serial(ins.l)
        elif ins.opcode == ida_hexrays.m_jtbl:
            left_value = self._require_exact(ins.l, environment)
            cases = ins.r.c
            # Initialize to default case
            next_blk_serial = [x for x in cases.targets][-1]
            for possible_values, target_block_serial in zip(
                cases.values, cases.targets
            ):
                for test_value in possible_values:
                    if left_value == test_value:
                        next_blk_serial = target_block_serial
                        break
        elif ins.opcode == ida_hexrays.m_ijmp:
            if environment.cur_blk is None:
                raise EmulationException(
                    "Can't evaluate indirect jump with null block:  '{0}'".format(
                        format_minsn_t(ins)
                    )
                )
            ijmp_dest_ea = self._require_exact(ins.d, environment)
            dest_block_serials = get_block_serials_by_address(
                environment.cur_blk.mba, ijmp_dest_ea
            )
            if len(dest_block_serials) == 0:
                raise EmulationIndirectJumpException(
                    "No blocks found at address {0:x}".format(ijmp_dest_ea),
                    ijmp_dest_ea,
                    dest_block_serials,
                )

            if len(dest_block_serials) > 1:
                raise EmulationIndirectJumpException(
                    "Multiple blocks at address {0:x}: {1}".format(
                        ijmp_dest_ea, dest_block_serials
                    ),
                    ijmp_dest_ea,
                    dest_block_serials,
                )
            next_blk_serial = dest_block_serials[0]

        if next_blk_serial is None:
            return False
        next_blk = cur_blk.mba.get_mblock(next_blk_serial)
        next_ins = next_blk.head
        environment.set_next_flow(next_blk, next_ins)
        return True

    def _eval_call_helper(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        # Currently, we only support helper calls, (but end goal is to allow to hook calls)
        if ins.opcode != ida_hexrays.m_call or ins.l.t != ida_hexrays.mop_h:
            return None
        res_mask = AND_TABLE[ins.d.size]
        helper_name = ins.l.helper
        args_list = ins.d

        if emulator_log.debug_on:
            emulator_log.debug("Call helper for %s", helper_name)
        # and we support only __RORX__/__ROLX__
        if helper_name.startswith("__ROR") or helper_name.startswith("__ROL"):
            # Helper name is already complete, e.g., "__ROL8__" or "__ROR4__"
            helper_func = getattr(rotate_helpers, helper_name, None)
            if helper_func is None:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Call helper for %s: helper not found in rotate_helpers",
                        helper_name,
                    )
                return None
            data_1 = self._eval(args_list.f.args[0], environment)
            data_2 = self._eval(args_list.f.args[1], environment)
            if data_1 is None or data_2 is None:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Call helper for %s: data_1 (%s) or data_2 (%s) is None",
                        helper_name,
                        data_1,
                        data_2,
                    )
                return None
            return helper_func(data_1, data_2) & res_mask
        elif helper_name in ("__readfsqword", "__readgsqword"):
            # These helpers read from FS/GS: they are known to be non-null in practice.
            # Return a stable non-zero synthetic value to avoid null folding.
            # INVENTED, so it is recorded as such: non-null is all it proves.
            self._note_synthetic_result(ins)
            return self.synthetic_call.get(ins) & res_mask
        return None

    def _eval_load(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        res_mask = AND_TABLE[ins.d.size]
        if ins.opcode != ida_hexrays.m_ldx or environment.cur_blk is None:
            return None

        # Pre-seed segment register from ins.l if present (ldx format: l=segment, r=address, d=dest)
        if ins.l is not None and ins.l.t == ida_hexrays.mop_r and ins.l.size == 2:
            seg_val = self._resolve_segment_register(ins.l.r)
            if seg_val is not None:
                environment.define(ins.l, seg_val)

        load_address = self._eval(ins.r, environment)
        formatted_seg_register = format_mop_t(ins.l)
        # formatted segment register: <mop_t type=mop_r size=2 dstr=ds.2>
        if formatted_seg_register == "ss.2":
            stack_mop = ida_hexrays.mop_t()
            stack_mop.erase()
            stack_mop._make_stkvar(environment.cur_blk.mba, load_address)
            if emulator_log.debug_on:
                emulator_log.debug(
                    "Searching for stack mop {0}".format(format_mop_t(stack_mop))
                )
            if (
                stack_mop_value := environment.lookup(
                    stack_mop,
                    raise_exception=not self.symbolic_mode,
                    require_exact=False,
                )
            ) is None:
                if self.symbolic_mode:
                    stack_mop_value = self.synthetic_call.get(stack_mop)
                    environment.define(stack_mop, stack_mop_value)
                    environment.mark_tainted(stack_mop)
                    if emulator_log.info_on:
                        emulator_log.info(
                            " synthetic stack mop {0} @ address {1:x} defined as: {2:x}".format(
                                get_stack_or_reg_name(stack_mop),
                                load_address,
                                stack_mop_value,
                            )
                        )
                else:
                    # Avoid dstr/format_mop_t in exception text (hot path)
                    _name = get_stack_or_reg_name(stack_mop)
                    if not self.abstain_causes.latest():
                        # The def-use walk named no finer cause for this read.
                        self.abstain_causes.note(CAUSE_UNDEFINED_VARIABLE)
                    raise EmulationException(
                        "Variable {0} is not defined for mop_r or mop_S".format(_name)
                    )
            if emulator_log.debug_on:
                emulator_log.debug(
                    "  stack mop {0} value : {1}".format(
                        format_mop_t(stack_mop), stack_mop_value
                    )
                )
            return stack_mop_value & res_mask
        else:
            if emulator_log.debug_on:
                # formatted segment register: <mop_t type=mop_r size=2 dstr=ds.2>
                emulator_log.debug(
                    "formatted segment register: {0}".format(formatted_seg_register)
                )
            mem_seg = ida_compat.get_segment(idaapi, load_address)
            if mem_seg is None:
                # If this address looks like a synthetic call/TEB/PEB sentinel, treat as unknown
                # to avoid spurious MEMORY[0] issues, rather than erroring out.
                if self.synthetic_call.is_synthetic_address(load_address):
                    # Return a cached, stable synthetic value based on the address + dest size
                    # This allows symbolic propagation through pointer chains
                    self._note_synthetic_result(ins)
                    return self.synthetic_call.chain(ins, load_address)
                # Treat null deref as unknown to avoid spurious MEMORY[0]
                if load_address == 0:
                    self._warn_gap(
                        CAUSE_NULL_DEREF,
                        environment=environment,
                        ins=ins,
                        detail_fn=lambda: f"ldx 0 -> None ({format_minsn_t(ins)})",
                    )
                    return None
                self.abstain_causes.note(CAUSE_NO_SEGMENT)
                raise EmulationException(
                    "ldx {0:x} (no segment -> return None)".format(load_address)
                )
            seg_perm = mem_seg.perm
            if (seg_perm & idaapi.SEGPERM_WRITE) != 0:
                raise WritableMemoryReadException(
                    "ldx {0:x} (writable -> return None)".format(load_address)
                )
            elif not is_never_written_var(load_address, ins.d.size):
                raise WritableMemoryReadException(
                    "ldx {0:x} (code writes it -> return None)".format(load_address)
                )
            else:
                memory_value = idaapi.get_qword(load_address)
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "ldx %x (non writable -> return %x)",
                        load_address,
                        memory_value & res_mask,
                    )
                return memory_value & res_mask

    def _eval_store(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        """Evaluate store to memory (stx) instruction.

        Format: stx source, segment, address
        - ins.l = value to store (source)
        - ins.d = segment register (typically ds.2 or ss.2)
        - ins.r = address to store to

        For stack stores (ss.2), we convert the address to a stack variable and store it.
        For other segments, we currently don't track memory writes (would need memory model).
        """
        res_mask = AND_TABLE[ins.l.size]
        if ins.opcode != ida_hexrays.m_stx or environment.cur_blk is None:
            return None

        try:
            # Pre-seed segment register from ins.r (stx SDK format: l=data, r=segment, d=address)
            if ins.r is not None and ins.r.t == ida_hexrays.mop_r and ins.r.size == 2:
                seg_val = self._resolve_segment_register(ins.r.r)
                if seg_val is not None:
                    environment.define(ins.r, seg_val)

            # Evaluate the value to store
            store_value = self._eval(ins.l, environment)

            # Evaluate the address (ins.d for stx, NOT ins.r which is the segment)
            store_address = self._eval(ins.d, environment)
        except EmulationException as e:
            # If we can't evaluate operands and symbolic mode is off, bypass
            if not self.symbolic_mode:
                self._warn_gap(
                    CAUSE_STX_OPERANDS_UNRESOLVED,
                    environment=environment,
                    ins=ins,
                    detail_fn=lambda: f"stx operands unresolved: {e}",
                )
                return None
            raise

        # Get segment register (formatted like "ss.2" or "ds.2")
        # stx SDK format: l=data, r=segment, d=address
        formatted_seg_register = format_mop_t(ins.r)

        if formatted_seg_register == "ss.2":
            # Stack store - create a stack mop and store the value in the environment
            stack_mop = ida_hexrays.mop_t()
            stack_mop.erase()
            stack_mop._make_stkvar(environment.cur_blk.mba, store_address)

            if emulator_log.debug_on:
                emulator_log.debug(
                    "Storing stack mop {0} @ address {1:x} with value: {2:x}".format(
                        format_mop_t(stack_mop), store_address, store_value & res_mask
                    )
                )
            environment.define(stack_mop, store_value & res_mask)
        else:
            # Non-stack memory write - we don't track writes to global memory
            # but we shouldn't fail either (this is common in real code)
            if emulator_log.debug_on:
                emulator_log.debug(
                    "Ignoring store to non-stack memory (segment: {0}) @ address {1:x}".format(
                        formatted_seg_register, store_address
                    )
                )
        return store_value & res_mask

    def _eval_call(
        self, ins: ida_hexrays.minsn_t, environment: MicroCodeEnvironment
    ) -> int | None:
        # call   ld   l is mop_v or mop_b or mop_h
        if ins.l.t in [ida_hexrays.mop_v, ida_hexrays.mop_b]:
            # The callee is not modeled, but its RESULT still has to flow: a
            # ``None`` here makes the enclosing ``mov call(...), dst`` raise, which
            # discards the whole path even when the call result is dead (ticket
            # d81-0xzp).  Hand out the stable synthetic return and mark it tainted
            # so no consumer mistakes it for a proven value.
            self._warn_gap(
                CAUSE_UNSUPPORTED_CALL_OPERAND,
                environment=environment,
                ins=ins,
                detail_fn=lambda: (
                    f"call operand {mop_type_to_string(ins.l.t)}: "
                    f"{format_minsn_t(ins)} -> tainted synthetic return"
                ),
            )
            return self._synthetic_call_result(ins)
        # we only support ida_hexrays.mop_h for calls atm
        res_mask = AND_TABLE[ins.d.size]
        insn_helper: ida_hexrays.mop_t = ins.l
        # extract helper name and width from helper string (e.g., __ROL4__)
        helper_name = (insn_helper.helper or "").lstrip("!")
        # Windows-specific helpers sometimes show up as named helpers (e.g., !NtCurrentPeb <fast:>)
        hname = (helper_name or "").lstrip("!")
        if hname.startswith("NtCurrentPeb"):
            self._note_synthetic_result(ins)
            return self.synthetic_call.get(ins) & res_mask

        self._warn_gap(
            CAUSE_HELPER_NOT_IMPLEMENTED,
            environment=environment,
            ins=ins,
            detail_fn=lambda: (
                f"helper {helper_name}: {format_minsn_t(ins)} "
                "-> tainted synthetic return"
            ),
        )
        return self._synthetic_call_result(ins)

    def _synthetic_call_result(self, ins: ida_hexrays.minsn_t) -> int:
        """Stable synthetic return for an unmodeled call, recorded as tainted.

        A live ``call`` carries its return description in ``d`` (``mop_f``) whose
        ``size`` is 0, so there is no destination width to mask to here; the
        enclosing ``mov call(...), dst`` masks to the real destination.
        """
        self._note_synthetic_result(ins)
        value = self.synthetic_call.get(ins)
        mask = AND_TABLE.get(getattr(ins.d, "size", 0) or 0)
        return value & mask if mask is not None else value

    def _eval(self, mop: ida_hexrays.mop_t, environment: MicroCodeEnvironment) -> int:
        """RAW evaluation -- the value, with no claim about how far it is proven.

        This is the PROPAGATION path: it deliberately keeps carrying a value
        derived from a result the emulator invented, so a dead call result no
        longer discards a whole emulated path (ticket d81-0xzp).  It is NOT the
        API for a decision.  A caller that acts on the value -- a branch, a jump
        target, a published state constant -- must go through
        :meth:`eval_mop` / :meth:`eval_mop_result` / :meth:`_require_exact`,
        which are EXACT-or-``None`` (ticket d81-1t9x).

        Private by construction (ticket d81-3xer): callers OUTSIDE this
        module must never reach for the raw value directly, so this method
        carries no public alias. Use :meth:`eval_mop` / :meth:`eval_mop_result`.
        """
        # Check for invalid mop sizes (e.g., function references have size=-1)
        if mop.size < 0:
            raise EmulationException(
                "Cannot evaluate mop with invalid size ({0}): {1}".format(
                    mop.size, mop_type_to_string(mop.t)
                )
            )

        if mop.t == ida_hexrays.mop_n:
            return mop.nnn.value
        elif mop.t in [ida_hexrays.mop_r, ida_hexrays.mop_S]:
            # First, try the environment (values assigned during this emulation run).
            # ``require_exact=False``: propagation must keep carrying a tainted
            # value (a dead call result still has to flow); the REFUSAL happens
            # at the decision points -- ``_require_exact`` and ``eval_mop``.
            value = environment.lookup(mop, raise_exception=False, require_exact=False)
            if value is not None:
                # Opt-in masking to the READ size: ``environment.lookup`` matches by
                # location (``equal_mops_ignore_size``), so a sub-register read (e.g.
                # ``var_C.1``) of a wider stored value (``var_C.4``) must be truncated to
                # its own width, exactly as the binary-op paths mask by operand size.
                # Without it, ``xdu.4(var_C.1)`` of a seeded ``0x123456EF`` yields the full
                # value instead of the low byte ``0xEF`` and an XOR-masked dispatcher
                # selector mis-routes (ticket llr-a93i). Gated OFF by default so every other
                # consumer (tigress/hodur/sub_7FFD transition-fact emulation) is byte-
                # identical; only the emulation dispatcher resolver opts in.
                if self.mask_subreg_reads:
                    return value & AND_TABLE.get(mop.size, AND_TABLE[8])
                return value

            # Segment registers are constants on x86-64 flat model
            if mop.t == ida_hexrays.mop_r and mop.size == 2:
                seg_val = self._resolve_segment_register(mop.r)
                if seg_val is not None:
                    environment.define(mop, seg_val)
                    return seg_val

            # Try configured resolution strategies
            if self._strategies:
                cur_blk = environment.cur_blk
                if cur_blk is not None and cur_blk.mba is not None:
                    mba_ref = cur_blk.mba
                    blk_serial = cur_blk.serial
                    for strategy in self._strategies:
                        try:
                            value = strategy.resolve(
                                mop, mba_ref, blk_serial, environment
                            )
                            if value is not None:
                                environment.define(mop, value)
                                return value
                        except Exception:
                            pass

            # Next, try to resolve via def-use chains (static dataflow)
            value = self._resolve_mop_via_def_use(mop, environment)
            if value is not None:
                return value

            # Finally, fall back to symbolic or error
            if self.symbolic_mode:
                value = self.synthetic_call.get(mop)
                environment.define(mop, value)
                environment.mark_tainted(mop)
                if emulator_log.info_on:
                    emulator_log.info(
                        " synthetic mop_r/mop_S {0} defined as: {1:x}".format(
                            get_stack_or_reg_name(mop),
                            value,
                        )
                    )
                return value
            else:
                # Avoid dstr/format_mop_t in exception text (hot path)
                _name = get_stack_or_reg_name(mop)
                # Dump environment for debugging
                if emulator_log.debug_on:
                    environment.dump(f"Environment when looking up {_name}")
                    try:
                        blk_serial = (
                            environment.cur_blk.serial
                            if environment.cur_blk is not None
                            else -1
                        )
                        mba = (
                            environment.cur_blk.mba
                            if environment.cur_blk is not None
                            else None
                        )
                        if mba is not None and blk_serial >= 0:
                            if mop.t == ida_hexrays.mop_r:
                                defs = find_reaching_defs_for_reg(
                                    mba, blk_serial, mop.r, mop.size
                                )
                            elif mop.t == ida_hexrays.mop_S and mop.s is not None:
                                defs = find_reaching_defs_for_stkvar(
                                    mba, blk_serial, mop.s.off, mop.size
                                )
                            else:
                                defs = []
                            emulator_log.debug(
                                "DEF-USE-DIAG: blk=%d var=%s ndefs=%d defs=%s",
                                blk_serial,
                                get_mop_key(mop),
                                len(defs),
                                defs[:3],
                            )
                        else:
                            emulator_log.debug(
                                "DEF-USE-DIAG: var=%s no mba/blk available for chain query",
                                get_mop_key(mop),
                            )
                    except Exception as exc:
                        emulator_log.debug(
                            "DEF-USE-DIAG: failed to query chains: %s", exc
                        )
                # Include vd stkoff and IDA stkoff for cross-referencing with disassembly
                _detail = _name
                if mop.t == ida_hexrays.mop_S and mop.s is not None:
                    vd_off = mop.s.off
                    try:
                        mba_ref = (
                            environment.cur_blk.mba if environment.cur_blk else None
                        )
                        ida_off = mba_ref.stkoff_vd2ida(vd_off) if mba_ref else "?"
                        _detail = f"{_name} (vd_stkoff=0x{vd_off:X}, ida_stkoff=0x{ida_off:X})"
                    except Exception:
                        _detail = f"{_name} (vd_stkoff=0x{vd_off:X})"
                raise EmulationException(
                    "Variable {0} is not defined for mop_r or mop_S".format(_detail)
                )
        elif mop.t == ida_hexrays.mop_d:
            res = self._eval_instruction(mop.d, environment)
            if res is None:
                raise EmulationException(
                    "Can't evaluate load with null value:  '{0}'".format(
                        format_minsn_t(mop.d)
                    )
                )
            return res
        elif mop.t == ida_hexrays.mop_a:
            if mop.a.t == ida_hexrays.mop_v:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Reading a mop_a '%s' -> %x", format_mop_t(mop), mop.a.g
                    )
                return mop.a.g
            elif mop.a.t == ida_hexrays.mop_S:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Reading a mop_a '%s' -> %x", format_mop_t(mop), mop.a.s.off
                    )
                return mop.a.s.off
            # Keep message compact and avoid dstr
            raise UnresolvedMopException(
                "Calling get_cst with unsupported mop type {0} - {1}".format(
                    mop_type_to_string(mop.t), mop_type_to_string(mop.a.t)
                )
            )
        elif mop.t == ida_hexrays.mop_v:
            mem_seg = ida_compat.get_segment(idaapi, mop.g)
            if mem_seg is None:
                raise EmulationException(
                    "Reading a mop_v at 0x{0:X} (no segment)".format(mop.g)
                )
            seg_perm = mem_seg.perm
            if (seg_perm & idaapi.SEGPERM_WRITE) != 0:
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Reading a (writable) mop_v %s", format_mop_t(mop)
                    )
                if (value := environment.lookup(mop)) is not None:
                    return value
                # Fallback: if the variable is never written to, read from IDB
                memory_value = fetch_constant_global(mop.g, mop.size)
                if memory_value is not None:
                    return memory_value & AND_TABLE[mop.size]
                self.abstain_causes.note(CAUSE_GLOBAL_NOT_SEEDED)
                raise EmulationException(
                    "Variable for mop_v at 0x{0:X} (size={1}) is not defined".format(
                        mop.g, mop.size
                    )
                )
            elif not is_never_written_var(mop.g, mop.size):
                self.abstain_causes.note(CAUSE_GLOBAL_NOT_SEEDED)
                raise EmulationException(
                    "Variable for mop_v at 0x{0:X} is written by code".format(mop.g)
                )
            else:
                memory_value = idaapi.get_qword(mop.g)
                if emulator_log.debug_on:
                    emulator_log.debug(
                        "Reading a mop_v %x (non writable -> return %x)",
                        mop.g,
                        memory_value,
                    )
                return memory_value & AND_TABLE[mop.size]
        # Avoid dstr in exception text
        raise EmulationException(
            "Unsupported mop type '{0}'".format(mop_type_to_string(mop.t))
        )

    def _clear_def_use_cache(self):
        """Clear the def-use chain resolution cache at the start of each emulation pass."""
        self._def_use_cache.clear()
        for strategy in self._strategies:
            _clear = getattr(strategy, "clear", None)
            if _clear is not None:
                _clear()

    def eval_instruction(
        self,
        blk: ida_hexrays.mblock_t,
        ins: ida_hexrays.minsn_t,
        environment: MicroCodeEnvironment | None = None,
        raise_exception: bool = False,
    ) -> bool:
        if environment is None:
            environment = self.global_environment
        if ins is None:
            return False
        if emulator_log.debug_on:
            emulator_log.debug(
                "Evaluating microcode instruction : '%s'", format_minsn_t(ins)
            )
        # Clear def-use cache at the start of each emulation pass to avoid stale values
        self._clear_def_use_cache()
        # Forget only the CURSOR: a cause noted while evaluating the PREVIOUS
        # instruction must not be attributed to this one, but the accumulated
        # causes the block-level consult ranks stay intact (ticket d81-c6n7).
        self.abstain_causes.begin_step()
        try:
            self._eval_instruction_and_update_environment(blk, ins, environment)
            return True
        except EmulationException as e:
            self._warn_gap(
                self.abstain_causes.latest() or CAUSE_UNCLASSIFIED,
                environment=environment,
                blk=blk,
                ins=ins,
                detail_fn=lambda: f"{format_minsn_t(ins)}: {e}",
                def_sites=self.abstain_causes.latest_def_sites(),
            )
            if raise_exception:
                raise e
        except Exception as e:
            emulator_log.warning(
                "Error during evaluation of: '%s': %s", format_minsn_t(ins), e
            )
            if raise_exception:
                raise e
        return False

    def eval_mop(
        self,
        mop: ida_hexrays.mop_t,
        environment: MicroCodeEnvironment | None = None,
        raise_exception: bool = False,
    ) -> int | None:
        """The PROVEN value of *mop*, or ``None``.

        A value derived from a result the emulator invented is not proven, so it
        comes back as ``None`` -- indistinguishable, to a consumer, from "could
        not evaluate", which is exactly how it must be treated (ticket
        d81-1t9x).  ``eval_mop_result`` keeps the distinction for callers that
        want it.
        """
        return self.eval_mop_result(
            mop, environment=environment, raise_exception=raise_exception
        ).exact_value

    def eval_mop_result(
        self,
        mop: ida_hexrays.mop_t,
        environment: MicroCodeEnvironment | None = None,
        raise_exception: bool = False,
    ) -> EvalResult:
        """Evaluate *mop* into a value TAGGED with how far it may be trusted."""
        try:
            if environment is None:
                environment = self.global_environment
            self.abstain_causes.begin_step()
            res = self._eval(mop, environment)
            if self.is_tainted_mop(mop, environment):
                self.abstain_causes.note(CAUSE_SYNTHETIC_TAINT)
                if raise_exception:
                    raise TaintedOperandException(
                        "operand derives from a synthetic call return: {0}".format(
                            format_mop_t(mop)
                        )
                    )
                return EvalResult.tainted(res)
            return EvalResult.unknown() if res is None else EvalResult.exact(res)
        except TaintedOperandException:
            raise
        except EmulationException as e:
            self._warn_gap(
                self.abstain_causes.latest() or CAUSE_UNCLASSIFIED,
                environment=environment,
                detail_fn=lambda: (
                    # Prefer the canonical register/stack name; fall back to hash.
                    f"{get_stack_or_reg_name(mop)} "
                    f"({mop_type_to_string(mop.t)}): {e}"
                ),
                def_sites=self.abstain_causes.latest_def_sites(),
            )
            # Dump environment for debugging
            if emulator_log.debug_on and environment is not None:
                environment.dump("Environment at lookup failure")
            if raise_exception:
                raise e
            else:
                return EvalResult.unknown()
        except Exception as e:
            emulator_log.error(
                "Unexpected exception while computing constant mop value: '%s': %s",
                format_mop_t(mop),
                e,
            )
            if raise_exception:
                raise e
            else:
                return EvalResult.unknown()


class MopMapping(typing.MutableMapping[ida_hexrays.mop_t, int]):
    """Map mop_t operands to their emulated integer values.

    LIFETIME CONSTRAINT: Stores borrowed mop_t references from visitor callbacks.
    Valid only during a single `search_backward()` or emulation pass. Do not
    cache MopMapping instances across multiple optimizer invocations.
    """

    def __init__(self):
        self.mops = []  # List of BorrowedMop - valid only during current emulation pass
        self.mops_values = []

    def __setitem__(self, mop: ida_hexrays.mop_t, mop_value: int):
        mop_index = get_mop_index(mop, self.mops)
        mop_value &= AND_TABLE[mop.size]
        if mop_index != -1:
            self.mops_values[mop_index] = mop_value
            return
        self.mops.append(mop)  # BorrowedMop - valid only during current callback
        self.mops_values.append(mop_value)

    def __getitem__(self, mop: ida_hexrays.mop_t) -> int:
        mop_index = get_mop_index(mop, self.mops)
        if mop_index == -1:
            raise KeyError
        return self.mops_values[mop_index]

    def __len__(self):
        return len(self.mops)

    def __delitem__(self, mop: ida_hexrays.mop_t):
        mop_index = get_mop_index(mop, self.mops)
        if mop_index == -1:
            raise KeyError
        del self.mops[mop_index]
        del self.mops_values[mop_index]

    def clear(self):
        self.mops = []
        self.mops_values = []

    def copy(self):
        new_mapping = MopMapping()
        for mop, mop_value in self.items():
            new_mapping[mop] = mop_value
        return new_mapping

    def has_key(self, mop: ida_hexrays.mop_t):
        mop_index = get_mop_index(mop, self.mops)
        return mop_index != -1

    def keys(self) -> list[ida_hexrays.mop_t]:
        return self.mops

    def values(self) -> list[int]:
        return self.mops_values

    def items(self):
        return [(x, y) for x, y in zip(self.mops, self.mops_values)]

    def __contains__(self, mop: ida_hexrays.mop_t):
        return self.has_key(mop)

    def __iter__(self):
        return iter(self.mops)


@dataclasses.dataclass
class MicroCodeEnvironment:
    parent: MicroCodeEnvironment | None = dataclasses.field(default=None)
    mop_r_record: MopMapping = dataclasses.field(default_factory=MopMapping)
    mop_S_record: MopMapping = dataclasses.field(default_factory=MopMapping)
    #: Keys of locations whose value derives from an invented (synthetic) call
    #: result.  Travels with the environment so it resets per emulated path
    #: (ticket d81-0xzp).
    tainted_keys: set = dataclasses.field(default_factory=set)

    cur_blk: ida_hexrays.mblock_t | None = dataclasses.field(init=False, default=None)
    cur_ins: ida_hexrays.minsn_t | None = dataclasses.field(init=False, default=None)
    next_blk: ida_hexrays.mblock_t | None = dataclasses.field(init=False, default=None)
    next_ins: ida_hexrays.minsn_t | None = dataclasses.field(init=False, default=None)

    def items(self):
        return [x for x in self.mop_r_record.items() + self.mop_S_record.items()]

    def get_copy(self, copy_parent=True) -> MicroCodeEnvironment:
        parent_copy = self.parent
        if self.parent is not None and copy_parent:
            parent_copy = self.parent.get_copy(copy_parent=True)
        new_env = MicroCodeEnvironment(parent_copy)
        for mop, mop_value in self.mop_r_record.items():
            new_env.define(mop, mop_value)
        for mop, mop_value in self.mop_S_record.items():
            new_env.define(mop, mop_value)
        new_env.tainted_keys = set(self.tainted_keys)
        new_env.cur_blk = self.cur_blk
        new_env.cur_ins = self.cur_ins
        new_env.next_blk = self.next_blk
        new_env.next_ins = self.next_ins
        return new_env

    def mark_tainted(self, mop: ida_hexrays.mop_t) -> None:
        """Record that *mop*'s current value derives from a synthetic result."""
        key = mop_taint_key(mop)
        if key is not None:
            self.tainted_keys.add(key)

    def clear_taint(self, mop: ida_hexrays.mop_t) -> None:
        """Drop *mop*'s taint: it was just overwritten with a proven value."""
        if not self.tainted_keys:
            return
        key = mop_taint_key(mop)
        if key is not None:
            self.tainted_keys.discard(key)

    def is_location_tainted(self, mop: ida_hexrays.mop_t | None) -> bool:
        """``True`` when the LOCATION *mop* names currently holds an invention."""
        if not self.tainted_keys:
            return False
        key = mop_taint_key(mop)
        return key is not None and key in self.tainted_keys

    def set_unknown_flow(self) -> None:
        """Publish "the next block could not be proven".

        ``set_cur_flow`` optimistically points ``next_blk`` at the fall-through
        before the instruction is evaluated, so an unresolved jump that merely
        stopped evaluating would leave a *plausible* successor behind.  Every
        consumer already treats ``next_blk is None`` as "abstain" (ticket
        d81-1t9x).
        """
        self.next_blk = None
        self.next_ins = None

    def set_cur_flow(self, cur_blk: ida_hexrays.mblock_t, cur_ins: ida_hexrays.minsn_t):
        self.cur_blk = cur_blk
        self.cur_ins = cur_ins
        self.next_blk = cur_blk
        if self.cur_ins is None:
            self.next_blk = typing.cast(
                ida_hexrays.mblock_t,
                self.cur_blk.nextb,
            )
            self.next_ins = typing.cast(ida_hexrays.minsn_t, self.next_blk.head)
        else:
            self.next_ins = self.cur_ins.next
            if self.next_ins is None:
                self.next_blk = typing.cast(
                    ida_hexrays.mblock_t,
                    self.cur_blk.nextb,
                )
                self.next_ins = typing.cast(ida_hexrays.minsn_t, self.next_blk.head)
        if emulator_log.debug_on:
            emulator_log.debug(
                "Setting next block %d and next ins %s",
                self.next_blk.serial,
                format_minsn_t(self.next_ins),
            )

    def set_next_flow(
        self, next_blk: ida_hexrays.mblock_t, next_ins: ida_hexrays.minsn_t
    ):
        self.next_blk = next_blk
        self.next_ins = next_ins

    def define(self, mop: ida_hexrays.mop_t, value: int) -> int:
        if mop.t == ida_hexrays.mop_r:
            self.mop_r_record[mop] = value
            return value
        elif mop.t == ida_hexrays.mop_S:
            self.mop_S_record[mop] = value
            return value
        raise EmulationException(
            "Defining an unsupported mop type '{0}': '{1}'".format(
                mop_type_to_string(mop.t), format_mop_t(mop)
            )
        )

    def _lookup_mop(
        self,
        searched_mop: ida_hexrays.mop_t,
        mop_value_dict: MopMapping,
        new_mop_value: int | None = None,
        auto_define: bool = True,
        raise_exception: bool = True,
    ) -> int | None:
        for known_mop, mop_value in mop_value_dict.items():
            if equal_mops_ignore_size(searched_mop, known_mop):
                if new_mop_value is not None:
                    mop_value_dict[searched_mop] = new_mop_value
                    return new_mop_value
                return mop_value
        if (new_mop_value is not None) and auto_define:
            self.define(searched_mop, new_mop_value)
            return new_mop_value
        if raise_exception:
            _name = get_stack_or_reg_name(searched_mop)
            raise EmulationException(
                "Variable {0} of type {1} is not defined".format(
                    _name, mop_type_to_string(searched_mop.t)
                )
            )

    def lookup(
        self,
        mop: ida_hexrays.mop_t,
        raise_exception: bool = True,
        require_exact: bool = True,
    ) -> int | None:
        """The value stored for *mop* -- EXACT by default.

        ``require_exact`` (the default) returns ``None`` for a location holding
        a value the emulator INVENTED, so a consumer reading the environment
        cannot mistake a synthetic call return for a proven one.  The raw
        integer still has to flow through evaluation, so the interpreter's own
        propagation path asks for it explicitly with ``require_exact=False``
        (ticket d81-1t9x).
        """
        if require_exact and self.is_location_tainted(mop):
            return None
        if mop.t == ida_hexrays.mop_r:
            return self._lookup_mop(
                mop, self.mop_r_record, raise_exception=raise_exception
            )
        elif mop.t == ida_hexrays.mop_S:
            return self._lookup_mop(
                mop, self.mop_S_record, raise_exception=raise_exception
            )

    def assign(
        self, mop: ida_hexrays.mop_t, value: int, auto_define: bool = True
    ) -> int | None:
        if mop.t == ida_hexrays.mop_r:
            return self._lookup_mop(mop, self.mop_r_record, value, auto_define)
        elif mop.t == ida_hexrays.mop_S:
            return self._lookup_mop(mop, self.mop_S_record, value, auto_define)
        raise EmulationException(
            "Assigning an unsupported mop type '{0}': '{1}'".format(
                mop_type_to_string(mop.t), format_mop_t(mop)
            )
        )

    def dump(self, header: str = "Environment dump"):
        """Dump the current environment state for debugging."""
        emulator_log.debug("=== %s ===", header)
        emulator_log.debug("  mop_r records (%d):", len(self.mop_r_record))
        for mop, value in self.mop_r_record.items():
            emulator_log.debug("    %s = 0x%x", format_mop_t(mop), value)
        emulator_log.debug("  mop_S records (%d):", len(self.mop_S_record))
        for mop, value in self.mop_S_record.items():
            emulator_log.debug("    %s = 0x%x", format_mop_t(mop), value)
        emulator_log.debug("=== End %s ===", header)
