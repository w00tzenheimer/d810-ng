from __future__ import annotations

import dataclasses
import functools
import hashlib
import inspect
import pathlib
from collections import defaultdict

import idaapi
import ida_hexrays

from d810.hexrays.hooks.optimization_suppression import (
    d810_optimization_is_suppressed,
)
from d810.mba.emission_receipt import make_committer_strict_proof_validator
from d810.mba.native_callback_lease import (
    bind_active_native_mba_epoch,
    native_mba_callback_scope,
)

from d810.core import getLogger, typing
from d810.core.cymode import CythonMode
from d810.core.decompilation_session import DecompilationEvent
from d810.core.execution_scope import ExecutionPipeline, ExecutionStageIdentity
from d810.analyses.control_flow.native_preanalysis_session import (
    NativeMutationBoundary,
    native_mutation_quarantine_blocks,
)
from d810.core.execution_journal import (
    ExecutionAttemptStatus,
    ExecutionDomain,
    ExecutionEffectRef,
)
from d810.core.execution_journal_store import TerminalExecutionAttempt
from d810.core.function_execution_identity import MbaObservationContext
from d810.errors import D810Exception
from d810.hexrays.hooks.callback_mutation_diagnostics import (
    LiveNopSite,
    build_callback_nop_delta_records,
    capture_block_nop_sites,
    nop_records_are_read,
)
from d810.hexrays.hooks.quiet_attempts import QuietAttempts
from d810.hexrays.ir.minsn_utils import build_z3_equivalence_proof
from d810.hexrays.ir.native_identity import NativeIdentity, native_object_identity
from d810.hexrays.lifecycle import _emit_flowgraph_ready_event
from d810.hexrays.ir_maturity import ida_maturity_to_ir
from d810.hexrays.mutation.cfg_verify import safe_verify
from d810.hexrays.mutation.instruction_commit import (
    HexRaysInstructionCommitter,
    InstructionCommitContext,
    InstructionRewriteCandidate,
    InstructionRewriteReceipt,
    NativeCallbackCapabilities,
    RewriteCost,
    RewriteMode,
)
from d810.hexrays.utils.hexrays_formatters import (
    count_minsn_nodes,
    dump_microcode_for_debug,
    format_minsn_t,
    maturity_to_string,
)
from d810.hexrays.utils.hexrays_helpers import check_ins_mop_size_are_ok

main_logger = getLogger("d810")
optimizer_logger = getLogger("d810.optimizer")
z3_file_logger = getLogger("d810.z3_test")
_RUN_LATER_DOMAIN_OPTIMIZER_RULE = "optimizer_rule"
_OPTI_NO_LDXOPT = int(getattr(ida_hexrays, "OPTI_NO_LDXOPT", 0x0008))

# ---------------------------------------------------------------------------
# hash_minsn: Cython fast path with pure-Python fallback
# ---------------------------------------------------------------------------
# The Cython version (in speedups/cythxr/_chexrays_api.pyx) hashes the opcode
# and all three operands (l, r, d) at the C level for speed.  When Cython is
# unavailable we fall back to hashing the printed representation of the
# instruction, which is slower but always available.
#
# The OptimizationCache class (in d810.backends.hexrays.evidence.caching) was considered for
# seen-hash storage but rejected: it is SQLite-backed, function-level, and
# designed for cross-session persistence -- far too heavy for per-instruction,
# per-decompilation cycle detection.  A lightweight
# ``dict[int, set[int]]`` (instruction EA -> set of post-rewrite hashes) is
# used instead.
# ---------------------------------------------------------------------------
_cy_hash_minsn = None
if CythonMode().is_enabled():
    try:
        from d810.speedups.cythxr._chexrays_api import hash_minsn as _cy_hash_minsn
    except ImportError:
        pass


def _hash_minsn_fallback(ins: ida_hexrays.minsn_t, func_entry_ea: int = 0) -> int:
    """Pure-Python fallback for hashing an minsn_t.

    Uses the printed representation of the instruction as a proxy for its
    structural content.  Slower than Cython but always available.
    """
    return hash((ins.opcode, ins._print(), func_entry_ea))


def hash_minsn(ins: ida_hexrays.minsn_t, func_entry_ea: int = 0) -> int:
    """Return a structural hash for an minsn_t, using Cython when available."""
    if _cy_hash_minsn is not None:
        try:
            return int(_cy_hash_minsn(ins, func_entry_ea))
        except Exception:
            pass
    return _hash_minsn_fallback(ins, func_entry_ea)


def _valid_native_ea(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value == int(idaapi.BADADDR):
        return None
    if not idaapi.is_mapped(value):
        return None
    return int(value)


def _block_ea_anchor(blk: object, ins: object) -> int | None:
    """Return a conservative physical anchor for one live MBA block."""
    block_ea = _valid_native_ea(getattr(blk, "start", None))
    instruction_ea = _valid_native_ea(getattr(ins, "ea", None))
    if instruction_ea is not None and (block_ea is None or instruction_ea != block_ea):
        return instruction_ea
    return block_ea


def _external_provider_block_body(blk: object) -> tuple[object, ...] | None:
    instructions: list[tuple[int, int, str]] = []
    instruction = getattr(blk, "head", None)
    visited: set[NativeIdentity] = set()
    try:
        while instruction is not None:
            # SWIG may recycle a dead wrapper's Python ID, or create a fresh
            # wrapper for a repeated native node. Key the callback-local guard
            # on the existing native identity, not the wrapper or instruction EA.
            object_id = native_object_identity(instruction)
            if object_id in visited:
                return None
            visited.add(object_id)
            printer = getattr(instruction, "_print", None)
            if not callable(printer):
                return None
            instructions.append(
                (
                    int(getattr(instruction, "ea", 0) or 0),
                    int(getattr(instruction, "opcode", -1)),
                    str(printer()),
                )
            )
            instruction = getattr(instruction, "next", None)
    except (AttributeError, RuntimeError, TypeError, ValueError):
        return None
    return tuple(instructions)


def _external_provider_graph_fingerprint(
    mba: object,
) -> tuple[bytes, tuple[tuple[bytes, int], ...]] | None:
    """Hash one provider-visible MBA generation and each block occurrence."""

    get_mblock = getattr(mba, "get_mblock", None)
    try:
        quantity = int(getattr(mba, "qty"))
    except (AttributeError, TypeError, ValueError):
        return None
    if not callable(get_mblock) or quantity < 0:
        return None
    block_digests: list[bytes] = []
    for serial in range(quantity):
        candidate = get_mblock(serial)
        body = _external_provider_block_body(candidate)
        if body is None:
            return None
        try:
            # Successor order is semantic for conditional blocks. Predecessor
            # order is not, so normalize it to avoid proxy/container churn.
            successors = tuple(int(value) for value in getattr(candidate, "succset", ()))
            predecessors = tuple(
                sorted(int(value) for value in getattr(candidate, "predset", ()))
            )
            block_type = int(getattr(candidate, "type", -1))
            block_start = int(getattr(candidate, "start", 0) or 0)
            block_end = int(getattr(candidate, "end", 0) or 0)
        except (AttributeError, RuntimeError, TypeError, ValueError):
            return None
        provider_semantics = (
            body,
            block_type,
            block_start,
            block_end,
            successors,
            predecessors,
        )
        block_digests.append(
            hashlib.sha256(repr(provider_semantics).encode("utf-8")).digest()
        )
    graph_hasher = hashlib.sha256()
    graph_hasher.update(quantity.to_bytes(8, "big", signed=False))
    for block_digest in block_digests:
        graph_hasher.update(block_digest)
    occurrences: dict[bytes, int] = {}
    block_keys: list[tuple[bytes, int]] = []
    for block_digest in block_digests:
        occurrence = occurrences.get(block_digest, 0)
        block_keys.append((block_digest, occurrence))
        occurrences[block_digest] = occurrence + 1
    return graph_hasher.digest(), tuple(block_keys)


def _rewrite_history_key(
    blk: object,
    ins: object,
    *,
    func_ea: int,
    maturity: int,
) -> tuple[object, ...]:
    """Identify one production rewrite stream or isolated synthetic object.

    Hex-Rays can rebuild several microinstructions for one native instruction
    while simplifying it. Those representations form one convergence stream,
    so production history is intentionally keyed by function, maturity, and
    native EA. Objects without a live block coordinate are independent test or
    adapter values and are named by their own native identity instead -- not
    by ``id``, whose address CPython reuses once the object dies.
    """
    try:
        int(getattr(blk, "serial"))
        getattr(blk, "mba")
    except (AttributeError, TypeError, ValueError):
        return (func_ea, maturity, "object", native_object_identity(ins))
    return (func_ea, maturity, int(getattr(ins, "ea", 0) or 0))


# Note: VerifiableRule and adapt_rules are loaded/filtered in manager.py
# Rules are added to PatternOptimizer via add_rule() based on project config

DEFAULT_OPTIMIZATION_PATTERN_MATURITIES = [
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
]
DEFAULT_OPTIMIZATION_CHAIN_MATURITIES = [
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
]
DEFAULT_OPTIMIZATION_Z3_MATURITIES = [
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
]
DEFAULT_OPTIMIZATION_EARLY_MATURITIES = [
    ida_hexrays.MMAT_GENERATED,
    ida_hexrays.MMAT_PREOPTIMIZED,
]
DEFAULT_OPTIMIZATION_PEEPHOLE_MATURITIES = [
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
    ida_hexrays.MMAT_GLBOPT2,
]
DEFAULT_ANALYZER_MATURITIES = [
    ida_hexrays.MMAT_PREOPTIMIZED,
    ida_hexrays.MMAT_LOCOPT,
    ida_hexrays.MMAT_CALLS,
    ida_hexrays.MMAT_GLBOPT1,
]


if typing.TYPE_CHECKING:
    from d810.core import OptimizationStatistics

ChainOptimizer: typing.TypeAlias = typing.Any
EarlyOptimizer: typing.TypeAlias = typing.Any
InstructionAnalyzer: typing.TypeAlias = typing.Any
InstructionOptimizationRule: typing.TypeAlias = typing.Any
InstructionOptimizer: typing.TypeAlias = typing.Any
PatternOptimizer: typing.TypeAlias = typing.Any
PeepholeOptimizer: typing.TypeAlias = typing.Any
Z3Optimizer: typing.TypeAlias = typing.Any


@dataclasses.dataclass(frozen=True)
class _InstructionChildRuntimeState:
    """Allowlisted mutable state for one production instruction optimizer."""

    optimizer: object
    rules_store: object
    rules: tuple[object, ...]
    pattern_storage_present: bool
    pattern_storage: object
    indexed_storage_present: bool
    indexed_storage: object
    allowed_root_opcodes_store: object
    allowed_root_opcodes: frozenset[int] | None
    structural_rules_store: object
    structural_rules: tuple[tuple[int, tuple[object, ...]], ...] | None
    has_patternless_rule: bool | None
    compiled_view: object
    generation: int | None
    canonical_fallback_rules_store: object = None
    canonical_fallback_rules: tuple[tuple[object, tuple[object, ...]], ...] | None = None
    rule_registration_order_store: object = None
    rule_registration_order: tuple[tuple[int, int], ...] | None = None
    canonical_registration_order_store: object = None
    canonical_registration_order: tuple[object, ...] | None = None


@dataclasses.dataclass(frozen=True)
class InstructionOptimizerRuntimeState:
    """Lossless activation snapshot for the instruction optimizer adapter.

    The fields are deliberately explicit.  Rule objects, pattern indexes, and
    other Hex-Rays-facing values retain identity; only the Python containers
    whose contents activation mutates are copied.
    """

    execution_scope_service: object
    execution_scope_project_name: str
    execution_scope_idb_key: str
    execution_scope_func_ea: int
    current_maturity: object
    current_blk_serial: object
    generate_z3_code: object
    dump_intermediate_microcode: object
    decompilation_lifecycle: object
    fact_consumer_callback: object
    validated_fact_view_provider: object
    run_later_scheduler: object
    active_rule_names_store: object
    active_rule_names_by_maturity: dict[int, frozenset[str]]
    residual_admission_cache_key: object
    residual_admission_cache_value: bool
    scheduled_stage_identities: frozenset[object]
    scheduled_implementation_names: frozenset[str]
    instruction_optimizers_store: object
    instruction_optimizers: tuple[object, ...]
    active_optimizers_store: object
    active_optimizers: tuple[object, ...]
    analyzer: object
    children: tuple[_InstructionChildRuntimeState, ...]


@functools.lru_cache(maxsize=None)
def _callback_capabilities(
    has_block: bool, may_touch_neighboring_instructions: bool
) -> NativeCallbackCapabilities:
    """Return the shared description of what one kind of callback may do."""
    return NativeCallbackCapabilities(
        block_context_available=has_block,
        may_touch_neighboring_instructions=may_touch_neighboring_instructions,
        may_mark_lists_dirty=has_block,
        may_verify_mba=has_block,
    )


def _callback_mba(block: object | None) -> object | None:
    """Return a callback block's MBA without dereferencing null SDK blocks."""
    if block is None:
        return None
    try:
        return getattr(block, "mba", None)
    except Exception:
        return None


def _coerce_rewrite_mode(value: object, default: RewriteMode) -> RewriteMode:
    if isinstance(value, RewriteMode):
        return value
    if isinstance(value, str):
        try:
            return RewriteMode(value.lower())
        except ValueError:
            return default
    return default


def _coerce_rewrite_cost(value: object, *, fallback_nodes: int) -> RewriteCost:
    if isinstance(value, RewriteCost):
        return value
    if isinstance(value, dict):
        fields = {}
        for name in (
            "noncanonical_ops",
            "opaque_ops",
            "depth",
            "node_count",
            "target_risk",
        ):
            raw = value.get(name, 0)
            try:
                fields[name] = max(0, int(raw))
            except (TypeError, ValueError):
                fields[name] = 0
        return RewriteCost(**fields)
    try:
        return RewriteCost(node_count=max(0, int(value)))
    except (TypeError, ValueError):
        return RewriteCost(node_count=max(0, int(fallback_nodes)))


class LegacyInstructionRuleAdapter:
    """Translate detached legacy optimizer output into a commit candidate.

    Existing instruction optimizers intentionally keep their old
    ``get_optimized_instruction`` contract.  This short-lived boundary owns
    the compatibility metadata until those rules can emit typed candidates.
    """

    def __init__(self, manager: "InstructionOptimizerManager") -> None:
        self.manager = manager

    @staticmethod
    def _metadata(source: object, producer: str) -> dict[str, object]:
        provider = getattr(source, "execution_metadata", None)
        if not callable(provider):
            return {}
        try:
            value = provider()
        except Exception:
            optimizer_logger.debug(
                "legacy optimizer metadata unavailable for %s",
                producer,
                exc_info=True,
            )
            return {}
        return dict(value) if isinstance(value, dict) else {}

    def candidate(
        self,
        context: InstructionCommitContext,
        replacement: object,
        optimizer: object,
    ) -> InstructionRewriteCandidate:
        manager = self.manager
        pending_rule = getattr(optimizer, "_pending_replacement_rule", None)
        producer_rule_name = str(
            getattr(optimizer, "last_matched_rule_name", None)
            or getattr(pending_rule, "name", None)
            or getattr(optimizer, "name", "instruction_optimizer")
        )
        metadata = self._metadata(
            pending_rule if pending_rule is not None else optimizer,
            producer_rule_name,
        )
        if not metadata and pending_rule is not None:
            metadata = self._metadata(optimizer, producer_rule_name)

        pass_id = str(metadata.get("pass_id") or "instruction_optimizer")
        stage_id = str(metadata.get("stage_id") or "instruction_optimizer")
        service = getattr(manager, "_execution_scope_service", None)
        identity_for = getattr(service, "identity_for_implementation", None)
        if callable(identity_for) and pending_rule is not None:
            try:
                identity = identity_for(
                    pending_rule,
                    pipeline=ExecutionPipeline.INSTRUCTION,
                )
            except Exception:
                identity = None
            if identity is not None:
                pass_id = str(getattr(identity, "pass_id", pass_id) or pass_id)
                stage_id = str(getattr(identity, "stage_id", stage_id) or stage_id)

        raw_mode = next(
            (metadata[key] for key in ("rewrite_mode", "mode", "rewrite_kind") if key in metadata),
            getattr(pending_rule, "rewrite_mode", None),
        )
        mode = _coerce_rewrite_mode(raw_mode, RewriteMode.SIMPLIFY)
        try:
            before_nodes = int(count_minsn_nodes(context.instruction))
        except Exception:
            before_nodes = 0
        try:
            after_nodes = int(count_minsn_nodes(replacement))
        except Exception:
            after_nodes = 0
        before_cost = _coerce_rewrite_cost(
            metadata.get("cost_before", metadata.get("input_cost")),
            fallback_nodes=before_nodes,
        )
        after_cost = _coerce_rewrite_cost(
            metadata.get("cost_after", metadata.get("extracted_cost")),
            fallback_nodes=after_nodes,
        )
        rank_before = metadata.get("semantic_rank_before", getattr(pending_rule, "semantic_rank_before", 0))
        rank_after = metadata.get("semantic_rank_after", getattr(pending_rule, "semantic_rank_after", 0))
        try:
            rank_before = max(0, int(rank_before))
        except (TypeError, ValueError):
            rank_before = 0
        try:
            rank_after = max(0, int(rank_after))
        except (TypeError, ValueError):
            rank_after = 0

        has_block = bool(
            context.block is not None
            and context.capabilities.block_context_available
            and _callback_mba(context.block) is not None
        )
        may_touch = bool(metadata.get(
            "may_touch_neighboring_instructions",
            getattr(pending_rule, "may_touch_neighboring_instructions", False),
        ))
        may_mark = bool(metadata.get(
            "may_mark_lists_dirty",
            getattr(
                pending_rule,
                "may_mark_lists_dirty",
                has_block and callable(getattr(context.block, "mark_lists_dirty", None)),
            ),
        ))
        may_verify = bool(metadata.get(
            "may_verify_mba",
            getattr(
                pending_rule,
                "may_verify_mba",
                has_block
                and callable(getattr(_callback_mba(context.block), "verify", None)),
            ),
        ))
        strict_emission_proof = bool(
            getattr(pending_rule, "strict_emission_proof", False)
            or metadata.get("strict_emission_proof", False)
        )
        proof: object | None = None
        if strict_emission_proof:
            consume_receipt = getattr(
                pending_rule, "consume_strict_emission_receipt", None
            )
            if callable(consume_receipt):
                try:
                    proof = consume_receipt()
                except Exception:
                    proof = None
            if proof is None:
                proof = metadata.get("proof", metadata.get("proof_result"))
            proof_required = True
        else:
            proof = metadata.get("proof", metadata.get("proof_result"))
            if (
                proof is None
                and context.capabilities.block_context_available
                and getattr(manager, "generate_z3_code", False)
            ):
                try:
                    proof = build_z3_equivalence_proof(replacement, context.instruction)
                    if proof is not None:
                        z3_file_logger.info(proof)
                except KeyError:
                    pass
            proof_required = bool(
                metadata.get(
                    "proof_required",
                    metadata.get(
                        "require_proof", getattr(pending_rule, "proof_required", False)
                    ),
                )
            )
        func_ea = context.epoch.function_ea
        maturity = context.epoch.maturity
        history_key = _rewrite_history_key(
            context.block,
            context.instruction,
            func_ea=func_ea,
            maturity=maturity,
        )
        return InstructionRewriteCandidate(
            replacement=replacement,
            before_fingerprint=hash_minsn(context.instruction, func_ea),
            mode=mode,
            cost_before=before_cost,
            cost_after=after_cost,
            pass_id=pass_id,
            stage_id=stage_id,
            rule_id=producer_rule_name,
            semantic_rank_before=rank_before,
            semantic_rank_after=rank_after,
            proof_required=proof_required,
            proof=proof,
            may_touch_neighboring_instructions=may_touch,
            may_mark_lists_dirty=may_mark,
            may_verify_mba=may_verify,
            optimize_solo=bool(metadata.get("optimize_solo", True)),
            legacy_compatibility=not strict_emission_proof,
            strict_emission_proof=strict_emission_proof,
            producer_rule_name=producer_rule_name,
            history_key=history_key,
            epoch_before=context.epoch,
        )


class InstructionOptimizerManager(ida_hexrays.optinsn_t):
    def __init__(
        self,
        stats: OptimizationStatistics,
        log_dir: pathlib.Path,
        *,
        optimizer_cls: type,
    ):
        optimizer_logger.debug("Initializing {0}...".format(self.__class__.__name__))
        super().__init__()
        self.log_dir = log_dir
        self.stats = stats
        self._instruction_optimizer_type = optimizer_cls
        self.instruction_visitor = InstructionVisitorManager(self)
        self._last_optimizer_tried = None
        self.current_maturity = None
        self.current_blk_serial = None
        self.generate_z3_code = False
        self.dump_intermediate_microcode = False
        self._execution_scope_service = None
        self._execution_scope_project_name = ""
        self._execution_scope_idb_key = ""
        self._execution_scope_func_ea = -1
        self._active_instruction_rule_names_by_maturity: dict[int, frozenset[str]] = {}
        self._residual_admission_cache_key: (
            tuple[
                int,
                frozenset[str] | None,
                frozenset[str],
                tuple[int, ...],
            ]
            | None
        ) = None
        self._residual_admission_cache_value = False
        self._run_later_scheduler = None
        self._scheduled_stage_identities: frozenset[ExecutionStageIdentity] = (
            frozenset()
        )
        self._scheduled_implementation_names: frozenset[str] = frozenset()
        # Transient block-snapshot keys are deliberately not part of runtime
        # snapshots. They are scoped to live lifecycle sessions and pruned by
        # explicit session start/finish ownership rather than mutable serials.
        self._external_provider_block_cycles: dict[
            tuple[str, int, int], dict[bytes, set[tuple[bytes, int]]]
        ] = {}

        # Cycle detection records installed states per production native site,
        # while unpositioned adapter/test objects retain independent histories.
        self._rewrite_seen: dict[tuple[object, ...], set[int]] = defaultdict(set)
        # A real state revisit identifies the producer that closed the cycle.
        # Quarantine it at this function/maturity/instruction site; merely
        # refusing one rewrite leaves Hex-Rays free to invoke it again.
        self._cycle_quarantined_rule_names: dict[tuple[int, int, int], set[str]] = (
            defaultdict(set)
        )
        self._instruction_committer: HexRaysInstructionCommitter | None = None
        self._legacy_rule_adapter = LegacyInstructionRuleAdapter(self)
        self._active_instruction_commit_context: InstructionCommitContext | None = None
        self._active_instruction_optflags = 0
        self._last_instruction_context: InstructionCommitContext | None = None
        self._last_instruction_receipt: InstructionRewriteReceipt | None = None
        # A cycle proven at one maturity remains useful later in the same
        # decompilation session when Hex-Rays presents the exact same input at
        # the same native site.  The optimizer generation prevents a rebuilt
        # rule catalogue from inheriting stale suppression.
        self._cycle_receipts: dict[
            tuple[int, int, str, int | None], dict[int, set[str]]
        ] = {}
        self._quiet_attempts = QuietAttempts()
        # Missing GENERATED identity evidence is stable for the lifetime of a
        # top-level decompilation session.  Remember the abstention so the
        # instruction callback does not rebuild the same unavailable index for
        # every microinstruction in the function.
        self._generated_identity_abstention_sessions: set[tuple[object, int]] = set()

        # Optional event emitter - set by D810Manager after construction to
        # allow emitting DecompilationEvent.MATURITY_CHANGED events.
        self.event_emitter = None

        # Manager-owned lifecycle port.  It owns session reset, portable
        # capture, analysis, and hint application; this adapter only emits
        # the callback-local FlowGraph event.
        self._decompilation_lifecycle = None
        self._fact_consumer_callback = None
        self._validated_fact_view_provider = None

        self.instruction_optimizers = []
        self._optimizer_context_capabilities: dict[int, tuple] = {}
        self._active_optimizers: list = []
        # usage tracking moved to centralized statistics object
        ChainOptimizer: type[ChainOptimizer] = self._instruction_optimizer_type.get(
            "ChainOptimizer"
        )
        EarlyOptimizer: type[EarlyOptimizer] = self._instruction_optimizer_type.get(
            "EarlyOptimizer"
        )
        InstructionAnalyzer: type[InstructionAnalyzer] = (
            self._instruction_optimizer_type.get("InstructionAnalyzer")
        )
        PatternOptimizer: type[PatternOptimizer] = self._instruction_optimizer_type.get(
            "PatternOptimizer"
        )
        PeepholeOptimizer: type[PeepholeOptimizer] = (
            self._instruction_optimizer_type.get("PeepholeOptimizer")
        )
        Z3Optimizer: type[Z3Optimizer] = self._instruction_optimizer_type.get(
            "Z3Optimizer"
        )

        # PatternOptimizer bindings are compiled from the typed config-v2 pass
        # schedule and installed by D810Manager. Previously this loaded every
        # VerifiableRule and bypassed project configuration.
        self.add_optimizer(
            PatternOptimizer(
                DEFAULT_OPTIMIZATION_PATTERN_MATURITIES,
                stats=self.stats,
                log_dir=self.log_dir,
            )
        )

        self.add_optimizer(
            ChainOptimizer(
                DEFAULT_OPTIMIZATION_CHAIN_MATURITIES,
                stats=self.stats,
                log_dir=self.log_dir,
            )
        )
        self.add_optimizer(
            Z3Optimizer(
                DEFAULT_OPTIMIZATION_Z3_MATURITIES,
                stats=self.stats,
                log_dir=self.log_dir,
            )
        )
        self.add_optimizer(
            EarlyOptimizer(
                DEFAULT_OPTIMIZATION_EARLY_MATURITIES,
                stats=self.stats,
                log_dir=self.log_dir,
            )
        )
        self.add_optimizer(
            PeepholeOptimizer(
                DEFAULT_OPTIMIZATION_PEEPHOLE_MATURITIES,
                stats=self.stats,
                log_dir=self.log_dir,
            )
        )
        self.analyzer = InstructionAnalyzer(
            DEFAULT_ANALYZER_MATURITIES,
            stats=self.stats,
            log_dir=self.log_dir,
        )

    def add_optimizer(self, optimizer: InstructionOptimizer):
        set_run_later_callback = getattr(optimizer, "set_run_later_callback", None)
        if callable(set_run_later_callback):
            set_run_later_callback(self._record_run_later_requests)
        self._optimizer_supports_observation_context(
            optimizer, optimizer.get_optimized_instruction, refresh=True
        )
        self.instruction_optimizers.append(optimizer)
        self._invalidate_residual_admission_cache()

    def _optimizer_supports_observation_context(
        self, optimizer: object, callback: object, *, refresh: bool = False
    ) -> bool:
        """Bind dispatch capability to this manager's optimizer catalogue.

        Attribute lookup creates fresh bound-method objects, so compare their
        function and receiver identities. Replacing the callable or its explicit
        signature refreshes the capability. Re-register after other in-place
        callable metadata changes (for example, modifying a wrapper chain).
        """
        function = getattr(callback, "__func__", callback)
        receiver = getattr(callback, "__self__", None)
        try:
            signature = getattr(function, "__signature__", None)
        except (TypeError, ValueError):
            signature = None
        cache = getattr(self, "_optimizer_context_capabilities", None)
        if cache is None:
            cache = self._optimizer_context_capabilities = {}
        entry = cache.get(id(optimizer))
        if (
            not refresh
            and entry is not None
            and entry[0] is optimizer
            and entry[1] is function
            and entry[2] is receiver
            and entry[3] is signature
        ):
            return entry[4]
        try:
            parameters = inspect.signature(callback).parameters
        except (TypeError, ValueError):
            supports_context = True
        else:
            supports_context = "observation_context_factory" in parameters or any(
                parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            )
        cache[id(optimizer)] = (
            optimizer, function, receiver, signature, supports_context
        )
        return supports_context

    def run_external_provider_block_cycle(
        self,
        blk: ida_hexrays.mblock_t,
        *,
        graph_fingerprint: bytes | None = None,
        block_occurrence: tuple[bytes, int] | None = None,
        provider_rule_names: frozenset[str] | None = None,
    ) -> bool:
        """Ask Hex-Rays to run optinsn once over one provider-visible block."""

        mba = getattr(blk, "mba", None)
        maturity = int(getattr(mba, "maturity", -1))
        if maturity != int(ida_hexrays.MMAT_GLBOPT2):
            return False
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        if lifecycle is None:
            return False
        function_ea = int(getattr(mba, "entry_ea", 0) or 0)
        try:
            session = lifecycle.current_session(function_ea)
        except Exception:
            return False
        session_id = str(getattr(session, "session_id", "") or "")
        if not session_id:
            return False
        external_provider_block_cycles = getattr(
            self, "_external_provider_block_cycles", None
        )
        if external_provider_block_cycles is None:
            external_provider_block_cycles = {}
            self._external_provider_block_cycles = external_provider_block_cycles
        if not isinstance(external_provider_block_cycles, dict):
            return False
        if provider_rule_names is None:
            provider_rule_names = self._active_external_provider_rule_names(blk)
        if not provider_rule_names:
            return False
        if graph_fingerprint is None or block_occurrence is None:
            graph = _external_provider_graph_fingerprint(mba)
            try:
                block_serial = int(getattr(blk, "serial"))
            except (AttributeError, TypeError, ValueError):
                return False
            if graph is None or not 0 <= block_serial < len(graph[1]):
                return False
            graph_fingerprint, block_occurrence = graph[0], graph[1][block_serial]
        scope = (session_id, maturity, function_ea)
        graph_cycles = external_provider_block_cycles.setdefault(scope, {})
        seen_blocks = graph_cycles.setdefault(graph_fingerprint, set())
        if block_occurrence in seen_blocks:
            return False
        seen_blocks.add(block_occurrence)
        instruction = getattr(blk, "head", None)
        while instruction is not None:
            next_instruction = getattr(instruction, "next", None)
            if self._run_external_provider_instruction(
                blk, instruction, provider_rule_names
            ):
                return True
            instruction = next_instruction
        return False

    def _active_external_provider_rule_names(
        self, blk: ida_hexrays.mblock_t
    ) -> frozenset[str]:
        """Resolve plugin-backed rules admitted by the live execution scope."""

        mba = getattr(blk, "mba", None)
        maturity = int(getattr(mba, "maturity", -1))
        allowed_rule_names = self._resolve_active_instruction_rule_names(
            blk, maturity_override=maturity
        )
        scheduled_rule_names = self._scheduled_implementation_names
        names: set[str] = set()
        for optimizer in self.instruction_optimizers:
            if (
                maturity not in tuple(getattr(optimizer, "maturities", ()) or ())
                and not self._optimizer_has_scheduled_rule(optimizer)
            ):
                continue
            for rule in tuple(getattr(optimizer, "rules", ()) or ()):
                if getattr(rule, "plugin_services", None) is None:
                    continue
                name = self._rule_name(rule)
                if name not in allowed_rule_names and name not in scheduled_rule_names:
                    continue
                if (
                    maturity not in tuple(getattr(rule, "maturities", ()) or ())
                    and name not in scheduled_rule_names
                ):
                    continue
                names.add(name)
        return frozenset(names)

    def _run_external_provider_instruction(
        self,
        blk: ida_hexrays.mblock_t,
        ins: ida_hexrays.minsn_t,
        provider_rule_names: frozenset[str],
    ) -> bool:
        """Run only scope-authorized plugin rules from the GLBOPT bridge."""

        scheduled_rule_names = (
            self._scheduled_implementation_names & provider_rule_names
        )
        maturity = int(getattr(getattr(blk, "mba", None), "maturity", -1))
        provider_optimizers = tuple(
            optimizer
            for optimizer in self.instruction_optimizers
            if (
                maturity in tuple(getattr(optimizer, "maturities", ()) or ())
                or self._optimizer_has_scheduled_rule(optimizer)
            )
            and any(
                getattr(rule, "plugin_services", None) is not None
                and self._rule_name(rule) in provider_rule_names
                for rule in tuple(getattr(optimizer, "rules", ()) or ())
            )
        )
        fact_view_binders: list[object] = []
        self._clear_pending_provider_state()
        try:
            with native_mba_callback_scope():
                fact_view_binders = self._bind_validated_fact_view_for_callback(blk)
                optimization_performed = self.optimize(
                    blk,
                    ins,
                    contextual_anchor_ins=ins,
                    allowed_rule_names_override=provider_rule_names,
                    scheduled_rule_names_override=scheduled_rule_names,
                    optimizers_override=provider_optimizers,
                    maturity_override=maturity,
                    analyze_on_abstain=False,
                )
                if not optimization_performed:
                    visitor = self.instruction_visitor
                    visitor.blk = blk
                    attributes = {
                        "_contextual_anchor_ins": ins,
                        "_allowed_rule_names_override": provider_rule_names,
                        "_scheduled_rule_names_override": scheduled_rule_names,
                        "_optimizers_override": provider_optimizers,
                        "_maturity_override": maturity,
                        "_analyze_on_abstain": False,
                    }
                    previous = {
                        name: (hasattr(visitor, name), getattr(visitor, name, None))
                        for name in attributes
                    }
                    for name, value in attributes.items():
                        setattr(visitor, name, value)
                    try:
                        optimization_performed = bool(ins.for_all_insns(visitor))
                    finally:
                        for name, (existed, value) in previous.items():
                            if existed:
                                setattr(visitor, name, value)
                            else:
                                delattr(visitor, name)
                if optimization_performed:
                    ins.optimize_solo()
                    blk.mark_lists_dirty()
                    safe_verify(blk.mba, "rewriting", logger_func=optimizer_logger.error)
                return bool(optimization_performed)
        finally:
            self._clear_pending_provider_state()
            for binder, previous in reversed(fact_view_binders):
                try:
                    binder(previous)
                except Exception:
                    optimizer_logger.debug(
                        "failed to clear validated fact view after provider bridge",
                        exc_info=True,
                    )

    def run_external_provider_mba_cycle(
        self, mba: ida_hexrays.mbl_array_t
    ) -> bool:
        """Bridge a GLBOPT boundary into block-scoped installed callbacks."""

        if int(getattr(mba, "maturity", -1)) != int(ida_hexrays.MMAT_GLBOPT2):
            return False
        quantity = int(getattr(mba, "qty", 0) or 0)
        if quantity <= 0:
            return False
        first_block = mba.get_mblock(0)
        if first_block is None:
            return False
        provider_rule_names = self._active_external_provider_rule_names(first_block)
        if not provider_rule_names:
            return False
        graph = _external_provider_graph_fingerprint(mba)
        if graph is None:
            return False
        graph_fingerprint, block_occurrences = graph
        for serial in range(quantity):
            block = mba.get_mblock(serial)
            if block is not None and self.run_external_provider_block_cycle(
                block,
                graph_fingerprint=graph_fingerprint,
                block_occurrence=block_occurrences[serial],
                provider_rule_names=provider_rule_names,
            ):
                return True
        return False

    def configure_validated_fact_view_provider(self, provider) -> None:
        """Install the callback-local validated fact-view provider."""
        if provider is not None and not callable(provider):
            raise TypeError("validated fact view provider must be callable or None")
        self._validated_fact_view_provider = provider

    def mba_observation_context(
        self,
        blk: ida_hexrays.mblock_t,
        ins: ida_hexrays.minsn_t,
        plugin_identity: object,
    ) -> MbaObservationContext | None:
        """Build callback-local portable identity for one MBA instruction."""
        try:
            mba = getattr(blk, "mba", None)
            lifecycle = getattr(self, "_decompilation_lifecycle", None)
            if mba is None or lifecycle is None:
                return None
            function_ea = int(getattr(mba, "entry_ea", 0) or 0)
            maturity = ida_maturity_to_ir(int(getattr(mba, "maturity", -1)))
            function_identity = lifecycle.current_function_execution_identity(
                function_ea, maturity
            )
            instruction_ea = _valid_native_ea(getattr(ins, "ea", None))
            if instruction_ea is None:
                return None
            block_serial = getattr(blk, "serial", None)
            block_ea = _block_ea_anchor(blk, ins) if block_serial is not None else None
            return MbaObservationContext(
                function_identity=function_identity,
                plugin_identity=plugin_identity,
                instruction_ea=instruction_ea,
                block_serial=block_serial,
                block_ea=block_ea,
            )
        except Exception:
            optimizer_logger.debug(
                "failed to construct callback-local MBA observation context",
                exc_info=True,
            )
            return None

    def _observation_context_for_rule(
        self,
        rule: object,
        blk: ida_hexrays.mblock_t,
        contextual_anchor_ins: ida_hexrays.minsn_t,
    ) -> MbaObservationContext | None:
        """Construct context lazily for one bound plugin rule."""
        services = getattr(rule, "plugin_services", None)
        if services is None:
            return None
        identity = getattr(services, "plugin", None)
        if identity is None:
            return None
        return self.mba_observation_context(blk, contextual_anchor_ins, identity)

    def _clear_pending_provider_state(self) -> None:
        """Finalize and clear any child state left by an interrupted callback."""
        seen: set[int] = set()
        children = tuple(getattr(self, "instruction_optimizers", ()))
        analyzer = getattr(self, "analyzer", None)
        if analyzer is not None:
            children += (analyzer,)
        for optimizer in children:
            if id(optimizer) in seen:
                continue
            seen.add(id(optimizer))
            pending = getattr(optimizer, "has_provider_state", None)
            if pending is not None and not pending():
                continue
            clear = getattr(optimizer, "clear_pending_provider_observation", None)
            if not callable(clear):
                continue
            try:
                clear()
            except Exception:
                optimizer_logger.debug(
                    "failed to clear child provider observation state",
                    exc_info=True,
                )

    def add_rule(self, rule: InstructionOptimizationRule):
        # optimizer_log.info("Trying to add rule {0}".format(rule))
        for ins_optimizer in self.instruction_optimizers:
            ins_optimizer.add_rule(rule)
        self.analyzer.add_rule(rule)
        self._invalidate_residual_admission_cache()

    def replace_rules(self, rules) -> None:
        """Install a project candidate rule set while preserving manager identity."""

        for ins_optimizer in self.instruction_optimizers:
            reset_rules = getattr(ins_optimizer, "reset_rules", None)
            if callable(reset_rules):
                reset_rules()
            else:
                ins_optimizer.rules.clear()
        reset_analyzer_rules = getattr(self.analyzer, "reset_rules", None)
        if callable(reset_analyzer_rules):
            reset_analyzer_rules()
        else:
            self.analyzer.rules.clear()
        for rule in rules:
            self.add_rule(rule)
        self._invalidate_residual_admission_cache()

    @staticmethod
    def _capture_child_runtime_state(
        optimizer: object,
    ) -> _InstructionChildRuntimeState:
        """Capture the known mutable stores of one child optimizer."""

        rules_store = getattr(optimizer, "rules", None)
        rules_by_object = getattr(rules_store, "_rules", None)
        if not isinstance(rules_by_object, dict):
            raise TypeError(
                "instruction optimizer child does not expose the production "
                "ordered rule store"
            )

        pattern_storage_present = hasattr(optimizer, "pattern_storage")
        indexed_storage_present = hasattr(optimizer, "_indexed_storage")
        allowed_root_opcodes_store = getattr(optimizer, "_allowed_root_opcodes", None)
        if allowed_root_opcodes_store is not None and not isinstance(
            allowed_root_opcodes_store, set
        ):
            raise TypeError(
                "instruction optimizer root-opcode store has an unsupported type"
            )
        structural_rules_store = getattr(
            optimizer, "_structural_rules_by_root_opcode", None
        )
        if structural_rules_store is not None and not isinstance(
            structural_rules_store, dict
        ):
            raise TypeError(
                "instruction optimizer structural-rule store has an unsupported type"
            )
        structural_rules = None
        if structural_rules_store is not None:
            structural_rules = tuple(
                (int(opcode), tuple(rules))
                for opcode, rules in structural_rules_store.items()
            )
        canonical_fallback_rules_store = getattr(
            optimizer, "_canonical_fallback_rules_by_root_shape", None
        )
        if canonical_fallback_rules_store is not None and not isinstance(
            canonical_fallback_rules_store, dict
        ):
            raise TypeError(
                "instruction optimizer canonical fallback store has an unsupported type"
            )
        canonical_fallback_rules = None
        if canonical_fallback_rules_store is not None:
            canonical_fallback_rules = tuple(
                (shape, tuple(rules))
                for shape, rules in canonical_fallback_rules_store.items()
            )
        rule_registration_order_store = getattr(optimizer, "_rule_registration_order", None)
        if rule_registration_order_store is not None and not isinstance(
            rule_registration_order_store, dict
        ):
            raise TypeError("instruction optimizer registration order is not a dict")
        canonical_registration_order_store = getattr(
            optimizer, "_canonical_fallback_registration_order", None
        )
        if canonical_registration_order_store is not None and not isinstance(
            canonical_registration_order_store, list
        ):
            raise TypeError("instruction optimizer canonical registration order is not a list")
        has_patternless_rule = getattr(optimizer, "_has_patternless_rule", None)
        if has_patternless_rule is not None and not isinstance(
            has_patternless_rule, bool
        ):
            raise TypeError(
                "instruction optimizer patternless-rule marker has an unsupported type"
            )
        generation = getattr(optimizer, "_generation", None)
        if generation is not None and not isinstance(generation, int):
            raise TypeError("instruction optimizer generation has an unsupported type")
        return _InstructionChildRuntimeState(
            optimizer=optimizer,
            rules_store=rules_store,
            rules=tuple(rules_by_object),
            pattern_storage_present=pattern_storage_present,
            pattern_storage=getattr(optimizer, "pattern_storage", None),
            indexed_storage_present=indexed_storage_present,
            indexed_storage=getattr(optimizer, "_indexed_storage", None),
            allowed_root_opcodes_store=allowed_root_opcodes_store,
            allowed_root_opcodes=(
                None
                if allowed_root_opcodes_store is None
                else frozenset(allowed_root_opcodes_store)
            ),
            structural_rules_store=structural_rules_store,
            structural_rules=structural_rules,
            has_patternless_rule=has_patternless_rule,
            compiled_view=getattr(optimizer, "_compiled_view", None),
            generation=generation,
            canonical_fallback_rules_store=canonical_fallback_rules_store,
            canonical_fallback_rules=canonical_fallback_rules,
            rule_registration_order_store=rule_registration_order_store,
            rule_registration_order=(
                None if rule_registration_order_store is None
                else tuple(rule_registration_order_store.items())
            ),
            canonical_registration_order_store=canonical_registration_order_store,
            canonical_registration_order=(
                None if canonical_registration_order_store is None
                else tuple(canonical_registration_order_store)
            ),
        )

    def capture_runtime_state(self) -> InstructionOptimizerRuntimeState:
        """Capture the adapter state that live activation can mutate."""

        active_rule_names_store = getattr(
            self, "_active_instruction_rule_names_by_maturity", None
        )
        if not isinstance(active_rule_names_store, dict):
            raise TypeError("instruction adapter active-rule cache is not a dict")
        instruction_optimizers_store = getattr(self, "instruction_optimizers", None)
        active_optimizers_store = getattr(self, "_active_optimizers", None)
        if not isinstance(instruction_optimizers_store, list):
            raise TypeError("instruction adapter optimizer worklist is not a list")
        if not isinstance(active_optimizers_store, list):
            raise TypeError("instruction adapter active worklist is not a list")
        children: list[_InstructionChildRuntimeState] = []
        seen: set[int] = set()
        for optimizer in (*instruction_optimizers_store, self.analyzer):
            if id(optimizer) in seen:
                continue
            seen.add(id(optimizer))
            children.append(self._capture_child_runtime_state(optimizer))
        return InstructionOptimizerRuntimeState(
            execution_scope_service=self._execution_scope_service,
            execution_scope_project_name=self._execution_scope_project_name,
            execution_scope_idb_key=self._execution_scope_idb_key,
            execution_scope_func_ea=self._execution_scope_func_ea,
            current_maturity=self.current_maturity,
            current_blk_serial=self.current_blk_serial,
            generate_z3_code=self.generate_z3_code,
            dump_intermediate_microcode=self.dump_intermediate_microcode,
            decompilation_lifecycle=self._decompilation_lifecycle,
            fact_consumer_callback=self._fact_consumer_callback,
            validated_fact_view_provider=self._validated_fact_view_provider,
            run_later_scheduler=self._run_later_scheduler,
            active_rule_names_store=active_rule_names_store,
            active_rule_names_by_maturity={
                int(maturity): frozenset(rule_names)
                for maturity, rule_names in active_rule_names_store.items()
            },
            residual_admission_cache_key=self._residual_admission_cache_key,
            residual_admission_cache_value=bool(self._residual_admission_cache_value),
            scheduled_stage_identities=frozenset(self._scheduled_stage_identities),
            scheduled_implementation_names=frozenset(
                self._scheduled_implementation_names
            ),
            instruction_optimizers_store=instruction_optimizers_store,
            instruction_optimizers=tuple(instruction_optimizers_store),
            active_optimizers_store=active_optimizers_store,
            active_optimizers=tuple(active_optimizers_store),
            analyzer=self.analyzer,
            children=tuple(children),
        )

    @staticmethod
    def _restore_child_runtime_state(
        snapshot: _InstructionChildRuntimeState,
    ) -> None:
        """Restore one child without inspecting or deleting unknown fields."""

        optimizer = snapshot.optimizer
        rules_store = snapshot.rules_store
        rules_by_object = getattr(rules_store, "_rules", None)
        if not isinstance(rules_by_object, dict):
            raise TypeError("instruction child rule store cannot be restored")
        # Fact views are callback-local and must never survive a runtime
        # restoration. Clear both rules currently attached to this child and
        # rules captured in the snapshot before replacing the ordered store.
        clear_view = getattr(optimizer, "bind_validated_fact_view", None)
        if callable(clear_view):
            clear_view(None)
        for rule in (*tuple(rules_by_object), *snapshot.rules):
            rule_clear = getattr(rule, "bind_validated_fact_view", None)
            if callable(rule_clear):
                rule_clear(None)
        if getattr(optimizer, "rules", None) is not rules_store:
            optimizer.rules = rules_store
        # Rebuild through registration so derived dispatch participants match
        # the restored catalogue, including provider cleanup capabilities.
        rules_store.clear()
        for rule in snapshot.rules:
            rules_store.add(rule)

        if snapshot.pattern_storage_present != hasattr(optimizer, "pattern_storage"):
            raise RuntimeError("instruction child pattern storage shape changed")
        if snapshot.pattern_storage_present:
            optimizer.pattern_storage = snapshot.pattern_storage
        if snapshot.indexed_storage_present != hasattr(optimizer, "_indexed_storage"):
            raise RuntimeError("instruction child indexed storage shape changed")
        if snapshot.indexed_storage_present:
            optimizer._indexed_storage = snapshot.indexed_storage

        if snapshot.allowed_root_opcodes_store is not None:
            optimizer._allowed_root_opcodes = snapshot.allowed_root_opcodes_store
            current = snapshot.allowed_root_opcodes_store
            current.clear()
            current.update(snapshot.allowed_root_opcodes or ())
        if snapshot.structural_rules_store is not None:
            optimizer._structural_rules_by_root_opcode = snapshot.structural_rules_store
            current_structural = snapshot.structural_rules_store
            current_structural.clear()
            current_structural.update(
                {
                    opcode: list(rules)
                    for opcode, rules in (snapshot.structural_rules or ())
                }
            )
        canonical_store = getattr(snapshot, "canonical_fallback_rules_store", None)
        if canonical_store is not None:
            optimizer._canonical_fallback_rules_by_root_shape = canonical_store
            canonical_store.clear()
            canonical_store.update(
                {
                    shape: list(rules)
                    for shape, rules in (
                        getattr(snapshot, "canonical_fallback_rules", None) or ()
                    )
                }
            )
        if snapshot.has_patternless_rule is not None:
            optimizer._has_patternless_rule = snapshot.has_patternless_rule
        order_store = snapshot.rule_registration_order_store
        if order_store is not None:
            optimizer._rule_registration_order = order_store
            order_store.clear()
            order_store.update(snapshot.rule_registration_order or ())
        canonical_order_store = snapshot.canonical_registration_order_store
        if canonical_order_store is not None:
            optimizer._canonical_fallback_registration_order = canonical_order_store
            canonical_order_store[:] = snapshot.canonical_registration_order or ()
        if hasattr(optimizer, "_compiled_view"):
            optimizer._compiled_view = snapshot.compiled_view
        if snapshot.generation is not None:
            optimizer._generation = snapshot.generation

    def restore_runtime_state(
        self,
        snapshot: InstructionOptimizerRuntimeState,
    ) -> None:
        """Restore a state captured by :meth:`capture_runtime_state`."""

        if not isinstance(snapshot, InstructionOptimizerRuntimeState):
            raise TypeError("unsupported instruction adapter runtime snapshot")
        if not isinstance(snapshot.instruction_optimizers_store, list):
            raise TypeError("instruction adapter optimizer store cannot be restored")
        if not isinstance(snapshot.active_optimizers_store, list):
            raise TypeError("instruction adapter active store cannot be restored")
        if not isinstance(snapshot.active_rule_names_store, dict):
            raise TypeError("instruction adapter active-rule store cannot be restored")

        # Clear transient fact views from the currently live children before
        # replacing the worklist. This also handles children/rules detached
        # since the snapshot was captured.
        current_children_list: list[object] = []
        seen_children: set[int] = set()
        for optimizer in (*self.instruction_optimizers, self.analyzer):
            if id(optimizer) in seen_children:
                continue
            seen_children.add(id(optimizer))
            current_children_list.append(optimizer)
        for optimizer in current_children_list:
            clear_view = getattr(optimizer, "bind_validated_fact_view", None)
            if callable(clear_view):
                clear_view(None)
            for rule in getattr(getattr(optimizer, "rules", None), "_rules", {}):
                rule_clear = getattr(rule, "bind_validated_fact_view", None)
                if callable(rule_clear):
                    rule_clear(None)

        self.instruction_optimizers = snapshot.instruction_optimizers_store
        self.instruction_optimizers[:] = snapshot.instruction_optimizers
        self._optimizer_context_capabilities = {}
        self._active_optimizers = snapshot.active_optimizers_store
        self._active_optimizers[:] = snapshot.active_optimizers
        self.analyzer = snapshot.analyzer
        self._execution_scope_service = snapshot.execution_scope_service
        self._execution_scope_project_name = snapshot.execution_scope_project_name
        self._execution_scope_idb_key = snapshot.execution_scope_idb_key
        self._execution_scope_func_ea = snapshot.execution_scope_func_ea
        self.current_maturity = snapshot.current_maturity
        self.current_blk_serial = snapshot.current_blk_serial
        self.generate_z3_code = snapshot.generate_z3_code
        self.dump_intermediate_microcode = snapshot.dump_intermediate_microcode
        self._decompilation_lifecycle = snapshot.decompilation_lifecycle
        self._fact_consumer_callback = snapshot.fact_consumer_callback
        self._validated_fact_view_provider = snapshot.validated_fact_view_provider
        self._run_later_scheduler = snapshot.run_later_scheduler
        self._active_instruction_rule_names_by_maturity = (
            snapshot.active_rule_names_store
        )
        snapshot.active_rule_names_store.clear()
        snapshot.active_rule_names_store.update(
            {
                maturity: frozenset(rule_names)
                for maturity, rule_names in snapshot.active_rule_names_by_maturity.items()
            }
        )
        self._residual_admission_cache_key = snapshot.residual_admission_cache_key
        self._residual_admission_cache_value = snapshot.residual_admission_cache_value
        self._scheduled_stage_identities = snapshot.scheduled_stage_identities
        self._scheduled_implementation_names = snapshot.scheduled_implementation_names
        # Native block wrappers belong to the live callback graph and must not
        # cross project/runtime restoration boundaries.
        self._external_provider_block_cycles = {}
        self._forget_quiet_attempts()
        for child in snapshot.children:
            self._restore_child_runtime_state(child)

    def _invalidate_residual_admission_cache(self) -> None:
        """Discard the maturity-local fast-tier admission decision."""

        self._residual_admission_cache_key = None
        self._residual_admission_cache_value = False
        self._residual_rules = {}
        self._forget_quiet_attempts()

    def _forget_quiet_attempts(self) -> None:
        """Forget attempts that found nothing, because the rules may differ."""

        quiet_attempts = getattr(self, "_quiet_attempts", None)
        if quiet_attempts is not None:
            quiet_attempts.clear()

    def reset_cycle_detection(self) -> None:
        """Clear all rewrite-cycle state for a new decompilation session."""

        self.reset_maturity_cycle_detection()
        self._forget_quiet_attempts()
        cycle_receipts = getattr(self, "_cycle_receipts", None)
        if cycle_receipts is not None:
            cycle_receipts.clear()
        generated_abstentions = getattr(
            self,
            "_generated_identity_abstention_sessions",
            None,
        )
        if generated_abstentions is not None:
            generated_abstentions.clear()

    def reset_maturity_cycle_detection(self) -> None:
        """Clear maturity-local history while preserving session receipts.

        Hex-Rays may renumber or restructure instructions between maturities,
        so local state-revisit history cannot cross that boundary.  A receipt
        for an exact native site, input fingerprint, producer, and catalogue
        generation can cross it safely until the session ends.
        """
        self._rewrite_seen.clear()
        quarantined_by_site = getattr(self, "_cycle_quarantined_rule_names", None)
        if quarantined_by_site is not None:
            quarantined_by_site.clear()

    @staticmethod
    def _optimizer_cycle_generation(optimizer: object) -> int | None:
        generation = getattr(optimizer, "_generation", None)
        try:
            return None if generation is None else int(generation)
        except (TypeError, ValueError):
            return None

    @classmethod
    def _cycle_receipt_scope_key(
        cls,
        *,
        func_ea: int,
        ins_ea: int,
        optimizer: object,
    ) -> tuple[int, int, str, int | None]:
        return (
            int(func_ea),
            int(ins_ea),
            str(getattr(optimizer, "name", optimizer.__class__.__name__)),
            cls._optimizer_cycle_generation(optimizer),
        )

    def reset_external_provider_cycle_sessions(self) -> None:
        """Drop transient provider snapshots at a new top-level owner boundary."""

        self._external_provider_block_cycles = {}

    def finish_external_provider_cycle_session(self, session_id: str) -> None:
        """Prune one completed session while preserving active outer sessions."""

        session_id = str(session_id)
        cycles = getattr(self, "_external_provider_block_cycles", None)
        if not isinstance(cycles, dict):
            self._external_provider_block_cycles = {}
            return
        for scope in tuple(cycles):
            if scope[0] == session_id:
                del cycles[scope]

    def reset_run_later_state(self) -> None:
        self._scheduled_stage_identities = frozenset()
        self._scheduled_implementation_names = frozenset()
        self._invalidate_residual_admission_cache()
        scheduler = self._run_later_scheduler
        if scheduler is not None:
            reset_all = getattr(scheduler, "reset_all", None)
            if callable(reset_all):
                reset_all()

    def _ir_maturity_for(self, maturity: int):
        try:
            return ida_maturity_to_ir(int(maturity))
        except ValueError:
            optimizer_logger.debug(
                "run_later scheduler skipped unsupported instruction maturity %s",
                maturity_to_string(int(maturity)),
            )
            return None

    def _current_ir_maturity(self):
        if self.current_maturity is None:
            return None
        return self._ir_maturity_for(int(self.current_maturity))

    def _drain_run_later_for_maturity(self, mba: ida_hexrays.mbl_array_t) -> None:
        self._scheduled_stage_identities = frozenset()
        self._scheduled_implementation_names = frozenset()
        self._invalidate_residual_admission_cache()
        scheduler = self._run_later_scheduler
        if scheduler is None or self.current_maturity is None:
            return
        current_ir_maturity = self._current_ir_maturity()
        if current_ir_maturity is None:
            return
        drain = getattr(scheduler, "drain", None)
        if not callable(drain):
            return
        func_ea = int(getattr(mba, "entry_ea", 0) or 0)
        if func_ea == 0:
            return
        pending = drain(
            func_ea=func_ea,
            current_maturity=current_ir_maturity,
            domain=_RUN_LATER_DOMAIN_OPTIMIZER_RULE,
        )
        if not pending:
            return
        identities = frozenset(
            ExecutionStageIdentity(
                pass_id=str(item.pass_id),
                stage_id=str(item.stage_id),
            )
            for item in pending
            if getattr(item, "stage_id", None)
        )
        service = self._execution_scope_service
        if service is None:
            return
        stages = service.scheduled_stages(
            identities=identities,
            func_ea=func_ea,
            pipeline=ExecutionPipeline.INSTRUCTION,
        )
        self._scheduled_stage_identities = identities
        self._scheduled_implementation_names = frozenset(
            self._rule_name(stage.implementation) for stage in stages
        )
        if self._scheduled_stage_identities:
            optimizer_logger.info(
                "run_later scheduler activated instruction stages at %s for "
                "function %#x: %s",
                maturity_to_string(int(self.current_maturity)),
                func_ea,
                sorted(
                    f"{identity.pass_id}/{identity.stage_id}"
                    for identity in self._scheduled_stage_identities
                ),
            )

    def _record_run_later_requests(self, rule, maturity: int) -> None:
        drain_requests = getattr(rule, "drain_run_later_requests", None)
        if not callable(drain_requests):
            return
        requests = drain_requests()
        if not requests:
            return
        scheduler = self._run_later_scheduler
        current_ir_maturity = self._ir_maturity_for(int(maturity))
        if scheduler is None or current_ir_maturity is None:
            optimizer_logger.debug(
                "discarding %d instruction run_later request(s) for %s: "
                "scheduler unavailable",
                len(requests),
                self._rule_name(rule),
            )
            return
        request_method = getattr(scheduler, "request", None)
        if not callable(request_method):
            return
        func_ea = int(self._execution_scope_func_ea)
        if func_ea <= 0:
            return
        service = self._execution_scope_service
        if service is None:
            return
        identity = service.identity_for_implementation(
            rule,
            pipeline=ExecutionPipeline.INSTRUCTION,
        )
        if identity is None:
            optimizer_logger.warning(
                "discarding instruction run_later for unconfigured implementation %s",
                self._rule_name(rule),
            )
            return
        for request in requests:
            accepted = request_method(
                func_ea=func_ea,
                pass_id=identity.pass_id,
                stage_id=identity.stage_id,
                current_maturity=current_ir_maturity,
                run_later=request,
                domain=_RUN_LATER_DOMAIN_OPTIMIZER_RULE,
            )
            if accepted:
                optimizer_logger.debug(
                    "scheduled instruction run_later for %s/%s at %s (func=%#x)",
                    identity.pass_id,
                    identity.stage_id,
                    getattr(request, "at", "?"),
                    func_ea,
                )

    def _capture_callback_nop_sites(
        self,
        block: object,
    ) -> tuple[LiveNopSite, ...] | None:
        """Capture GLBOPT2 NOP sites only when diagnostics are installed."""
        if self._fact_consumer_callback is None or not nop_records_are_read():
            return None
        mba = _callback_mba(block)
        if int(
            getattr(mba, "maturity", -1)
        ) < int(ida_hexrays.MMAT_GLBOPT2):
            return None
        try:
            return capture_block_nop_sites(block)
        except Exception:
            optimizer_logger.debug(
                "failed to capture pre-instruction-callback NOP sites",
                exc_info=True,
            )
            return None

    def _report_callback_nop_delta(
        self,
        block: object,
        *,
        before: tuple[LiveNopSite, ...] | None,
        callback_result: int | bool | None,
        exception_name: str | None = None,
    ) -> None:
        """Persist instruction-callback NOP deltas without changing behavior."""
        if before is None or self._fact_consumer_callback is None:
            return
        try:
            mba = _callback_mba(block)
            optimizer_name = str(
                getattr(
                    self._last_optimizer_tried,
                    "name",
                    self._last_optimizer_tried or "instruction_optimizer",
                )
            )
            maturity_value = getattr(mba, "maturity", self.current_maturity)
            records = build_callback_nop_delta_records(
                before=before,
                after=capture_block_nop_sites(block),
                callback_kind="optinsn_callback",
                callback_name=optimizer_name,
                callback_result=(
                    None if callback_result is None else int(callback_result)
                ),
                maturity=maturity_to_string(maturity_value),
                exception_name=exception_name,
            )
            if records:
                self._fact_consumer_callback(
                    int(getattr(mba, "entry_ea", 0) or 0),
                    records,
                )
        except Exception:
            optimizer_logger.debug(
                "failed to persist instruction callback NOP delta",
                exc_info=True,
            )

    def _build_instruction_commit_context(
        self,
        blk: object | None,
        ins: object,
        optflags: int,
    ) -> InstructionCommitContext:
        """Capture callback context once, including the SDK optimization flags."""
        if isinstance(optflags, bool) or not isinstance(optflags, int):
            raise TypeError("optflags must be an integer")
        mba = _callback_mba(blk)
        has_block = blk is not None and mba is not None
        try:
            function_ea = int(getattr(mba, "entry_ea", 0) or 0) if has_block else 0
        except (TypeError, ValueError):
            function_ea = 0
        try:
            maturity = (
                int(
                    getattr(mba, "maturity", getattr(self, "current_maturity", -1))
                    or 0
                )
                if has_block
                else int(getattr(self, "current_maturity", -1) or -1)
            )
        except (TypeError, ValueError):
            maturity = -1
        capabilities = _callback_capabilities(
            has_block, has_block and not (optflags & _OPTI_NO_LDXOPT)
        )
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        generation = 0
        generation_getter = getattr(lifecycle, "current_mba_generation", None)
        if callable(generation_getter):
            try:
                generation = int(generation_getter(function_ea=function_ea))
            except Exception:
                generation = 0
        context = InstructionCommitContext.from_live(
            ins,
            blk,
            function_ea=function_ea,
            maturity=maturity,
            generation=generation,
            capabilities=capabilities,
        )
        # ``InstructionCommitContext`` intentionally contains only the stable
        # Task 2 contract. Keep the ABI value alongside it for adapter tests
        # and for the nested visitor, without retaining SDK arguments in the
        # native candidate or journal payload.
        self._active_instruction_optflags = int(optflags)
        self._last_instruction_context = context
        return context

    def _instruction_commit_context_for(
        self,
        blk: object | None,
        ins: object,
    ) -> InstructionCommitContext:
        active = getattr(self, "_active_instruction_commit_context", None)
        if active is not None and active.block is blk and active.instruction is ins:
            return active
        return self._build_instruction_commit_context(
            blk,
            ins,
            int(getattr(self, "_active_instruction_optflags", 0)),
        )

    def _record_cycle_quarantine(self, *args: object) -> None:
        """Port committer cycle notifications into quarantine and session receipts.

        The committer invokes this after it has rolled the candidate back, so
        the instruction in ``_last_instruction_context`` is again the exact
        input that closed the cycle.  Preserve that fingerprint across
        maturities for this optimizer catalogue generation, while keeping the
        mutable site quarantine maturity-local.

        One native address can hold several copies of an instruction. Rewriting
        the second copy repeats an earlier result without closing a loop, so
        only an input that an earlier rewrite here produced is a proven cycle.
        """
        if len(args) != 2:
            return
        key, producer = args
        if not isinstance(key, tuple) or not producer:
            return
        try:
            if len(key) >= 4 and key[2] == "object":
                context = getattr(self, "_last_instruction_context", None)
                site_key = (
                    int(key[0]),
                    int(key[1]),
                    int(getattr(getattr(context, "instruction", None), "ea", key[3]) or key[3]),
                )
            else:
                site_key = (int(key[0]), int(key[1]), int(key[2]))
        except (TypeError, ValueError, IndexError):
            return
        quarantined = getattr(self, "_cycle_quarantined_rule_names", None)
        if quarantined is None:
            quarantined = defaultdict(set)
            self._cycle_quarantined_rule_names = quarantined
        quarantined.setdefault(site_key, set()).add(str(producer))

        context = getattr(self, "_last_instruction_context", None)
        optimizer = getattr(self, "_last_optimizer_tried", None)
        if context is None or optimizer is None:
            return
        try:
            func_ea = int(context.epoch.function_ea)
            input_fingerprint = int(hash_minsn(context.instruction, func_ea))
            receipt_scope_key = self._cycle_receipt_scope_key(
                func_ea=func_ea,
                ins_ea=site_key[2],
                optimizer=optimizer,
            )
        except (AttributeError, TypeError, ValueError):
            return
        rewrite_results = (getattr(self, "_rewrite_seen", None) or {}).get(key, ())
        if input_fingerprint not in rewrite_results:
            return
        cycle_receipts = getattr(self, "_cycle_receipts", None)
        if cycle_receipts is None:
            cycle_receipts = {}
            self._cycle_receipts = cycle_receipts
        cycle_receipts.setdefault(receipt_scope_key, {}).setdefault(
            input_fingerprint,
            set(),
        ).add(str(producer))

    def _poison_instruction_generation(self, error: BaseException) -> None:
        """Send native mutation failure to lifecycle poison authority, never cycle quarantine."""
        context = getattr(self, "_active_instruction_commit_context", None)
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        poison = getattr(lifecycle, "quarantine_native_mutation", None)
        if context is None or not callable(poison):
            return
        try:
            poison(
                function_ea=context.epoch.function_ea,
                reason=f"optinsn native mutation failure: {error}",
            )
        except Exception:
            optimizer_logger.exception("failed to poison instruction mutation generation")

    def _get_instruction_committer(self) -> HexRaysInstructionCommitter:
        committer = getattr(self, "_instruction_committer", None)
        if committer is None:
            committer = HexRaysInstructionCommitter(
                hash_minsn=hash_minsn,
                count_minsn_nodes=count_minsn_nodes,
                check_ins_mop_size_are_ok=check_ins_mop_size_are_ok,
                build_z3_equivalence_proof=build_z3_equivalence_proof,
                safe_verify=safe_verify,
                rewrite_history=getattr(self, "_rewrite_seen", None),
                producer_cycle_quarantine=self._record_cycle_quarantine,
                native_failure_quarantine=self._poison_instruction_generation,
                strict_proof_validator=make_committer_strict_proof_validator(
                    hash_minsn
                ),
            )
            self._instruction_committer = committer
        return committer

    def _commit_legacy_candidate(
        self,
        context: InstructionCommitContext,
        candidate: InstructionRewriteCandidate,
        optimizer: object,
    ) -> InstructionRewriteReceipt:
        receipt = self._get_instruction_committer().commit(context, candidate)
        self._last_instruction_receipt = receipt
        if receipt.committed:
            record_accepted = getattr(optimizer, "record_mutation_accepted", None)
            if callable(record_accepted):
                record_accepted()
            stats = getattr(self, "stats", None)
            if stats is not None:
                stats.record_optimizer_match(getattr(optimizer, "name", ""))
        else:
            record_rejected = getattr(optimizer, "record_mutation_rejected", None)
            if callable(record_rejected):
                record_rejected(receipt.reason.replace("-", "_"))
            stats = getattr(self, "stats", None)
            if receipt.reason == "expression-bloat" and stats is not None:
                stats.record_expression_bloat_rejected(
                    getattr(optimizer, "name", ""),
                    hex(int(getattr(context.instruction, "ea", 0) or 0)),
                )
            elif receipt.reason == "rewrite-cycle" and stats is not None:
                stats.record_cycle_detected(
                    getattr(optimizer, "name", ""),
                    hex(int(getattr(context.instruction, "ea", 0) or 0)),
                )
        return receipt

    def _bind_validated_fact_view_for_callback(
        self,
        blk: ida_hexrays.mblock_t,
    ) -> list[tuple[object, object]]:
        """Bind one lifecycle view to children for this callback only."""
        mba = getattr(blk, "mba", None)
        function_ea = int(getattr(mba, "entry_ea", 0) or 0)
        maturity = int(getattr(mba, "maturity", -1))
        provider = getattr(self, "_validated_fact_view_provider", None)
        view = None if provider is None else provider(function_ea, maturity)
        bound: list[tuple[object, object]] = []
        try:
            for optimizer in getattr(self, "instruction_optimizers", ()):
                binder = getattr(optimizer, "bind_validated_fact_view", None)
                if not callable(binder):
                    continue
                previous = getattr(optimizer, "validated_fact_view", None)
                bound.append((binder, previous))
                binder(view)
        except BaseException:
            for binder, previous in reversed(bound):
                try:
                    binder(previous)
                except Exception:
                    optimizer_logger.debug(
                        "failed to clear validated fact view after bind failure",
                        exc_info=True,
                    )
            raise
        return bound

    def func(self, *args: object) -> int | bool:
        if len(args) == 2:
            blk, ins = args
            optflags = 0
        elif len(args) == 3:
            blk, ins, optflags = args
        else:
            raise TypeError(
                "InstructionOptimizerManager.func() expects two or three arguments: "
                "(blk, ins) or (blk, ins, optflags)"
            )
        if isinstance(optflags, bool) or not isinstance(optflags, int):
            raise TypeError("optflags must be an integer")
        with native_mba_callback_scope():
            return self._func_with_native_mba_lease(blk, ins, optflags)

    def _func_with_native_mba_lease(
        self,
        blk: object | None,
        ins: object,
        optflags: int,
    ) -> int | bool:
        self._clear_pending_provider_state()
        build_context = getattr(self, "_build_instruction_commit_context", None)
        if callable(build_context):
            context = build_context(blk, ins, optflags)
        else:
            mba = _callback_mba(blk)
            has_block = mba is not None
            context = InstructionCommitContext.from_live(
                ins,
                blk,
                maturity=getattr(self, "current_maturity", -1),
                capabilities=NativeCallbackCapabilities(
                    block_context_available=has_block,
                    may_touch_neighboring_instructions=bool(
                        has_block and not (int(optflags) & _OPTI_NO_LDXOPT)
                    ),
                    may_mark_lists_dirty=has_block,
                    may_verify_mba=has_block,
                ),
            )
        previous_context = getattr(self, "_active_instruction_commit_context", None)
        previous_optflags = int(getattr(self, "_active_instruction_optflags", 0))
        self._last_instruction_receipt = None
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        mba = _callback_mba(blk)
        function_ea = context.epoch.function_ea
        try:
            journal_maturity = int(
                getattr(mba, "maturity", context.epoch.maturity)
                if mba is not None
                else context.epoch.maturity
            )
        except (TypeError, ValueError):
            journal_maturity = context.epoch.maturity
        observe_quarantine = (
            None
            if lifecycle is None
            else getattr(lifecycle, "observe_native_mutation_quarantine", None)
        )
        quarantined = callable(observe_quarantine) and observe_quarantine(
            function_ea=function_ea,
            maturity=journal_maturity,
            boundary=NativeMutationBoundary.OPTINSN,
        )
        if quarantined and native_mutation_quarantine_blocks(
            NativeMutationBoundary.OPTINSN
        ):
            # A poisoned generation voids d810's CFG authority, not its
            # instruction rewriting: this seam is handed the live block and
            # consumes no planned serial or identity binding. Stopping here
            # cost whole functions their remaining peephole/Z3/fold work for
            # a rejected stage they never depended on.
            return False
        self._active_instruction_commit_context = context
        self._active_instruction_optflags = int(optflags)
        # ``optinsn_t`` is a direct MBA mutation seam.  Record its observable
        # callback outcome under the manager-owned session, but never let a
        # journal failure alter the Hex-Rays callback contract.
        journal = None
        journal_attempt = None
        journal_session = None
        journal_instruction_ea = int(getattr(ins, "ea", 0) or 0)
        try:
            session = (
                None if lifecycle is None else lifecycle.current_session(function_ea)
            )
            journal = None if session is None else session.execution_journal
            if journal is not None:
                journal_session = session
            if journal is not None and bool(
                getattr(journal, "callback_detail_is_full", True)
            ):
                journal_attempt = journal.begin_attempt(
                    session.session_id,
                    parent_attempt_id=session.preanalysis_attempt_id,
                    stage_id=(
                        "optinsn_callback:"
                        f"maturity={journal_maturity}:"
                        f"insn=0x{journal_instruction_ea:X}"
                    ),
                    domain=ExecutionDomain.HOOK,
                )
        except Exception:
            optimizer_logger.debug(
                "execution journal: failed to begin optinsn callback attempt",
                exc_info=True,
            )
            journal = None
            journal_attempt = None
            journal_session = None
        callback_nop_sites = self._capture_callback_nop_sites(blk)
        callback_result: bool | None = None
        callback_exception_name: str | None = None
        fact_view_binders: list[object] = []
        try:
            fact_view_binders = (
                InstructionOptimizerManager._bind_validated_fact_view_for_callback(
                    self,
                    blk,
                )
                if blk is not None
                else []
            )
            if blk is not None and self.log_info_on_input(blk, ins):
                # An early-maturity gateway may have structurally changed the MBA. Do not
                # touch this callback's instruction pointer again; returning true
                # asks Hex-Rays to revisit optimization with fresh pointers.
                callback_result = True
                return callback_result
            try:
                optimization_performed = self.optimize(blk, ins)
                receipt = getattr(self, "_last_instruction_receipt", None)

                if not optimization_performed and receipt is None:
                    # ``minsn_t.for_all_insns`` does not populate the visitor's
                    # ``blk`` member (only the ``mba``/``mblock_t`` overloads do), so
                    # nested sub-instructions would otherwise be optimized with no
                    # block context.  Rules that resolve operands via block-local
                    # def-use scans (e.g. wide constant reconstruction for the
                    # magic-modulo rule) need the owning block, so set it explicitly.
                    self.instruction_visitor.blk = blk
                    # The minsn traversal callback also does not reliably expose
                    # the top-level instruction as ``topins``.  Bind it explicitly
                    # for this traversal so contextual def-use resolution remains
                    # anchored to the owner rather than to each nested candidate.
                    visitor = self.instruction_visitor
                    had_contextual_anchor = hasattr(visitor, "_contextual_anchor_ins")
                    previous_contextual_anchor = getattr(
                        visitor, "_contextual_anchor_ins", None
                    )
                    visitor._contextual_anchor_ins = ins
                    try:
                        for_all_insns = getattr(ins, "for_all_insns", None)
                        optimization_performed = (
                            for_all_insns(visitor)
                            if callable(for_all_insns)
                            else False
                        )
                    finally:
                        if had_contextual_anchor:
                            visitor._contextual_anchor_ins = previous_contextual_anchor
                        else:
                            del visitor._contextual_anchor_ins
                    receipt = getattr(self, "_last_instruction_receipt", None)

                    # A nested visitor can set the receipt after the top-level
                    # probe abstained. Reload it before translating callback
                    # outcome, otherwise a rejected nested proposal is falsely
                    # reported to Hex-Rays as a mutation.
                    receipt = getattr(self, "_last_instruction_receipt", None)

                callback_result = (
                    int(receipt.applied_count)
                    if receipt is not None
                    else optimization_performed
                )
                return callback_result
            except RuntimeError as error:
                callback_exception_name = type(error).__name__
                optimizer_logger.error(
                    "RuntimeError while optimizing ins {0} with {1}: {2}".format(
                        format_minsn_t(ins), self._last_optimizer_tried, error
                    )
                )
            except D810Exception as error:
                callback_exception_name = type(error).__name__
                optimizer_logger.error(
                    "D810Exception while optimizing ins {0} with {1}: {2}".format(
                        format_minsn_t(ins), self._last_optimizer_tried, error
                    )
                )
            callback_result = False
            return callback_result
        except Exception as error:
            callback_exception_name = type(error).__name__
            raise
        finally:
            self._clear_pending_provider_state()
            for binder, previous in reversed(fact_view_binders):
                try:
                    binder(previous)
                except Exception:
                    optimizer_logger.debug(
                        "failed to clear validated fact view after callback",
                        exc_info=True,
                    )
            self._report_callback_nop_delta(
                blk,
                before=callback_nop_sites,
                callback_result=callback_result,
                exception_name=callback_exception_name,
            )
            if journal is not None and journal_attempt is not None:
                try:
                    detail = {
                        "maturity": journal_maturity,
                        "instruction_ea": journal_instruction_ea,
                    }
                    receipt = getattr(self, "_last_instruction_receipt", None)
                    if receipt is not None:
                        detail.update(receipt.primitive_fields())
                    if callback_exception_name is not None:
                        journal.advance(
                            journal_attempt,
                            status=ExecutionAttemptStatus.FAILED,
                            reason_code=callback_exception_name,
                            details=detail,
                        )
                    elif receipt is not None and not receipt.committed:
                        journal.advance(
                            journal_attempt,
                            status=ExecutionAttemptStatus.ABSTAINED,
                            reason_code=receipt.reason,
                            details=detail,
                        )
                    elif callback_result:
                        effect = ExecutionEffectRef(
                            kind="mba_instruction_edit",
                            ref_id=(
                                f"maturity={journal_maturity}:"
                                f"insn=0x{journal_instruction_ea:X}"
                            ),
                            detail=detail,
                        )
                        journal.advance(
                            journal_attempt,
                            status=ExecutionAttemptStatus.COMPLETED,
                            effect_refs=(effect,),
                            details=detail,
                        )
                        mutation_attempt = journal.begin_attempt(
                            journal_session.session_id,
                            parent_attempt_id=journal_attempt.attempt_id,
                            stage_id=(
                                "mba_mutation:optinsn:"
                                f"maturity={journal_maturity}:"
                                f"insn=0x{journal_instruction_ea:X}"
                            ),
                            domain=ExecutionDomain.MUTATION,
                        )
                        journal.advance(
                            mutation_attempt,
                            status=ExecutionAttemptStatus.COMPLETED,
                            effect_refs=(effect,),
                            details=detail,
                        )
                    else:
                        journal.advance(
                            journal_attempt,
                            status=ExecutionAttemptStatus.ABSTAINED,
                            reason_code="no_instruction_change",
                            details=detail,
                        )
                except Exception:
                    optimizer_logger.debug(
                        "execution journal: failed to record optinsn callback outcome",
                        exc_info=True,
                    )
            elif journal is not None and journal_session is not None:
                try:
                    detail = {
                        "maturity": journal_maturity,
                        "instruction_ea": journal_instruction_ea,
                    }
                    receipt = getattr(self, "_last_instruction_receipt", None)
                    if receipt is not None:
                        detail.update(receipt.primitive_fields())
                    callback_stage = (
                        "optinsn_callback:"
                        f"maturity={journal_maturity}:"
                        f"insn=0x{journal_instruction_ea:X}"
                    )
                    if callback_exception_name is not None:
                        journal.record_terminal_attempts(
                            journal_session.session_id,
                            parent_attempt_id=journal_session.preanalysis_attempt_id,
                            records=(
                                TerminalExecutionAttempt(
                                    stage_id=callback_stage,
                                    domain=ExecutionDomain.HOOK,
                                    status=ExecutionAttemptStatus.FAILED,
                                    reason_code=callback_exception_name,
                                    details=detail,
                                ),
                            ),
                        )
                    elif receipt is not None and not receipt.committed:
                        journal.summarize_callback_abstention(
                            journal_session.session_id,
                            parent_attempt_id=journal_session.preanalysis_attempt_id,
                            callback_kind="optinsn",
                            stage_id="instruction_optimizer",
                            maturity=str(journal_maturity),
                            reason_code=receipt.reason,
                        )
                    elif callback_result:
                        effect = ExecutionEffectRef(
                            kind="mba_instruction_edit",
                            ref_id=(
                                f"maturity={journal_maturity}:"
                                f"insn=0x{journal_instruction_ea:X}"
                            ),
                            detail=detail,
                        )
                        journal.record_terminal_attempts(
                            journal_session.session_id,
                            parent_attempt_id=journal_session.preanalysis_attempt_id,
                            records=(
                                TerminalExecutionAttempt(
                                    stage_id=callback_stage,
                                    domain=ExecutionDomain.HOOK,
                                    status=ExecutionAttemptStatus.COMPLETED,
                                    effect_refs=(effect,),
                                    details=detail,
                                ),
                                TerminalExecutionAttempt(
                                    stage_id=(
                                        "mba_mutation:optinsn:"
                                        f"maturity={journal_maturity}:"
                                        f"insn=0x{journal_instruction_ea:X}"
                                    ),
                                    domain=ExecutionDomain.MUTATION,
                                    status=ExecutionAttemptStatus.COMPLETED,
                                    effect_refs=(effect,),
                                    details=detail,
                                    parent_record_index=0,
                                ),
                            ),
                        )
                    else:
                        journal.summarize_callback_abstention(
                            journal_session.session_id,
                            parent_attempt_id=journal_session.preanalysis_attempt_id,
                            callback_kind="optinsn",
                            stage_id="instruction_optimizer",
                            maturity=str(journal_maturity),
                            reason_code="no_instruction_change",
                        )
                except Exception:
                    optimizer_logger.debug(
                        "execution journal: failed to record summarized optinsn "
                        "callback outcome",
                        exc_info=True,
                    )
            self._active_instruction_commit_context = previous_context
            self._active_instruction_optflags = previous_optflags

    # statistics are managed centrally via the stats object

    def _emit_top_level_generated_ready(self, mba: ida_hexrays.mbl_array_t) -> bool:
        """Emit the actual GENERATED seam once per top-level MBA generation.

        IDA 9.3 still reports ``MMAT_ZERO`` from ``hxe_microcode``. The first
        instruction-optimizer callback with a live ``MMAT_GENERATED`` MBA is
        therefore the mutation-capable boundary. Identity collection here is
        graph-free; later maturities own CFG authority.
        """
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        emitter = self.event_emitter
        if (
            lifecycle is None
            or emitter is None
            or int(getattr(mba, "maturity", -1)) != int(ida_hexrays.MMAT_GENERATED)
        ):
            return False
        function_ea = int(getattr(mba, "entry_ea", 0) or 0)
        session = lifecycle.current_session(function_ea)
        if session is None:
            return False
        native_preanalysis_depth = int(session.native_preanalysis_depth)
        if native_preanalysis_depth > 0:
            optimizer_logger.debug(
                "instruction GENERATED seam abstain: func=0x%x "
                "reason=native_preanalysis depth=%d mba_entry=0x%x",
                function_ea,
                native_preanalysis_depth,
                int(getattr(mba, "entry_ea", 0) or 0),
            )
            return False
        session_token = getattr(session, "session_id", None)
        if session_token is None:
            session_token = getattr(session, "identity_key", None)
        if session_token is None:
            session_token = id(session)
        abstention_key = (session_token, function_ea)
        generated_abstentions = getattr(
            self,
            "_generated_identity_abstention_sessions",
            None,
        )
        if generated_abstentions is None:
            generated_abstentions = set()
            self._generated_identity_abstention_sessions = generated_abstentions
        if abstention_key in generated_abstentions:
            return False
        was_emitted = getattr(lifecycle, "generated_ready_was_emitted", None)
        if callable(was_emitted) and was_emitted(function_ea=function_ea):
            return False
        index = lifecycle.build_current_mba_identity_index(
            function_ea=function_ea,
            mba=mba,
        )
        if index is None:
            generated_abstentions.add(abstention_key)
            optimizer_logger.debug(
                "instruction GENERATED seam abstain: func=0x%x reason=no_index",
                function_ea,
            )
            return False
        gateway = lifecycle.new_current_mba_mutation_gateway(
            function_ea=function_ea,
            maturity=int(mba.maturity),
        )
        if gateway is None:
            optimizer_logger.debug(
                "instruction GENERATED seam abstain: func=0x%x reason=no_gateway",
                function_ea,
            )
            return False
        materializer = lifecycle.new_semantic_native_body_materializer(
            function_ea=function_ea,
            mba=mba,
        )
        if materializer is None:
            optimizer_logger.debug(
                "instruction GENERATED seam abstain: func=0x%x "
                "reason=no_native_body_materializer",
                function_ea,
            )
            return False
        decision: dict[str, object] = {
            "request_redo": False,
            "session": session,
            "identity_index": index,
            "mutation_gateway": gateway,
            "semantic_native_body_materializer": materializer,
        }
        emitter.emit(
            DecompilationEvent.HEXRAYS_GENERATED_READY,
            function_ea=function_ea,
            mba=mba,
            decision=decision,
        )
        mark_emitted = getattr(lifecycle, "mark_generated_ready_emitted", None)
        if callable(mark_emitted):
            mark_emitted(
                function_ea=function_ea,
                microcode_modified=bool(decision.get("microcode_modified")),
            )
        optimizer_logger.debug(
            "instruction GENERATED seam emitted: func=0x%x modified=%s "
            "request_redo=%s listeners=%d",
            function_ea,
            bool(decision.get("microcode_modified")),
            bool(decision.get("request_redo")),
            len(
                getattr(emitter, "_listeners", {}).get(
                    DecompilationEvent.HEXRAYS_GENERATED_READY,
                    (),
                )
            ),
        )
        if bool(decision.get("request_redo")):
            optimizer_logger.warning(
                "instruction GENERATED seam cannot restart maturity for func=0x%x: %s",
                function_ea,
                decision.get("reason", "unspecified"),
            )
        return bool(decision.get("microcode_modified"))

    def _emit_top_level_preopt_ready(self, mba: ida_hexrays.mbl_array_t) -> bool:
        """Emit the live PREOPT seam once the top-level MBA is populated.

        ``hxe_preoptimized`` has no documented successful-modification return
        contract. The instruction optimizer's first PREOPT callback is the
        portable runtime boundary: it owns a complete MBA, can return the
        optimizer's modified signal, and does not retain live bindings beyond
        the active session.
        """
        lifecycle = getattr(self, "_decompilation_lifecycle", None)
        emitter = self.event_emitter
        if (
            lifecycle is None
            or emitter is None
            or int(getattr(mba, "maturity", -1)) != int(ida_hexrays.MMAT_PREOPTIMIZED)
        ):
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x reason=missing_port "
                "lifecycle=%s emitter=%s maturity=%s",
                int(getattr(mba, "entry_ea", 0) or 0),
                lifecycle is not None,
                emitter is not None,
                int(getattr(mba, "maturity", -1)),
            )
            return False
        function_ea = int(getattr(mba, "entry_ea", 0) or 0)
        session = lifecycle.current_session(function_ea)
        if session is None:
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x reason=no_session",
                function_ea,
            )
            return False
        native_preanalysis_depth = int(session.native_preanalysis_depth)
        if native_preanalysis_depth > 0:
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x "
                "reason=native_preanalysis depth=%d mba_entry=0x%x",
                function_ea,
                native_preanalysis_depth,
                int(getattr(mba, "entry_ea", 0) or 0),
            )
            return False
        was_emitted = getattr(lifecycle, "preopt_ready_was_emitted", None)
        if callable(was_emitted) and was_emitted(function_ea=function_ea):
            return False
        index = lifecycle.build_current_mba_identity_index(
            function_ea=function_ea,
            mba=mba,
        )
        if index is None:
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x reason=no_index",
                function_ea,
            )
            return False
        gateway = lifecycle.new_current_mba_mutation_gateway(
            function_ea=function_ea,
            maturity=int(mba.maturity),
        )
        if gateway is None:
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x reason=no_gateway",
                function_ea,
            )
            return False
        materializer = lifecycle.new_semantic_native_body_materializer(
            function_ea=function_ea,
            mba=mba,
        )
        if materializer is None:
            optimizer_logger.debug(
                "instruction PREOPT seam abstain: func=0x%x "
                "reason=no_native_body_materializer",
                function_ea,
            )
            return False
        decision: dict[str, object] = {
            "request_redo": False,
            "session": session,
            "identity_index": index,
            "mutation_gateway": gateway,
            "semantic_native_body_materializer": materializer,
        }
        emitter.emit(
            DecompilationEvent.HEXRAYS_PREOPT_READY,
            function_ea=function_ea,
            mba=mba,
            decision=decision,
        )
        mark_emitted = getattr(lifecycle, "mark_preopt_ready_emitted", None)
        if callable(mark_emitted):
            mark_emitted(
                function_ea=function_ea,
                microcode_modified=bool(decision.get("microcode_modified")),
            )
        optimizer_logger.debug(
            "instruction PREOPT seam emitted: func=0x%x modified=%s "
            "request_redo=%s listeners=%d",
            function_ea,
            bool(decision.get("microcode_modified")),
            bool(decision.get("request_redo")),
            len(
                getattr(emitter, "_listeners", {}).get(
                    DecompilationEvent.HEXRAYS_PREOPT_READY,
                    (),
                )
            ),
        )
        if bool(decision.get("request_redo")):
            optimizer_logger.warning(
                "instruction PREOPT seam cannot restart maturity for func=0x%x: %s",
                function_ea,
                decision.get("reason", "unspecified"),
            )
        return bool(decision.get("microcode_modified"))

    def log_info_on_input(
        self,
        blk: ida_hexrays.mblock_t,
        ins: ida_hexrays.minsn_t,
    ) -> bool:
        mba: ida_hexrays.mbl_array_t = blk.mba
        generated_modified = False
        preopt_modified = False

        if (mba is not None) and (mba.maturity != self.current_maturity):
            new_maturity = mba.maturity
            self.current_maturity = new_maturity
            main_logger.update_maturity(maturity_to_string(self.current_maturity))
            if self.event_emitter is not None:
                self.event_emitter.emit(
                    DecompilationEvent.MATURITY_CHANGED, new_maturity
                )
                # ``FLOWGRAPH_READY`` is emitted AFTER ``reset_for_func``
                # below.  See the comment block at the emit site for
                # the ordering rationale.
            if main_logger.debug_on:
                main_logger.debug(
                    "Instruction optimization function called at maturity: %s",
                    maturity_to_string(self.current_maturity),
                )
            self.analyzer.set_maturity(self.current_maturity)
            self.current_blk_serial = None
            # Reset cycle detection on maturity change -- instructions are
            # renumbered / restructured between maturity levels so old hashes
            # are no longer meaningful.
            self.reset_maturity_cycle_detection()
            self._active_instruction_rule_names_by_maturity.clear()
            self._drain_run_later_for_maturity(mba)

            mba_ea = int(getattr(mba, "entry_ea", 0) or 0)
            if self.event_emitter is not None:
                _emit_flowgraph_ready_event(self.event_emitter, mba)
            lifecycle = getattr(self, "_decompilation_lifecycle", None)
            if lifecycle is not None:
                lifecycle.analyze_current_function(
                    function_ea=mba_ea,
                    source="analyzed",
                )

            for ins_optimizer in self.instruction_optimizers:
                ins_optimizer.cur_maturity = self.current_maturity

            # Pre-compute which optimizers are active at this maturity
            self._active_optimizers = [
                opt
                for opt in self.instruction_optimizers
                if (
                    self.current_maturity in opt.maturities
                    or self._optimizer_has_scheduled_rule(opt)
                )
            ]

            if self.dump_intermediate_microcode:
                dump_microcode_for_debug(
                    mba, self.log_dir, "input_instruction_optimizer"
                )

        if mba is not None and int(getattr(mba, "maturity", -1)) == int(
            ida_hexrays.MMAT_GENERATED
        ):
            generated_modified = self._emit_top_level_generated_ready(mba)

        if mba is not None and int(getattr(mba, "maturity", -1)) == int(
            ida_hexrays.MMAT_PREOPTIMIZED
        ):
            preopt_modified = self._emit_top_level_preopt_ready(mba)

        if blk.serial != self.current_blk_serial:
            self.current_blk_serial = blk.serial
        return generated_modified or preopt_modified

    def configure(
        self, generate_z3_code=False, dump_intermediate_microcode=False, **kwargs
    ):
        old_scope = (
            self._execution_scope_service,
            self._execution_scope_project_name,
            self._execution_scope_idb_key,
        )
        self.generate_z3_code = generate_z3_code
        self.dump_intermediate_microcode = dump_intermediate_microcode
        self._decompilation_lifecycle = kwargs.get(
            "decompilation_lifecycle",
            self._decompilation_lifecycle,
        )
        self._fact_consumer_callback = kwargs.get(
            "fact_consumer_callback",
            self._fact_consumer_callback,
        )
        self._run_later_scheduler = kwargs.get(
            "pass_scheduler",
            self._run_later_scheduler,
        )
        self._execution_scope_service = kwargs.get(
            "execution_scope_service",
            self._execution_scope_service,
        )
        self._execution_scope_project_name = str(
            kwargs.get(
                "execution_scope_project_name", self._execution_scope_project_name
            )
        )
        self._execution_scope_idb_key = str(
            kwargs.get("execution_scope_idb_key", self._execution_scope_idb_key)
        )
        new_scope = (
            self._execution_scope_service,
            self._execution_scope_project_name,
            self._execution_scope_idb_key,
        )
        if new_scope != old_scope:
            self._execution_scope_func_ea = -1
            self._active_instruction_rule_names_by_maturity.clear()
            self._invalidate_residual_admission_cache()
            # Invalidate compiled rule views on scope change (PR3)
            for optimizer in self.instruction_optimizers:
                if hasattr(optimizer, "invalidate"):
                    optimizer.invalidate()

    @staticmethod
    def _rule_name(rule: object) -> str:
        return str(getattr(rule, "name", rule.__class__.__name__))

    def _optimizer_has_scheduled_rule(self, optimizer: object) -> bool:
        if not self._scheduled_implementation_names:
            return False
        for rule in getattr(optimizer, "rules", ()) or ():
            if self._rule_name(rule) in self._scheduled_implementation_names:
                return True
        return False

    def _resolve_active_instruction_rule_names(
        self,
        blk: ida_hexrays.mblock_t,
        *,
        maturity_override: int | None = None,
    ) -> frozenset[str]:
        if self._execution_scope_service is None:
            # FAIL CLOSED: If execution scope service not initialized, run NO rules
            # instead of ALL rules. This prevents expression bloat when optimizer
            # callbacks fire before configure() is called.
            optimizer_logger.warning(
                "Execution scope service not initialized at optimize time - no rules will run. "
                "This may indicate a race condition during initialization."
            )
            return frozenset()
        if blk is None or blk.mba is None or blk.mba.entry_ea is None:
            return frozenset()
        if maturity_override is None and self.current_maturity is None:
            return frozenset()
        func_ea = int(blk.mba.entry_ea)
        maturity = int(
            self.current_maturity
            if maturity_override is None
            else maturity_override
        )
        if func_ea != self._execution_scope_func_ea:
            self._execution_scope_func_ea = func_ea
            self._active_instruction_rule_names_by_maturity.clear()
        cached = self._active_instruction_rule_names_by_maturity.get(maturity)
        if cached is not None:
            return cached
        active_stages = self._execution_scope_service.active_stages(
            project_name=self._execution_scope_project_name,
            idb_key=self._execution_scope_idb_key,
            func_ea=func_ea,
            pipeline=ExecutionPipeline.INSTRUCTION,
            maturity=maturity,
        )
        names = (
            frozenset(self._rule_name(stage.implementation) for stage in active_stages)
            | self._scheduled_implementation_names
        )
        self._active_instruction_rule_names_by_maturity[maturity] = names
        return names

    def _has_active_fast_mba_provider(
        self,
        *,
        allowed_rule_names: frozenset[str] | None,
        scheduled_rule_names: frozenset[str],
        optimizers: tuple[object, ...] | None = None,
        maturity: int | None = None,
    ) -> bool:
        """Whether this callback gave a configured fast MBA tier first refusal.

        The e-graph provider is a residual tier only in profiles that request it.  The actual
        candidate handoff remains the existing outer loop: any earlier fast
        candidate returns immediately, so a residual rule is reached only when
        every eligible fast rule returned ``None``.  This predicate prevents a
        residual-only e-graph rule from silently becoming a standalone matcher
        when a profile forgot to configure its fast tier.
        """

        effective_maturity = (
            -1 if maturity is None and self.current_maturity is None
            else int(self.current_maturity if maturity is None else maturity)
        )
        selected_optimizers = (
            tuple(self._active_optimizers) if optimizers is None else optimizers
        )
        cache_key = (
            effective_maturity,
            allowed_rule_names,
            scheduled_rule_names,
            tuple(id(optimizer) for optimizer in selected_optimizers),
        )
        if cache_key == self._residual_admission_cache_key:
            return self._residual_admission_cache_value

        for optimizer in selected_optimizers:
            for rule in getattr(optimizer, "rules", ()) or ():
                if getattr(rule, "PORTFOLIO_TIER", None) != "fast":
                    continue
                name = self._rule_name(rule)
                if allowed_rule_names is not None and name not in allowed_rule_names:
                    continue
                maturities = getattr(rule, "maturities", ())
                if (
                    effective_maturity not in maturities
                    and name not in scheduled_rule_names
                ):
                    continue
                self._residual_admission_cache_key = cache_key
                self._residual_admission_cache_value = True
                return True
        self._residual_admission_cache_key = cache_key
        self._residual_admission_cache_value = False
        return False

    def _set_residual_admission(self, optimizer: object, admitted: bool) -> None:
        """Give residual rules a callback-local fast-tier admission decision."""

        rules = getattr(optimizer, "rules", ()) or ()
        residual_rules = getattr(self, "_residual_rules", None)
        if residual_rules is None:
            residual_rules = self._residual_rules = {}
        cached = residual_rules.get(id(optimizer))
        if cached is None or cached[0] is not rules or cached[1] != len(rules):
            cached = (rules, len(rules), tuple(
                rule for rule in rules
                if callable(getattr(rule, "set_residual_admission", None))
            ))
            residual_rules[id(optimizer)] = cached
        for rule in cached[2]:
            rule.set_residual_admission(admitted)

    def _allowed_rule_names_for_callback(
        self,
        optimizer: object,
        allowed_rule_names: frozenset[str] | None,
        blk: object | None,
    ) -> frozenset[str] | None:
        """Remove block-required legacy rules before a null-block callback."""
        if blk is not None or allowed_rule_names is None:
            return allowed_rule_names
        block_required = frozenset(
            self._rule_name(rule)
            for rule in getattr(optimizer, "rules", ()) or ()
            if bool(getattr(rule, "requires_block_context", False))
        )
        return allowed_rule_names.difference(block_required)

    def optimize(
        self,
        blk: ida_hexrays.mblock_t | None,
        ins: ida_hexrays.minsn_t,
        *,
        contextual_anchor_ins: ida_hexrays.minsn_t | None = None,
        allowed_rule_names_override: frozenset[str] | None = None,
        scheduled_rule_names_override: frozenset[str] | None = None,
        optimizers_override: tuple[object, ...] | None = None,
        maturity_override: int | None = None,
        analyze_on_abstain: bool = True,
    ) -> bool:
        if d810_optimization_is_suppressed():
            return False
        if contextual_anchor_ins is None:
            contextual_anchor_ins = ins
        # optimizer_log.info("Trying to optimize {0}".format(format_minsn_t(ins)))
        allowed_rule_names = (
            self._resolve_active_instruction_rule_names(blk)
            if allowed_rule_names_override is None
            else allowed_rule_names_override
        )
        scheduled_rule_names = (
            self._scheduled_implementation_names
            if scheduled_rule_names_override is None
            else scheduled_rule_names_override
        )
        mba = _callback_mba(blk)
        try:
            func_ea = int(getattr(mba, "entry_ea", 0) or 0)
        except (TypeError, ValueError):
            func_ea = 0
        try:
            maturity = int(
                maturity_override
                if maturity_override is not None
                else getattr(
                    getattr(blk, "mba", None), "maturity", self.current_maturity
                )
            )
        except (TypeError, ValueError):
            maturity = int(getattr(self, "current_maturity", -1) or -1)
        site_key = (func_ea, maturity, int(getattr(ins, "ea", 0) or 0))
        maturity_quarantined_rule_names = frozenset(
            getattr(self, "_cycle_quarantined_rule_names", {}).get(site_key, ())
        )
        residual_admitted = self._has_active_fast_mba_provider(
            allowed_rule_names=allowed_rule_names,
            scheduled_rule_names=scheduled_rule_names,
            optimizers=optimizers_override,
            maturity=maturity_override,
        )
        selected_optimizers = (
            self._active_optimizers
            if optimizers_override is None
            else optimizers_override
        )
        context = self._instruction_commit_context_for(blk, ins)
        previous_lease_epoch = bind_active_native_mba_epoch(
            getattr(context, "epoch", None)
        )
        quiet_attempts = getattr(self, "_quiet_attempts", None)
        if blk is None or maturity_override is not None:
            quiet_attempts = None
        if quiet_attempts is not None:
            quiet_attempts.enter((func_ea, maturity))
        instruction_key = None
        try:
            for ins_optimizer in selected_optimizers:
                self._last_optimizer_tried = ins_optimizer
                receipt_rule_names = frozenset()
                cycle_receipts = getattr(self, "_cycle_receipts", None)
                receipts_by_input = cycle_receipts and cycle_receipts.get(
                    self._cycle_receipt_scope_key(
                        func_ea=func_ea,
                        ins_ea=site_key[2],
                        optimizer=ins_optimizer,
                    )
                )
                if receipts_by_input:
                    receipt_rule_names = frozenset(
                        receipts_by_input.get(hash_minsn(ins, func_ea), ())
                    )
                quarantined_rule_names = (
                    maturity_quarantined_rule_names | receipt_rule_names
                )
                set_quarantine = getattr(
                    ins_optimizer,
                    "set_cycle_quarantined_rule_names",
                    None,
                )
                if callable(set_quarantine):
                    set_quarantine(quarantined_rule_names)
                self._set_residual_admission(ins_optimizer, residual_admitted)
                optimizer_allowed_rule_names = self._allowed_rule_names_for_callback(
                    ins_optimizer,
                    allowed_rule_names,
                    blk,
                )
                get_optimized_instruction = ins_optimizer.get_optimized_instruction
                supports_context = self._optimizer_supports_observation_context(
                    ins_optimizer, get_optimized_instruction
                )
                optimizer_kwargs = {
                    "contextual_anchor_ins": contextual_anchor_ins,
                    "allowed_rule_names": optimizer_allowed_rule_names,
                    "scheduled_rule_names": scheduled_rule_names,
                }
                if supports_context:
                    optimizer_kwargs["observation_context_factory"] = (
                        self._observation_context_for_rule
                    )
                attempt_key = None
                if quiet_attempts is not None and quiet_attempts.allows(
                    ins_optimizer, ins, maturity
                ):
                    if instruction_key is None:
                        instruction_key = (ins.opcode, ins.iprops, ins.dstr())
                    attempt_key = (
                        id(ins_optimizer),
                        self._optimizer_cycle_generation(ins_optimizer),
                        instruction_key,
                        optimizer_allowed_rule_names,
                        scheduled_rule_names,
                        quarantined_rule_names,
                        residual_admitted,
                    )
                    if quiet_attempts.is_quiet(attempt_key):
                        continue
                    attempt_mark = quiet_attempts.mark()
                new_ins = get_optimized_instruction(blk, ins, **optimizer_kwargs)
                if new_ins is None:
                    if attempt_key is not None:
                        quiet_attempts.remember(attempt_key, attempt_mark)
                    continue

                rule_adapter = getattr(self, "_legacy_rule_adapter", None)
                if rule_adapter is None:
                    rule_adapter = LegacyInstructionRuleAdapter(self)
                    self._legacy_rule_adapter = rule_adapter
                candidate = rule_adapter.candidate(context, new_ins, ins_optimizer)
                receipt = self._commit_legacy_candidate(context, candidate, ins_optimizer)
                if receipt.committed:
                    return True
                # One live callback has exactly one proposal decision.  Do not let
                # a rejected writer fall through to another live writer.
                return False
        finally:
            bind_active_native_mba_epoch(previous_lease_epoch)

        if analyze_on_abstain and blk is not None:
            self.analyzer.analyze(blk, ins)
        return False


def _is_same_instruction(first: object, second: object) -> bool:
    """Return whether two wrappers refer to the same live instruction."""

    if first is second:
        return True
    try:
        return int(first.this) == int(second.this)
    except (AttributeError, TypeError, ValueError):
        return False


class InstructionVisitorManager(ida_hexrays.minsn_visitor_t):
    def __init__(self, optimizer: InstructionOptimizerManager):
        optimizer_logger.debug("Initializing {0}...".format(self.__class__.__name__))
        super().__init__()
        self.instruction_optimizer = optimizer

    def visit_minsn(self) -> bool:
        candidate_ins = self.curins
        owner_ins = getattr(self, "_contextual_anchor_ins", None)
        if owner_ins is not None and _is_same_instruction(candidate_ins, owner_ins):
            # ``for_all_insns`` starts with the instruction it is called on.
            # The callback that bound the anchor has just tried that one.
            return False
        if owner_ins is None:
            owner_ins = getattr(self, "topins", None)
        if owner_ins is None:
            owner_ins = candidate_ins
        optimized = self.instruction_optimizer.optimize(
            self.blk,
            candidate_ins,
            contextual_anchor_ins=owner_ins,
            allowed_rule_names_override=getattr(
                self, "_allowed_rule_names_override", None
            ),
            scheduled_rule_names_override=getattr(
                self, "_scheduled_rule_names_override", None
            ),
            optimizers_override=getattr(self, "_optimizers_override", None),
            maturity_override=getattr(self, "_maturity_override", None),
            analyze_on_abstain=getattr(self, "_analyze_on_abstain", True),
        )
        # A rejected candidate is still a proposal decision for this callback.
        # Stop traversal so another nested instruction cannot commit afterward.
        return bool(
            optimized
            or getattr(self.instruction_optimizer, "_last_instruction_receipt", None)
            is not None
        )
