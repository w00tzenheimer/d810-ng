"""Manager-owned ordering for decompilation lifecycle work."""

from __future__ import annotations

from dataclasses import dataclass, field
import contextlib
import hashlib
import json
from d810.analyses.control_flow.native_preanalysis_session import (
    GeneratedRestartConsumer,
    GeneratedRestartReceipt,
    NativeMutationBoundary,
    native_mutation_quarantine_blocks,
    NativePreanalysisFacts,
    NativePreanalysisSessionState,
    ResolverEvidenceAttachment,
)
from d810.core import typing
from d810.core.decompilation_session import (
    DecompilationEvent,
    DecompilationSessionEvent,
)
from d810.core.execution_journal import DecompilationSessionId
from d810.core.execution_journal import (
    ExecutionAttemptId,
    ExecutionAttemptStatus,
    ExecutionDomain,
    ExecutionEffectRef,
)
from d810.core.execution_journal_store import ExecutionJournalStore
from d810.core.logging import getLogger
from d810.core.settings import get_settings
from d810.core.input_identity_attestation import (
    InputIdentityResolution,
)
from d810.core.function_execution_identity import FunctionExecutionIdentity
from d810.core.native_preanalysis_key import (
    NativePreanalysisKey,
    NativePreanalysisKeyMismatch,
)
from d810.core.provider_phase import ProviderPhaseSnapshot
from d810.core.observability import (
    close_observability_session,
    emit as emit_diagnostic,
    register_active_emulator_gap_scope_provider,
    register_active_unflat_counters_provider,
    register_pending_emulator_gap_scopes_provider,
)
from d810.core.observability_emulator import EmulatorGapScope, flush_all_emulator_gaps
from d810.core.observability_unflat import UnflattenOutcomeCounters
from d810.core.observability_events import (
    DiagnosticSessionObserved,
    EvidenceGenerationObserved,
    HostDecompilationOutcome,
    HostDecompilationOutcomeKind,
    HostDecompilationOutcomeObserved,
    InputIdentityResolutionObserved,
    LifecycleEventObserved,
)
from d810.capabilities.semantic_routes import SemanticRouteReferenceOracleCapability
from d810.manager.frontend_normalization import (
    SessionFrontendNormalizationPlanAuthority,
)
from d810.ir.maturity import IRMaturity

logger = getLogger("d810.decompilation_lifecycle")


@dataclass(frozen=True, slots=True)
class AttestedExternalOracleGate:
    """Allow SHA-bound route authority only after a verified identity verdict."""

    delegate: SemanticRouteReferenceOracleCapability | None
    identity_resolution: InputIdentityResolution

    def __post_init__(self) -> None:
        if not isinstance(self.identity_resolution, InputIdentityResolution):
            raise TypeError("external oracle gate requires an identity resolution")

    def reference_oracle_scope_for(self, function_ea, native_key):
        if not self.identity_resolution.external_evidence_allowed:
            return None
        delegate = self.delegate
        return (
            None
            if delegate is None
            else delegate.reference_oracle_scope_for(function_ea, native_key)
        )

    def reference_oracle_for(self, function_ea, native_key, rewrite_anchor_eas):
        if not self.identity_resolution.external_evidence_allowed:
            return None
        delegate = self.delegate
        return (
            None
            if delegate is None
            else delegate.reference_oracle_for(
                function_ea,
                native_key,
                rewrite_anchor_eas,
            )
        )


@dataclass(slots=True)
class DecompilationSessionContext:
    """Durable identity and typed resolver attachment for one session.

    This context deliberately contains no live Hex-Rays object.  Resolver
    state attaches through one named lifecycle port.
    """

    function_ea: int
    database_identity: str
    top_level_epoch: int
    native_key: NativePreanalysisKey
    structural_complete: bool = False
    host_outcome: HostDecompilationOutcome | None = None
    #: Stable correlation identity for the execution journal (see
    #: ``d810.core.execution_journal``), minted exactly once per top-level
    #: session by this factory. ``.event`` below must reuse this same value
    #: on every access rather than letting ``DecompilationSessionEvent``'s
    #: own default factory mint a fresh one per call -- otherwise
    #: SESSION_STARTED, ``preanalysis_runtime.begin_session``,
    #: ``analysis_runtime.begin_session``, SESSION_FINISHED, and every other
    #: ``.event`` read for this session would each observe a different,
    #: uncorrelated session id for what is actually one decompile.
    session_id: DecompilationSessionId = field(
        default_factory=DecompilationSessionId.new
    )
    #: Durable parent for native proposal/preflight/transaction child attempts.
    #: It is created only when the manager supplied an execution journal.
    preanalysis_attempt_id: ExecutionAttemptId | None = None
    #: Manager-owned durable provenance store for every child stage in this
    #: decompilation.  It is deliberately a session capability, not a live
    #: Hex-Rays object, so adapters can preserve the established parent attempt
    #: without minting another session or inventing a global store.
    execution_journal: ExecutionJournalStore | None = field(
        default=None,
        repr=False,
    )
    input_identity_resolution: InputIdentityResolution | None = None
    native_preanalysis: NativePreanalysisSessionState = field(
        default_factory=NativePreanalysisSessionState
    )
    native_preanalysis_depth: int = 0
    current_mba_generation: int = 0
    current_mba_identity_index: object | None = None
    generated_ready_emitted_for_current_mba: bool = False
    rhad_generated_checksum_attempted_for_current_mba: bool = False
    rhad_generated_checksum_committed_for_current_mba: bool = False
    rhad_generated_checksum_observed_maturities: set[str] = field(default_factory=set)
    preopt_ready_emitted_for_current_mba: bool = False
    native_mutation_quarantine_observations: set[
        tuple[int, int, NativeMutationBoundary]
    ] = field(default_factory=set, repr=False)
    resolver_attachment: ResolverEvidenceAttachment | None = None
    native_cfg_collector: object | None = field(default=None, repr=False)
    frontend_normalization_plan_authority: SessionFrontendNormalizationPlanAuthority = (
        field(init=False)
    )
    #: Diagnostic-only counters a terminal unflatten outcome record quotes
    #: (ticket d81-pqrc). Owned by this session: minted fresh with it via
    #: ``default_factory`` and unreachable once the session is popped and
    #: dropped -- never a process-global keyed by func_ea.
    unflat_counters: UnflattenOutcomeCounters = field(
        default_factory=UnflattenOutcomeCounters, repr=False
    )
    #: The emulator's deduped gap worklist for this session (ticket
    #: d81-e0uy). Same ownership shape as ``unflat_counters`` above -- minted
    #: fresh with the session, unreachable once it is popped and dropped.
    #: ``func_ea`` is corrected in ``__post_init__`` (a dataclass
    #: ``default_factory`` cannot see a sibling field's value).
    emulator_gap_scope: EmulatorGapScope = field(
        default_factory=lambda: EmulatorGapScope(func_ea=0), repr=False
    )

    def __post_init__(self) -> None:
        resolution = self.input_identity_resolution
        if resolution is not None and not isinstance(
            resolution, InputIdentityResolution
        ):
            raise TypeError("session input identity resolution is invalid")
        if (
            resolution is not None
            and resolution.input_identity != self.native_key.input_identity
        ):
            raise ValueError(
                "session native key disagrees with input identity resolution"
            )
        if self.execution_journal is not None and not isinstance(
            self.execution_journal, ExecutionJournalStore
        ):
            raise TypeError(
                "session execution_journal must be an ExecutionJournalStore"
            )
        self.frontend_normalization_plan_authority = (
            SessionFrontendNormalizationPlanAuthority(
                function_ea=int(self.function_ea),
                native_key=self.native_key,
            )
        )
        self.emulator_gap_scope.func_ea = int(self.function_ea)

    @property
    def identity_key(self) -> str:
        """Return the durable owner key for session-scoped live ports."""
        return (
            f"{self.database_identity}:0x{int(self.function_ea):X}:"
            f"{int(self.top_level_epoch)}"
        )

    @property
    def event(self) -> DecompilationSessionEvent:
        return DecompilationSessionEvent(
            function_ea=self.function_ea,
            database_identity=self.database_identity,
            top_level_epoch=self.top_level_epoch,
            session_id=self.session_id,
        )


@dataclass(frozen=True, slots=True)
class _SessionActivation:
    """One callback activation over a session that may already be nested.

    A callback can resume an outer function while Hex-Rays is recursively
    decompiling one of its children.  That resumed callback must see the
    original session evidence, but its structural completion must not release
    either the resumed owner or the child beneath it.
    """

    session: DecompilationSessionContext
    owns_session: bool


@dataclass(frozen=True, slots=True)
class FlowgraphReadyPayload:
    """Portable flowgraph capture input owned by the lifecycle coordinator."""

    flow_graph: typing.Any
    func_ea: int
    provider_phase: ProviderPhaseSnapshot
    snapshot: object | None


@dataclass(slots=True)
class DecompilationLifecycleCoordinator:
    """Own session boundaries and ordered preanalysis/analysis hand-off.

    Adapters receive this object by injection and never own collection,
    persistence, or session ordering.
    """

    preanalysis_runtime: typing.Any | None
    analysis_runtime: typing.Any | None
    execution_scope_service: typing.Any | None
    native_preanalysis_key_provider: typing.Callable[[int], typing.Any]
    event_emitter: typing.Any | None = None
    current_mba_identity_index_builder: typing.Callable[..., object | None] | None = (
        None
    )
    mba_mutation_gateway_factory: typing.Callable[..., object | None] | None = None
    semantic_native_body_materializer_factory: (
        typing.Callable[..., object | None] | None
    ) = None
    resolver_attachment_initializer: (
        typing.Callable[[DecompilationSessionContext], ResolverEvidenceAttachment]
        | None
    ) = None
    execution_journal: ExecutionJournalStore | None = None
    _active_sessions: list[_SessionActivation] = field(
        default_factory=list,
        init=False,
        repr=False,
    )
    #: Functions the manager is decompiling now, possibly in several passes.
    _driven_functions: set[int] = field(default_factory=set, init=False, repr=False)
    _epochs_by_identity: dict[tuple[int, str], int] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )
    _flowgraph_ready_event_counts: dict[tuple[int, int, bool], int] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )
    #: Sessions minted since the last full quiescence whose emulator gap
    #: scope may still hold unflushed gaps (ticket d81-e0uy). Appended once
    #: per genuinely new top-level/nested session; drained and cleared
    #: together at the SAME point ``flush_all_emulator_gaps`` already fires
    #: (finish_hexrays_session, when the outermost session finishes) so a
    #: nested session's last attempt is never lost and never flushed twice.
    _sessions_pending_gap_flush: list[DecompilationSessionContext] = field(
        default_factory=list,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        # Session-owned unflatten outcome counters (ticket d81-pqrc) and
        # emulator gap scopes (ticket d81-e0uy) live on
        # DecompilationSessionContext, not a process-global dict. core-layer
        # producers (which must not import this manager-layer module) reach
        # them through these registered indirections -- the same
        # dependency-inversion shape core.diag already uses for the active
        # diag session. Idempotent: a later coordinator construction (plugin
        # reload) simply replaces the previous registration.
        register_active_unflat_counters_provider(self.unflat_counters_for)
        register_active_emulator_gap_scope_provider(self.emulator_gap_scope_for)
        register_pending_emulator_gap_scopes_provider(
            self._pending_emulator_gap_scopes
        )

    def unflat_counters_for(self, function_ea: int) -> UnflattenOutcomeCounters | None:
        """Return the active session's unflatten outcome counters, if any."""
        session = self.current_session(function_ea)
        return None if session is None else session.unflat_counters

    def emulator_gap_scope_for(self, function_ea: int) -> EmulatorGapScope | None:
        """Return the active session's emulator gap scope, if any."""
        session = self.current_session(function_ea)
        return None if session is None else session.emulator_gap_scope

    def _pending_emulator_gap_scopes(self) -> tuple[EmulatorGapScope, ...]:
        """Every scope minted since the last full flush, oldest first."""
        return tuple(
            session.emulator_gap_scope for session in self._sessions_pending_gap_flush
        )

    @property
    def has_active_sessions(self) -> bool:
        return bool(self._active_sessions)

    @property
    def flowgraph_ready_event_counts(self) -> dict[tuple[int, int, bool], int]:
        """Exact successful-lift event counts by function, maturity, producer."""
        return dict(self._flowgraph_ready_event_counts)

    @staticmethod
    def _observe_session(session: DecompilationSessionContext, status: str) -> None:
        emit_diagnostic(
            DiagnosticSessionObserved(
                session_id=session.identity_key,
                func_ea=int(session.function_ea),
                top_level_epoch=int(session.top_level_epoch),
                native_key_json=session.native_key.to_json(),
                status=status,
            )
        )
        resolution = session.input_identity_resolution
        if resolution is not None:
            emit_diagnostic(
                InputIdentityResolutionObserved(
                    session_id=session.identity_key,
                    func_ea=int(session.function_ea),
                    status=resolution.status.value,
                    provenance=resolution.provenance,
                    mismatch_field=resolution.mismatch_field,
                    external_evidence_allowed=resolution.external_evidence_allowed,
                    database_uuid=resolution.database_uuid,
                )
            )

    def _native_key_and_identity_resolution(
        self,
        function_ea: int,
    ) -> tuple[NativePreanalysisKey, InputIdentityResolution | None]:
        supplied = self.native_preanalysis_key_provider(int(function_ea))
        if isinstance(supplied, NativePreanalysisKey):
            return supplied, None
        native_key = getattr(supplied, "native_key", None)
        resolution = getattr(supplied, "identity_resolution", None)
        if not isinstance(resolution, InputIdentityResolution):
            raise TypeError(
                "native preanalysis identity provider returned no resolution"
            )
        if native_key is None:
            logger.debug(
                "D810 native mutation abstained for func=0x%x: input identity %s",
                int(function_ea),
                resolution.reason,
            )
            raise ValueError("input identity unavailable: " + resolution.reason)
        if not isinstance(native_key, NativePreanalysisKey):
            raise TypeError(
                "native preanalysis identity provider returned an invalid key"
            )
        if resolution.input_identity != native_key.input_identity:
            raise ValueError("native key disagrees with input identity resolution")
        return native_key, resolution

    def reobserve_active_diagnostic_session(self, function_ea: int) -> None:
        """Republish an active owner after the diagnostic sink is opened."""
        session = self.current_session(int(function_ea))
        if session is not None:
            self._observe_session(session, "active")

    @staticmethod
    def _observe_evidence_transition(session, transition) -> None:
        emit_diagnostic(
            EvidenceGenerationObserved(
                session_id=session.identity_key,
                func_ea=int(session.function_ea),
                operation=transition.operation,
                previous_generation=int(transition.previous_generation),
                resulting_generation=int(transition.resulting_generation),
                evidence_family=transition.evidence_family,
                outcome=transition.outcome,
                owner="native_preanalysis",
                reason=transition.reason,
            )
        )
        if transition.operation in {
            "generated_restart_requested",
            "generated_restart_consumed",
        }:
            emit_diagnostic(
                LifecycleEventObserved(
                    session_id=session.identity_key,
                    func_ea=int(session.function_ea),
                    event_kind=transition.operation,
                    provider="native_preanalysis",
                    phase="generated_restart",
                    evidence_generation=int(transition.resulting_generation),
                    summary=(f"{transition.evidence_family} {transition.outcome}"),
                    payload={
                        "restart_kind": transition.restart_kind,
                        "evidence_family": transition.evidence_family,
                        "requester": transition.requester,
                        "consumer": transition.consumer,
                        "evidence_generation_before": (
                            transition.evidence_generation_before
                        ),
                        "evidence_generation_after": (
                            transition.evidence_generation_after
                        ),
                        "native_inputs_changed": transition.native_inputs_changed,
                        "recovery_mode": transition.recovery_mode,
                        "native_mutation_quarantined": (
                            transition.native_mutation_quarantined
                        ),
                    },
                )
            )

    def ensure(
        self,
        key: NativePreanalysisKey,
        *,
        function_ea: int | None = None,
        database_identity: str | None = None,
    ) -> tuple[DecompilationSessionContext, bool]:
        """Ensure one coordinator-owned session for an exact portable key."""
        if not isinstance(key, NativePreanalysisKey):
            raise TypeError("session ensure requires a native preanalysis key")
        current = self.get(key)
        if current is not None:
            return current, False
        session, created = self.ensure_hexrays_session(
            function_ea=(key.function_rva if function_ea is None else int(function_ea)),
            database_identity=(
                key.input_identity
                if database_identity is None
                else str(database_identity)
            ),
        )
        if session.native_key != key:
            if created:
                self.finish_hexrays_session()
            raise NativePreanalysisKeyMismatch(
                key,
                session.native_key,
                key.mismatch_fields(session.native_key),
            )
        return session, created

    def get(self, key: NativePreanalysisKey) -> DecompilationSessionContext | None:
        """Return the innermost active session with this exact portable key."""
        if not isinstance(key, NativePreanalysisKey):
            raise TypeError("session lookup requires a native preanalysis key")
        for activation in reversed(self._active_sessions):
            if activation.session.native_key == key:
                return activation.session
        return None

    def merge_facts(
        self,
        key: NativePreanalysisKey,
        facts: NativePreanalysisFacts,
    ) -> bool:
        """Merge changed normalized evidence into its sole session authority."""
        session = self.get(key)
        if session is None:
            raise KeyError("native preanalysis session is not active")
        if not isinstance(facts, NativePreanalysisFacts):
            raise TypeError("fact merge requires NativePreanalysisFacts")
        state = session.native_preanalysis
        return state.merge_facts(key, facts)

    def _native_state_for_evidence_epoch(
        self,
        key: NativePreanalysisKey,
        evidence_epoch: int,
    ) -> NativePreanalysisSessionState:
        """Return the active authority after exact portable-epoch validation."""
        session = self.get(key)
        if session is None:
            raise KeyError("native preanalysis session is not active")
        current = int(session.native_preanalysis.evidence_generation)
        requested = int(evidence_epoch)
        if requested != current:
            raise ValueError(
                "lifecycle evidence epoch mismatch: "
                f"current={current} requested={requested}"
            )
        return session.native_preanalysis

    def mark_canonical_semantic_plan_ready(
        self,
        key: NativePreanalysisKey,
        evidence_epoch: int,
    ) -> bool:
        """Record canonical semantic planning for the exact normalized epoch."""
        return self._native_state_for_evidence_epoch(
            key,
            evidence_epoch,
        ).mark_canonical_semantic_plan_ready()

    def finish(self, key: NativePreanalysisKey) -> None:
        """Finish the innermost exact-key owner and release all live state."""
        session = self.get(key)
        if session is None:
            return
        if (
            not self._active_sessions
            or self._active_sessions[-1].session is not session
        ):
            raise RuntimeError("cannot finish a session beneath another active owner")
        while (
            self._active_sessions
            and self._active_sessions[-1].session is session
            and not self._active_sessions[-1].owns_session
        ):
            self.finish_hexrays_session()
        self.finish_hexrays_session()
        if self.get(key) is session:
            raise RuntimeError("session finish deferred by an active restart owner")

    def ensure_hexrays_session(
        self,
        *,
        function_ea: int,
        database_identity: str,
        callback_entry_ea: int | None = None,
    ) -> tuple[DecompilationSessionContext, bool]:
        """Return the active session or start exactly one top-level session.

        The boolean is true only when this call started the session.  Every
        Hex-Rays entrypoint may use this method as a defensive lazy fallback;
        a redo therefore retains its epoch and cannot reset evidence twice.
        """
        function_ea = int(function_ea)
        database_identity = str(database_identity)
        callback_entry_ea = (
            None if callback_entry_ea is None else int(callback_entry_ea)
        )
        if callback_entry_ea == function_ea:
            self._abandon_finished_decompile_of(function_ea, database_identity)
        if self._active_sessions:
            current = self._active_sessions[-1].session
            if (
                current.function_ea == function_ea
                and current.database_identity == database_identity
            ):
                # A manager-owned native preflight may itself invoke Hex-Rays
                # for detached snippets.  Its structural callback must close
                # only that callback activation, leaving the preflight owner
                # alive for the user-visible top-level decompile.  Internal
                # MBA entries likewise need a borrowed frame even when their
                # containing IDA function is the existing lifecycle owner.
                if callback_entry_ea is not None and (
                    current.native_preanalysis_depth > 0
                    or callback_entry_ea != function_ea
                ):
                    if (
                        current.native_preanalysis_depth > 0
                        and not self._active_sessions[-1].owns_session
                    ):
                        # MERR_REDO re-enters prolog for the same internal
                        # preflight decompile, but Hex-Rays emits only one
                        # matching structural completion.  Reuse the borrowed
                        # activation already protecting the owner.
                        return current, False
                    self._active_sessions.append(
                        _SessionActivation(session=current, owns_session=False)
                    )
                return current, False

        # Re-entering a parent while an IDA-owned nested decompilation is
        # active is not a new top-level decompilation and must not discard its
        # portable resolver evidence. Keep a borrowed activation so the
        # matching structural callback only closes this reentry frame.
        for activation in reversed(self._active_sessions):
            active = activation.session
            if (
                active.function_ea == function_ea
                and active.database_identity == database_identity
            ):
                self._active_sessions.append(
                    _SessionActivation(session=active, owns_session=False)
                )
                return active, False

        self._abandon_structurally_complete_owner(source="next_prolog")
        has_active_parent = bool(self._active_sessions)
        identity = (function_ea, database_identity)
        epoch = self._epochs_by_identity.get(identity, 0) + 1
        self._epochs_by_identity[identity] = epoch
        native_key, identity_resolution = self._native_key_and_identity_resolution(
            function_ea
        )
        session = DecompilationSessionContext(
            function_ea=function_ea,
            database_identity=database_identity,
            top_level_epoch=epoch,
            native_key=native_key,
            input_identity_resolution=identity_resolution,
            execution_journal=self.execution_journal,
        )
        if self.execution_journal is not None:
            try:
                self.execution_journal.bind_session(
                    session.session_id,
                    function_ea=function_ea,
                    native_key=session.native_key,
                )
                parent_attempt = self.execution_journal.begin_attempt(
                    session.session_id,
                    stage_id="hexrays_preanalysis",
                    domain=ExecutionDomain.HOOK,
                )
                session.preanalysis_attempt_id = parent_attempt.attempt_id
            except Exception:
                # Execution provenance must never become decompilation or
                # mutation authority.  Disable it for this session after a
                # setup failure; a later session may retry the manager-owned
                # journal normally.
                session.execution_journal = None
                logger.warning(
                    "execution journal unavailable; continuing without provenance "
                    "for func=0x%x",
                    function_ea,
                    exc_info=True,
                )
        session.native_preanalysis.event_observer = (
            lambda transition, owned_session=session: self._observe_evidence_transition(
                owned_session,
                transition,
            )
        )
        self._active_sessions.append(
            _SessionActivation(session=session, owns_session=True)
        )
        # Track this session's emulator gap scope for the final flush-all at
        # the outermost session's finish (ticket d81-e0uy); mirrors how
        # unflat_counters is reached lazily via current_session() but needs
        # an explicit registry here because flush_all must enumerate every
        # scope, not look one up by func_ea.
        self._sessions_pending_gap_flush.append(session)
        initializer = self.resolver_attachment_initializer
        if callable(initializer):
            try:
                attachment = initializer(session)
                if not isinstance(attachment, ResolverEvidenceAttachment):
                    raise TypeError(
                        "resolver attachment initializer returned an invalid port"
                    )
                session.resolver_attachment = attachment
            except Exception:
                self._active_sessions.pop()
                logger.exception(
                    "resolver attachment initialization failed for func=0x%x",
                    function_ea,
                )
                raise

        self._observe_session(session, "active")
        self._emit_session_event(DecompilationEvent.SESSION_STARTED, session.event)

        preanalysis_runtime = self.preanalysis_runtime
        if preanalysis_runtime is not None:
            try:
                preanalysis_runtime.begin_session(session.event)
            except Exception:
                logger.exception(
                    "preanalysis runtime session reset failed for func=0x%x",
                    function_ea,
                )
        analysis_runtime = self.analysis_runtime
        if analysis_runtime is not None:
            try:
                analysis_runtime.begin_session(
                    session.event,
                    preserve_active_session=has_active_parent,
                )
            except Exception:
                logger.exception(
                    "analysis runtime session reset failed for func=0x%x",
                    function_ea,
                )
        if self.execution_scope_service is not None:
            try:
                self.execution_scope_service.clear_hint_state(function_ea)
            except Exception:
                logger.exception(
                    "rule-scope hint reset failed for func=0x%x",
                    function_ea,
                )
        return session, True

    def mark_structural_complete(self) -> None:
        """Retain the top-level owner until the host publishes its output."""
        if not self._active_sessions:
            return
        activation = self._active_sessions[-1]
        if not activation.owns_session:
            self.finish_hexrays_session()
            return
        session = activation.session
        session.structural_complete = True
        if session.host_outcome is not None:
            self.finish_hexrays_session()

    def observe_host_outcome(
        self,
        function_ea: int,
        outcome: HostDecompilationOutcome,
    ) -> bool:
        """Record one host result and finish its matching top-level owner."""
        if not isinstance(outcome, HostDecompilationOutcome):
            raise TypeError("host outcome must be a HostDecompilationOutcome")
        function_ea = int(function_ea)
        session = self.current_session(function_ea)
        if session is None or not self._active_sessions:
            return False
        # The caller publishes a host outcome only after its top-level
        # decompile has returned.  A same-session borrowed activation can
        # nevertheless survive an auxiliary Hex-Rays callback that did not
        # receive a matching structural event.  It no longer owns live work at
        # this boundary, so drain only those borrowed frames before matching
        # the retained top-level owner.
        while (
            self._active_sessions
            and self._active_sessions[-1].session is session
            and not self._active_sessions[-1].owns_session
        ):
            self.finish_hexrays_session()
        activation = self._active_sessions[-1]
        if activation.session is not session or not activation.owns_session:
            return False
        if session.host_outcome is not None:
            return session.host_outcome == outcome
        session.host_outcome = outcome
        emit_diagnostic(
            HostDecompilationOutcomeObserved(
                session_id=session.identity_key,
                func_ea=function_ea,
                outcome=outcome,
            )
        )
        if session.structural_complete:
            self.finish_hexrays_session()
        return True

    def abandon_active_session(self, *, source: str) -> bool:
        """Close the active owner with a truthful host-abandonment outcome."""
        if not self._active_sessions:
            return False
        activation = self._active_sessions[-1]
        if not activation.owns_session:
            return False
        session = activation.session
        observed = self.observe_host_outcome(
            session.function_ea,
            HostDecompilationOutcome(
                kind=HostDecompilationOutcomeKind.ABANDONED,
                source=str(source),
                cfunc_available=False,
            ),
        )
        if self.current_session(session.function_ea) is session:
            self.finish_hexrays_session()
        return observed

    def drain_active_sessions(self, *, source: str) -> None:
        """Drain every activation during shutdown, publishing owner outcomes."""
        while self._active_sessions:
            activation = self._active_sessions[-1]
            if not activation.owns_session:
                self.finish_hexrays_session(force=True)
                continue
            session = activation.session
            if session.host_outcome is None:
                self.observe_host_outcome(
                    session.function_ea,
                    HostDecompilationOutcome(
                        kind=HostDecompilationOutcomeKind.ABANDONED,
                        source=str(source),
                        cfunc_available=False,
                    ),
                )
            if self._active_sessions and self._active_sessions[-1].session is session:
                self.finish_hexrays_session(force=True)

    def _abandon_structurally_complete_owner(self, *, source: str) -> None:
        if not self._active_sessions:
            return
        activation = self._active_sessions[-1]
        if activation.owns_session and activation.session.structural_complete:
            self.abandon_active_session(source=source)

    @contextlib.contextmanager
    def driving_decompile(
        self, function_ea: int, database_identity: str
    ) -> typing.Iterator[None]:
        """Treat every decompile in this block as one pass over the function.

        The manager may decompile a function several times for one request, and
        each pass needs the evidence of the one before it.
        """
        function_ea = int(function_ea)
        if function_ea in self._driven_functions:
            yield
            return
        self._abandon_finished_decompile_of(function_ea, str(database_identity))
        self._driven_functions.add(function_ea)
        try:
            yield
        finally:
            self._driven_functions.discard(function_ea)

    def _abandon_finished_decompile_of(
        self, function_ea: int, database_identity: str
    ) -> None:
        """Close a completed session before the same function starts again.

        Hex-Rays announces printed text only for a pseudocode view.  A script
        that decompiles and reads the result leaves its session open, and the
        next decompile must not inherit that session's budgets and attempts.
        """
        if not self._active_sessions or function_ea in self._driven_functions:
            return
        session = self._active_sessions[-1].session
        if (
            session.function_ea != function_ea
            or session.database_identity != database_identity
        ):
            return
        evidence = session.native_preanalysis
        if (
            session.native_preanalysis_depth > 0
            or evidence.has_pending_generated_restart
            or evidence.has_exhausted_poison_restart
        ):
            # The manager still owns this session and drives its restart.
            return
        self._abandon_structurally_complete_owner(source="next_prolog")

    def current_session(self, function_ea: int) -> DecompilationSessionContext | None:
        """Return the innermost active session for ``function_ea``."""
        function_ea = int(function_ea)
        for activation in reversed(self._active_sessions):
            session = activation.session
            if session.function_ea == function_ea:
                return session
        return None

    def current_function_execution_identity(
        self,
        function_ea: int,
        maturity: IRMaturity,
    ) -> FunctionExecutionIdentity:
        """Return a fresh portable identity from the active session authority."""
        function_ea = int(function_ea)
        session = self.current_session(function_ea)
        if session is None:
            raise ValueError(f"no active session for function 0x{function_ea:X}")
        if not isinstance(maturity, IRMaturity):
            raise ValueError("maturity must be a portable IRMaturity")
        resolution = session.input_identity_resolution
        database_uuid = None if resolution is None else resolution.database_uuid
        if database_uuid is None:
            native_identity = session.native_key.input_identity
            if native_identity.startswith("idb-local:"):
                database_uuid = native_identity.removeprefix("idb-local:")
        if not database_uuid:
            raise ValueError("active session has no database UUID authority")
        return FunctionExecutionIdentity.from_native_key(
            native_key=session.native_key,
            identity_resolution=resolution,
            database_uuid=database_uuid,
            database_identity=session.database_identity,
            function_ea=function_ea,
            decompilation_session_id=session.session_id,
            top_level_epoch=session.top_level_epoch,
            maturity=maturity,
            evidence_generation=session.native_preanalysis.evidence_generation,
        )

    def has_pending_generated_restart(self, function_ea: int) -> bool:
        """Return whether the active owner needs one controller follow-up."""
        return self.pending_generated_restart(int(function_ea)) is not None

    def pending_generated_restart(
        self,
        function_ea: int,
    ) -> GeneratedRestartReceipt | None:
        """Return the active session's typed restart receipt, if current."""
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        return session.native_preanalysis.pending_generated_restart

    def consume_generated_restart(
        self,
        function_ea: int,
        *,
        consumer: GeneratedRestartConsumer,
    ) -> GeneratedRestartReceipt | None:
        """Consume one current restart receipt through its owning boundary."""
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        return session.native_preanalysis.consume_generated_restart(
            consumer=consumer,
        )

    def native_mutation_quarantined(self, function_ea: int) -> bool:
        """Return whether native mutation is quarantined for the active owner."""
        session = self.current_session(int(function_ea))
        return bool(
            session is not None
            and session.native_preanalysis.native_mutation_quarantined
        )

    def quarantine_native_mutation(self, *, function_ea: int, reason: str) -> bool:
        """Poison the active native generation after an unrecoverable mutation failure."""
        session = self.current_session(int(function_ea))
        if session is None:
            return False
        return session.native_preanalysis.request_poisoned_generation_restart(
            reason=str(reason)
        )

    def observe_native_mutation_quarantine(
        self,
        *,
        function_ea: int,
        maturity: int,
        boundary: NativeMutationBoundary,
    ) -> bool:
        """Return the quarantine predicate and emit one boundary observation.

        The predicate answers "is this session quarantined", which is not the
        same question as "must this boundary stop". Enforcement belongs to the
        seam: ``native_mutation_quarantine_blocks`` scopes a poisoned
        generation to the boundaries that actually consume CFG identity, so the
        emitted observation records whether it was enforced there.
        """
        if not isinstance(boundary, NativeMutationBoundary):
            raise TypeError("native mutation quarantine requires a typed boundary")
        session = self.current_session(int(function_ea))
        if session is None:
            return False
        state = session.native_preanalysis
        if not state.native_mutation_quarantined:
            return False
        maturity = int(maturity)
        generation = int(session.current_mba_generation)
        observation_key = (generation, maturity, boundary)
        if observation_key not in session.native_mutation_quarantine_observations:
            session.native_mutation_quarantine_observations.add(observation_key)
            emit_diagnostic(
                LifecycleEventObserved(
                    session_id=session.identity_key,
                    func_ea=int(function_ea),
                    event_kind="native_mutation_quarantined",
                    provider="native_preanalysis",
                    maturity=str(maturity),
                    phase="mutation_quarantine",
                    evidence_generation=int(state.evidence_generation),
                    mba_generation_before=generation,
                    mba_generation_after=generation,
                    summary=(
                        f"native mutation quarantined at {boundary.value}"
                        if native_mutation_quarantine_blocks(boundary)
                        else (
                            f"native mutation quarantine not enforced at "
                            f"{boundary.value} (no CFG identity consumed)"
                        )
                    ),
                    payload={
                        "boundary": boundary.value,
                        "maturity": maturity,
                        "current_mba_generation": generation,
                        "reason": "poisoned native MBA generation",
                        "enforced": native_mutation_quarantine_blocks(boundary),
                    },
                )
            )
        return True

    def generated_restart_consumed_count(self, function_ea: int) -> int:
        """Return how many staged restarts this session has actually consumed."""
        session = self.current_session(int(function_ea))
        if session is None:
            return 0
        return int(session.native_preanalysis.generated_restart_consumed_count)

    def has_exhausted_poison_restart(self, function_ea: int) -> bool:
        """Return whether poison recurred after this epoch's recovery retry."""
        session = self.current_session(int(function_ea))
        return bool(
            session is not None
            and session.native_preanalysis.has_exhausted_poison_restart
        )

    def begin_native_preanalysis(self, session: DecompilationSessionContext) -> None:
        """Reserve a session while its manager-owned preflight uses Hex-Rays.

        The caller owns the matching ``finish_native_preanalysis`` in a
        ``finally`` block.  This is a lifecycle boundary, not a resolver
        cache: it only protects the already-active session from callback-local
        structural completion.
        """
        if not any(
            activation.session is session for activation in self._active_sessions
        ):
            raise ValueError("native preanalysis requires an active session")
        session.native_preanalysis_depth += 1

    def finish_native_preanalysis(self, session: DecompilationSessionContext) -> None:
        """Release one manager-owned native-preanalysis reservation."""
        if session.native_preanalysis_depth <= 0:
            raise ValueError("native preanalysis reservation is not active")
        session.native_preanalysis_depth -= 1

    def bind_current_mba_identity_index(
        self,
        *,
        function_ea: int,
        index: object,
    ) -> object | None:
        """Attach one MBA-free, generation-local index to its active session."""
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        session.current_mba_identity_index = index
        return index

    def begin_current_mba_generation(self, *, function_ea: int) -> None:
        """Invalidate live bindings and callback guards at flowchart entry."""
        session = self.current_session(int(function_ea))
        if session is None:
            return
        session.current_mba_generation += 1
        session.current_mba_identity_index = None
        session.generated_ready_emitted_for_current_mba = False
        session.rhad_generated_checksum_attempted_for_current_mba = False
        session.preopt_ready_emitted_for_current_mba = False

    def current_mba_generation(self, *, function_ea: int) -> int:
        """Return the active flowchart generation without exposing its session."""
        session = self.current_session(int(function_ea))
        return 0 if session is None else int(session.current_mba_generation)

    def current_evidence_generation(self, *, function_ea: int) -> int:
        """Return the portable evidence epoch owning the current MBA bindings."""
        session = self.current_session(int(function_ea))
        return (
            0
            if session is None
            else int(session.native_preanalysis.evidence_generation)
        )

    def mark_preopt_ready_emitted(
        self,
        *,
        function_ea: int,
        microcode_modified: bool = False,
    ) -> None:
        """Record that the PREOPT optimizer callback emitted for this MBA."""
        session = self.current_session(int(function_ea))
        if session is not None:
            session.preopt_ready_emitted_for_current_mba = True
            if microcode_modified:
                session.current_mba_identity_index = None
                attachment = session.resolver_attachment
                if attachment is not None:
                    attachment.invalidate_current_mba_binding()

    def mark_generated_ready_emitted(
        self,
        *,
        function_ea: int,
        microcode_modified: bool = False,
    ) -> None:
        """Record that the GENERATED optimizer callback emitted for this MBA."""
        del microcode_modified
        session = self.current_session(int(function_ea))
        if session is not None:
            session.generated_ready_emitted_for_current_mba = True
            # The GENERATED index is intentionally graph-free and therefore
            # authoritative only for this callback.  Even an abstaining
            # listener must not leave it cached for PREOPT/LOCOPT final
            # binding, whose source-maturity authority is different.
            session.current_mba_identity_index = None
            attachment = session.resolver_attachment
            if attachment is not None:
                attachment.invalidate_current_mba_binding()

    def generated_ready_was_emitted(self, *, function_ea: int) -> bool:
        """Return whether GENERATED publication already ran for this MBA."""
        session = self.current_session(int(function_ea))
        return bool(
            session is not None and session.generated_ready_emitted_for_current_mba
        )

    def preopt_ready_was_emitted(self, *, function_ea: int) -> bool:
        """Return whether PREOPT publication already ran for this MBA."""
        session = self.current_session(int(function_ea))
        return bool(
            session is not None and session.preopt_ready_emitted_for_current_mba
        )

    def build_current_mba_identity_index(
        self,
        *,
        function_ea: int,
        mba: object,
    ) -> object | None:
        """Lift and bind the current MBA without retaining the live object."""
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        builder = self.current_mba_identity_index_builder
        if not callable(builder):
            return None
        try:
            index = builder(session=session, mba=mba)
        except Exception:
            logger.debug(
                "current MBA identity-index build failed for func=0x%x",
                int(function_ea),
                exc_info=True,
            )
            return None
        return self.bind_current_mba_identity_index(
            function_ea=int(function_ea),
            index=index,
        )

    def new_current_mba_mutation_gateway(
        self,
        *,
        function_ea: int,
        maturity: int,
    ) -> object | None:
        """Create one transaction gateway over the active MBA's live index.

        Structural modifiers receive this through manager-owned injection.  The
        coordinator deliberately does not retain an MBA: the index was built
        at the callback boundary and is invalidated together with its session.
        """
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        if session.native_preanalysis.native_mutation_quarantined:
            logger.debug(
                "current MBA mutation gateway abstained for quarantined func=0x%x",
                int(function_ea),
            )
            return None
        index = session.current_mba_identity_index
        if index is None:
            return None
        factory = self.mba_mutation_gateway_factory
        if not callable(factory):
            return None
        try:
            return factory(
                session=session,
                identity_index=index,
                maturity=int(maturity),
                event_emitter=self.event_emitter,
            )
        except Exception:
            logger.debug(
                "current MBA mutation-gateway creation failed for func=0x%x",
                int(function_ea),
                exc_info=True,
            )
            return None

    def new_semantic_native_body_materializer(
        self,
        *,
        function_ea: int,
        mba: object,
    ) -> object | None:
        """Create the manager-owned native-body port for this live MBA."""
        session = self.current_session(int(function_ea))
        if session is None:
            return None
        factory = self.semantic_native_body_materializer_factory
        if not callable(factory):
            return None
        try:
            return factory(session=session, mba=mba)
        except Exception:
            logger.debug(
                "semantic native-body materializer creation failed for func=0x%x",
                int(function_ea),
                exc_info=True,
            )
            return None

    def capture_flowgraph(self, payload: FlowgraphReadyPayload) -> None:
        """Collect and persist portable flowgraph facts in their existing order."""
        event_key = (
            int(payload.func_ea),
            int(payload.provider_phase.provider_level),
            payload.snapshot is not None,
        )
        event_count = self._flowgraph_ready_event_counts.get(event_key, 0) + 1
        self._flowgraph_ready_event_counts[event_key] = event_count
        if len(self._flowgraph_ready_event_counts) > 4096:
            oldest_key = next(iter(self._flowgraph_ready_event_counts))
            self._flowgraph_ready_event_counts.pop(oldest_key, None)
        if get_settings().preanalysis_collector_timing:
            logger.info(
                "FLOWGRAPH_READY event: func=0x%x maturity=%s snapshot=%s count=%d",
                int(payload.func_ea),
                int(payload.provider_phase.provider_level),
                payload.snapshot is not None,
                event_count,
            )
        self._publish_state_write_route_facts(payload)
        self._publish_materialized_transfer_facts(payload)
        self._publish_rebound_bootstrap_route_facts(payload)
        runtime = self.preanalysis_runtime
        if runtime is not None:
            try:
                runtime.capture_flowgraph(
                    payload.flow_graph,
                    func_ea=int(payload.func_ea),
                    provider_phase=payload.provider_phase,
                    snapshot=payload.snapshot,
                )
            except Exception:
                logger.exception(
                    "preanalysis fact capture failed for func=0x%x maturity=%s",
                    int(payload.func_ea),
                    payload.provider_phase.friendly_provider_level,
                )

    def _publish_state_write_route_facts(
        self,
        payload: FlowgraphReadyPayload,
    ) -> None:
        """Persist native state-write delivery authority on a real snapshot."""
        if payload.snapshot is None:
            return
        session = self.current_session(int(payload.func_ea))
        if session is None:
            return
        routes = session.native_preanalysis.pending_state_write_routes_for_publication()
        if not routes:
            return
        try:
            from d810.analyses.value_flow.observation import FactObservation
            from d810.core.observability import emit
            from d810.core.observability_events import FactObservationsObserved

            generation = int(session.native_preanalysis.evidence_generation)
            inventory_revision = int(
                session.native_preanalysis.state_write_route_inventory_revision
            )
            observations = []
            for route in routes:
                payload_row = route.diagnostic_payload(generation=generation)
                payload_row["inventory_revision"] = inventory_revision
                semantic_row = dict(payload_row)
                semantic_row.pop("generation", None)
                semantic_row.pop("inventory_revision", None)
                fingerprint = hashlib.sha256(
                    json.dumps(
                        semantic_row,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()[:20]
                observations.append(
                    FactObservation(
                        fact_id=(
                            "state_write_route:"
                            f"generation={generation}:"
                            f"revision={inventory_revision}:proof={fingerprint}"
                        ),
                        kind="StateWriteRouteEvidenceFact",
                        semantic_key=f"state_write_route:proof={fingerprint}",
                        maturity=str(payload.provider_phase.friendly_provider_level),
                        phase="pre_d810",
                        confidence=1.0,
                        source_ea=int(route.source_write_ea),
                        payload=payload_row,
                        evidence=(
                            route.proof_kind.value,
                            route.delivery_kind.value,
                        ),
                    )
                )
            emit(
                FactObservationsObserved(
                    snapshot=payload.snapshot,
                    func_ea=int(payload.func_ea),
                    observations=tuple(observations),
                )
            )
            session.native_preanalysis.mark_state_write_routes_published(routes)
        except Exception:
            logger.debug(
                "state-write route diagnostic publication failed for func=0x%x",
                int(payload.func_ea),
                exc_info=True,
            )

    def _publish_rebound_bootstrap_route_facts(
        self,
        payload: FlowgraphReadyPayload,
    ) -> None:
        """Attach one rebound bootstrap proof to the next real diag snapshot.

        The route is session-owned portable evidence, while the snapshot is
        created later by the live optimizer boundary.  This bridge deliberately
        transports only anchor-based facts and has no dependency on the
        diagnostics implementation or any current-MBA serial.
        """
        if payload.snapshot is None:
            return
        session = self.current_session(int(payload.func_ea))
        if session is None:
            return
        routes = session.native_preanalysis.pending_rebound_bootstrap_routes()
        if not routes:
            return
        try:
            from d810.analyses.value_flow.observation import FactObservation
            from d810.core.observability import emit
            from d810.core.observability_events import FactObservationsObserved

            generation = int(session.native_preanalysis.evidence_generation)
            observations = tuple(
                FactObservation(
                    fact_id=(
                        "preopt_bootstrap_route:"
                        f"source=0x{route.source_anchor_ea:X}:"
                        f"state=0x{route.state:X}:"
                        f"handler=0x{route.handler_anchor_ea:X}:"
                        f"generation={generation}"
                    ),
                    kind="PreoptBootstrapRouteFact",
                    semantic_key=(
                        "preopt_bootstrap_route:"
                        f"source=0x{route.source_anchor_ea:X}:"
                        f"state=0x{route.state:X}:"
                        f"handler=0x{route.handler_anchor_ea:X}"
                    ),
                    maturity=str(payload.provider_phase.friendly_provider_level),
                    phase="pre_d810",
                    confidence=1.0,
                    source_ea=int(route.source_anchor_ea),
                    payload=route.diagnostic_payload(
                        generation=generation,
                        rebound=True,
                    ),
                    evidence=(route.proof_kind.value,),
                )
                for route in routes
            )
            emit(
                FactObservationsObserved(
                    snapshot=payload.snapshot,
                    func_ea=int(payload.func_ea),
                    observations=observations,
                )
            )
            session.native_preanalysis.mark_rebound_bootstrap_routes_published(routes)
        except Exception:
            logger.debug(
                "bootstrap-route diagnostic publication failed for func=0x%x",
                int(payload.func_ea),
                exc_info=True,
            )

    def _publish_materialized_transfer_facts(
        self,
        payload: FlowgraphReadyPayload,
    ) -> None:
        """Persist the complete portable resolver inventory once per epoch."""
        if payload.snapshot is None:
            return
        session = self.current_session(int(payload.func_ea))
        if session is None:
            return
        transfers = (
            session.native_preanalysis.pending_materialized_transfers_for_publication()
        )
        if not transfers:
            return
        try:
            from d810.analyses.value_flow.observation import FactObservation
            from d810.core.observability import emit
            from d810.core.observability_events import FactObservationsObserved

            generation = int(session.native_preanalysis.evidence_generation)
            inventory_revision = int(
                session.native_preanalysis.transfer_inventory_revision
            )
            observations = []
            for transfer in transfers:
                payload_row = transfer.diagnostic_payload(
                    generation=generation,
                    inventory_revision=inventory_revision,
                )
                semantic_row = dict(payload_row)
                semantic_row.pop("generation", None)
                semantic_row.pop("inventory_revision", None)
                fingerprint = hashlib.sha256(
                    json.dumps(
                        semantic_row,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()[:20]
                observations.append(
                    FactObservation(
                        fact_id=(
                            "resolver_transfer:"
                            f"generation={generation}:"
                            f"revision={inventory_revision}:proof={fingerprint}"
                        ),
                        kind="ResolverTransferEvidenceFact",
                        semantic_key=f"resolver_transfer:proof={fingerprint}",
                        maturity=str(payload.provider_phase.friendly_provider_level),
                        phase="pre_d810",
                        confidence=1.0,
                        source_ea=int(transfer.source_jmp_ea),
                        payload=payload_row,
                        evidence=(str(transfer.resolver_kind),),
                    )
                )
            emit(
                FactObservationsObserved(
                    snapshot=payload.snapshot,
                    func_ea=int(payload.func_ea),
                    observations=tuple(observations),
                )
            )
            session.native_preanalysis.mark_materialized_transfers_published(transfers)
        except Exception:
            logger.debug(
                "resolver-transfer diagnostic publication failed for func=0x%x",
                int(payload.func_ea),
                exc_info=True,
            )

    def capture_ctree(
        self,
        cfunc: typing.Any,
        *,
        func_ea: int,
        provider_phase: ProviderPhaseSnapshot,
    ) -> None:
        """Collect ctree evidence without making the hook own a phase object."""
        runtime = self.preanalysis_runtime
        if runtime is None:
            return
        try:
            runtime.capture_ctree(
                cfunc,
                func_ea=int(func_ea),
                provider_phase=provider_phase,
            )
            session = self.current_session(int(func_ea))
            if session is not None:
                from d810.core.observability_events import LifecycleEventObserved

                emit_diagnostic(
                    LifecycleEventObserved(
                        session_id=session.identity_key,
                        func_ea=int(func_ea),
                        event_kind="ctree_captured",
                        provider=str(provider_phase.provider_name),
                        maturity=str(provider_phase.friendly_provider_level),
                        phase="ctree",
                        evidence_generation=int(
                            session.native_preanalysis.evidence_generation
                        ),
                        mba_generation_before=int(session.current_mba_generation),
                        mba_generation_after=int(session.current_mba_generation),
                        summary="captured live ctree evidence",
                        payload={
                            "provider_level": int(provider_phase.provider_level),
                        },
                    )
                )
        except Exception:
            logger.exception(
                "preanalysis ctree collection failed for func=0x%x maturity=%s",
                int(func_ea),
                provider_phase.friendly_provider_level,
            )

    def analyze_current_function(self, *, function_ea: int, source: str) -> None:
        """Derive fresh hints and apply them through the manager-owned scope.

        The preanalysis SQLite hint rows are a compatibility/UI projection, not
        a cross-decompilation execution cache.  This live path always invokes
        ``analyze`` against evidence collected in the *current* session and
        records the resulting scope decision as a journal child when one is
        active.  The journal record is descriptive only: a storage failure
        cannot change analysis or rule activation behavior.
        """
        if self.analysis_runtime is None:
            return
        function_ea = int(function_ea)
        session = self.current_session(function_ea)
        journal = None if session is None else session.execution_journal
        journal_attempt = None
        if journal is not None:
            try:
                journal_attempt = journal.begin_attempt(
                    session.session_id,
                    parent_attempt_id=session.preanalysis_attempt_id,
                    stage_id="execution_hints:fresh_analysis",
                    domain=ExecutionDomain.HOOK,
                )
            except Exception:
                logger.debug(
                    "execution journal: failed to begin fresh-hint attempt "
                    "for func=0x%x",
                    function_ea,
                    exc_info=True,
                )
        try:
            hints = self.analysis_runtime.analyze(function_ea)
        except Exception as exc:
            logger.exception("analysis failed for func=0x%x", function_ea)
            if journal_attempt is not None:
                try:
                    journal.advance(
                        journal_attempt,
                        status=ExecutionAttemptStatus.FAILED,
                        reason_code=f"{type(exc).__name__}: {exc}",
                        details={
                            "hint_source": "fresh_analysis",
                            "trigger_source": str(source),
                        },
                    )
                except Exception:
                    logger.debug(
                        "execution journal: failed to record hint-analysis failure "
                        "for func=0x%x",
                        function_ea,
                        exc_info=True,
                    )
            return
        if hints is None or self.execution_scope_service is None:
            if journal_attempt is not None:
                try:
                    journal.advance(
                        journal_attempt,
                        status=ExecutionAttemptStatus.ABSTAINED,
                        reason_code=(
                            "no_fresh_hints"
                            if hints is None
                            else "execution_scope_unavailable"
                        ),
                        details={
                            "hint_source": "fresh_analysis",
                            "trigger_source": str(source),
                        },
                    )
                except Exception:
                    logger.debug(
                        "execution journal: failed to record hint abstention "
                        "for func=0x%x",
                        function_ea,
                        exc_info=True,
                    )
            return
        try:
            apply_result = self.execution_scope_service.apply_hints(hints)
            self.analysis_runtime.record_execution_scope_outcome(
                func_ea=function_ea,
                hints=hints,
                apply_result=apply_result,
                source=source,
            )
        except Exception as exc:
            logger.exception(
                "rule-scope hint application failed for func=0x%x", function_ea
            )
            if journal_attempt is not None:
                try:
                    journal.advance(
                        journal_attempt,
                        status=ExecutionAttemptStatus.FAILED,
                        reason_code=f"{type(exc).__name__}: {exc}",
                        details={
                            "hint_source": "fresh_analysis",
                            "trigger_source": str(source),
                        },
                    )
                except Exception:
                    logger.debug(
                        "execution journal: failed to record hint-application "
                        "failure for func=0x%x",
                        function_ea,
                        exc_info=True,
                    )
            return
        if journal_attempt is not None:
            payload = {
                "func_ea": function_ea,
                "obfuscation_type": getattr(hints, "obfuscation_type", None),
                "confidence": getattr(hints, "confidence", None),
                "recommended_inferences": tuple(
                    str(value) for value in getattr(hints, "recommended_inferences", ())
                ),
                "suppressed_stages": tuple(
                    str(value) for value in getattr(hints, "suppress_stages", ())
                ),
            }
            try:
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
                effect = ExecutionEffectRef(
                    kind="fresh_execution_hints",
                    ref_id=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                    detail=payload,
                )
                journal.advance(
                    journal_attempt,
                    status=ExecutionAttemptStatus.COMPLETED,
                    effect_refs=(effect,),
                    details={
                        "hint_source": "fresh_analysis",
                        "trigger_source": str(source),
                        "inferences_applied": tuple(
                            str(value)
                            for value in getattr(apply_result, "inferences_applied", ())
                        ),
                        "stages_suppressed": tuple(
                            str(value)
                            for value in getattr(apply_result, "stages_suppressed", ())
                        ),
                    },
                )
            except Exception:
                logger.debug(
                    "execution journal: failed to record fresh-hint application "
                    "for func=0x%x",
                    function_ea,
                    exc_info=True,
                )

    def finish_hexrays_session(self, *, force: bool = False) -> None:
        """Finish the innermost session and publish its typed observer event."""
        if not self._active_sessions:
            return None
        activation = self._active_sessions[-1]
        if (
            not force
            and activation.owns_session
            and activation.session.native_preanalysis_depth > 0
        ):
            # A defensive guard for a preflight callback that did not receive
            # its borrowed activation. The manager releases the reservation
            # before the public top-level decompile can finish this owner.
            return None
        if not force and activation.owns_session and (
            activation.session.native_preanalysis.has_pending_generated_restart
            or activation.session.native_preanalysis.has_exhausted_poison_restart
        ):
            # Retain the evidence owner until the manager drives the staged
            # MERR_REDO or refuses a terminally exhausted poisoned result.
            return None
        self._active_sessions.pop()
        if not activation.owns_session:
            return None
        session = activation.session
        attachment = session.resolver_attachment
        if attachment is not None:
            try:
                attachment.release_live_bindings()
            except Exception:
                logger.debug(
                    "session attachment cleanup failed for func=0x%x",
                    int(session.function_ea),
                    exc_info=True,
                )
        session.resolver_attachment = None
        session.current_mba_identity_index = None
        parent = self._active_sessions[-1].session if self._active_sessions else None
        preanalysis_runtime = self.preanalysis_runtime
        if preanalysis_runtime is not None:
            try:
                preanalysis_runtime.finish_session(session.event)
            except Exception:
                logger.exception(
                    "preanalysis runtime session finish failed for func=0x%x",
                    session.function_ea,
                )
        analysis_runtime = self.analysis_runtime
        if analysis_runtime is not None:
            try:
                analysis_runtime.finish_session(
                    session.event,
                    resume_event=(parent.event if parent is not None else None),
                )
            except Exception:
                logger.exception(
                    "analysis runtime session finish failed for func=0x%x",
                    session.function_ea,
                )
        if (
            self.execution_journal is not None
            and session.preanalysis_attempt_id is not None
        ):
            try:
                self.execution_journal.flush_published_attempts()
            except Exception:
                logger.debug(
                    "execution journal: failed to flush published attempts "
                    "for func=0x%x",
                    session.function_ea,
                    exc_info=True,
                )
            try:
                self.execution_journal.flush_callback_summaries(
                    session.session_id,
                    parent_attempt_id=session.preanalysis_attempt_id,
                )
            except Exception:
                logger.debug(
                    "execution journal: failed to flush callback summary for func=0x%x",
                    session.function_ea,
                    exc_info=True,
                )
            attempt = self.execution_journal.get_attempt(session.preanalysis_attempt_id)
            if attempt is not None and attempt.status is ExecutionAttemptStatus.STARTED:
                self.execution_journal.advance(
                    attempt,
                    status=ExecutionAttemptStatus.COMPLETED,
                )
        self._observe_session(session, "finished")
        self._emit_session_event(DecompilationEvent.SESSION_FINISHED, session.event)
        # The coordinator is the sole owner that knows a top-level session has
        # actually finished.  Closing here (after both diagnostic and manager
        # lifecycle events have been delivered) covers rendered, failed, and
        # next-prolog-abandoned outcomes without splitting a nested owner from
        # its still-active parent.
        if not self._active_sessions:
            # Publish the LAST attempt's evaluator gaps before the session
            # closes.  The per-attempt flush hangs off the terminal candidate
            # outcome, so an attempt with no terminal record after it -- the
            # final one of a decompilation -- warned and published nothing
            # (ticket d81-c6n7).
            try:
                flush_all_emulator_gaps()
            except Exception:  # noqa: BLE001 — diagnostics never break a run
                logger.debug("emulator gap final flush failed", exc_info=True)
            finally:
                # Drop this activity's session references now that every
                # scope they own has been flushed (ticket d81-e0uy) -- an
                # uncleared list would both re-flush (harmlessly, since
                # _flush_scope no-ops on an empty scope) and leak session
                # objects across every future decompile in this process.
                self._sessions_pending_gap_flush.clear()
            close_observability_session()
        return None

    def _emit_session_event(
        self,
        event: DecompilationEvent,
        payload: DecompilationSessionEvent,
    ) -> None:
        """Publish typed lifecycle events from their sole owning boundary."""
        emitter = self.event_emitter
        if emitter is None:
            return
        try:
            emitter.emit(event, payload)
        except Exception:
            logger.exception(
                "session event emission failed for event=%s func=0x%x",
                event.value,
                int(payload.function_ea),
            )
