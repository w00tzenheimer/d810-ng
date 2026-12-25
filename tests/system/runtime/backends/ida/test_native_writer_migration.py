"""Runtime proof for the first manager-routed native writer."""

from __future__ import annotations

import json
import uuid

import pytest

pytestmark = [pytest.mark.requires_ida, pytest.mark.runtime, pytest.mark.hexrays]

ida_bytes = pytest.importorskip("ida_bytes")
idaapi = pytest.importorskip("idaapi")
ida_funcs = pytest.importorskip("ida_funcs")
ida_nalt = pytest.importorskip("ida_nalt")
ida_xref = pytest.importorskip("ida_xref")
idautils = pytest.importorskip("idautils")
idc = pytest.importorskip("idc")

from d810.core import ida_compat
from d810.backends.hexrays.native_patch_lifecycle import (  # noqa: E402
    IdaCallerDiscovery,
    IdaCfuncCacheInvalidator,
    IdaControlledRedoDecompiler,
)
from d810.backends.hexrays.native_preanalysis_key import (  # noqa: E402
    resolve_native_preanalysis_identity,
)
from d810.backends.ida.native_patch.capture import (  # noqa: E402
    IdaLiveDatabaseReader,
    capture_range_evidence,
)
from d810.backends.ida.native_patch.gateway import (  # noqa: E402
    IdaNativeByteWriter,
    NativePatchGateway,
)
from d810.backends.ida.native_patch.indirect_label_plan import (  # noqa: E402
    IndirectLabelPlanBuildError,
    IndirectLabelPlanFailureReason,
    IndirectLabelPlanRequest,
    build_indirect_label_metadata_plan,
)
from d810.backends.ida.native_patch.journal import SQLiteNativePatchJournal  # noqa: E402
from d810.backends.ida.native_patch.metadata import (  # noqa: E402
    IdaMetadataActionExecutor,
    _parse_scoped_item_state,
)
from d810.backends.ida.native_patch.reanalysis import (  # noqa: E402
    IdaFunctionExtentRestorer,
    IdaFunctionFlowRestorer,
    IdaFunctionReanalyzer,
)
from d810.core.execution_journal import (  # noqa: E402
    DecompilationSessionId,
    ExecutionAttemptId,
    ExecutionAttemptStatus,
    ExecutionDomain,
)
from d810.core.execution_journal_store import ExecutionJournalStore  # noqa: E402
from d810.capabilities.native_patch import NativePatchTransactionId  # noqa: E402
from d810.core.persistence import SQLiteOptimizationStorage  # noqa: E402
from d810.backends.ida.native_patch.issuer import (  # noqa: E402
    NativePatchIssuerRegistry,
    indirect_label_materializer_issuer,
)
from d810.transforms.native_patch_plan import (  # noqa: E402
    NativeAddressRange,
    NativeMetadataActionKind,
)
from d810.hexrays.preanalysis.indirect_jump_labels import (  # noqa: E402
    IndirectLabelMaterializationPlan,
    IndirectLabelMaterializationResult,
    NativePatchPlanRequest,
)
from d810.hexrays.preanalysis.indirect_jump_discovery import (  # noqa: E402
    discover_indirect_jump_table,
)
from d810.manager.native_writer_migration import (  # noqa: E402
    ManagerOwnedNativePatchRequestExecutor,
    PreparedNativePatchRequest,
)


def test_disabled_native_writer_request_does_not_lower_or_apply() -> None:
    calls: list[object] = []
    request = NativePatchPlanRequest(
        materialization=IndirectLabelMaterializationPlan(
            function_ea=0x1000,
            label_start=0x1010,
            label_end=0x1020,
            table_address=0x2000,
            table_count=1,
            target_eas=(0x1010,),
        ),
        dispatch_jump_ea=0x1008,
        switch_start_ea=None,
        install_switch_info=False,
        state_base=1,
        state_var_stkoff=None,
    )
    executor = ManagerOwnedNativePatchRequestExecutor(
        gateway=object(),  # disabled policy must make this unreachable
        user_enabled=lambda _request: False,
        execution_journal=object(),  # disabled policy must make this unreachable
        parent_attempt_for_request=lambda proposal: calls.append(proposal),
        build_plan=lambda proposal, attempt_id: calls.append((proposal, attempt_id)),
    )

    result = executor(request)

    assert calls == []
    assert not result.success
    assert result.reason == "native_patch_policy_disabled"


def test_plan_build_abstention_records_a_typed_diagnostic(tmp_path) -> None:
    journal = ExecutionJournalStore(tmp_path / "execution.sqlite")
    session = DecompilationSessionId.new()
    parent = journal.begin_attempt(
        session,
        stage_id="hexrays_preanalysis",
        domain=ExecutionDomain.HOOK,
    )
    request = NativePatchPlanRequest(
        materialization=IndirectLabelMaterializationPlan(
            function_ea=0x1000,
            label_start=0x1010,
            label_end=0x1020,
            table_address=0x2000,
            table_count=1,
            target_eas=(0x1010,),
        ),
        dispatch_jump_ea=0x1008,
        switch_start_ea=None,
        install_switch_info=False,
        state_base=1,
        state_var_stkoff=None,
    )
    executor = ManagerOwnedNativePatchRequestExecutor(
        gateway=object(),
        user_enabled=lambda _request: True,
        execution_journal=journal,
        parent_attempt_for_request=lambda _request: parent.attempt_id,
        build_plan=lambda _request, _attempt: (_ for _ in ()).throw(
            IndirectLabelPlanBuildError(
                "cannot losslessly recreate 'data:6' as 'code:7' at 0x180013eaa",
                reason=(
                    IndirectLabelPlanFailureReason.LOSSLESS_ITEM_RECREATION_UNSUPPORTED
                ),
                ea=0x180013EAA,
                before_shape="data:6",
                after_shape="code:7",
            )
        ),
    )

    result = executor(request)
    child = journal.attempts_for_session(session)[-1]

    assert not result.success
    assert child.status is ExecutionAttemptStatus.ABSTAINED
    assert dict(child.details) == {
        "kind": "native_plan_unavailable",
        "error_type": "IndirectLabelPlanBuildError",
        "reason": "lossless_item_recreation_unsupported",
        "ea": 0x180013EAA,
        "before_shape": "data:6",
        "after_shape": "code:7",
        "message": ("cannot losslessly recreate 'data:6' as 'code:7' at 0x180013eaa"),
    }
    journal.close()


def _first_jump_non_successor_target() -> tuple[int, int, int]:
    """Find a jump and an in-function item it does not already reference."""
    metadata = IdaMetadataActionExecutor()
    for raw_function_ea in idautils.Functions():
        function_ea = int(raw_function_ea)
        function = ida_compat.get_func(ida_funcs, function_ea)
        assert function is not None
        item_heads = tuple(
            int(ea) for ea in idautils.Heads(function_ea, int(function.end_ea))
        )
        for source_ea in item_heads:
            if str(idc.print_insn_mnem(source_ea)).lower() != "jmp":
                continue
            current = metadata.read_state(
                NativeMetadataActionKind.UPDATE_XREF, source_ea
            )
            existing_targets = {
                int(row.partition("@")[0], 16)
                for row in current.removeprefix("cref3:").split(",")
                if row
            }
            for candidate in item_heads:
                # Never delete the function entry: IDA may retire the whole
                # function, which would test ownership loss instead of item
                # recreation.  A later head preserves the owning function.
                if candidate > source_ea and candidate not in existing_targets:
                    return function_ea, source_ea, candidate
    pytest.skip("no jump with an unreferenced in-function item target")


def test_unknown_item_target_fails_closed_without_metadata_drift(copy_of_idb) -> None:
    """The explicit UNKNOWN head witness is not enough to authorize a write.

    A disposable-IDB apply/restore experiment showed required reanalysis
    recreates the item as code after its inverse. Until that lifecycle has a
    lossless proof, the planner must preserve the complete captured target
    evidence and abstain before the gateway starts a transaction.
    """
    function_ea, source_ea, target_ea = _first_jump_non_successor_target()
    function = ida_compat.get_func(ida_funcs, function_ea)
    assert function is not None
    size = int(ida_bytes.get_item_size(target_ea))
    assert size > 0
    assert ida_bytes.del_items(target_ea, ida_bytes.DELIT_SIMPLE, size)

    metadata = IdaMetadataActionExecutor()
    flags = ida_bytes.get_flags(target_ea)
    assert ida_bytes.is_unknown(flags)
    assert ida_bytes.get_item_head(target_ea) == target_ea
    assert metadata.read_state(NativeMetadataActionKind.RECREATE_ITEM, target_ea) == (
        "unknown"
    )
    before = capture_range_evidence(
        IdaLiveDatabaseReader(),
        NativeAddressRange(target_ea, target_ea + size),
        function_ea=function_ea,
    )
    assert before.ok

    with pytest.raises(
        IndirectLabelPlanBuildError,
        match="unknown-item recreation is not yet proven reversible",
    ):
        build_indirect_label_metadata_plan(
            IndirectLabelPlanRequest(
                function_ea=function_ea,
                label_start=target_ea,
                label_end=int(function.end_ea),
                table_address=0,
                table_count=1,
                target_eas=(target_ea,),
                dispatch_jump_ea=source_ea,
                switch_start_ea=None,
                install_switch_info=False,
                state_base=0,
                state_var_stkoff=None,
            ),
            authorizing_attempt_id=ExecutionAttemptId(DecompilationSessionId.new(), 1),
        )

    after = capture_range_evidence(
        IdaLiveDatabaseReader(),
        NativeAddressRange(target_ea, target_ea + size),
        function_ea=function_ea,
    )
    assert after.ok
    assert after.evidence == before.evidence


def test_enabled_request_applies_real_metadata_plan_and_records_child_effects(
    copy_of_idb, tmp_path
) -> None:
    """The migrated path reaches live IDA only through the authorized gateway."""
    function_ea, source_ea, target_ea = _first_jump_non_successor_target()
    function = ida_compat.get_func(ida_funcs, function_ea)
    assert function is not None
    request = NativePatchPlanRequest(
        materialization=IndirectLabelMaterializationPlan(
            function_ea=function_ea,
            label_start=target_ea,
            label_end=int(function.end_ea),
            table_address=0,
            table_count=1,
            target_eas=(target_ea,),
        ),
        dispatch_jump_ea=source_ea,
        switch_start_ea=None,
        install_switch_info=False,
        state_base=0,
        state_var_stkoff=None,
    )
    native_journal = SQLiteNativePatchJournal(tmp_path / "native-patch.sqlite")
    execution_journal = ExecutionJournalStore(tmp_path / "execution.sqlite")
    certificate_store = SQLiteOptimizationStorage(":memory:")
    try:
        identity_resolution = resolve_native_preanalysis_identity(
            function_ea,
            profile_config={},
        )
        current_database_identity = (
            identity_resolution.identity_resolution.database_uuid
        )
        assert current_database_identity is not None
        gateway = NativePatchGateway(
            journal=native_journal,
            reader=IdaLiveDatabaseReader(),
            writer=IdaNativeByteWriter(),
            decode_replacement=lambda _ea, _data: (_ for _ in ()).throw(
                RuntimeError("metadata-only plan attempted byte decoding")
            ),
            reanalyzer=IdaFunctionReanalyzer(),
            extent_restorer=IdaFunctionExtentRestorer(),
            flow_restorer=IdaFunctionFlowRestorer(),
            metadata_executor=IdaMetadataActionExecutor(),
            cache_invalidator=IdaCfuncCacheInvalidator(),
            caller_discovery=IdaCallerDiscovery(),
            redo_decompiler=IdaControlledRedoDecompiler(),
            certificate_store=certificate_store,
            issuer_registry=NativePatchIssuerRegistry(
                (indirect_label_materializer_issuer(),)
            ),
            current_database_identity=current_database_identity,
            d810_version="native-writer-migration-system-test",
        )
        session = DecompilationSessionId.new()
        parent = execution_journal.begin_attempt(
            session,
            stage_id="hexrays_preanalysis",
            domain=ExecutionDomain.HOOK,
        )

        def build_plan(proposal, attempt_id):
            plan = build_indirect_label_metadata_plan(
                IndirectLabelPlanRequest(
                    function_ea=proposal.materialization.function_ea,
                    label_start=proposal.materialization.label_start,
                    label_end=proposal.materialization.label_end,
                    table_address=proposal.materialization.table_address,
                    table_count=proposal.materialization.table_count,
                    target_eas=proposal.materialization.target_eas,
                    dispatch_jump_ea=proposal.dispatch_jump_ea,
                    switch_start_ea=proposal.switch_start_ea,
                    install_switch_info=proposal.install_switch_info,
                    state_base=proposal.state_base,
                    state_var_stkoff=proposal.state_var_stkoff,
                ),
                authorizing_attempt_id=attempt_id,
            )
            assert plan.database_identity.input_file_hash == (
                ida_nalt.retrieve_input_file_sha256().hex()
            )
            uuid.UUID(plan.database_identity.idb_uuid)
            metadata = IdaMetadataActionExecutor()

            def observe_result():
                success = all(
                    metadata.read_state(
                        action.kind,
                        action.ea,
                        scope_state=(
                            action.expected_after
                            if action.expected_after.startswith(
                                ("item-xrefs:v1:", "item-xrefs:v2:")
                            )
                            else None
                        ),
                    )
                    == action.expected_after
                    for action in plan.operations[0].metadata_actions
                )
                return IndirectLabelMaterializationResult(
                    function_ea=proposal.materialization.function_ea,
                    table_address=proposal.materialization.table_address,
                    table_count=proposal.materialization.table_count,
                    label_start=proposal.materialization.label_start,
                    label_end=proposal.materialization.label_end,
                    target_count=len(proposal.materialization.target_eas),
                    materialized_target_count=(
                        len(proposal.materialization.target_eas) if success else 0
                    ),
                    dispatch_jump_ea=proposal.dispatch_jump_ea,
                    jump_xref_count=sum(
                        action.kind is NativeMetadataActionKind.UPDATE_XREF
                        for action in plan.operations[0].metadata_actions
                    ),
                    switch_info_installed=proposal.install_switch_info,
                    appended_tail=False,
                    success=success,
                    reason="materialized" if success else "metadata_mismatch",
                )

            return PreparedNativePatchRequest(plan=plan, observe_result=observe_result)

        executor = ManagerOwnedNativePatchRequestExecutor(
            gateway=gateway,
            user_enabled=lambda _request: True,
            execution_journal=execution_journal,
            parent_attempt_for_request=lambda _proposal: parent.attempt_id,
            build_plan=build_plan,
        )
        result = executor(request)

        assert result.success
        # The second request observes a stable already-normalized end state.
        # It must reach certificate reuse instead of failing during lowering
        # because there is no longer an xref delta to apply.
        second = executor(request)
        assert second.success
        attempts = execution_journal.attempts_for_session(session)
        assert len(attempts) == 3
        child = attempts[-2]
        assert child.parent_attempt_id == parent.attempt_id
        assert child.status is ExecutionAttemptStatus.COMPLETED
        assert [effect.kind for effect in child.effect_refs] == [
            "native_patch_proposal",
            "native_patch_preflight",
            "native_patch_diagnostic_snapshot",
            "native_patch_transaction",
            "native_patch_reanalysis",
            "native_patch_certificate",
        ]
        child_effects = {effect.kind: effect.ref_id for effect in child.effect_refs}
        assert (
            child_effects["native_patch_preflight"]
            != child_effects["native_patch_proposal"]
        )
        assert (
            certificate_store.get_native_patch_blob(
                "native_patch_preflight_receipt",
                child_effects["native_patch_preflight"],
            )
            is not None
        )
        assert (
            certificate_store.get_native_patch_blob(
                "native_patch_diagnostic_snapshot",
                child_effects["native_patch_diagnostic_snapshot"],
            )
            is not None
        )
        rerun = attempts[-1]
        assert rerun.status is ExecutionAttemptStatus.ABSTAINED
        assert [effect.kind for effect in rerun.effect_refs] == [
            "native_patch_proposal",
            "native_patch_preflight",
            "native_patch_diagnostic_snapshot",
            "native_patch_certificate",
        ]
        rerun_effects = {effect.kind: effect.ref_id for effect in rerun.effect_refs}
        assert (
            certificate_store.get_native_patch_blob(
                "native_patch_preflight_receipt",
                rerun_effects["native_patch_preflight"],
            )
            is not None
        )

        # Explicit restore must undo the actual manager-routed metadata
        # mutation and revoke the certificate that made the second request a
        # no-rerun abstention.
        transaction_id = NativePatchTransactionId(
            child_effects["native_patch_transaction"]
        )
        applied_actions = native_journal.metadata_actions(transaction_id)
        restored = gateway.restore(transaction_id)
        assert restored.ok
        assert restored.controlled_redo_function_eas == (function_ea,)
        metadata = IdaMetadataActionExecutor()
        for action in applied_actions:
            assert metadata.read_state(
                NativeMetadataActionKind(action.kind), action.ea
            ) == (action.recorded_before)
    finally:
        execution_journal.close()
        native_journal.close()


def test_tigress_canonical_31_target_gateway_round_trip(
    copy_of_idb, setup_libobfuscated_funcs, tmp_path
) -> None:
    """Exercise the real Tigress table through the canonical gateway."""
    function_ea = int(idc.get_name_ea_simple("tigress_flatten_indirect"))
    assert function_ea != int(getattr(idaapi, "BADADDR", -1))
    discovered = discover_indirect_jump_table(function_ea)
    assert discovered is not None
    target_eas = tuple(dict.fromkeys(int(ea) for ea in discovered.target_eas))
    assert len(target_eas) == 31
    assert len(set(target_eas)) == 31
    request = IndirectLabelPlanRequest(
        function_ea=function_ea,
        label_start=int(discovered.label_start),
        label_end=int(discovered.label_end),
        table_address=int(discovered.table_address),
        table_count=int(discovered.table_count),
        target_eas=target_eas,
        dispatch_jump_ea=int(discovered.dispatch_jump_ea),
        switch_start_ea=None,
        install_switch_info=False,
        state_base=int(discovered.initial_state or 0),
        state_var_stkoff=discovered.state_var_stkoff,
    )
    metadata = IdaMetadataActionExecutor()
    before = {
        int(ea): metadata.read_state(NativeMetadataActionKind.RECREATE_ITEM, int(ea))
        for ea in target_eas
    }
    plan = build_indirect_label_metadata_plan(
        request,
        authorizing_attempt_id=ExecutionAttemptId(DecompilationSessionId.new(), 1),
    )
    item_actions = [
        action
        for action in plan.operations[0].metadata_actions
        if action.kind is NativeMetadataActionKind.RECREATE_ITEM
    ]
    assert len(item_actions) >= 31
    native_journal = SQLiteNativePatchJournal(tmp_path / "tigress-native.sqlite")
    certificate_store = SQLiteOptimizationStorage(":memory:")
    try:
        identity = resolve_native_preanalysis_identity(function_ea, profile_config={})
        database_uuid = identity.identity_resolution.database_uuid
        assert database_uuid is not None
        gateway = NativePatchGateway(
            journal=native_journal,
            reader=IdaLiveDatabaseReader(),
            writer=IdaNativeByteWriter(),
            decode_replacement=lambda _ea, _data: (_ for _ in ()).throw(
                RuntimeError("metadata-only plan attempted byte decoding")
            ),
            reanalyzer=IdaFunctionReanalyzer(),
            extent_restorer=IdaFunctionExtentRestorer(),
            flow_restorer=IdaFunctionFlowRestorer(),
            metadata_executor=metadata,
            cache_invalidator=IdaCfuncCacheInvalidator(),
            caller_discovery=IdaCallerDiscovery(),
            redo_decompiler=IdaControlledRedoDecompiler(),
            certificate_store=certificate_store,
            issuer_registry=NativePatchIssuerRegistry((indirect_label_materializer_issuer(),)),
            current_database_identity=database_uuid,
            d810_version="tigress-canonical-31-system-test",
        )
        receipt = gateway.apply(plan)
        assert receipt.ok, receipt.rejection_reasons
        assert receipt.certificate is not None
        assert receipt.certificate.state.value == "applied"
        assert gateway.certificate_matches_current(plan, receipt.certificate)
        for ea in target_eas:
            assert metadata.read_state(
                NativeMetadataActionKind.RECREATE_ITEM,
                ea,
                scope_state=next(
                    action.expected_after
                    for action in item_actions
                    if action.ea == ea
                    and action.expected_after.startswith("item-xrefs:v2:")
                ),
            ).startswith("item-xrefs:v2:")
        restored = gateway.restore(receipt.transaction_id)
        assert restored.ok, restored.rejection_reasons
        for ea, token in before.items():
            assert metadata.read_state(NativeMetadataActionKind.RECREATE_ITEM, ea) == token
    finally:
        native_journal.close()


def test_real_phase_inverse_reopens_after_del_items_interrupt(
    copy_of_idb, setup_libobfuscated_funcs, tmp_path
) -> None:
    """A crash after IDA deletes the carrier resumes with recreation only."""
    function_ea = int(idc.get_name_ea_simple("tigress_flatten_indirect"))
    discovered = discover_indirect_jump_table(function_ea)
    assert discovered is not None
    target_eas = tuple(dict.fromkeys(int(ea) for ea in discovered.target_eas))
    request = IndirectLabelPlanRequest(
        function_ea=function_ea,
        label_start=int(discovered.label_start),
        label_end=int(discovered.label_end),
        table_address=int(discovered.table_address),
        table_count=int(discovered.table_count),
        target_eas=target_eas,
        dispatch_jump_ea=int(discovered.dispatch_jump_ea),
        switch_start_ea=None,
        install_switch_info=False,
        state_base=int(discovered.initial_state or 0),
        state_var_stkoff=discovered.state_var_stkoff,
    )
    plan = build_indirect_label_metadata_plan(
        request,
        authorizing_attempt_id=ExecutionAttemptId(DecompilationSessionId.new(), 1),
    )
    metadata = IdaMetadataActionExecutor()
    phase_payload = json.loads(
        plan.analysis_phase_witness.removeprefix("analysis-phase:v4:")
    )
    eligible_groups = [
        group
        for group in phase_payload["groups"]
        if group["origin_extent"] == group["destruction_extent"]
    ]
    assert eligible_groups, "Tigress fixture has no exact origin/destroy carrier"
    crash_origin = json.loads(
        min(
            eligible_groups,
            key=lambda group: group["origin_extent"][1] - group["origin_extent"][0],
        )["origin_data_state"].removeprefix("data:v2:")
    )
    crash_head = int(crash_origin["head_ea"])
    before = {
        int(ea): metadata.read_state(NativeMetadataActionKind.RECREATE_ITEM, int(ea))
        for ea in target_eas
    }
    native_path = tmp_path / "tigress-interrupted-inverse.sqlite"
    native_journal = SQLiteNativePatchJournal(native_path)
    certificate_store = SQLiteOptimizationStorage(":memory:")

    def build_gateway(journal, executor):
        identity = resolve_native_preanalysis_identity(function_ea, profile_config={})
        database_uuid = identity.identity_resolution.database_uuid
        assert database_uuid is not None
        return NativePatchGateway(
            journal=journal,
            reader=IdaLiveDatabaseReader(),
            writer=IdaNativeByteWriter(),
            decode_replacement=lambda _ea, _data: (_ for _ in ()).throw(
                RuntimeError("metadata-only plan attempted byte decoding")
            ),
            reanalyzer=IdaFunctionReanalyzer(),
            extent_restorer=IdaFunctionExtentRestorer(),
            flow_restorer=IdaFunctionFlowRestorer(),
            metadata_executor=executor,
            cache_invalidator=IdaCfuncCacheInvalidator(),
            caller_discovery=IdaCallerDiscovery(),
            redo_decompiler=IdaControlledRedoDecompiler(),
            certificate_store=certificate_store,
            issuer_registry=NativePatchIssuerRegistry((indirect_label_materializer_issuer(),)),
            current_database_identity=database_uuid,
            d810_version="tigress-interrupted-inverse-system-test",
        )

    class CrashAfterDeleteExecutor(IdaMetadataActionExecutor):
        delete_count = 0
        crashed = False

        def _restore_data_snapshot(self, ea, target_state, target_data, *, validate_witness=True):
            if not self.crashed and int(target_data["head_ea"]) == crash_head:
                assert ida_bytes.del_items(
                    int(target_data["head_ea"]), ida_bytes.DELIT_SIMPLE,
                    int(target_data["size"]),
                )
                self.delete_count += 1
                self.crashed = True
                raise KeyboardInterrupt("injected crash after del_items")
            return super()._restore_data_snapshot(
                ea, target_state, target_data, validate_witness=validate_witness
            )

    try:
        receipt = build_gateway(native_journal, metadata).apply(plan)
        assert receipt.ok, receipt.rejection_reasons
        crashing = CrashAfterDeleteExecutor()
        crashing_gateway = build_gateway(native_journal, crashing)
        with pytest.raises(KeyboardInterrupt, match="after del_items"):
            crashing_gateway.restore(receipt.transaction_id)
        phase_after_crash = crashing_gateway._phase_witness_for_transaction(
            receipt.transaction_id
        )
        assert phase_after_crash is not None
        intent_row = next(
            row
            for row in native_journal.analysis_reverse_steps(receipt.transaction_id)
            if row["status"] == "intent"
        )
        intent_step = phase_after_crash.reverse_schedule[int(intent_row["step_index"])]
        live_after_crash = crashing_gateway._live_phase_global_state(phase_after_crash)
        assert live_after_crash == intent_step.cleared_state
        native_journal.close()

        reopened_journal = SQLiteNativePatchJournal(native_path)
        try:
            reopened_gateway = build_gateway(reopened_journal, IdaMetadataActionExecutor())
            reopened_gateway.recover(receipt.transaction_id)
            restored_record = reopened_journal.get(receipt.transaction_id)
            assert restored_record.state.value == "RESTORED"
            assert crashing.delete_count == 1
            restored_metadata = IdaMetadataActionExecutor()
            for ea, token in before.items():
                assert restored_metadata.read_state(
                    NativeMetadataActionKind.RECREATE_ITEM, ea
                ) == token
        finally:
            reopened_journal.close()
    finally:
        certificate_store.close()


def test_tigress_boundary_flow_projects_after_adjacent_source(
    copy_of_idb, setup_libobfuscated_funcs, monkeypatch
) -> None:
    """The adjacent source's natural flow enters the group only afterward."""
    function_ea = int(idc.get_name_ea_simple("tigress_flatten_indirect"))
    discovered = discover_indirect_jump_table(function_ea)
    assert discovered is not None
    target_eas = tuple(dict.fromkeys(int(ea) for ea in discovered.target_eas))
    request = IndirectLabelPlanRequest(
        function_ea=function_ea,
        label_start=int(discovered.label_start),
        label_end=int(discovered.label_end),
        table_address=int(discovered.table_address),
        table_count=int(discovered.table_count),
        target_eas=target_eas,
        dispatch_jump_ea=int(discovered.dispatch_jump_ea),
        switch_start_ea=None,
        install_switch_info=False,
        state_base=int(discovered.initial_state or 0),
        state_var_stkoff=discovered.state_var_stkoff,
    )
    plan = build_indirect_label_metadata_plan(
        request,
        authorizing_attempt_id=ExecutionAttemptId(DecompilationSessionId.new(), 1),
    )
    metadata = IdaMetadataActionExecutor()
    item_actions = [
        action
        for action in plan.operations[0].metadata_actions
        if action.kind is NativeMetadataActionKind.RECREATE_ITEM
    ]
    grouped = []
    group_head = None
    for action in item_actions:
        parsed = _parse_scoped_item_state(action.expected_after, expected_ea=action.ea)
        if parsed is None or len(tuple(parsed["group_targets"])) != 5:
            continue
        grouped.append(action)
        group_head = int(parsed["head_ea"])
    assert len(grouped) == 10  # five transitions plus five final seals
    assert group_head is not None
    transitions = [action for action in grouped if action.expected_before != action.expected_after]
    assert len(transitions) == 5
    source = next(
        action
        for action in item_actions
        if (before := _parse_scoped_item_state(action.expected_before, expected_ea=action.ea))
        is not None
        and int(before["head_ea"]) + int(before["size"]) == group_head
        and action.ea + metadata._predict_code_xrefs(action.ea)[0] == group_head + 1
    )
    boundary = (int(source.ea), group_head + 1, int(ida_xref.fl_F), False, True)
    calls = []
    for name in ("add_cref", "del_cref", "add_dref", "del_dref"):
        monkeypatch.setattr(ida_xref, name, lambda *args, _name=name: calls.append(_name))
    scope = next(
        action.expected_after
        for action in transitions
        if action.expected_after.startswith("item-xrefs:v2:")
    )
    scope_ea = int(_parse_scoped_item_state(scope)["ea"])
    for action in transitions:
        assert metadata.apply_state(
            NativeMetadataActionKind.RECREATE_ITEM, action.ea, action.expected_after
        )
    before_source = _parse_scoped_item_state(
        metadata.read_state(
            NativeMetadataActionKind.RECREATE_ITEM,
            scope_ea,
            scope_state=scope,
        ),
        expected_ea=scope_ea,
    )
    assert before_source is not None
    assert boundary not in tuple(before_source["xrefs"])
    assert metadata.apply_state(
        NativeMetadataActionKind.RECREATE_ITEM, source.ea, source.expected_after
    )
    after_source = _parse_scoped_item_state(
        metadata.read_state(
            NativeMetadataActionKind.RECREATE_ITEM,
            scope_ea,
            scope_state=scope,
        ),
        expected_ea=scope_ea,
    )
    assert after_source is not None
    assert boundary in tuple(after_source["xrefs"])
    assert metadata.apply_state(
        NativeMetadataActionKind.RECREATE_ITEM, source.ea, source.expected_before
    )
    restored_group = _parse_scoped_item_state(
        metadata.read_state(
            NativeMetadataActionKind.RECREATE_ITEM,
            scope_ea,
            scope_state=scope,
        ),
        expected_ea=scope_ea,
    )
    assert restored_group is not None
    assert boundary not in tuple(restored_group["xrefs"])
    for action in reversed(transitions):
        assert metadata.apply_state(
            NativeMetadataActionKind.RECREATE_ITEM, action.ea, action.expected_before
        )
    assert calls == []
