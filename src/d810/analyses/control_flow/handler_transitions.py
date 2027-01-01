"Handler transition preanalysis collector.\n\nThin adapter over the canonical transition report API. The collector accepts:\n\n- a prebuilt report object or serialized report payload in target metadata\n- graph-portable inputs (`flow_graph` + `transition_result`)\n- live condition-chain inputs (`mba` + dispatcher metadata) as a last resort\n"

from __future__ import annotations

import time
from types import MappingProxyType

from d810.core.logging import getLogger
from d810.core.typing import Any, Mapping, Optional
from d810.analyses.control_flow.transition_report import (
    DispatcherTransitionReport,
    TransitionKind,
    build_dispatcher_transition_report,
    build_dispatcher_transition_report_from_graph,
    transition_report_from_dict,
    transition_report_to_dict,
)
from d810.analyses.control_flow.collection_context import (
    PreanalysisCollectionContext,
    coerce_preanalysis_collection_context,
)
from d810.analyses.control_flow.models import CandidateFlag, PreanalysisResult

logger = getLogger(__name__)


class HandlerTransitionsCollector:
    "Preanalysis collector for handler transition coverage and quality."

    name: str = "handler_transitions"
    # ``None`` == "fire at all maturities" (the PreanalysisPhase ALL_MATURITIES
    # sentinel is itself ``None``). The phase id/maturity reaches collect()
    # as an int arg, so this collector no longer imports the orchestrator.
    maturities: frozenset[int] | None = None
    level: str = "microcode"

    @staticmethod
    def _get_metadata(target: Any) -> Mapping[str, object]:
        metadata = getattr(target, "metadata", None)
        if isinstance(metadata, Mapping):
            return metadata
        return {}

    @staticmethod
    def _get_optional_int(value: object) -> Optional[int]:
        if value is None:
            return None
        return int(value)

    @classmethod
    def _get_field(
        cls,
        target: Any,
        metadata: Mapping[str, object],
        name: str,
    ) -> object:
        return metadata.get(name, getattr(target, name, None))

    @staticmethod
    def _report_from_payload(payload: object) -> DispatcherTransitionReport | None:
        if isinstance(payload, DispatcherTransitionReport):
            return payload
        if isinstance(payload, Mapping):
            try:
                return transition_report_from_dict(payload)
            except Exception:
                logger.warning(
                    "Failed to deserialize transition report payload",
                    exc_info=True,
                )
        return None

    @classmethod
    def _resolve_report(
        cls,
        target: Any,
    ) -> DispatcherTransitionReport | None:
        metadata = cls._get_metadata(target)
        for payload in (
            metadata.get("transition_report"),
            metadata.get("transition_report_payload"),
            getattr(target, "transition_report", None),
            getattr(target, "transition_report_payload", None),
        ):
            report = cls._report_from_payload(payload)
            if report is not None:
                return report

        dispatcher_entry_serial = cls._get_optional_int(
            cls._get_field(target, metadata, "dispatcher_entry_serial")
        )
        flow_graph = cls._get_field(target, metadata, "flow_graph")
        transition_result = cls._get_field(target, metadata, "transition_result")
        if (
            flow_graph is not None
            and transition_result is not None
            and dispatcher_entry_serial is not None
        ):
            return build_dispatcher_transition_report_from_graph(
                flow_graph=flow_graph,
                transition_result=transition_result,
                dispatcher_entry_serial=dispatcher_entry_serial,
                state_var_stkoff=cls._get_optional_int(
                    cls._get_field(target, metadata, "state_var_stkoff")
                ),
                state_var_lvar_idx=cls._get_optional_int(
                    cls._get_field(target, metadata, "state_var_lvar_idx")
                ),
                pre_header_serial=cls._get_optional_int(
                    cls._get_field(target, metadata, "pre_header_serial")
                ),
                initial_state=cls._get_optional_int(
                    cls._get_field(target, metadata, "initial_state")
                ),
                handler_range_map=metadata.get("handler_range_map"),
                condition_chain_blocks=tuple(
                    metadata.get("condition_chain_blocks", ())
                ),
                diagnostics=tuple(metadata.get("diagnostics", ())),
            )

        if dispatcher_entry_serial is None:
            return None

        mba = metadata.get("mba", target)
        return build_dispatcher_transition_report(
            mba=mba,
            dispatcher_entry_serial=dispatcher_entry_serial,
            state_var_stkoff=cls._get_optional_int(
                cls._get_field(target, metadata, "state_var_stkoff")
            ),
            state_var_lvar_idx=cls._get_optional_int(
                cls._get_field(target, metadata, "state_var_lvar_idx")
            ),
        )

    @classmethod
    def build_result_from_report(
        cls,
        report: DispatcherTransitionReport,
        *,
        func_ea: int,
        provider_level: int,
        timestamp: float | None = None,
        observation_summary_ref: Mapping[str, object] | None = None,
    ) -> PreanalysisResult:
        candidates: list[CandidateFlag] = []
        for row in report.rows:
            if row.kind == TransitionKind.UNKNOWN:
                candidates.append(
                    CandidateFlag(
                        kind="handler_transition_unknown",
                        block_serial=row.handler_serial,
                        confidence=0.9,
                        detail=row.transition_label,
                    )
                )

        metrics: dict[str, object] = {
            "handlers_total": report.summary.handlers_total,
            "handlers_known": report.summary.known_count,
            "handlers_conditional": report.summary.conditional_count,
            "handlers_exit": report.summary.exit_count,
            "handlers_unknown": report.summary.unknown_count,
            "dispatcher_entry_serial": report.dispatcher_entry_serial,
            "pre_header_serial": report.pre_header_serial,
            "transition_report": transition_report_to_dict(report),
        }
        if isinstance(observation_summary_ref, Mapping) and observation_summary_ref:
            metrics["observation_summary_ref"] = MappingProxyType(
                dict(observation_summary_ref)
            )

        return PreanalysisResult(
            collector_name=cls.name,
            func_ea=func_ea,
            provider_level=provider_level,
            timestamp=time.time() if timestamp is None else timestamp,
            metrics=MappingProxyType(metrics),
            candidates=tuple(candidates),
        )

    def collect(
        self,
        target: Any,
        context: PreanalysisCollectionContext | None = None,
        func_ea: int | None = None,
        **legacy_fields: object,
    ) -> PreanalysisResult:
        context = coerce_preanalysis_collection_context(
            context,
            func_ea=func_ea,
            legacy_fields=legacy_fields,
        )
        report = self._resolve_report(target)
        if report is None:
            return PreanalysisResult(
                collector_name=self.name,
                func_ea=context.func_ea,
                provider_level=context.provider_level,
                timestamp=time.time(),
                metrics=MappingProxyType({}),
                candidates=(),
            )

        metadata = self._get_metadata(target)
        obs_ref = metadata.get("observation_summary_ref")
        return self.build_result_from_report(
            report,
            func_ea=context.func_ea,
            provider_level=context.provider_level,
            observation_summary_ref=obs_ref if isinstance(obs_ref, Mapping) else None,
        )
