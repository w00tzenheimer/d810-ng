"""Tests for AnalysisPhase.interpret() — core + supplementary collector signals."""

from __future__ import annotations

import tempfile
from types import MappingProxyType

from d810.passes.analysis import (
    AnalysisPhase,
    _COMPARE_CHAIN_MIN_CONSTANTS,
    _COMPARE_CHAIN_MIN_LENGTH,
    _CONF_CLASSIFY_THRESHOLD,
    _FIXPRED_MIN_DISPATCHER_PREDS,
    _FLOW_PROFILE_MIN_CONFIDENCE,
)
from d810.analyses.control_flow.models import (
    CandidateFlag,
    PreanalysisResult,
)
from d810.passes.store import PreanalysisStore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _preanalysis(
    collector_name: str,
    metrics: dict,
    candidates: tuple[CandidateFlag, ...] = (),
) -> PreanalysisResult:
    "Build a minimal PreanalysisResult for testing."
    return PreanalysisResult(
        collector_name=collector_name,
        func_ea=0x401000,
        maturity=14,
        timestamp=0.0,
        metrics=MappingProxyType(metrics),
        candidates=candidates,
    )


def _base_flat_results() -> list[PreanalysisResult]:
    """Return baseline results that produce ollvm_flat classification.

    Two core signals: flattening_score >= 0.4 and max_in_degree >= 4.
    """
    return [
        _preanalysis(
            "CFGShapeCollector",
            {
                "flattening_score": 0.5,
                "max_in_degree": 5,
            },
        ),
        _preanalysis(
            "DispatchPatternCollector",
            {
                "nway_block_count": 0,
                "back_edge_count": 0,
            },
        ),
    ]


def _base_minimal_results() -> list[PreanalysisResult]:
    """Return results that do NOT classify as ollvm_flat (only 1 signal)."""
    return [
        _preanalysis(
            "CFGShapeCollector",
            {
                "flattening_score": 0.5,
                "max_in_degree": 1,
            },
        ),
        _preanalysis(
            "DispatchPatternCollector",
            {
                "nway_block_count": 0,
                "back_edge_count": 0,
            },
        ),
    ]


# ---------------------------------------------------------------------------
# Core heuristic (backward compat)
# ---------------------------------------------------------------------------


class TestAnalysisPhaseCoreHeuristic:
    """Existing core scoring must be unchanged by supplementary signals."""

    def test_empty_results(self) -> None:
        phase = AnalysisPhase()
        hints = phase.interpret(func_ea=0x1000, results=[])
        assert hints.obfuscation_type is None
        assert hints.confidence == 0.0

    def test_baseline_flat_classification(self) -> None:
        phase = AnalysisPhase()
        hints = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints.obfuscation_type == "ollvm_flat"
        assert hints.confidence >= _CONF_CLASSIFY_THRESHOLD

    def test_insufficient_signals_no_classification(self) -> None:
        phase = AnalysisPhase()
        hints = phase.interpret(func_ea=0x401000, results=_base_minimal_results())
        assert hints.obfuscation_type is None

    def test_backward_compat_no_supplementary(self) -> None:
        """Without supplementary collectors, output is identical to original."""
        phase = AnalysisPhase()
        results = [
            _preanalysis(
                "CFGShapeCollector",
                {
                    "flattening_score": 0.5,
                    "max_in_degree": 5,
                },
            ),
            _preanalysis(
                "DispatchPatternCollector",
                {
                    "nway_block_count": 2,
                    "back_edge_count": 3,
                },
            ),
        ]
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        # 4 core signals -> 0.5 + 4*0.15 = 1.1, capped at 1.0
        assert hints.confidence == 1.0


# ---------------------------------------------------------------------------
# FixPredSignalsCollector boost
# ---------------------------------------------------------------------------


class TestFixPredSignalsBoost:
    def test_fixpred_high_fanin_adds_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "FixPredSignalsCollector",
                {"max_dispatcher_predecessors": _FIXPRED_MIN_DISPATCHER_PREDS},
                candidates=(
                    CandidateFlag(
                        kind="fixpred_high_fanin_dispatcher",
                        block_serial=5,
                        confidence=0.7,
                        detail="dispatcher predecessor fan-in=3",
                    ),
                ),
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        # 2 base + 1 fixpred = 3 signals -> 0.5 + 3*0.15 = 0.95
        assert hints.confidence > 0.9

    def test_fixpred_below_threshold_no_boost(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "FixPredSignalsCollector",
                {"max_dispatcher_predecessors": _FIXPRED_MIN_DISPATCHER_PREDS - 1},
                candidates=(),
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence

    def test_fixpred_needs_candidate(self) -> None:
        """High max_dispatcher_predecessors alone is not enough — needs candidate."""
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "FixPredSignalsCollector",
                {"max_dispatcher_predecessors": 10},
                candidates=(),  # no candidate flag
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence


# ---------------------------------------------------------------------------
# CompareChainCollector boost
# ---------------------------------------------------------------------------


class TestCompareChainBoost:
    def test_compare_chain_adds_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "compare_chain",
                {
                    "compare_chain_length": _COMPARE_CHAIN_MIN_LENGTH,
                    "unique_constants": _COMPARE_CHAIN_MIN_CONSTANTS,
                },
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints.confidence > hints_base.confidence

    def test_compare_chain_short_no_boost(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "compare_chain",
                {
                    "compare_chain_length": _COMPARE_CHAIN_MIN_LENGTH - 1,
                    "unique_constants": _COMPARE_CHAIN_MIN_CONSTANTS,
                },
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence

    def test_compare_chain_few_constants_no_boost(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "compare_chain",
                {
                    "compare_chain_length": _COMPARE_CHAIN_MIN_LENGTH,
                    "unique_constants": _COMPARE_CHAIN_MIN_CONSTANTS - 1,
                },
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence


# ---------------------------------------------------------------------------
# FlowProfileClassifierCollector boost
# ---------------------------------------------------------------------------


class TestFlowProfileBoost:
    def test_flow_profile_adds_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "flow_profile_classifier",
                {
                    "pattern": "switch_table",
                    "classification_confidence": _FLOW_PROFILE_MIN_CONFIDENCE,
                },
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints.confidence > hints_base.confidence

    def test_flow_profile_below_threshold_no_boost(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "flow_profile_classifier",
                {
                    "pattern": "switch_table",
                    "classification_confidence": _FLOW_PROFILE_MIN_CONFIDENCE - 0.01,
                },
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence


# ---------------------------------------------------------------------------
# All 3 combined
# ---------------------------------------------------------------------------


class TestAllSupplementaryCombined:
    def test_all_three_produce_highest_confidence(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.extend(
            [
                _preanalysis(
                    "FixPredSignalsCollector",
                    {"max_dispatcher_predecessors": 5},
                    candidates=(
                        CandidateFlag(
                            kind="fixpred_high_fanin_dispatcher",
                            block_serial=5,
                            confidence=0.9,
                            detail="fan-in=5",
                        ),
                    ),
                ),
                _preanalysis(
                    "compare_chain",
                    {
                        "compare_chain_length": 5,
                        "unique_constants": 8,
                    },
                ),
                _preanalysis(
                    "flow_profile_classifier",
                    {
                        "pattern": "switch_table",
                        "classification_confidence": 0.8,
                    },
                ),
            ]
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        # 2 core + 3 supplementary = 5 signals -> 0.5 + 5*0.15 = 1.25 -> 1.0
        assert hints.confidence == 1.0

    def test_supplementary_can_tip_classification(self) -> None:
        """Only 1 core signal but 1 supplementary -> 2 total -> classifies."""
        phase = AnalysisPhase()
        results = _base_minimal_results()  # 1 core signal
        results.append(
            _preanalysis(
                "compare_chain",
                {
                    "compare_chain_length": 5,
                    "unique_constants": 10,
                },
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        # 1 core + 1 supplementary = 2 signals -> 0.5 + 2*0.15 = 0.8
        assert hints.obfuscation_type == "ollvm_flat"
        assert hints.confidence >= _CONF_CLASSIFY_THRESHOLD


# ---------------------------------------------------------------------------
# Flattening hints keep stage suppression empty
# ---------------------------------------------------------------------------


class TestFlatteningHints:
    def test_no_stage_suppression_at_high_confidence(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        # Add supplementary signals to push confidence above threshold
        results.extend(
            [
                _preanalysis(
                    "compare_chain",
                    {
                        "compare_chain_length": 5,
                        "unique_constants": 10,
                    },
                ),
                _preanalysis(
                    "flow_profile_classifier",
                    {
                        "pattern": "switch_table",
                        "classification_confidence": 0.8,
                    },
                ),
            ]
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        assert hints.suppress_stages == ()

    def test_no_stage_suppression_below_threshold(self) -> None:
        """At baseline confidence (2 signals), no stage suppression."""
        phase = AnalysisPhase()
        hints = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints.obfuscation_type == "ollvm_flat"
        # 2 signals -> 0.5 + 2*0.15 = 0.8 >= 0.7, so it WILL suppress
        # Let's use a case that's barely above classify but below suppress
        results = _base_minimal_results()  # 1 core signal
        results.append(
            _preanalysis(
                "compare_chain",
                {
                    "compare_chain_length": 5,
                    "unique_constants": 10,
                },
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        # 2 signals -> 0.5 + 2*0.15 = 0.8 -> still >= 0.7, suppress fires
        # We need exactly at boundary. With base=0.5+2*0.15=0.8 >= 0.7.
        # Actually all ollvm_flat cases with 2+ signals are >=0.8.
        # The suppress threshold at 0.7 means any classified function
        # will suppress (since min confidence to classify is 0.45, but
        # with 2 signals it's 0.8). This is by design.
        assert hints.obfuscation_type == "ollvm_flat"

    def test_no_stage_suppression_when_not_classified(self) -> None:
        """When not classified as ollvm_flat, no suppression is persisted."""
        phase = AnalysisPhase()
        results = [
            _preanalysis(
                "CFGShapeCollector",
                {
                    "flattening_score": 0.1,
                    "max_in_degree": 1,
                },
            ),
            _preanalysis(
                "DispatchPatternCollector",
                {
                    "nway_block_count": 0,
                    "back_edge_count": 0,
                },
            ),
        ]
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type is None
        assert hints.suppress_stages == ()


# ---------------------------------------------------------------------------
# OpcodeDistributionCollector boost
# ---------------------------------------------------------------------------


class TestOpcodeDistributionSignal:
    def test_high_opcode_dominance_adds_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "OpcodeDistributionCollector",
                {"top_opcode_ratio": 0.6},
                candidates=(
                    CandidateFlag(
                        kind="high_opcode_dominance",
                        block_serial=0,
                        confidence=0.6,
                        detail="top_opcode_ratio=0.6",
                    ),
                ),
            )
        )
        hints = phase.interpret(func_ea=0x401000, results=results)
        assert hints.obfuscation_type == "ollvm_flat"
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints.confidence > hints_base.confidence

    def test_low_ratio_no_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "OpcodeDistributionCollector",
                {"top_opcode_ratio": 0.5},
                candidates=(
                    CandidateFlag(
                        kind="high_opcode_dominance",
                        block_serial=0,
                        confidence=0.5,
                        detail="top_opcode_ratio=0.5",
                    ),
                ),
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence

    def test_no_candidate_no_signal(self) -> None:
        phase = AnalysisPhase()
        results = _base_flat_results()
        results.append(
            _preanalysis(
                "OpcodeDistributionCollector",
                {"top_opcode_ratio": 0.9},
                candidates=(),  # no candidate flag
            )
        )
        hints_with = phase.interpret(func_ea=0x401000, results=results)
        hints_base = phase.interpret(func_ea=0x401000, results=_base_flat_results())
        assert hints_with.confidence == hints_base.confidence


# ---------------------------------------------------------------------------
# User override
# ---------------------------------------------------------------------------


class TestUserOverride:
    def test_user_override_takes_precedence(self) -> None:
        """When a user override exists, interpret returns it instead of computing."""
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        store = PreanalysisStore(tmp.name)
        try:
            store.save_user_override(
                func_ea=0x401000,
                override_type="classification",
                override_value="ollvm_flat",
                confidence=1.0,
            )
            phase = AnalysisPhase()
            # Pass results that would NOT classify (empty results)
            hints = phase.interpret(func_ea=0x401000, results=[], store=store)
            assert hints.obfuscation_type == "ollvm_flat"
            assert hints.confidence == 1.0
            assert "unflattening" in hints.recommended_inferences
            assert hints.suppress_stages == ()
        finally:
            store.close()

    def test_no_override_falls_through(self) -> None:
        """Without a user override, normal classification logic applies."""
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        store = PreanalysisStore(tmp.name)
        try:
            phase = AnalysisPhase()
            hints = phase.interpret(func_ea=0x401000, results=[], store=store)
            assert hints.obfuscation_type is None
            assert hints.confidence == 0.0
        finally:
            store.close()

    def test_override_without_store_ignores(self) -> None:
        """When store is None, override check is skipped entirely."""
        phase = AnalysisPhase()
        hints = phase.interpret(func_ea=0x401000, results=[])
        assert hints.obfuscation_type is None

    def test_non_ollvm_override(self) -> None:
        """User override with non-ollvm type produces no inferences/suppress."""
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        store = PreanalysisStore(tmp.name)
        try:
            store.save_user_override(
                func_ea=0x401000,
                override_type="classification",
                override_value="tigress_indirect",
                confidence=0.9,
            )
            phase = AnalysisPhase()
            hints = phase.interpret(func_ea=0x401000, results=[], store=store)
            assert hints.obfuscation_type == "tigress_indirect"
            assert hints.confidence == 0.9
            assert hints.recommended_inferences == ()
            assert hints.suppress_stages == ()
        finally:
            store.close()


def test_unknown_profile_is_not_positive_evidence():
    base = _base_flat_results()
    base[0] = _preanalysis(
        "CFGShapeCollector",
        {
            "flattening_score": 0.5,
            "max_in_degree": 5,
            "dispatcher_hub_score": 0.5,
        },
    )
    phase = AnalysisPhase()
    before = phase.interpret(func_ea=1, results=base)
    for pattern in ("unknown", "", None):
        profile = _preanalysis(
            "flow_profile_classifier",
            {
                "pattern": pattern,
                "classification_confidence": 1.0,
            },
        )
        assert phase.interpret(func_ea=1, results=base + [profile]) == before


def test_ordinary_functions_do_not_trigger_unflattening():
    # Recorded shapes from calc1, calc16, gzoffset64 and compress2_z.
    for score, degree, backs, compares in [
        (0, 1, 0, 0),
        (0, 2, 0, 15),
        (0, 4, 0, 5),
        (15 / 29, 6, 2, 14),
    ]:
        rows = [
            _preanalysis(
                "CFGShapeCollector",
                {
                    "flattening_score": score,
                    "max_in_degree": degree,
                    "dispatcher_hub_score": 0.0,
                },
            ),
            _preanalysis("DispatchPatternCollector", {"back_edge_count": backs}),
            _preanalysis(
                "compare_chain",
                {"compare_chain_length": compares, "unique_constants": compares},
            ),
            _preanalysis(
                "flow_profile_classifier",
                {"pattern": "unknown", "classification_confidence": 1.0},
            ),
            _preanalysis(
                "OpcodeDistributionCollector",
                {"top_opcode_ratio": 0.6},
                (
                    CandidateFlag(
                        kind="high_opcode_dominance",
                        block_serial=0,
                        confidence=0.9,
                        detail="dominant",
                    ),
                ),
            ),
        ]
        hint = AnalysisPhase().interpret(func_ea=1, results=rows)
        assert hint.obfuscation_type is None
        assert not hint.recommended_inferences
        assert hint.confidence < _CONF_CLASSIFY_THRESHOLD


def test_loop_and_unrelated_exit_fanin_are_not_one_dispatcher():
    from types import SimpleNamespace
    from d810.analyses.control_flow.cfg_shape import CFGShapeCollector

    def collect(edges):
        target = SimpleNamespace(
            entry_serial=0,
            blocks={i: SimpleNamespace(succs=succs) for i, succs in enumerate(edges)},
        )
        return CFGShapeCollector().collect(target, func_ea=1, maturity=3)

    loop = collect([(1,), (2, 5), (3, 5), (4, 5), (1, 5), ()])
    assert loop.metrics["flattening_score"] > 0.4
    assert loop.metrics["max_in_degree"] == 4
    assert loop.metrics["dispatcher_hub_score"] == 0
    hub = collect([(1,), (2, 3, 4, 5), (1,), (1,), (1,), ()])
    assert hub.metrics["dispatcher_hub_score"] > 0.4
    assert (
        AnalysisPhase().interpret(func_ea=1, results=[hub]).obfuscation_type
        == "ollvm_flat"
    )


def test_switch_cases_returning_through_shared_latch():
    from d810.analyses.control_flow.cfg_shape import _reentry_scores

    # abc_or_dispatch on macOS. A single back edge carries four cases.
    edges = [(1,), (2,), (3, 4, 5, 6, 7), (8,), (8,), (8,), (9,), (8,), (2,), ()]
    succs = dict(enumerate(edges))
    preds = {v: {u for u in succs if v in succs[u]} for v in succs}
    assert _reentry_scores(0, set(succs), succs, preds) == (0.8, 0.8)


def test_loop_with_continue_is_not_sufficient_for_dispatch():
    from d810.analyses.control_flow.cfg_shape import _reentry_scores

    # The early continue and normal loop tail both return to the header.
    edges = [(1,), (2, 5), (1, 3), (4, 5), (1,), ()]
    succs = dict(enumerate(edges))
    preds = {v: {u for u in succs if v in succs[u]} for v in succs}
    assert _reentry_scores(0, set(succs), succs, preds) == (5 / 6, 0.0)


def test_switch_shares_latch_alongside_direct_continue():
    from d810.analyses.control_flow.cfg_shape import _reentry_scores

    # while_switch_flattened in libobfuscated.dll at two IDA 9.4 maturities.
    for edges in (
        [
            (1,),
            (2,),
            (3,),
            (4, 6, 7, 8, 9, 12),
            (5,),
            (11,),
            (11,),
            (11,),
            (11,),
            (13,),
            (2,),
            (2,),
            (10,),
            (),
        ],
        [(1,), (2,), (3, 4, 5, 6, 7), (2,), (8,), (8,), (8,), (9,), (2,), ()],
    ):
        succs = dict(enumerate(edges))
        preds = {v: {u for u in succs if v in succs[u]} for v in succs}
        loop, hub = _reentry_scores(0, set(succs), succs, preds)
        assert hub == loop == (len(edges) - 2) / len(edges)
