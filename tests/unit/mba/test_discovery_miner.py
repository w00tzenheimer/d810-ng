"""Database-oriented MBA discovery miner contracts."""

from __future__ import annotations

import errno
import inspect
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from d810.core.function_execution_identity import FunctionExecutionIdentity, MbaObservationContext
from d810.core.plugins import PluginIdentity
from d810.mba.bounded_synthesis import (
    CERTIFICATION_WIDTHS,
    MbaExhaustionReceipt,
    MbaCertification,
    MbaSynthesisResult,
    MbaSynthesisBudget,
    ProofReceipt,
)
from d810.mba.discovery_models import (
    DiscoveryAttempt,
    HeartbeatReceipt,
    LifecycleReceipt,
    ProposalState,
    ReceiptStatus,
)
from d810.mba.discovery_store import (
    DISCOVERY_HEARTBEAT_LOCK_TIMEOUT_SECONDS,
    MbaDiscoveryStore,
)
from d810.mba.provider_outcome import MbaProviderOutcome, ProviderOutcomeStatus
from d810.mba.provider_routing import MbaProviderKind
from d810.mba.subterm_atomization import atomize_repeated_subterms
from d810.mba.typed_term import TypedBvTerm, canonicalize_ac_term, term_cost, term_fingerprint


class _PostCommitInterruptConnection:
    """Commit durably, then expose an ambiguous exceptional outcome."""

    def __init__(self, connection: sqlite3.Connection, proposal_id: str) -> None:
        self.connection = connection
        self.proposal_id = proposal_id
        self.raised = False

    def __getattr__(self, name: str) -> object:
        return getattr(self.connection, name)

    def commit(self) -> None:
        self.connection.commit()
        state = self.connection.execute(
            "SELECT state FROM proposals WHERE proposal_id=?", (self.proposal_id,)
        ).fetchone()
        if (
            not self.raised
            and state is not None
            and state[0] == ProposalState.MATERIALIZED.value
        ):
            self.raised = True
            raise SystemExit("controlled interruption after successful commit")


def _attempt(term: TypedBvTerm, *, instruction_ea: int = 0x401010) -> DiscoveryAttempt:
    identity = FunctionExecutionIdentity(
        input_identity="idb-local:12345678-1234-5678-1234-567812345678",
        input_identity_provenance="current_idb",
        external_evidence_allowed=False,
        database_uuid="12345678-1234-5678-1234-567812345678",
        database_identity="test",
        function_ea=0x401000,
        function_rva=0x1000,
        function_fingerprint="function",
        decompilation_session_id="12345678-1234-5678-1234-567812345679",
        top_level_epoch=1,
        maturity="ir.canonical",
        evidence_generation=1,
    )
    canonical = canonicalize_ac_term(term)
    return DiscoveryAttempt(
        attempt_uuid=str(uuid4()),
        context=MbaObservationContext(
            function_identity=identity,
            plugin_identity=PluginIdentity("egglog", "egglog", "1", "test"),
            instruction_ea=instruction_ea,
            block_serial=1,
            block_ea=0x401000,
        ),
        raw_term=term,
        canonical_term=canonical,
        outcome=MbaProviderOutcome(
            provider=MbaProviderKind.EGRAPH,
            status=ProviderOutcomeStatus.UNCHANGED,
            fingerprint=term_fingerprint(canonical),
            elapsed_ms=1.0,
        ),
        eligible_for_mining=True,
    )

def test_discovery_miner_exposes_sqlite_claim_api() -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    assert callable(DiscoveryMiner.mine_claim)


def test_miner_finishes_a_bounded_no_proposal_in_sqlite(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "discovery.sqlite3")
    store.record_attempt(_attempt(term))
    miner = DiscoveryMiner(store, budget=MbaSynthesisBudget(max_atoms=0))
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "no_proposal"
    assert outcome.reason == "not_cheaper"
    assert store.status_counts().group_counts[3][1] == 1
    store.close()


def test_certified_claim_publishes_and_exposes_immutable_snapshot(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source=source,
        replacement=x,
        source_cost=term_cost(source),
        replacement_cost=term_cost(x),
        certification=MbaCertification(proofs),
        exhaustion=None,
    )
    store = MbaDiscoveryStore(tmp_path / "discovery.sqlite3")
    store.record_attempt(_attempt(source))
    budget = MbaSynthesisBudget()
    miner = DiscoveryMiner(
        store,
        budget=budget,
        synthesizer=lambda atomized, budget: result,
    )
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "published"
    assert outcome.proposal is not None
    proposal_id = outcome.proposal_id
    assert proposal_id is not None
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    assert snapshot.proposal.proposal_payload
    assert snapshot.group.revision == claim.run.claimed_revision
    assert snapshot.proposal.proposal_payload is not None
    store.close()


def test_exact_publication_retry_is_duplicate_without_new_proposal(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source,
        x,
        term_cost(source),
        term_cost(x),
        MbaCertification(proofs),
        None,
    )
    store = MbaDiscoveryStore(tmp_path / "publication-retry.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "published"
    assert outcome.proposal is not None
    retry = store.publish_proposal(
        claim.run.run_id,
        claim.run.claimed_revision,
        outcome.proposal.fingerprint,
        outcome.proposal.replacement,
        outcome.proposal,
    )
    assert retry.status is ReceiptStatus.DUPLICATE
    assert retry.proposal is not None
    assert retry.proposal.proposal_id == outcome.proposal_id
    store.close()


def test_synthesis_exception_finishes_claim_as_retryable_failure(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "synthesis-error.sqlite3")
    store.record_attempt(_attempt(term))

    def fail_synthesis(*_args, **_kwargs):
        raise RuntimeError("bounded synthesis infrastructure failed")

    miner = DiscoveryMiner(store, synthesizer=fail_synthesis)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "error"
    assert "bounded synthesis infrastructure failed" in (outcome.reason or "")
    assert store.status_counts().run_counts[5][1] == 1
    assert store.status_counts().group_counts[1][1] == 1
    store.close()


@pytest.mark.parametrize(
    "reason",
    ["generation_budget", "proof_failed", "not_cheaper", "no_signature_match", "too_many_variables"],
)
def test_bounded_exhaustion_finishes_stably(tmp_path, reason) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / f"{reason}.sqlite3")
    store.record_attempt(_attempt(term))
    budget = MbaSynthesisBudget()
    result = MbaSynthesisResult(
        term,
        None,
        term_cost(term),
        None,
        MbaCertification(()),
        MbaExhaustionReceipt(reason, 0, budget),
    )
    miner = DiscoveryMiner(store, budget=budget, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "no_proposal"
    assert outcome.reason == reason
    assert store.status_counts().run_counts[1][1] == 1
    store.close()


def test_process_interruption_leaves_claim_active(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "interrupted.sqlite3")
    store.record_attempt(_attempt(term))

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt()

    miner = DiscoveryMiner(store, synthesizer=interrupt)
    claim = miner.claim().claim
    assert claim is not None
    with pytest.raises(KeyboardInterrupt):
        miner.mine_claim(claim)
    assert store.status_counts().run_counts[0][1] == 1
    store.close()


def test_final_publication_cas_refusal_leaves_claim_active(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source,
        x,
        term_cost(source),
        term_cost(x),
        MbaCertification(proofs),
        None,
    )
    store = MbaDiscoveryStore(tmp_path / "publication-race.sqlite3")
    store.record_attempt(_attempt(source))
    monkeypatch.setattr(
        store,
        "publish_proposal",
        lambda *_args, **_kwargs: LifecycleReceipt(
            ReceiptStatus.REFUSED, reason="publication_conflict"
        ),
    )
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "refused"
    assert outcome.reason == "publication_conflict"
    assert store.status_counts().run_counts[0][1] == 1
    assert store.status_counts().group_counts[2][1] == 1
    store.close()


def test_expired_claim_cannot_mutate_competing_owner_publication(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source, x, term_cost(source), term_cost(x), MbaCertification(proofs), None
    )
    store = MbaDiscoveryStore(
        tmp_path / "competing-publication.sqlite3", clock=lambda: now[0]
    )
    store.record_attempt(_attempt(source))
    stale_miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    stale_claim = stale_miner.claim().claim
    assert stale_claim is not None
    now[0] += timedelta(seconds=301)
    owner_miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    owner_claim = owner_miner.claim().claim
    assert owner_claim is not None
    assert owner_claim.run.run_id != stale_claim.run.run_id
    published = owner_miner.mine_claim(owner_claim)
    assert published.status == "published"
    assert published.proposal_id is not None
    before_events = store.count_rows("residual_group_events")
    before_proposals = store.count_rows("proposals")

    refused = stale_miner.mine_claim(stale_claim)

    assert refused.status == "refused"
    assert refused.reason == "stale_revision"
    assert store.count_rows("residual_group_events") == before_events
    assert store.count_rows("proposals") == before_proposals
    snapshot = store.proposal_snapshot(published.proposal_id)
    assert snapshot is not None
    assert snapshot.proposal.run_id == owner_claim.run.run_id
    store.close()


def test_repeated_raw_subterm_publishes_atomized_identity(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    a = TypedBvTerm(None, 32, leaf_key=("register", "a"))
    b = TypedBvTerm(None, 32, leaf_key=("register", "b"))
    repeated = TypedBvTerm("add", 32, children=(a, b))
    source = TypedBvTerm("or", 32, children=(repeated, repeated))
    atomized = atomize_repeated_subterms(source)
    atom = atomized.atomized_term.children[0]
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source=atomized.atomized_term,
        replacement=atom,
        source_cost=term_cost(atomized.atomized_term),
        replacement_cost=term_cost(atom),
        certification=MbaCertification(proofs),
        exhaustion=None,
    )
    store = MbaDiscoveryStore(tmp_path / "repeated.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "published"
    assert outcome.proposal is not None
    assert outcome.proposal.atomization_bindings
    store.close()


def test_raw_noncanonical_ac_order_publishes_against_canonical_group(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    a = TypedBvTerm(None, 32, leaf_key=("register", "a"))
    b = TypedBvTerm(None, 32, leaf_key=("register", "b"))
    raw = TypedBvTerm("add", 32, children=(b, a))
    canonical = canonicalize_ac_term(raw)
    replacement = a
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source=raw,
        replacement=replacement,
        source_cost=term_cost(raw),
        replacement_cost=term_cost(replacement),
        certification=MbaCertification(proofs),
        exhaustion=None,
    )
    store = MbaDiscoveryStore(tmp_path / "raw-canonical.sqlite3")
    store.record_attempt(_attempt(raw))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    assert miner.mine_claim(claim).status == "published"
    assert canonical != raw
    store.close()


@pytest.mark.parametrize("field", ["source_fingerprints", "provenance", "fixture"])
def test_store_rejects_mined_proposal_identity_mismatch(tmp_path, field) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner, _proposal_for

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source,
        x,
        term_cost(source),
        term_cost(x),
        MbaCertification(proofs),
        None,
    )
    store = MbaDiscoveryStore(tmp_path / f"identity-{field}.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    atomized = atomize_repeated_subterms(claim.group.raw_terms[0], max_atoms=4)
    proposal = _proposal_for(claim, atomized, result)
    if field == "source_fingerprints":
        proposal = replace(proposal, proposal_fingerprint=None, source_fingerprints=("wrong",))
    elif field == "provenance":
        proposal = replace(proposal, proposal_fingerprint=None, provenance=("wrong",))
    else:
        fixture = dict(proposal.fixture)
        fixture["source_fingerprint"] = "wrong"
        proposal = replace(proposal, proposal_fingerprint=None, fixture=fixture)
    receipt = store.publish_proposal(
        claim.run.run_id,
        claim.run.claimed_revision,
        proposal,
        proposal.replacement,
        proposal,
    )
    assert receipt.status is ReceiptStatus.REFUSED
    assert store.status_counts().run_counts[0][1] == 1
    store.close()


def test_provider_test_provenance_cannot_bypass_public_source_validation(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner, _proposal_for

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source, x, term_cost(source), term_cost(x), MbaCertification(proofs), None
    )
    store = MbaDiscoveryStore(tmp_path / "provider-test-forged.sqlite3")
    store.record_attempt(_attempt(source))
    claim = DiscoveryMiner(store).claim().claim
    assert claim is not None
    atomized = atomize_repeated_subterms(claim.group.raw_terms[0], max_atoms=4)
    forged = replace(
        _proposal_for(claim, atomized, result),
        proposal_fingerprint=None,
        source_fingerprints=("forged-source",),
        provenance=("provider:test",),
        fixture={"forged": True},
    )
    receipt = store.publish_proposal(
        claim.run.run_id,
        claim.run.claimed_revision,
        forged,
        forged.replacement,
        forged,
    )
    assert receipt.status is ReceiptStatus.REFUSED
    assert store.status_counts().run_counts[0][1] == 1
    store.close()


def test_heartbeat_exception_finishes_claim_as_retryable_failure(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "heartbeat-error.sqlite3")
    store.record_attempt(_attempt(term))

    def fail_heartbeat(*_args, **_kwargs):
        raise RuntimeError("heartbeat infrastructure failed")

    monkeypatch.setattr(store, "heartbeat", fail_heartbeat)
    miner = DiscoveryMiner(
        store,
        heartbeat_interval=0.001,
        synthesizer=lambda atomized, budget: __import__("time").sleep(0.03)
        or MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        ),
    )
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "error"
    assert store.status_counts().run_counts[5][1] == 1
    assert store.status_counts().group_counts[1][1] == 1
    store.close()


def test_heartbeat_refusal_leaves_claim_active(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "heartbeat-refused.sqlite3")
    store.record_attempt(_attempt(term))
    monkeypatch.setattr(
        store,
        "heartbeat",
        lambda *_args, **_kwargs: HeartbeatReceipt(ReceiptStatus.REFUSED, reason="lost"),
    )
    miner = DiscoveryMiner(
        store,
        heartbeat_interval=0.001,
        synthesizer=lambda atomized, budget: __import__("time").sleep(0.03)
        or MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        ),
    )
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "refused"
    assert store.status_counts().run_counts[0][1] == 1
    store.close()


def test_heartbeat_refreshes_during_bounded_synthesis(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "heartbeat-refresh.sqlite3")
    store.record_attempt(_attempt(term))
    calls = []
    refreshed = threading.Event()
    original_heartbeat = store.heartbeat

    def heartbeat(*args, **kwargs):
        calls.append(args)
        receipt = original_heartbeat(*args, **kwargs)
        refreshed.set()
        return receipt

    monkeypatch.setattr(store, "heartbeat", heartbeat)

    def bounded_no_proposal(atomized, budget):
        assert refreshed.wait(30)
        return MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        )

    miner = DiscoveryMiner(store, heartbeat_interval=0.001, synthesizer=bounded_no_proposal)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.status == "no_proposal"
    assert calls
    store.close()


def _heartbeat_result_event(store, monkeypatch) -> threading.Event:
    """Return an event that is set once the store has answered a heartbeat."""
    answered = threading.Event()
    heartbeat = store.heartbeat

    def answer(*args, **kwargs):
        try:
            return heartbeat(*args, **kwargs)
        finally:
            answered.set()

    monkeypatch.setattr(store, "heartbeat", answer)
    return answered


def test_delayed_heartbeat_is_joined_before_mine_returns(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "heartbeat-join.sqlite3")
    store.record_attempt(_attempt(term))
    entered = threading.Event()
    release = threading.Event()

    def delayed_heartbeat(*_args, **_kwargs):
        entered.set()
        release.wait(timeout=30)
        return HeartbeatReceipt(ReceiptStatus.HEARTBEATED)

    monkeypatch.setattr(store, "heartbeat", delayed_heartbeat)
    miner = DiscoveryMiner(
        store,
        heartbeat_interval=0.001,
        synthesizer=lambda atomized, budget: (entered.wait(30) and None)
        or MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        ),
    )
    claim = miner.claim().claim
    assert claim is not None
    result = []
    worker = threading.Thread(target=lambda: result.append(miner.mine_claim(claim)))
    worker.start()
    assert entered.wait(timeout=30)
    assert worker.is_alive()
    release.set()
    worker.join(timeout=30)
    assert not worker.is_alive()
    assert result and result[0].status == "no_proposal"
    store.close()


def test_heartbeat_lock_stall_refuses_within_deadline_and_joins_worker(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    store = MbaDiscoveryStore(tmp_path / "heartbeat-lock-stall.sqlite3")
    store.record_attempt(_attempt(term))
    refused = _heartbeat_result_event(store, monkeypatch)
    miner = DiscoveryMiner(
        store,
        heartbeat_interval=0.001,
        synthesizer=lambda atomized, budget: (refused.wait(30) and None)
        or MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        ),
    )
    claim = miner.claim().claim
    assert claim is not None
    result = []
    store._lock.acquire()
    try:
        worker = threading.Thread(target=lambda: result.append(miner.mine_claim(claim)))
        worker.start()
        worker.join(timeout=30)
        assert not worker.is_alive()
        assert result and result[0].status == "refused"
        assert result[0].reason == "storage_busy"
    finally:
        store._lock.release()
        store.close()


def test_external_sqlite_writer_bounds_heartbeat_and_store_close(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    term = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    database = tmp_path / "heartbeat-sqlite-contention.sqlite3"
    store = MbaDiscoveryStore(database)
    store.record_attempt(_attempt(term))
    refused = _heartbeat_result_event(store, monkeypatch)
    miner = DiscoveryMiner(
        store,
        heartbeat_interval=0.001,
        synthesizer=lambda atomized, budget: (refused.wait(30) and None)
        or MbaSynthesisResult(
            atomized.atomized_term,
            None,
            term_cost(atomized.atomized_term),
            None,
            MbaCertification(()),
            None,
        ),
    )
    claim = miner.claim().claim
    assert claim is not None
    existing_threads = set(threading.enumerate())
    writer = sqlite3.connect(database, timeout=0.0)
    writer.execute("BEGIN IMMEDIATE")
    close_thread: threading.Thread | None = None
    busy_limits: list[int] = []
    current_limit = store.connection_pragmas()["busy_timeout"]

    def record_limit(statement: str) -> None:
        nonlocal current_limit
        if statement.startswith("PRAGMA busy_timeout="):
            current_limit = int(statement.partition("=")[2])
        elif statement == "BEGIN IMMEDIATE":
            busy_limits.append(current_limit)

    store._connection.set_trace_callback(record_limit)
    try:
        outcome = miner.mine_claim(claim)
        store._connection.set_trace_callback(None)
        # The only wait for the writer is the heartbeat's short one.
        assert busy_limits == [int(DISCOVERY_HEARTBEAT_LOCK_TIMEOUT_SECONDS * 1000)]
        assert outcome.status == "refused"
        assert outcome.reason == "storage_busy"
        assert writer.execute(
            "SELECT state FROM mining_runs WHERE run_id=?", (claim.run.run_id,)
        ).fetchone() == ("active",)
        assert writer.execute(
            "SELECT state FROM residual_groups WHERE group_id=?",
            (claim.group.group_id,),
        ).fetchone() == ("mining",)
        assert writer.execute(
            "SELECT event_kind FROM residual_group_events WHERE run_id=? ORDER BY event_id",
            (claim.run.run_id,),
        ).fetchall() == [("claimed",)]
        assert not [
            thread
            for thread in threading.enumerate()
            if thread not in existing_threads and thread.is_alive()
        ]
        assert store.connection_pragmas()["busy_timeout"] == 5000
        close_thread = threading.Thread(target=store.close)
        close_thread.start()
        close_thread.join(timeout=30)
        assert not close_thread.is_alive()
    finally:
        writer.rollback()
        writer.close()
        if close_thread is not None:
            close_thread.join(timeout=30)
        store.close()


def test_materialization_is_exactly_rule_and_fixture_and_retryable(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner, materialize_proposal

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source=source,
        replacement=x,
        source_cost=term_cost(source),
        replacement_cost=term_cost(x),
        certification=MbaCertification(proofs),
        exhaustion=None,
    )
    store = MbaDiscoveryStore(tmp_path / "discovery.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    published = miner.mine_claim(claim)
    assert published.status == "published"
    proposal_id = published.proposal_id
    assert proposal_id is not None
    output = tmp_path / "review"
    path, digest = materialize_proposal(store, proposal_id, output)
    assert path == str(output.resolve())
    assert digest
    stem = store.proposal_snapshot(proposal_id).proposal.proposal_fingerprint
    assert sorted(item.name for item in output.iterdir()) == [
        f"{stem}.fixture.json",
        f"{stem}.rule.py",
    ]
    fixture = json.loads((output / f"{stem}.fixture.json").read_text())
    assert {
        "original",
        "atomized",
        "certified_atomized_replacement",
        "restored_replacement",
        "atomization_bindings",
        "proof_widths",
        "source_fingerprint",
    } == set(fixture)
    assert fixture["proof_widths"] == [8, 16, 32, 64]
    assert materialize_proposal(store, proposal_id, output) == (path, digest)
    store.close()


def test_mined_proposal_survives_later_evidence_before_materialization(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner, materialize_proposal

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source, x, term_cost(source), term_cost(x), MbaCertification(proofs), None
    )
    store = MbaDiscoveryStore(tmp_path / "later-evidence.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    published = miner.mine_claim(claim)
    assert published.status == "published"
    assert published.proposal_id is not None
    later = store.record_attempt(_attempt(source, instruction_ea=0x401020))
    assert later.status.value == "stored"
    snapshot = store.proposal_snapshot(published.proposal_id)
    assert snapshot is not None
    assert snapshot.group.revision == claim.run.claimed_revision + 1
    output = tmp_path / "later-evidence-review"
    materialize_proposal(store, published.proposal_id, output)
    latest = store.record_attempt(_attempt(source, instruction_ea=0x401030))
    assert latest.status.value == "stored"
    materialized = store.proposal_snapshot(published.proposal_id)
    assert materialized is not None
    assert materialized.proposal.state.value == "materialized"
    assert materialized.group.revision == claim.run.claimed_revision + 2
    store.close()


def test_materialization_unknown_and_terminal_proposals_fail_closed(tmp_path) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    try:
        with pytest.raises(ValueError, match="unknown_proposal"):
            materialize_proposal(store, "12345678-1234-5678-1234-567812345678", tmp_path / "unknown")
        materialize_proposal(store, proposal_id, tmp_path / "terminal")
        with pytest.raises(ValueError, match="proposal_not_proposed"):
            materialize_proposal(store, proposal_id, tmp_path / "other")
    finally:
        store.close()


def _published_for_materialization(tmp_path, name="materialize-safety"):
    from d810.mba.discovery_miner import DiscoveryMiner

    x = TypedBvTerm(None, 32, leaf_key=("register", "x"))
    source = TypedBvTerm("add", 32, children=(x, x))
    proofs = tuple(ProofReceipt(width, True, 0.1) for width in CERTIFICATION_WIDTHS)
    result = MbaSynthesisResult(
        source, x, term_cost(source), term_cost(x), MbaCertification(proofs), None
    )
    store = MbaDiscoveryStore(tmp_path / f"{name}.sqlite3")
    store.record_attempt(_attempt(source))
    miner = DiscoveryMiner(store, synthesizer=lambda atomized, budget: result)
    claim = miner.claim().claim
    assert claim is not None
    outcome = miner.mine_claim(claim)
    assert outcome.proposal_id is not None
    return store, outcome.proposal_id


@pytest.mark.parametrize("terminal", ["admitted", "rejected"])
def test_materialization_refuses_admitted_and_rejected_proposals(
    tmp_path, terminal
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path, terminal)
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    if terminal == "admitted":
        materialize_proposal(store, proposal_id, tmp_path / "admitted-review")
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        receipt = store.mark_admitted(
            proposal_id,
            "rule-id",
            expected_state=snapshot.proposal.state,
            expected_revision=snapshot.group.revision,
        )
    else:
        receipt = store.mark_rejected(
            proposal_id,
            "unsafe",
            expected_state=snapshot.proposal.state,
            expected_revision=snapshot.group.revision,
        )
    assert receipt.status.value == terminal
    try:
        with pytest.raises(ValueError, match="proposal_not_proposed"):
            materialize_proposal(store, proposal_id, tmp_path / f"{terminal}-other")
    finally:
        store.close()


def test_materialization_stale_revision_refusal_preserves_adoptable_tree(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path, "stale-materialize")
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    output = tmp_path / "stale-review"
    original_mark = store.mark_materialized
    inserted = False

    def add_evidence_at_cas(*args, **kwargs):
        nonlocal inserted
        if not inserted:
            inserted = True
            store.record_attempt(_attempt(snapshot.group.raw_terms[0], instruction_ea=0x401040))
        return original_mark(*args, **kwargs)

    monkeypatch.setattr(store, "mark_materialized", add_evidence_at_cas)
    try:
        with pytest.raises(RuntimeError, match="stale_revision"):
            materialize_proposal(store, proposal_id, output)
        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state.value == "proposed"
        assert current.group.revision == snapshot.group.revision + 1
        assert output.is_dir()
        assert len(tuple(output.iterdir())) == 2
        assert not tuple(tmp_path.glob(".stale-review.*"))
        monkeypatch.setattr(store, "mark_materialized", original_mark)
        path, digest = materialize_proposal(store, proposal_id, output)
        adopted = store.proposal_snapshot(proposal_id)
        assert adopted is not None
        assert adopted.proposal.state is ProposalState.MATERIALIZED
        assert (path, digest) == (
            adopted.proposal.materialized_path,
            adopted.proposal.materialized_digest,
        )
    finally:
        store.close()


def test_stale_revision_refusal_cannot_delete_competitor_adoption(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "stale-refusal-adoption"
    )
    competitor = MbaDiscoveryStore(store.path)
    output = tmp_path / "stale-refusal-adoption-review"
    initial = store.proposal_snapshot(proposal_id)
    assert initial is not None
    original_mark = store.mark_materialized
    stale_receipt = None
    competitor_result: tuple[str, str] | None = None

    def refuse_then_compete(*args, **kwargs):
        nonlocal stale_receipt, competitor_result
        store.record_attempt(_attempt(initial.group.raw_terms[0], instruction_ea=0x401050))
        stale_receipt = original_mark(*args, **kwargs)
        assert stale_receipt.status is ReceiptStatus.REFUSED
        assert stale_receipt.reason == "stale_revision"
        competitor_result = materialize_proposal(competitor, proposal_id, output)
        durable = competitor.proposal_snapshot(proposal_id)
        assert durable is not None
        assert durable.proposal.state is ProposalState.MATERIALIZED
        return stale_receipt

    monkeypatch.setattr(store, "mark_materialized", refuse_then_compete)
    try:
        with pytest.raises(RuntimeError, match="^stale_revision$"):
            materialize_proposal(store, proposal_id, output)

        assert stale_receipt is not None
        assert competitor_result is not None
        durable = competitor.proposal_snapshot(proposal_id)
        assert durable is not None
        assert durable.proposal.state is ProposalState.MATERIALIZED
        assert durable.proposal.materialized_path == competitor_result[0]
        assert durable.proposal.materialized_digest == competitor_result[1]
        assert output.is_dir()
        assert _tree_digest(output) == competitor_result[1]
        assert materialize_proposal(competitor, proposal_id, output) == competitor_result
    finally:
        competitor.close()
        store.close()


def test_materialization_rejects_lexical_root_symlink(tmp_path) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    target = tmp_path / "target"
    output = tmp_path / "review-link"
    output.symlink_to(target, target_is_directory=True)
    try:
        with pytest.raises((OSError, ValueError)):
            materialize_proposal(store, proposal_id, output)
        assert not target.exists()
    finally:
        store.close()


def test_materialization_rejects_artifact_symlink(tmp_path) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "artifact-link"
    output.mkdir()
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    stem = snapshot.proposal.proposal_fingerprint
    (output / f"{stem}.rule.py").symlink_to(tmp_path / "outside.py")
    (output / f"{stem}.fixture.json").write_text("{}")
    try:
        with pytest.raises(FileExistsError):
            materialize_proposal(store, proposal_id, output)
    finally:
        store.close()


def test_existing_tree_conflict_survives_nested_systemexit_close_fault(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "existing-tree-conflict"
    output.mkdir()
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    stem = snapshot.proposal.proposal_fingerprint
    (output / f"{stem}.rule.py").write_text("conflicting rule")
    (output / f"{stem}.fixture.json").write_text("conflicting fixture")
    original_open_at = discovery_miner._open_at
    original_close = discovery_miner.os.close
    artifact_fd: int | None = None
    interrupted = False
    interruption = SystemExit("controlled nested artifact close fault")

    def track_open_at(directory_fd, name, flags):
        nonlocal artifact_fd
        fd = original_open_at(directory_fd, name, flags)
        if name == f"{stem}.rule.py":
            artifact_fd = fd
        return fd

    def close_then_interrupt(fd):
        nonlocal interrupted
        original_close(fd)
        if fd == artifact_fd and not interrupted:
            interrupted = True
            raise interruption

    monkeypatch.setattr(discovery_miner, "_open_at", track_open_at)
    monkeypatch.setattr(discovery_miner.os, "close", close_then_interrupt)
    try:
        with pytest.raises(
            FileExistsError, match="output tree conflicts with existing artifacts"
        ) as raised:
            materialize_proposal(store, proposal_id, output)

        assert interrupted
        assert any(
            "SystemExit: controlled nested artifact close fault" in note
            and "without replacing the original" in note
            for note in getattr(raised.value, "__notes__", ())
        )
    finally:
        monkeypatch.setattr(discovery_miner.os, "close", original_close)
        shutil.rmtree(output)
        store.close()


def test_materialization_destination_race_never_clobbers_empty_tree(tmp_path, monkeypatch) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "race"
    def race_publish(parent_fd, source, destination):
        output.mkdir()
        raise FileExistsError("destination appeared")

    monkeypatch.setattr(discovery_miner, "_exclusive_rename", race_publish)
    try:
        with pytest.raises(FileExistsError):
            materialize_proposal(store, proposal_id, output)
        assert output.is_dir()
        assert not tuple(output.iterdir())
    finally:
        if output.exists():
            output.rmdir()
        store.close()


def test_materialization_publishes_complete_tree_before_reader_can_observe_it(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "visibility"
    original_publish = discovery_miner._exclusive_rename
    observed = []

    def observe_publish(parent_fd, source, destination):
        assert not output.exists()
        original_publish(parent_fd, source, destination)
        observed.append(tuple(sorted(item.name for item in output.iterdir())))

    monkeypatch.setattr(discovery_miner, "_exclusive_rename", observe_publish)
    try:
        materialize_proposal(store, proposal_id, output)
        assert len(observed) == 1
        assert len(observed[0]) == 2
    finally:
        store.close()


def test_materialization_rejects_parent_replacement_before_cas(tmp_path, monkeypatch) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    parent = tmp_path / "renamed-parent"
    parent.mkdir()
    output = parent / "review"
    original_publish = discovery_miner._exclusive_rename
    replaced = False

    def publish_then_replace_parent(parent_fd, source, destination):
        nonlocal replaced
        original_publish(parent_fd, source, destination)
        if replaced:
            return
        replaced = True
        moved = tmp_path / "moved-parent"
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)

    monkeypatch.setattr(discovery_miner, "_exclusive_rename", publish_then_replace_parent)
    try:
        with pytest.raises((OSError, ValueError), match="parent|symlink"):
            materialize_proposal(store, proposal_id, output)
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "proposed"
        orphan = tmp_path / "moved-parent" / "review"
        assert orphan.is_dir()
        assert len(tuple(orphan.iterdir())) == 2
        orphan_digest = _tree_digest(orphan)

        parent.unlink()
        (tmp_path / "moved-parent").rename(parent)
        path, digest = materialize_proposal(store, proposal_id, output)
        materialized = store.proposal_snapshot(proposal_id)
        assert materialized is not None
        assert materialized.proposal.state is ProposalState.MATERIALIZED
        assert (path, digest) == (
            materialized.proposal.materialized_path,
            materialized.proposal.materialized_digest,
        )
        assert digest == orphan_digest
    finally:
        if parent.is_symlink():
            parent.unlink()
        if parent.exists():
            shutil.rmtree(parent)
        if (tmp_path / "moved-parent").exists():
            shutil.rmtree(tmp_path / "moved-parent")
        store.close()


def test_materialization_rejects_parent_replacement_at_store_cas_boundary(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    parent = tmp_path / "cas-parent"
    parent.mkdir()
    output = parent / "review"
    moved = tmp_path / "cas-parent-moved"
    original_mark = store.mark_materialized
    before_events = store.count_rows("residual_group_events")

    def replace_parent_at_cas(*args, **kwargs):
        parent.rename(moved)
        parent.mkdir()
        return original_mark(*args, **kwargs)

    monkeypatch.setattr(store, "mark_materialized", replace_parent_at_cas)
    try:
        with pytest.raises((OSError, ValueError), match="parent") as raised:
            materialize_proposal(store, proposal_id, output)
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "proposed"
        assert store.count_rows("residual_group_events") == before_events
        assert not output.exists()
        assert tuple(parent.iterdir()) == ()
        orphan = moved / "review"
        assert orphan.is_dir()
        assert len(tuple(orphan.iterdir())) == 2
        assert any(
            "not cleanup authority" in note and "preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
    finally:
        if parent.exists():
            shutil.rmtree(parent)
        if moved.exists():
            shutil.rmtree(moved)
        store.close()


@pytest.mark.parametrize("interrupt_type", (KeyboardInterrupt, SystemExit))
def test_materialization_pre_commit_baseexception_restores_store_and_artifacts(
    tmp_path, monkeypatch, interrupt_type
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, f"pre-commit-{interrupt_type.__name__}"
    )
    output = tmp_path / f"pre-commit-{interrupt_type.__name__}-review"
    original_verify = discovery_miner._verify_parent_path
    verify_calls = 0

    def interrupt_second_verification(path, parent_fd):
        nonlocal verify_calls
        verify_calls += 1
        if verify_calls == 2:
            raise interrupt_type("controlled pre-commit interruption")
        return original_verify(path, parent_fd)

    monkeypatch.setattr(
        discovery_miner, "_verify_parent_path", interrupt_second_verification
    )
    before_events = store.count_rows("residual_group_events")
    try:
        with pytest.raises(
            interrupt_type, match="controlled pre-commit interruption"
        ) as raised:
            materialize_proposal(store, proposal_id, output)

        assert verify_calls == 2
        assert output.is_dir()
        assert len(tuple(output.iterdir())) == 2
        assert any(
            "not cleanup authority" in note and "preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        assert not store._connection.in_transaction
        assert tuple(store._connection.execute(
            "SELECT state FROM proposals WHERE proposal_id=?", (proposal_id,)
        ).fetchone()) == ("proposed",)
        assert [
            tuple(row)
            for row in store._connection.execute(
                "SELECT event_kind FROM residual_group_events WHERE proposal_id=? ORDER BY event_id",
                (proposal_id,),
            ).fetchall()
        ] == [("proposal_published",)]
        assert store.count_rows("residual_group_events") == before_events
        with sqlite3.connect(store.path) as external:
            assert external.execute(
                "SELECT state FROM proposals WHERE proposal_id=?", (proposal_id,)
            ).fetchone() == ("proposed",)
            assert external.execute(
                "SELECT event_kind FROM residual_group_events WHERE proposal_id=? ORDER BY event_id",
                (proposal_id,),
            ).fetchall() == [("proposal_published",)]
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "proposed"
        monkeypatch.setattr(discovery_miner, "_verify_parent_path", original_verify)
        path, digest = materialize_proposal(store, proposal_id, output)
        assert (path, digest) == (
            str(output.resolve()),
            store.proposal_snapshot(proposal_id).proposal.materialized_digest,
        )
    finally:
        store.close()


def test_materialization_post_commit_baseexception_preserves_durable_tree(
    tmp_path,
) -> None:
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "post-commit-interrupt"
    )
    output = tmp_path / "post-commit-interrupt-review"
    real_connection = store._connection
    store._connection = _PostCommitInterruptConnection(  # type: ignore[assignment]
        real_connection, proposal_id
    )
    try:
        with pytest.raises(
            SystemExit, match="controlled interruption after successful commit"
        ) as raised:
            materialize_proposal(store, proposal_id, output)

        assert any(
            "durably reconciled" in note and "tree preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        same_connection = store.proposal_snapshot(proposal_id)
        assert same_connection is not None
        assert same_connection.proposal.state is ProposalState.MATERIALIZED
        assert same_connection.proposal.materialized_path == str(output.resolve())
        assert same_connection.proposal.materialized_digest
        external = MbaDiscoveryStore(store.path)
        try:
            external_snapshot = external.proposal_snapshot(proposal_id)
            assert external_snapshot is not None
            assert external_snapshot.proposal == same_connection.proposal
            assert external_snapshot.group == same_connection.group
        finally:
            external.close()
        assert output.is_dir()
        assert same_connection.proposal.materialized_digest == _tree_digest(output)
        assert materialize_proposal(store, proposal_id, output) == (
            same_connection.proposal.materialized_path,
            same_connection.proposal.materialized_digest,
        )
    finally:
        store.close()


def test_materialization_reconciliation_failure_preserves_adoptable_orphan(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "reconciliation-failure"
    )
    output = tmp_path / "reconciliation-failure-review"
    original_mark = store.mark_materialized
    original_snapshot = store.proposal_snapshot
    interruption = SystemExit("controlled ambiguous recording outcome")
    snapshot_calls = 0

    def interrupt_recording(*_args, **_kwargs):
        raise interruption

    def fail_reconciliation(requested_proposal_id):
        nonlocal snapshot_calls
        snapshot_calls += 1
        if snapshot_calls == 2:
            raise OSError("controlled reconciliation read failure")
        return original_snapshot(requested_proposal_id)

    monkeypatch.setattr(store, "mark_materialized", interrupt_recording)
    monkeypatch.setattr(store, "proposal_snapshot", fail_reconciliation)
    try:
        with pytest.raises(SystemExit) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert output.is_dir()
        assert any(
            "reconciliation" in note
            and "controlled reconciliation read failure" in note
            and "preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        current = original_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED

        monkeypatch.setattr(store, "mark_materialized", original_mark)
        materialize_proposal(store, proposal_id, output)
        adopted = original_snapshot(proposal_id)
        assert adopted is not None
        assert adopted.proposal.state is ProposalState.MATERIALIZED
        assert adopted.proposal.materialized_path == str(output.resolve())
    finally:
        store.close()


def test_stale_proposed_reconciliation_cannot_delete_competitor_materialization(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "stale-proposed-reconciliation"
    )
    competitor = MbaDiscoveryStore(store.path)
    output = tmp_path / "stale-proposed-reconciliation-review"
    original_snapshot = store.proposal_snapshot
    interruption = SystemExit("controlled ambiguous recording outcome")
    snapshot_calls = 0
    competitor_result: tuple[str, str] | None = None

    def interrupt_recording(*_args, **_kwargs):
        raise interruption

    def reconcile_then_compete(requested_proposal_id):
        nonlocal snapshot_calls, competitor_result
        snapshot_calls += 1
        reconciled = original_snapshot(requested_proposal_id)
        if snapshot_calls == 2:
            assert reconciled is not None
            assert reconciled.proposal.state is ProposalState.PROPOSED
            competitor_result = materialize_proposal(
                competitor, requested_proposal_id, output
            )
            durable = competitor.proposal_snapshot(requested_proposal_id)
            assert durable is not None
            assert durable.proposal.state is ProposalState.MATERIALIZED
        return reconciled

    monkeypatch.setattr(store, "mark_materialized", interrupt_recording)
    monkeypatch.setattr(store, "proposal_snapshot", reconcile_then_compete)
    try:
        with pytest.raises(SystemExit) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert snapshot_calls == 2
        assert competitor_result is not None
        durable = competitor.proposal_snapshot(proposal_id)
        assert durable is not None
        assert durable.proposal.state is ProposalState.MATERIALIZED
        assert durable.proposal.materialized_path == competitor_result[0]
        assert durable.proposal.materialized_digest == competitor_result[1]
        assert output.is_dir()
        assert _tree_digest(output) == competitor_result[1]
        assert materialize_proposal(competitor, proposal_id, output) == competitor_result
    finally:
        competitor.close()
        store.close()


def test_materialization_exception_reconciliation_never_removes_replacement_owner(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "reconciliation-replacement"
    )
    output = tmp_path / "reconciliation-replacement-review"
    interruption = KeyboardInterrupt("controlled replacement-owner race")

    def replace_then_interrupt(*_args, **_kwargs):
        shutil.rmtree(output)
        output.mkdir()
        (output / "replacement-owner.txt").write_text("keep")
        raise interruption

    monkeypatch.setattr(store, "mark_materialized", replace_then_interrupt)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert (output / "replacement-owner.txt").read_text() == "keep"
        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED
    finally:
        shutil.rmtree(output)
        store.close()


def test_mark_exception_preserves_foreign_content_and_original_baseexception(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "reconciliation-cleanup-conflict"
    )
    output = tmp_path / "reconciliation-cleanup-conflict-review"
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    rule_path = output / f"{snapshot.proposal.proposal_fingerprint}.rule.py"
    interruption = KeyboardInterrupt("controlled cleanup-conflict interruption")

    def mutate_then_interrupt(*_args, **_kwargs):
        rule_path.write_text("replacement owner content")
        raise interruption

    monkeypatch.setattr(store, "mark_materialized", mutate_then_interrupt)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert rule_path.read_text() == "replacement owner content"
        assert any(
            "not cleanup authority" in note and "preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED
    finally:
        shutil.rmtree(output)
        store.close()


def test_post_publication_pre_mark_baseexception_preserves_foreign_content(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "pre-mark-cleanup-conflict"
    )
    output = tmp_path / "pre-mark-cleanup-conflict-review"
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    rule_path = output / f"{snapshot.proposal.proposal_fingerprint}.rule.py"
    interruption = KeyboardInterrupt("controlled post-publication interruption")
    verify_calls = 0

    def mutate_then_interrupt(_path, _parent_fd):
        nonlocal verify_calls
        verify_calls += 1
        assert output.is_dir()
        rule_path.write_text("foreign pre-mark content")
        raise interruption

    monkeypatch.setattr(discovery_miner, "_verify_parent_path", mutate_then_interrupt)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert verify_calls == 1
        assert rule_path.read_text() == "foreign pre-mark content"
        assert not any(
            "cleanup" in note for note in getattr(raised.value, "__notes__", ())
        )
        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED
    finally:
        shutil.rmtree(output)
        store.close()


@pytest.mark.parametrize(
    ("target", "interrupt_type"),
    (("stage", KeyboardInterrupt), ("final", SystemExit)),
)
def test_post_publication_completed_close_preserves_primary_and_fd_ownership(
    tmp_path, monkeypatch, target, interrupt_type
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, f"close-{target}-{interrupt_type.__name__}"
    )
    output = tmp_path / f"close-{target}-{interrupt_type.__name__}-review"
    original_open_dir = discovery_miner._open_dir
    original_open_at = discovery_miner._open_at
    original_publish = discovery_miner._exclusive_rename
    original_close = discovery_miner.os.close
    parent_fd: int | None = None
    target_fds: dict[str, int] = {}
    close_observations: list[tuple[int, bool]] = []
    published = False
    interrupted = False
    interruption = interrupt_type(f"controlled {target} close interruption")

    def track_parent(path):
        nonlocal parent_fd
        fd = original_open_dir(path)
        if parent_fd is None:
            parent_fd = fd
        return fd

    def track_open_at(directory_fd, name, flags):
        fd = original_open_at(directory_fd, name, flags)
        if name.startswith(f".{output.name}."):
            target_fds["stage"] = fd
        elif published and name == output.name:
            target_fds["final"] = fd
        return fd

    def publish(parent, source, destination):
        nonlocal published
        result = original_publish(parent, source, destination)
        published = True
        return result

    def close_then_interrupt(fd):
        nonlocal interrupted
        try:
            discovery_miner.os.fstat(fd)
        except OSError as error:
            was_open = error.errno != errno.EBADF
        else:
            was_open = True
        close_observations.append((fd, was_open))
        original_close(fd)
        if fd == target_fds.get(target) and not interrupted:
            interrupted = True
            raise interruption

    monkeypatch.setattr(discovery_miner, "_open_dir", track_parent)
    monkeypatch.setattr(discovery_miner, "_open_at", track_open_at)
    monkeypatch.setattr(discovery_miner, "_exclusive_rename", publish)
    monkeypatch.setattr(discovery_miner.os, "close", close_then_interrupt)
    try:
        with pytest.raises(interrupt_type) as raised:
            materialize_proposal(store, proposal_id, output)

        assert raised.value is interruption
        assert interrupted
        interrupted_fd = target_fds[target]
        assert not any(
            fd == interrupted_fd and not was_open
            for fd, was_open in close_observations
        )
        assert parent_fd is not None
        for fd in (interrupted_fd, parent_fd):
            with pytest.raises(OSError) as closed:
                discovery_miner.os.fstat(fd)
            assert closed.value.errno == errno.EBADF

        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED
        assert output.is_dir()
        assert len(tuple(output.iterdir())) == 2
        path, digest = materialize_proposal(store, proposal_id, output)
        adopted = store.proposal_snapshot(proposal_id)
        assert adopted is not None
        assert adopted.proposal.state is ProposalState.MATERIALIZED
        assert (path, digest) == (
            adopted.proposal.materialized_path,
            adopted.proposal.materialized_digest,
        )
    finally:
        monkeypatch.setattr(discovery_miner.os, "close", original_close)
        for fd in {parent_fd, *target_fds.values()} - {None}:
            try:
                os.fstat(fd)
            except OSError:
                continue
            original_close(fd)
        if output.exists():
            shutil.rmtree(output)
        store.close()


def test_materialization_process_crash_leaves_exact_orphan_adoptable(tmp_path) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    db = tmp_path / "materialize-safety.sqlite3"
    output = tmp_path / "crash-recovery"
    store.close()
    script = """
import os
from d810.mba import discovery_miner
from d810.mba.discovery_miner import materialize_proposal
from d810.mba.discovery_store import MbaDiscoveryStore

original = discovery_miner._exclusive_rename
def crash_after_publish(parent_fd, source, destination):
    original(parent_fd, source, destination)
    os._exit(77)

discovery_miner._exclusive_rename = crash_after_publish
store = MbaDiscoveryStore({db!r})
materialize_proposal(store, {proposal_id!r}, {output!r})
""".format(db=str(db), proposal_id=proposal_id, output=str(output))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).parents[3] / "src")
    crashed = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, check=False
    )
    assert crashed.returncode == 77
    assert len(tuple(output.iterdir())) == 2
    recovered = MbaDiscoveryStore(db)
    try:
        materialize_proposal(recovered, proposal_id, output)
        snapshot = recovered.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "materialized"
    finally:
        recovered.close()


def test_successful_materialization_line_interruption_preserves_durable_tree(
    tmp_path,
) -> None:
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "successful-receipt-interrupt"
    )
    external = MbaDiscoveryStore(store.path)
    output = tmp_path / "successful-receipt-interrupt-review"
    source, first_line = inspect.getsourcelines(materialize_proposal)
    receipt_lines = [
        first_line + offset
        for offset, line in enumerate(source)
        if line.lstrip().startswith("if receipt.status not in")
    ]
    assert len(receipt_lines) == 2
    new_tree_receipt_line = receipt_lines[-1]
    interruption = KeyboardInterrupt("controlled after successful mark return")
    trace_hit = False

    def interrupt_before_receipt_processing(frame, event, _argument):
        nonlocal trace_hit
        if (
            event == "line"
            and frame.f_code is materialize_proposal.__code__
            and frame.f_lineno == new_tree_receipt_line
        ):
            receipt = frame.f_locals.get("receipt")
            assert isinstance(receipt, LifecycleReceipt)
            assert receipt.status is ReceiptStatus.MATERIALIZED
            assert output.is_dir()
            trace_hit = True
            raise interruption
        return interrupt_before_receipt_processing

    try:
        sys.settrace(interrupt_before_receipt_processing)
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)
        sys.settrace(None)

        assert raised.value is interruption
        assert trace_hit
        same = store.proposal_snapshot(proposal_id)
        independently_read = external.proposal_snapshot(proposal_id)
        assert same is not None
        assert independently_read is not None
        assert same.proposal == independently_read.proposal
        assert same.group == independently_read.group
        assert same.proposal.state is ProposalState.MATERIALIZED
        assert same.proposal.materialized_path == str(output.resolve())
        assert same.proposal.materialized_digest
        assert output.is_dir()
        assert _tree_digest(output) == same.proposal.materialized_digest
        assert materialize_proposal(store, proposal_id, output) == (
            same.proposal.materialized_path,
            same.proposal.materialized_digest,
        )
    finally:
        sys.settrace(None)
        external.close()
        store.close()


def test_post_publication_line_interruption_cannot_delete_competitor_adoption(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "post-publication-line-interrupt"
    )
    output = tmp_path / "post-publication-line-interrupt-review"
    source, first_line = inspect.getsourcelines(materialize_proposal)
    post_publication_lines = [
        first_line + offset
        for offset, line in enumerate(source)
        if line.startswith("            stage_path = None")
    ]
    assert len(post_publication_lines) == 1
    post_publication_line = post_publication_lines[0]
    interruption = KeyboardInterrupt("controlled at cleanup disarm boundary")
    adoption_started = threading.Event()
    adoption_finished = threading.Event()
    competitor_result: tuple[str, str] | None = None
    competitor_error: BaseException | None = None
    trace_hit = False
    original_cleanup = getattr(discovery_miner, "_quarantine_owned_tree", None)

    def adopt_visible_tree() -> None:
        nonlocal competitor_result, competitor_error
        adoption_started.wait()
        competitor = MbaDiscoveryStore(store.path)
        try:
            competitor_result = materialize_proposal(
                competitor, proposal_id, output
            )
        except BaseException as error:
            competitor_error = error
        finally:
            competitor.close()
            adoption_finished.set()

    def cleanup_after_competitor_adoption(*args, **kwargs):
        assert adoption_finished.wait(timeout=30)
        assert original_cleanup is not None
        return original_cleanup(*args, **kwargs)

    def interrupt_at_cleanup_disarm(frame, event, _argument):
        nonlocal trace_hit
        if (
            event == "line"
            and frame.f_code is materialize_proposal.__code__
            and frame.f_lineno == post_publication_line
        ):
            assert output.is_dir()
            trace_hit = True
            adoption_started.set()
            raise interruption
        return interrupt_at_cleanup_disarm

    competitor_thread = threading.Thread(target=adopt_visible_tree)
    competitor_thread.start()
    monkeypatch.setattr(
        discovery_miner,
        "_quarantine_owned_tree",
        cleanup_after_competitor_adoption,
        raising=False,
    )
    try:
        sys.settrace(interrupt_at_cleanup_disarm)
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)
        sys.settrace(None)
        competitor_thread.join(timeout=30)

        assert raised.value is interruption
        assert trace_hit
        assert not competitor_thread.is_alive()
        assert competitor_error is None
        assert competitor_result is not None
        same = store.proposal_snapshot(proposal_id)
        external = MbaDiscoveryStore(store.path)
        try:
            independently_read = external.proposal_snapshot(proposal_id)
        finally:
            external.close()
        assert same is not None
        assert independently_read is not None
        assert same.proposal == independently_read.proposal
        assert same.group == independently_read.group
        assert same.proposal.state is ProposalState.MATERIALIZED
        assert competitor_result == (
            same.proposal.materialized_path,
            same.proposal.materialized_digest,
        )
        assert output.is_dir()
        assert _tree_digest(output) == competitor_result[1]
        assert materialize_proposal(store, proposal_id, output) == competitor_result
    finally:
        sys.settrace(None)
        adoption_started.set()
        competitor_thread.join(timeout=30)
        store.close()


def test_pre_cas_verification_failure_cannot_delete_competitor_adoption(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(
        tmp_path, "pre-cas-verification-adoption"
    )
    output = tmp_path / "pre-cas-verification-adoption-review"
    interruption = SystemExit("controlled transient parent verification failure")
    adoption_started = threading.Event()
    adoption_finished = threading.Event()
    competitor_result: tuple[str, str] | None = None
    competitor_error: BaseException | None = None
    original_verify = discovery_miner._verify_parent_path
    original_cleanup = getattr(discovery_miner, "_quarantine_owned_tree", None)
    verify_calls = 0

    def fail_once_then_restore(path, parent_fd):
        nonlocal verify_calls
        verify_calls += 1
        assert output.is_dir()
        monkeypatch.setattr(discovery_miner, "_verify_parent_path", original_verify)
        adoption_started.set()
        raise interruption

    def adopt_visible_tree() -> None:
        nonlocal competitor_result, competitor_error
        adoption_started.wait()
        competitor = MbaDiscoveryStore(store.path)
        try:
            competitor_result = materialize_proposal(
                competitor, proposal_id, output
            )
        except BaseException as error:
            competitor_error = error
        finally:
            competitor.close()
            adoption_finished.set()

    def cleanup_after_competitor_adoption(*args, **kwargs):
        assert adoption_finished.wait(timeout=30)
        assert original_cleanup is not None
        return original_cleanup(*args, **kwargs)

    competitor_thread = threading.Thread(target=adopt_visible_tree)
    competitor_thread.start()
    monkeypatch.setattr(discovery_miner, "_verify_parent_path", fail_once_then_restore)
    monkeypatch.setattr(
        discovery_miner,
        "_quarantine_owned_tree",
        cleanup_after_competitor_adoption,
        raising=False,
    )
    try:
        with pytest.raises(SystemExit) as raised:
            materialize_proposal(store, proposal_id, output)
        competitor_thread.join(timeout=30)

        assert raised.value is interruption
        assert verify_calls == 1
        assert not competitor_thread.is_alive()
        assert competitor_error is None
        assert competitor_result is not None
        same = store.proposal_snapshot(proposal_id)
        external = MbaDiscoveryStore(store.path)
        try:
            independently_read = external.proposal_snapshot(proposal_id)
        finally:
            external.close()
        assert same is not None
        assert independently_read is not None
        assert same.proposal == independently_read.proposal
        assert same.group == independently_read.group
        assert same.proposal.state is ProposalState.MATERIALIZED
        assert competitor_result == (
            same.proposal.materialized_path,
            same.proposal.materialized_digest,
        )
        assert output.is_dir()
        assert _tree_digest(output) == competitor_result[1]
        assert materialize_proposal(store, proposal_id, output) == competitor_result
    finally:
        adoption_started.set()
        competitor_thread.join(timeout=30)
        store.close()


def test_materialization_write_failure_leaves_proposed_and_cleans_stage(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "write-failure"
    original_write = discovery_miner.os.write
    writes = 0

    def fail_fixture_write(fd, content):
        nonlocal writes
        writes += 1
        if writes > 1:
            raise OSError("fixture write failed")
        return original_write(fd, content)

    monkeypatch.setattr(discovery_miner.os, "write", fail_fixture_write)
    try:
        with pytest.raises(OSError, match="fixture write failed"):
            materialize_proposal(store, proposal_id, output)
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "proposed"
        assert not output.exists()
        assert not tuple(tmp_path.glob(".write-failure.*"))
    finally:
        store.close()


def test_materialization_cleanup_failure_is_attached_to_primary_error(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "cleanup-failure"
    original_write = discovery_miner.os.write
    writes = 0

    def fail_fixture_write(fd, content):
        nonlocal writes
        writes += 1
        if writes > 1:
            raise OSError("fixture write failed")
        return original_write(fd, content)

    def fail_private_cleanup(*_args, **_kwargs):
        raise OSError("private-stage cleanup failed")

    monkeypatch.setattr(discovery_miner.os, "write", fail_fixture_write)
    monkeypatch.setattr(
        discovery_miner, "_remove_private_tree", fail_private_cleanup
    )
    try:
        with pytest.raises(OSError, match="fixture write failed") as raised:
            materialize_proposal(store, proposal_id, output)
        assert any(
            "private-stage cleanup failed" in note
            and "without replacing the original" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        assert not output.exists()
        assert tuple(tmp_path.glob(".cleanup-failure.*"))
    finally:
        for stage in tmp_path.glob(".cleanup-failure.*"):
            shutil.rmtree(stage)
        store.close()


def test_materialization_cas_exception_preserves_adoptable_orphan(
    tmp_path, monkeypatch
) -> None:
    from d810.mba.discovery_miner import materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "cas-failure"
    original_mark = store.mark_materialized

    def fail_mark(*_args, **_kwargs):
        raise RuntimeError("recording failed")

    monkeypatch.setattr(
        store,
        "mark_materialized",
        fail_mark,
    )
    try:
        with pytest.raises(RuntimeError, match="recording failed") as raised:
            materialize_proposal(store, proposal_id, output)
        assert output.is_dir()
        assert len(tuple(output.iterdir())) == 2
        assert not tuple(tmp_path.glob(".cas-failure.*"))
        assert any(
            "not cleanup authority" in note and "preserved" in note
            for note in getattr(raised.value, "__notes__", ())
        )
        snapshot = store.proposal_snapshot(proposal_id)
        assert snapshot is not None
        assert snapshot.proposal.state.value == "proposed"
        monkeypatch.setattr(store, "mark_materialized", original_mark)
        materialize_proposal(store, proposal_id, output)
        adopted = store.proposal_snapshot(proposal_id)
        assert adopted is not None
        assert adopted.proposal.state is ProposalState.MATERIALIZED
    finally:
        store.close()


def test_materialization_cas_refusal_preserves_replacement_owner(tmp_path, monkeypatch) -> None:
    from d810.mba.discovery_miner import materialize_proposal
    from d810.mba.discovery_models import LifecycleReceipt, ReceiptStatus

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "owned"
    original_mark = store.mark_materialized

    def replace_then_refuse(*args, **kwargs):
        shutil.rmtree(output)
        output.mkdir()
        (output / "other-owner.txt").write_text("keep")
        return LifecycleReceipt(ReceiptStatus.REFUSED, reason="race")

    monkeypatch.setattr(store, "mark_materialized", replace_then_refuse)
    try:
        with pytest.raises(RuntimeError, match="race"):
            materialize_proposal(store, proposal_id, output)
        assert (output / "other-owner.txt").read_text() == "keep"
    finally:
        monkeypatch.setattr(store, "mark_materialized", original_mark)
        shutil.rmtree(output)
        store.close()


@pytest.mark.parametrize("mutation", ["extra", "content", "symlink", "directory"])
def test_materialization_refusal_preserves_same_inode_foreign_changes(
    tmp_path, monkeypatch, mutation
) -> None:
    from d810.mba.discovery_miner import materialize_proposal
    from d810.mba.discovery_models import LifecycleReceipt, ReceiptStatus

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "same-owner"
    snapshot = store.proposal_snapshot(proposal_id)
    assert snapshot is not None
    stem = snapshot.proposal.proposal_fingerprint

    def mutate_then_refuse(*args, **kwargs):
        if mutation == "extra":
            (output / "other-owner.txt").write_text("keep")
        elif mutation == "content":
            (output / f"{stem}.rule.py").write_text("foreign")
        else:
            artifact = output / f"{stem}.rule.py"
            artifact.unlink()
            if mutation == "symlink":
                artifact.symlink_to(tmp_path / "outside.py")
            else:
                artifact.mkdir()
        return LifecycleReceipt(ReceiptStatus.REFUSED, reason="race")

    monkeypatch.setattr(store, "mark_materialized", mutate_then_refuse)
    try:
        with pytest.raises(RuntimeError, match="^race$"):
            materialize_proposal(store, proposal_id, output)
        if mutation == "extra":
            assert (output / "other-owner.txt").read_text() == "keep"
        elif mutation == "content":
            assert (output / f"{stem}.rule.py").read_text() == "foreign"
        elif mutation == "symlink":
            assert (output / f"{stem}.rule.py").is_symlink()
        else:
            assert (output / f"{stem}.rule.py").is_dir()
    finally:
        shutil.rmtree(output)
        store.close()


def test_post_publication_verification_failure_preserves_exact_tree_without_quarantine(
    tmp_path, monkeypatch
) -> None:
    from d810.mba import discovery_miner
    from d810.mba.discovery_miner import _tree_digest, materialize_proposal

    store, proposal_id = _published_for_materialization(tmp_path)
    output = tmp_path / "restore-race"
    original_rename = discovery_miner._exclusive_rename
    original_verify = discovery_miner._verify_parent_path
    calls = 0
    interruption = KeyboardInterrupt("controlled post-publication verification failure")

    def track_publish(parent_fd, source, destination):
        nonlocal calls
        calls += 1
        return original_rename(parent_fd, source, destination)

    def interrupt_before_mark(_path, _parent_fd):
        raise interruption

    monkeypatch.setattr(discovery_miner, "_exclusive_rename", track_publish)
    monkeypatch.setattr(discovery_miner, "_verify_parent_path", interrupt_before_mark)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            materialize_proposal(store, proposal_id, output)
        assert raised.value is interruption
        assert calls == 1
        assert output.is_dir()
        assert len(tuple(output.iterdir())) == 2
        orphan_digest = _tree_digest(output)
        assert not tuple(tmp_path.glob(".restore-race.quarantine-*"))
        current = store.proposal_snapshot(proposal_id)
        assert current is not None
        assert current.proposal.state is ProposalState.PROPOSED

        monkeypatch.setattr(discovery_miner, "_verify_parent_path", original_verify)
        path, digest = materialize_proposal(store, proposal_id, output)
        adopted = store.proposal_snapshot(proposal_id)
        assert adopted is not None
        assert adopted.proposal.state is ProposalState.MATERIALIZED
        assert (path, digest) == (
            adopted.proposal.materialized_path,
            adopted.proposal.materialized_digest,
        )
        assert digest == orphan_digest
    finally:
        if output.exists():
            shutil.rmtree(output)
        store.close()


def test_heartbeat_interval_must_be_finite(tmp_path) -> None:
    from d810.mba.discovery_miner import DiscoveryMiner

    store = MbaDiscoveryStore(tmp_path / "finite.sqlite3")
    try:
        with pytest.raises(ValueError):
            DiscoveryMiner(store, heartbeat_interval=float("inf"))
    finally:
        store.close()
