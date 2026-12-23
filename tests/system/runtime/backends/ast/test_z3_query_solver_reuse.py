"""Bounded proofs reuse a solver without letting one query affect the next."""

from __future__ import annotations

import threading

import pytest

from d810.backends.ast import z3 as backend
from d810.backends.ast.z3_proof_policy import Z3ProofPolicy


pytestmark = pytest.mark.skipif(
    not backend.Z3_INSTALLED,
    reason="runtime Z3 backend is unavailable",
)

POLICY = Z3ProofPolicy(max_expression_nodes=50, proof_timeout_ms=1000)


@pytest.fixture(autouse=True)
def _clean_session():
    backend._clear_bounded_query_result_cache()
    yield
    backend._clear_bounded_query_result_cache()


def _solve(*assertions, policy=POLICY):
    """Run one query the way the prover does; return the solver and result."""
    solver = backend._new_query_solver(policy)
    solver.push()
    try:
        solver.add(*assertions)
        result = backend._check_bounded_query(
            solver, policy=policy, cache_allowed=True
        )
    finally:
        solver.pop()
    return solver, result


def test_consecutive_queries_share_one_solver_but_no_assertions() -> None:
    z3 = backend.z3
    x = z3.BitVec("x", 32)

    first, impossible = _solve(x == 1, x == 2)
    second, possible = _solve(x == 2)
    third, still_impossible = _solve(x == 3, x == 4)

    assert first is second is third
    assert (impossible, possible, still_impossible) == (z3.unsat, z3.sat, z3.unsat)
    assert first.num_scopes() == 0
    assert len(first.assertions()) == 0


def test_same_name_with_another_width_is_a_different_variable() -> None:
    z3 = backend.z3
    results = [
        _solve(z3.Distinct(*z3.BitVecs("x y z", width)))[1] for width in (1, 2, 1)
    ]

    assert results == [z3.unsat, z3.sat, z3.unsat]


def test_each_policy_has_its_own_solver() -> None:
    other = Z3ProofPolicy(max_expression_nodes=50, proof_timeout_ms=2000)

    assert backend._new_query_solver(POLICY) is backend._new_query_solver(POLICY)
    assert backend._new_query_solver(POLICY) is not backend._new_query_solver(other)


def test_decompilation_reset_drops_the_solver() -> None:
    before = backend._new_query_solver(POLICY)
    backend.Z3MopProver().clear_caches()

    assert backend._new_query_solver(POLICY) is not before


def test_threads_do_not_share_a_solver() -> None:
    seen = []
    worker = threading.Thread(
        target=lambda: seen.append(backend._new_query_solver(POLICY))
    )
    worker.start()
    worker.join(timeout=5)

    assert len(seen) == 1
    assert seen[0] is not backend._new_query_solver(POLICY)


def test_solver_left_inside_a_scope_is_not_reused() -> None:
    abandoned = backend._new_query_solver(POLICY)
    abandoned.push()

    assert backend._new_query_solver(POLICY) is not abandoned


def test_solver_with_leftover_assertions_is_not_reused() -> None:
    dirty = backend._new_query_solver(POLICY)
    dirty.add(backend.z3.BoolVal(False))

    solver, result = _solve(backend.z3.BoolVal(True))
    assert solver is not dirty
    assert result == backend.z3.sat


@pytest.mark.parametrize("outcome", ["unknown", "error"])
def test_solver_is_dropped_after_an_inconclusive_check(outcome, monkeypatch) -> None:
    solver = backend._new_query_solver(POLICY)

    def check():
        if outcome == "error":
            raise backend.z3.Z3Exception("interrupted")
        return backend.z3.unknown

    monkeypatch.setattr(solver, "check", check)
    if outcome == "error":
        with pytest.raises(backend.z3.Z3Exception):
            _solve(backend.z3.BoolVal(True))
    else:
        assert _solve(backend.z3.BoolVal(True)) == (solver, backend.z3.unknown)

    assert backend._new_query_solver(POLICY) is not solver


def test_caller_solver_is_copied_and_never_kept() -> None:
    z3 = backend.z3
    x = z3.BitVec("x", 32)
    caller = z3.Solver()
    caller.add(x == 1)

    copied = backend._new_query_solver(POLICY, caller)

    assert copied is not caller
    assert len(copied.assertions()) == 1
    assert backend._new_query_solver(POLICY) is not copied
    assert _solve(x == 2)[1] == z3.sat
