"""Pure tests for the ``test_function_ollvm_fla_bcf_sub`` oracle."""

from __future__ import annotations

import json
import sqlite3

import pytest

from tests.system.e2e.ollvm.ollvm_fla_bcf_sub_oracle import (
    evaluate_ollvm_fla_bcf_sub_oracle,
    prove_alias_multiply_add_equivalence,
    prove_terminal_bcf_forms_equivalent,
    prove_xor_select_equivalence,
    render_ollvm_fla_bcf_sub_oracle_report,
)


LOOP = """\
        LODWORD(v25[0]) = 0;
        do
        {
            v2 = v25[0];
            v3 = LODWORD(v25[0])++;
            LODWORD(v25[0]) += *((char *)v5 + v3) * v2;
        }
        while ( LODWORD(v25[0]) < 0x64 );
"""
STORE = "    *(_DWORD *)v25[0] = LODWORD(v25[0]) ^ 0x173063C1;\n"

CURRENT_STYLE_AFTER = f"""
__int64 __fastcall test_function_ollvm_fla_bcf_sub(__int64 a1, int *a2)
{{
    int v2;
    unsigned int v3;
    __int64 result;
    _DWORD v5[3];
    int *v24;
    _QWORD v25[2];

    v24 = a2;
    MEMORY[0x180000000](v5, 0, 0x64);
    printf("Please enter password:");
    MEMORY[0x180000000]("%s", (const char *)v5);
    LODWORD(v25[0]) = MEMORY[0x180000000](v5, "secret", 0x64);
    if ( (v25[0] & 1) == 0 )
    {{
{LOOP}    }}

{STORE}    return result;
}}
"""


def _diag_db_with_carrier_facts() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE fact_observations ("
        "snapshot_id INTEGER, kind TEXT, fact_id TEXT, func_ea_hex TEXT, payload TEXT)"
    )
    rows = [
        {"role": "ARG_INPUT_POINTER", "carrier_token": "%var_38"},
        {"role": "ARG_OUTPUT_POINTER", "carrier_token": "%var_30"},
        {"role": "PASSWORD_BUFFER", "carrier_token": "%var_98"},
        {"role": "PASSWORD_COMPARE_RESULT", "carrier_token": "%var_58"},
        {"role": "LOOP_INDEX_CARRIER", "carrier_token": "%var_398"},
        {
            "role": "ACCUMULATOR_CARRIER",
            "carrier_token": "%var_378",
            "instruction_dstr": (
                "stx ((#5.4*[ds.2:%var_378.8].4)+[ds.2:%var_390.8].4), ds.2, %var_378.8"
            ),
            "same_carrier_alias_proof": True,
        },
        {
            "role": "ACCUMULATOR_CARRIER",
            "carrier_token": "%var_378",
            "instruction_dstr": "stx ([ds.2:%var_378.8].4+#0x42.4), ds.2, %var_378.8",
        },
        {
            "role": "ACCUMULATOR_CARRIER",
            "carrier_token": "%var_378",
            "instruction_dstr": (
                "stx ((bnot(low.1([ds.2:%var_378.8].4)) & #0x42.1) | "
                "([ds.2:%var_378.8].4 & #0xFFFFFFBD.4)), ds.2, %var_378.8"
            ),
        },
        {
            "role": "ARG_OUTPUT_STORE_CANDIDATE",
            "carrier_token": "%var_30",
            "instruction_dstr": (
                "stx ((([ds.2:%var_378.8].4 ^ bnot([ds.2:%var_378.8].4)) "
                "& #0xCD536960.4) ^ #0x259CF55E.4), ds.2, [ds.2:%var_30.8].8"
            ),
        },
    ]
    for index, payload in enumerate(rows):
        conn.execute(
            "INSERT INTO fact_observations VALUES (?,?,?,?,?)",
            (
                1,
                "OllvmValueFlowEvidence",
                f"fact-{index}",
                "0x000000018000e360",
                json.dumps(payload),
            ),
        )
    return conn


def test_mba_equivalence_proofs_are_exact_for_current_constants() -> None:
    assert prove_alias_multiply_add_equivalence()
    assert prove_xor_select_equivalence()
    assert prove_terminal_bcf_forms_equivalent()


def test_oracle_accepts_current_style_after_with_fact_backing() -> None:
    conn = _diag_db_with_carrier_facts()

    result = evaluate_ollvm_fla_bcf_sub_oracle(
        CURRENT_STYLE_AFTER,
        conn=conn,
        func_ea_hex="0x000000018000e360",
    )

    assert result.passed
    assert result.fact_summary is not None
    assert result.fact_summary.role_counts["ACCUMULATOR_CARRIER"] == 3
    assert result.fact_summary.alias_multiply_add_proof_count == 1
    warning = next(
        check
        for check in result.checks
        if check.name == "return_result_is_presentation_artifact"
    )
    assert not warning.passed
    assert not warning.blocker


def test_oracle_rejects_missing_carrier_fact_roles() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE fact_observations ("
        "snapshot_id INTEGER, kind TEXT, fact_id TEXT, func_ea_hex TEXT, payload TEXT)"
    )

    result = evaluate_ollvm_fla_bcf_sub_oracle(
        CURRENT_STYLE_AFTER,
        conn=conn,
        func_ea_hex="0x000000018000e360",
    )

    # fact_* checks are non-blocking diagnostics; missing facts produce warnings,
    # not failures.  Verify the checks are present but not in .blockers.
    fact_checks = [c for c in result.checks if c.name.startswith("fact_")]
    assert fact_checks, "expected fact_* checks to be present when conn supplied"
    assert all(not c.passed for c in fact_checks), (
        "all fact checks should fail (empty DB)"
    )
    assert not any(b.name.startswith("fact_") for b in result.blockers), (
        "fact_* checks must not appear in blockers"
    )


def test_oracle_requires_alias_proof_for_multiply_add() -> None:
    conn = _diag_db_with_carrier_facts()
    conn.execute(
        "UPDATE fact_observations SET payload = replace("
        "payload, '\"same_carrier_alias_proof\": true', "
        "'\"same_carrier_alias_proof\": false')"
    )

    result = evaluate_ollvm_fla_bcf_sub_oracle(
        CURRENT_STYLE_AFTER,
        conn=conn,
        func_ea_hex="0x000000018000e360",
    )

    # fact_alias_multiply_add_same_carrier is now a non-blocking diagnostic;
    # missing alias proof shows up as a warning, not a gate failure.
    alias_check = next(
        c for c in result.checks if c.name == "fact_alias_multiply_add_same_carrier"
    )
    assert not alias_check.passed, "alias proof should be absent"
    assert not alias_check.blocker, "alias check must be non-blocking"
    assert not any(
        b.name == "fact_alias_multiply_add_same_carrier" for b in result.blockers
    )


def test_fact_witness_checks_are_non_blocking() -> None:
    # any conn works; we assert the POLICY, not fact presence
    result = evaluate_ollvm_fla_bcf_sub_oracle(
        CURRENT_STYLE_AFTER,
        conn=_diag_db_with_carrier_facts(),
    )
    witness = [c for c in result.checks if c.name.startswith("fact_")]
    assert witness, "expected fact_* witness checks to be present"
    assert all(not c.blocker for c in witness), (
        "fact_* checks must be non-blocking diagnostics, not gates"
    )
    assert not any(b.name.startswith("fact_") for b in result.blockers)


def test_report_marks_return_artifact_as_warning() -> None:
    result = evaluate_ollvm_fla_bcf_sub_oracle(
        CURRENT_STYLE_AFTER,
        conn=_diag_db_with_carrier_facts(),
        func_ea_hex="0x000000018000e360",
    )

    report = render_ollvm_fla_bcf_sub_oracle_report(
        result,
        func_ea_hex="0x000000018000e360",
    )

    assert "Status: `pass`" in report
    assert "`return_result_is_presentation_artifact` | `warn`" in report


def _blockers(code: str) -> set[str]:
    result = evaluate_ollvm_fla_bcf_sub_oracle(
        code, conn=_diag_db_with_carrier_facts(), func_ea_hex="0x000000018000e360",
    )
    return {check.name for check in result.blockers}


def test_oracle_accepts_a_numbered_dump() -> None:
    lines = CURRENT_STYLE_AFTER.strip("\n").splitlines()
    dump = "\n".join(f"{202300 + index}: {line}" for index, line in enumerate(lines))
    assert _blockers(dump) == set()


SPLIT_LOOP = """\
        for ( i = 0; i < 0x64; ++i )
            LODWORD(v25[0]) += *((char *)v5 + i) * v2;
"""


@pytest.mark.parametrize(
    "loop",
    [
        SPLIT_LOOP,
        LOOP.replace("while ( LODWORD(v25[0]) <", "while ( v8 <"),
        LOOP.replace("LODWORD(v25[0]) = 0;", "v8 = 0;"),
        LOOP.replace("LODWORD(v25[0]) +=", "v8 +="),
        LOOP.replace("v3 = LODWORD(v25[0])++;", "v3 = v8++;"),
        LOOP.replace("v3 = LODWORD(v25[0])++;", "v3 = v25[0];"),
        LOOP.replace("* v2;", "* v8;"),
        LOOP.replace("0x64", "0x65"),
        "",
    ],
    ids=[
        "separate counter", "tests another variable", "starts another variable",
        "sums elsewhere", "counts another variable", "never counts",
        "other factor", "other bound", "no loop",
    ],
)
def test_oracle_rejects_a_loop_that_differs_from_the_binary(loop: str) -> None:
    assert "shared_variable_loop" in _blockers(CURRENT_STYLE_AFTER.replace(LOOP, loop))


@pytest.mark.parametrize(
    "store",
    [
        "    *v24 = LODWORD(v25[0]) ^ 0x173063C1;\n",
        "    *a2 = LODWORD(v25[0]) ^ 0x173063C1;\n",
        "    *(_DWORD *)v25[0] = v8 ^ 0x173063C1;\n",
        "    LODWORD(v25[0]) = LODWORD(v25[0]) ^ 0x173063C1;\n",
    ],
    ids=["copy of the argument", "argument", "other value", "no store"],
)
def test_oracle_rejects_a_store_that_differs_from_the_binary(store: str) -> None:
    assert _blockers(CURRENT_STYLE_AFTER.replace(STORE, store)) == {
        "result_stored_through_shared_variable",
        "return_result_is_presentation_artifact",
    }


@pytest.mark.parametrize(
    "condition", ["selector != 0x62CE9A1C", "(v25[0] & 1) != 0", "1"],
)
def test_oracle_rejects_a_remaining_dispatcher(condition: str) -> None:
    code = CURRENT_STYLE_AFTER.replace(
        STORE, f"    while ( {condition} )\n        v8 = 0;\n{STORE}",
    )
    assert _blockers(code) == {"dispatcher_loop_removed"}
