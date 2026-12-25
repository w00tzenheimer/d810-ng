"""Guards for repository-wide pytest configuration."""

from __future__ import annotations

import ast
import logging
import os
import pathlib
import subprocess
import sys
import types
from pathlib import Path

import pytest


_REPO_ROOT = Path(__file__).resolve().parents[2]


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".", 1)[0])
    return names


def test_root_conftest_does_not_require_idapro_for_unit_collection() -> None:
    root_conftest = _REPO_ROOT / "tests" / "conftest.py"

    assert "idapro" not in _top_level_imports(root_conftest)


def test_system_conftest_owns_idapro_initialization() -> None:
    system_conftest = _REPO_ROOT / "tests" / "system" / "conftest.py"
    text = system_conftest.read_text(encoding="utf-8")

    assert "import idapro" in text
    assert "System tests require IDA Pro or idalib." in text


def test_native_gui_smoke_bypasses_idapro_for_embedded_venv_only(monkeypatch) -> None:
    """The embedded IDA Python executable must not trigger idalib setup."""
    system_conftest = _REPO_ROOT / "tests" / "system" / "conftest.py"
    source = system_conftest.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(system_conftest))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in {"_is_ida", "_should_initialize_idalib"}
    }

    assert set(functions) == {"_is_ida", "_should_initialize_idalib"}
    namespace = {
        "os": os,
        "pathlib": pathlib,
        "sys": types.SimpleNamespace(executable="/app/ida/.venv/bin/python3"),
    }
    exec(
        compile(
            ast.Module(body=list(functions.values()), type_ignores=[]),
            str(system_conftest),
            "exec",
        ),
        namespace,
    )
    should_initialize = namespace["_should_initialize_idalib"]

    assert should_initialize(native_gui_smoke=True) is False
    assert should_initialize(native_gui_smoke=False) is True
    assert (
        should_initialize(native_gui_smoke=False, executable="/usr/bin/idat64") is False
    )
    monkeypatch.setenv("D810_NATIVE_GUI_SMOKE", "1")
    assert should_initialize() is False
    monkeypatch.setenv("D810_NATIVE_GUI_SMOKE", "0")
    assert should_initialize() is True

    initializer = next(
        node
        for node in tree.body
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Call)
        and isinstance(node.test.func, ast.Name)
        and node.test.func.id == "_should_initialize_idalib"
    )
    assert any(
        isinstance(node, ast.Import)
        and any(alias.name == "idapro" for alias in node.names)
        for node in ast.walk(initializer)
    )


def test_disposable_idb_keeps_idapro_import_lazy_until_fixture_use() -> None:
    """Native runtime collection must not initialize a separate idalib process."""
    disposable = (
        _REPO_ROOT / "tests" / "system" / "runtime" / "support" / "disposable_idb.py"
    )
    tree = ast.parse(disposable.read_text(encoding="utf-8"), filename=str(disposable))

    def imports_idapro(node: ast.AST) -> bool:
        if isinstance(node, ast.Import):
            return any(alias.name == "idapro" for alias in node.names)
        return isinstance(node, ast.ImportFrom) and node.module == "idapro"

    assert not any(imports_idapro(node) for node in tree.body)
    fixture = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "copy_of_idb"
    )
    assert sum(imports_idapro(node) for node in ast.walk(fixture)) == 1
    calls = {
        node.func.attr
        for node in ast.walk(fixture)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "idapro"
    }
    assert {"open_database", "close_database"} <= calls


def test_condition_chain_provider_import_does_not_require_live_ida() -> None:
    code = """
import importlib
import sys

for name in ("idapro", "idaapi", "ida_hexrays"):
    sys.modules[name] = None

mod = importlib.import_module("d810.backends.hexrays.evidence.condition_chain_analysis")
mod.build_condition_chain_walker_provider()
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=_REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr


def test_codemod_tool_tests_have_libcst_in_dev_and_ci_dependencies() -> None:
    pyproject = (_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    workflow = (_REPO_ROOT / ".github" / "workflows" / "python.yml").read_text(
        encoding="utf-8"
    )

    assert '"libcst>=1.0.0"' in pyproject
    assert "pytest pytest-cov import-linter vermin libcst" in workflow
    assert "pytest pytest-cov libcst" in workflow


def test_unit_ci_installs_solver_support_without_building_native_speedups() -> None:
    workflow = (_REPO_ROOT / ".github" / "workflows" / "python.yml").read_text(
        encoding="utf-8"
    )
    unit_job = workflow.split("    build-speedups:", 1)[0]

    assert "python -m d810.speedups.install --solver-only" in unit_job


def test_all_unit_ci_jobs_install_emulation_and_checkout_provenance_history() -> None:
    workflow = (_REPO_ROOT / ".github" / "workflows" / "python.yml").read_text(
        encoding="utf-8"
    )
    unit_job = workflow.split("    unit-tests:", 1)[1].split(
        "    build-speedups:", 1
    )[0]
    speedups_job = workflow.split("    build-speedups:", 1)[1].split(
        "    system-tests:", 1
    )[0]

    assert "fetch-depth: 0" in unit_job
    assert 'uv pip install --system -e ".[emulation]"' in unit_job
    assert "fetch-depth: 0" in speedups_job
    assert '-e ".[speedups,emulation]"' in speedups_job


def test_unit_ci_provisions_llvm_opt_for_real_verifier_coverage() -> None:
    workflow = (_REPO_ROOT / ".github" / "workflows" / "python.yml").read_text(
        encoding="utf-8"
    )

    assert "Install LLVM opt" in workflow
    assert "sudo apt-get install -y -qq llvm" in workflow
    assert 'echo "LLVM_OPT=$(command -v opt)" >> "$GITHUB_ENV"' in workflow
    assert workflow.count('echo "LLVM_OPT=$(command -v opt)" >> "$GITHUB_ENV"') >= 2


def test_system_ci_uses_ida94_arm64_runner_and_tracked_harness() -> None:
    workflow = (_REPO_ROOT / ".github" / "workflows" / "python.yml").read_text(
        encoding="utf-8"
    )
    system_jobs = workflow.split("    system-tests:", 1)[1]

    assert "system-tests (idapro-9.4, pure-python)" in system_jobs
    assert "system-tests (idapro-9.4, speedups)" in system_jobs
    assert system_jobs.count("runs-on: ubuntu-24.04-arm") == 2
    assert system_jobs.count(
        "ghcr.io/w00tzenheimer/idapro-9.4-speedups:x11"
    ) == 2
    assert system_jobs.count(
        "./tools/scripts/run_system_tests_docker.sh system --shards 3"
    ) == 2
    assert 'D810_NO_CYTHON: "1"' in system_jobs
    assert 'D810_NO_CYTHON: "0"' in system_jobs
    assert "idapro-9.2" not in system_jobs
    assert "docker compose run" not in system_jobs
    assert "--enable-llvm-opt" not in system_jobs


def test_caplog_sees_d810_messages_after_d810_logging_is_set_up(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    """Test order must not decide whether a message is captured."""

    d810_logger = logging.getLogger("d810")
    monkeypatch.setattr(d810_logger, "propagate", False)
    caplog = request.getfixturevalue("caplog")

    with caplog.at_level("INFO", logger="d810"):
        d810_logger.info("one message")

    assert caplog.messages == ["one message"]
