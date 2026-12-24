"""Pytest configuration for d810-ng tests.

Shared configuration for all test suites.
Note: Clang-related fixtures are in tests/system/conftest.py for system tests.
"""

# -- Memory limit enforcement (must run before heavy imports) --
# Docker --memory is NOT enforced on macOS Docker Desktop.
# resource.setrlimit(RLIMIT_DATA) IS enforced inside Linux containers.
# The env var is injected by tools/scripts/run_system_tests_docker.sh.
import os as _os

_mem_limit_str = _os.environ.get("D810_MEMORY_LIMIT_BYTES", "0")
try:
    _mem_limit = int(_mem_limit_str)
except (ValueError, TypeError):
    _mem_limit = 0

if _mem_limit > 0:
    try:
        import resource as _resource

        _resource.setrlimit(_resource.RLIMIT_DATA, (_mem_limit, _mem_limit))
        print(
            f"[d810] RLIMIT_DATA set to "
            f"{_mem_limit / (1024**3):.1f}GB "
            f"({_mem_limit} bytes)"
        )
    except (ImportError, ValueError, OSError) as _exc:
        # resource module unavailable (Windows) or limit rejected by OS
        print(f"[d810] RLIMIT_DATA enforcement skipped: {_exc}")

del _mem_limit_str, _mem_limit
# -- End memory limit enforcement --

import logging as std_logging
import os
import pathlib
import sys
from dataclasses import dataclass

import pytest

from d810.core import logging, typing

# Configure logging
logger = logging.getLogger(__name__)

# Add project root to path for all tests to ensure imports work
PROJECT_ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT / "tests"))


# region .env Loader
def _maybe_load_dotenv(path: pathlib.Path) -> None:
    """
    Load a simple .env file into os.environ without external deps.
    Does not override existing environment variables.
    """
    if not path.is_file():
        return

    logger.info("Loading environment from %s", path)

    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        logger.warning("Failed to read .env at %s", path)
        return

    for line in content.splitlines():
        line = line.strip()

        # Skip comments and empty lines
        if not line or line.startswith("#") or "=" not in line:
            continue

        # Handle 'export ' prefix
        if line.startswith("export "):
            line = line[7:]

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        # Remove surrounding quotes
        if len(value) >= 2 and value[0] in ('"', "'") and value[0] == value[-1]:
            value = value[1:-1]

        # Only set if not already present in environment
        if key and key not in os.environ:
            os.environ[key] = value


def _dotenv_candidates() -> list[pathlib.Path]:
    """Return candidate .env locations in priority order."""
    candidates = [
        pathlib.Path.cwd() / ".env",
        PROJECT_ROOT / ".env",
    ]

    # In a git worktree, CWD and PROJECT_ROOT may both point to the
    # worktree directory, which might have an empty or missing .env.
    # Use git to discover the main repository root as a fallback.
    try:
        import subprocess

        result = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True,
            text=True,
            cwd=str(PROJECT_ROOT),
        )
        if result.returncode == 0:
            # --git-common-dir returns e.g. /repo/.git or /repo/.git for worktrees
            git_common = pathlib.Path(result.stdout.strip())
            repo_root = git_common.parent if git_common.name == ".git" else git_common
            candidates.append(repo_root / ".env")
    except (OSError, FileNotFoundError):
        pass

    return candidates


_DOTENV_LOADED = False


def _load_dotenv_once() -> None:
    """Load .env candidates once per pytest process."""
    global _DOTENV_LOADED
    if _DOTENV_LOADED:
        return

    seen = set()
    for candidate in _dotenv_candidates():
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        _maybe_load_dotenv(candidate)

    _DOTENV_LOADED = True


# Load .env early during conftest import so module-level test defaults can
# observe environment overrides (e.g., D810_TEST_BINARY).
_load_dotenv_once()


# endregion


# region Helpers
@dataclass(frozen=True)
class EnvWrapper:
    """Helper object to access environment variables with type conversion."""

    def as_str(self, key: str, default: str = "") -> str:
        return os.environ.get(key, default)

    def as_int(self, key: str, default: int = 0) -> int:
        val = os.environ.get(key)
        if val is None:
            return default
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    def as_bool(self, key: str, default: bool = False) -> bool:
        val = os.environ.get(key)
        if val is None:
            return default
        return val.lower() in ("1", "true", "yes", "on")

    def as_list(self, key: str, separator: str = ",") -> list[str]:
        val = os.environ.get(key)
        if not val:
            return []
        # Handle both comma and semicolon, just in case
        cleaned = val.replace(";", separator)
        return [item.strip() for item in cleaned.split(separator) if item.strip()]

    def as_path(self, key: str, default: pathlib.Path | str = "") -> pathlib.Path:
        """
        Returns the environment variable as a Path, or default if not set.
        The default can be either a str or Path.
        """
        val = os.environ.get(key)
        if val:
            return pathlib.Path(val)
        return pathlib.Path(default)


# endregion


@pytest.fixture(scope="session")
def env() -> EnvWrapper:
    """
    Session fixture that loads .env and returns a helper object.

    Searches for .env files in multiple locations and loads all of them.
    Earlier files take precedence (since _maybe_load_dotenv does not
    override existing variables).

    Locations searched (in order):
    1. Current working directory
    2. PROJECT_ROOT (parent of tests/)
    3. Git toplevel (handles worktrees where CWD differs from repo root)

    Usage in tests:
        def test_something(env):
            if env.as_bool("DEBUG"):
                assert env.as_int("MAX_RETRIES") == 5
    """
    _load_dotenv_once()
    return EnvWrapper()


@pytest.fixture
def caplog(
    caplog: pytest.LogCaptureFixture,
) -> typing.Iterator[pytest.LogCaptureFixture]:
    """Capture D810 messages whether or not an earlier test set up D810 logging.

    ``configure_loggers`` stops the ``d810`` logger from passing messages to the
    root logger, where pytest listens, and that lasts for the whole process.
    """
    silent = [
        logger
        for name, logger in list(std_logging.Logger.manager.loggerDict.items())
        if name.partition(".")[0].lower() == "d810"
        and isinstance(logger, std_logging.Logger)
        and not logger.propagate
    ]
    for logger in silent:
        logger.addHandler(caplog.handler)
    try:
        yield caplog
    finally:
        for logger in silent:
            logger.removeHandler(caplog.handler)


def pytest_configure(config: pytest.Config) -> None:
    """Configure pytest with custom markers."""
    config.addinivalue_line("markers", "ida_required: mark test as requiring IDA Pro")
    config.addinivalue_line(
        "markers", "runtime: IDA runtime invariant/API/stability tests"
    )
    config.addinivalue_line(
        "markers", "e2e: End-to-end pipeline tests with golden output comparison"
    )
    config.addinivalue_line(
        "markers", "hexrays: Tests that require Hex-Rays decompiler"
    )
    config.addinivalue_line("markers", "integration: mark test as integration test")
