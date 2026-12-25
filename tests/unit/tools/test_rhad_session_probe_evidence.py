from pathlib import Path

_PROBE = (
    Path(__file__).resolve().parents[3]
    / "tools"
    / "scripts"
    / "rhad_investigation"
    / "probe_transfer_function.py"
)


def test_transfer_probe_uses_direct_execution_safe_sibling_import() -> None:
    source = _PROBE.read_text(encoding="utf-8")

    assert "from session_probe_evidence import (" in source
    assert ".extensions" not in source
