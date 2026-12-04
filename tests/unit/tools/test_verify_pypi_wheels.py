"""Exercise the GitHub release gate with public PyPI response fixtures."""

from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
from urllib.error import HTTPError

import pytest


SCRIPT = Path(__file__).resolve().parents[3] / "tools/verify_pypi_wheels.py"
spec = importlib.util.spec_from_file_location("verify_pypi_wheels", SCRIPT)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


@pytest.fixture
def wheel(tmp_path):
    path = tmp_path / "d810_ng-1.0.0-cp313-cp313-win_amd64.whl"
    path.write_bytes(b"verified wheel")
    return {
        "filename": path.name,
        "digests": {"sha256": sha256(path.read_bytes()).hexdigest()},
        "yanked": False,
    }


def pypi_response(*files):
    return io.StringIO(json.dumps({"urls": files}))


def test_waits_until_every_wheel_is_public(tmp_path, wheel, monkeypatch):
    other_path = tmp_path / "d810_ng-1.0.0-cp313-cp313-macosx_11_0_arm64.whl"
    other_path.write_bytes(b"second verified wheel")
    other = {
        **wheel,
        "filename": other_path.name,
        "digests": {"sha256": sha256(other_path.read_bytes()).hexdigest()},
    }
    url = "https://pypi.org/pypi/d810-ng/1.0.0/json"
    responses = iter([HTTPError(url, 404, "Not found", {}, None),
                      pypi_response(wheel), pypi_response(wheel, other)])
    attempts = []

    def read_response(request_url, timeout):
        assert request_url == url
        attempts.append(request_url)
        response = next(responses)
        if isinstance(response, HTTPError):
            raise response
        return response

    monkeypatch.setattr(gate, "urlopen", read_response)
    monkeypatch.setattr(gate.time, "sleep", lambda delay: None)
    gate.verify_public_wheels("1.0.0", tmp_path)
    assert len(attempts) == 3


@pytest.mark.parametrize("changes", [{"yanked": True}, {"digests": {"sha256": "0" * 64}}])
def test_rejects_yanked_or_mismatched_wheel(tmp_path, wheel, monkeypatch, changes):
    monkeypatch.setattr(gate, "urlopen", lambda *_args, **_kwargs: pypi_response({**wheel, **changes}))
    with pytest.raises(ValueError, match="yanked or mismatched"):
        gate.verify_public_wheels("1.0.0", tmp_path, timeout=0)


def test_fails_if_a_wheel_never_appears(tmp_path, wheel, monkeypatch):
    monkeypatch.setattr(gate, "urlopen", lambda *_args, **_kwargs: pypi_response())
    with pytest.raises(ValueError, match="missing release wheels"):
        gate.verify_public_wheels("1.0.0", tmp_path, timeout=0)


def test_empty_wheelhouse_cannot_pass(tmp_path):
    with pytest.raises(ValueError, match="No release wheels"):
        gate.verify_public_wheels("1.0.0", tmp_path)
