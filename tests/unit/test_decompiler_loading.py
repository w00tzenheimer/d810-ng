"""Exercise processor selection without loading any IDA binaries."""

import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture
def loader(monkeypatch):
    api = SimpleNamespace(
        PLFM_386=1,
        PLFM_ARM=2,
        PLFM_PPC=3,
        PLFM_MIPS=4,
        PLFM_RISCV=5,
        ph=SimpleNamespace(id=1),
        calls=[],
        available=False,
    )
    monkeypatch.setitem(sys.modules, "idaapi", api)
    monkeypatch.setitem(
        sys.modules,
        "ida_hexrays",
        SimpleNamespace(
            init_hexrays_plugin=lambda: api.available,
        ),
    )
    path = Path(__file__).resolve().parents[2] / "src/d810/hexrays/decompiler.py"
    spec = importlib.util.spec_from_file_location("_test_decompiler", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return api, mod


@pytest.mark.parametrize(
    "processor,pro,home",
    [
        (1, "hexx64", "hexcx64"),
        (2, "hexarm", "hexcarm"),
        (3, "hexppc", "hexcppc"),
        (4, "hexmips", "hexcmips"),
        (5, "hexrv", "hexcrv"),
    ],
)
def test_load_only_on_demand(loader, processor, pro, home):
    api, mod = loader
    api.ph.id = processor

    def load(name):
        api.calls.append(name)
        api.available = name == home
        return api.available

    api.load_plugin = load
    assert mod.decompiler_for_current_arch() == pro
    assert not mod.ensure_hexrays_available()
    assert not api.calls
    assert mod.ensure_hexrays_available(force_load=True)
    assert mod.ensure_hexrays_available(force_load=True)
    assert api.calls == [pro, home]


def test_unsupported_processor_is_skipped(loader):
    api, mod = loader
    api.ph.id = 999
    assert mod.decompiler_for_current_arch() is None
    assert not mod.ensure_hexrays_available(force_load=True)


def test_loaded_plugin_must_initialize(loader):
    api, mod = loader
    api.load_plugin = lambda name: api.calls.append(name) or True
    assert not mod.ensure_hexrays_available(force_load=True)
    assert api.calls == ["hexx64", "hexcx64"]


def test_pro_never_attempts_home_on_success(loader):
    api, mod = loader

    def load(name):
        api.calls.append(name)
        api.available = True
        return True

    api.load_plugin = load
    assert mod.ensure_hexrays_available(force_load=True)
    assert api.calls == ["hexx64"]
