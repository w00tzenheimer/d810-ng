from __future__ import annotations

import runpy
from pathlib import Path

import pytest
import setuptools


ROOT = Path(__file__).resolve().parents[2]


def _load_setup_helpers(monkeypatch):
    monkeypatch.delenv("D810_BUILD_SPEEDUPS", raising=False)
    monkeypatch.setattr(setuptools, "setup", lambda **kwargs: None)
    return runpy.run_path(str(ROOT / "setup.py"))


def test_linux_sdk_lib_subdir_uses_current_ida_sdk_layout(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    lib_subdir = helpers["_linux_sdk_lib_subdir"]

    assert lib_subdir("amd64", True) == "x64_linux_64"
    assert lib_subdir("arm64", True) == "arm64_linux_64"
    assert lib_subdir("aarch64", True) == "arm64_linux_64"
    assert lib_subdir("intel32", False) == "x86_linux_32"


def test_macos_sdk_lib_subdir_uses_current_ida_sdk_layout(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    lib_subdir = helpers["_macos_sdk_lib_subdir"]

    assert lib_subdir("arm64", True) == "arm64_mac_clang_64"
    assert lib_subdir("aarch64", True) == "arm64_mac_clang_64"
    assert lib_subdir("amd64", True) == "x64_mac_clang_64"
    assert lib_subdir("intel32", False) == "x64_mac_clang_64"


def test_speedups_glob_includes_sccp_extension(monkeypatch):
    _load_setup_helpers(monkeypatch)

    assert "src/d810/speedups/evaluator/c_sccp.pyx" in {
        str(path.relative_to(ROOT))
        for path in (ROOT / "src" / "d810" / "speedups").glob("**/*.pyx")
    }


def test_linux_sdk_lib_dir_falls_back_to_legacy_layout(monkeypatch, tmp_path):
    helpers = _load_setup_helpers(monkeypatch)
    select_lib_dir = helpers["_select_linux_sdk_lib_dir"]
    sdk_lib_dir = helpers["_sdk_lib_dir"]
    linux_lib_subdir = helpers["_linux_sdk_lib_subdir"]

    current_sdk = tmp_path / "current"
    current_lib = sdk_lib_dir(current_sdk, linux_lib_subdir())
    current_lib.mkdir(parents=True)
    assert select_lib_dir(current_sdk) == current_lib

    legacy_sdk = tmp_path / "legacy"
    legacy_lib = legacy_sdk / "src" / "lib" / "x64_linux_gcc_64"
    legacy_lib.mkdir(parents=True)
    assert select_lib_dir(legacy_sdk) == legacy_lib


def test_windows_sdk_lib_subdir_uses_legacy_layout_before_ida_94(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    select_subdir = helpers["_windows_sdk_lib_subdir"]

    assert select_subdir(930, library="amd64", is_64bit=True) == "x64_win_vc_64"


def test_windows_sdk_lib_subdir_uses_x64_layout_for_ida_94(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    select_subdir = helpers["_windows_sdk_lib_subdir"]

    assert select_subdir(940, library="amd64", is_64bit=True) == "x64_win_64"


def test_windows_sdk_lib_subdir_uses_arm64_layout_for_ida_94(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    select_subdir = helpers["_windows_sdk_lib_subdir"]

    assert select_subdir(940, library="arm64", is_64bit=True) == "arm64_win_64"


def test_windows_sdk_lib_subdir_rejects_arm64_before_ida_94(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    select_subdir = helpers["_windows_sdk_lib_subdir"]

    with pytest.raises(ValueError, match="ARM64 Windows SDK libraries require IDA 9.4"):
        select_subdir(930, library="arm64", is_64bit=True)


def test_windows_ida_94_compile_uses_cxx17_for_sdk_headers(monkeypatch):
    helpers = _load_setup_helpers(monkeypatch)
    get_compile_args = helpers["get_compile_args"]
    monkeypatch.setitem(get_compile_args.__globals__, "OSTYPE", "Windows")

    assert "/std:c++17" in get_compile_args(sdk_version=940)


def test_ida_runtime_lib_dir_uses_container_runtime(monkeypatch, tmp_path):
    helpers = _load_setup_helpers(monkeypatch)
    runtime_lib_dir = helpers["_ida_runtime_lib_dir"]

    monkeypatch.setenv("IDA_INSTALL_DIR", str(tmp_path))
    assert runtime_lib_dir() is None

    (tmp_path / "libida.so").touch()
    assert runtime_lib_dir() == tmp_path


@pytest.mark.parametrize("legacy_env", ["IDADIR", "LD_LIBRARY_PATH"])
def test_ida_runtime_lib_dir_falls_back_to_legacy_install_paths(monkeypatch, tmp_path, legacy_env):
    helpers = _load_setup_helpers(monkeypatch)
    runtime_lib_dir = helpers["_ida_runtime_lib_dir"]
    for name in ("IDA_INSTALL_DIR", "IDA_PREFIX", "IDADIR", "LD_LIBRARY_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("IDA_INSTALL_DIR", str(tmp_path / "missing"))
    monkeypatch.setenv(legacy_env, str(tmp_path))
    (tmp_path / "libida.so").touch()

    assert runtime_lib_dir() == tmp_path


@pytest.mark.parametrize("layout", ["include", "src/include"])
def test_sdk_reuses_shared_install_before_local_cache(monkeypatch, tmp_path, layout):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("IDA_SDK", raising=False)
    shared = tmp_path / ".idapro/extras/latest/ida-sdk"
    (shared / layout).mkdir(parents=True)
    local = tmp_path / "checkout/.ida-sdk"
    (local / "include").mkdir(parents=True)
    helpers = _load_setup_helpers(monkeypatch)
    ensure_sdk = helpers["ensure_ida_sdk"]
    monkeypatch.setitem(ensure_sdk.__globals__, "DEFAULT_SDK_DIR", local)

    assert ensure_sdk(None) == shared


def test_sdk_explicit_install_precedes_shared(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    shared = tmp_path / ".idapro/extras/latest/ida-sdk"
    (shared / "include").mkdir(parents=True)
    explicit = tmp_path / "explicit"
    (explicit / "include").mkdir(parents=True)
    helpers = _load_setup_helpers(monkeypatch)

    assert helpers["ensure_ida_sdk"](explicit) == explicit


@pytest.mark.parametrize("shared_state", ["missing", "incomplete", "broken_symlink"])
def test_sdk_unusable_shared_install_retains_local_cache(monkeypatch, tmp_path, shared_state):
    monkeypatch.setenv("HOME", str(tmp_path))
    shared = tmp_path / ".idapro/extras/latest/ida-sdk"
    shared.parent.mkdir(parents=True)
    if shared_state == "incomplete":
        shared.mkdir()
    elif shared_state == "broken_symlink":
        shared.symlink_to(tmp_path / "missing")
    local = tmp_path / "checkout/.ida-sdk"
    (local / "include").mkdir(parents=True)
    helpers = _load_setup_helpers(monkeypatch)
    ensure_sdk = helpers["ensure_ida_sdk"]
    monkeypatch.setitem(ensure_sdk.__globals__, "DEFAULT_SDK_DIR", local)

    assert ensure_sdk(None) == local
    assert shared.is_symlink() if shared_state == "broken_symlink" else not shared.is_symlink()
