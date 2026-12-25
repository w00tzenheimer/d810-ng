"""import-linter silently skips folders that have no ``__init__.py``."""

from __future__ import annotations

from configparser import ConfigParser
from pathlib import Path

_REPO = Path(__file__).resolve().parents[3]


def test_every_python_folder_is_a_package() -> None:
    """A folder without ``__init__.py`` would escape every import rule."""
    missing = set()
    for root in (_REPO / "src" / "d810", _REPO / "tests"):
        for source in root.rglob("*.py"):
            folder = source.parent
            while folder != root.parent:
                if not (folder / "__init__.py").is_file():
                    missing.add(folder.relative_to(_REPO).as_posix())
                folder = folder.parent

    assert sorted(missing) == []


def test_ui_modules_open_to_unit_tests_must_stay_plain() -> None:
    """The unit-test exception and the rule that justifies it list the same modules."""
    rules = ConfigParser()
    rules.read(_REPO / ".importlinter", encoding="utf-8")

    opened = rules["importlinter:contract:unit-tests-no-ui"]["ignore_imports"]
    plain = rules["importlinter:contract:unit-tested-ui-stays-plain"]["source_modules"]

    assert [line.split(" -> ")[1] for line in opened.split("\n") if line] == [
        line for line in plain.split("\n") if line
    ]
