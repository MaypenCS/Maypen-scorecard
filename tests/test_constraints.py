"""Every install must get the exact versions CI tested (constraints.txt)."""
import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent


def _name(text: str) -> str:
    return re.sub(r"[-_.]+", "-", text).lower()


def _lines(filename: str) -> list[str]:
    text = (BASE / filename).read_text(encoding="utf-8")
    return [s for s in (line.split(" #")[0].strip() for line in text.splitlines()) if s and not s.startswith("#")]


def _pins() -> dict[str, str]:
    pins = {}
    for line in _lines("constraints.txt"):
        match = re.fullmatch(r"([A-Za-z0-9._-]+)==([A-Za-z0-9.+!]+)(\s*;.*)?", line)
        assert match, f"not an exact pin: {line}"
        pins[_name(match[1])] = match[2]
    return pins


def test_requirements_use_the_constraints_file():
    assert "-c constraints.txt" in _lines("requirements.txt")


def test_every_direct_requirement_is_pinned():
    wanted = {_name(re.match(r"[A-Za-z0-9._-]+", line)[0])
              for line in _lines("requirements.txt") if not line.startswith("-")}
    assert wanted and wanted <= _pins().keys()


def test_installed_packages_match_the_pins():
    """Fails if the environment under test isn't the one we ship."""
    wrong = {}
    for name, pinned in _pins().items():
        try:
            installed = version(name)
        except PackageNotFoundError:
            continue  # e.g. uvloop on Windows
        if installed != pinned:
            wrong[name] = (installed, pinned)
    assert not wrong, f"installed vs pinned: {wrong}"
