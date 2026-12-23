"""The library surface: reading this machine from Python, and the page that documents it."""

import datetime as dt
import inspect
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import fingerprint_machine as fm
from fingerprint_machine import __init__conf__
from fingerprint_machine.adapters.live_reading import read_live
from fingerprint_machine.composition import build_testing

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_PAGE = Path(__file__).resolve().parents[1] / "docs" / "library.md"
_SKILL = Path(__file__).parents[1] / "skills" / "fingerprint-machine" / "SKILL.md"
_READABLE = sys.platform == "win32" or sys.platform.startswith("linux")
_EXAMPLE = re.compile(r"^```python\n(.*?)^```", re.MULTILINE | re.DOTALL)


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


@pytest.mark.os_agnostic
@pytest.mark.skipif(not _READABLE, reason="reading a machine needs Windows or Linux")
def test_read_machine_reads_the_machine_it_runs_on() -> None:
    reading = fm.read_machine(label="licence", sections=[fm.Section.SMBIOS], cpuid=False)
    meta = _obj(reading["meta"])
    assert meta["label"] == "licence"
    assert meta["tool_version"] == __init__conf__.version
    taken = dt.datetime.fromisoformat(str(meta["collected_at"]))
    assert abs(dt.datetime.now(dt.UTC) - taken) < dt.timedelta(minutes=5)
    assert set(reading) == {"meta", "summary", "smbios"}


@pytest.mark.os_macos
@pytest.mark.skipif(_READABLE, reason="this machine can be read")
def test_read_machine_refuses_a_system_it_cannot_read() -> None:
    with pytest.raises(fm.UnsupportedPlatformError):
        fm.read_machine()


@pytest.mark.os_agnostic
def test_cpuid_false_leaves_the_cpuid_section_out() -> None:
    sources = build_testing().machine_sources()
    assert "cpuid" in read_live(sources)
    assert "cpuid" not in read_live(sources, cpuid=False)
    assert "cpuid" not in read_live(sources, sections=[fm.Section.CPUID], cpuid=False)


@pytest.mark.os_agnostic
def test_an_empty_section_list_reads_no_section() -> None:
    assert set(read_live(build_testing().machine_sources(), sections=[])) == {"meta", "summary"}


@pytest.mark.os_agnostic
def test_a_saved_reading_checks_against_itself(tmp_path: Path) -> None:
    reading = read_live(build_testing().machine_sources())
    fm.save_json(tmp_path / "a.json", reading)
    assert fm.check(fm.load_reading(tmp_path / "a.json"), reading).comparison.differences() == []


@pytest.mark.os_agnostic
def test_the_library_page_documents_every_exported_name() -> None:
    page = _PAGE.read_text(encoding="utf-8")
    assert [name for name in fm.__all__ if f"`{name}" not in page] == []


def _public_callables() -> dict[str, object]:
    """Every exported name and the public methods this package gives it; exceptions inherit a C constructor."""
    found: dict[str, object] = {}
    for name in fm.__all__:
        exported = getattr(fm, name)
        if not (inspect.isclass(exported) and issubclass(exported, BaseException)):
            found[name] = exported
        if inspect.isclass(exported):
            found |= {
                f"{name}.{attribute}": value
                for attribute, value in vars(exported).items()
                if not attribute.startswith("_") and inspect.isfunction(value)
            }
    return found


@pytest.mark.os_agnostic
def test_every_exported_name_has_a_readable_signature() -> None:
    """A name imported for type checking only makes the evaluation of a lazy annotation fail."""
    unreadable: dict[str, str] = {}
    public = _public_callables()
    assert {"read_machine", "ComparisonResult", "Summary.as_json"} <= set(public)
    for name, exported in public.items():
        assert callable(exported)
        try:
            inspect.signature(exported)
        except (NameError, ValueError) as error:
            unreadable[name] = str(error)
    assert unreadable == {}


@pytest.mark.os_agnostic
@pytest.mark.skipif(not _READABLE, reason="the examples read the machine")
def test_the_examples_of_the_library_page_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The page is executed top to bottom; its licence example must accept the machine it was issued on."""
    monkeypatch.chdir(tmp_path)
    blocks = _EXAMPLE.findall(_PAGE.read_text(encoding="utf-8"))
    assert len(blocks) >= 3
    space: dict[str, object] = {}
    for block in blocks:
        exec(compile(block, str(_PAGE), "exec"), space)  # noqa: S102 - our own documentation page, run to prove it works
    matches = space["matches"]
    assert callable(matches)
    issued = {"os": ["o1"], "board": ["u1", "s1", "b1"], "disks": ["d1"], "nics": ["m1"]}
    assert matches(issued, issued)
    # A new mainboard brings a new UUID, new serials and a new network card, and still passes.
    assert matches(issued, {**issued, "board": ["u2", "s2", "b2"], "nics": ["m2"]})
    assert not matches(issued, {"os": ["o1"], "board": ["u2"], "disks": ["d2"], "nics": ["m2"]})
    assert not matches({}, {})
    # Two parts would pass on one copied id, so no licence is issued for them.
    can_issue = space["can_issue"]
    assert callable(can_issue)
    assert can_issue({part: issued[part] for part in ("os", "disks", "nics")})
    assert not can_issue({part: issued[part] for part in ("os", "nics")})


@pytest.mark.os_agnostic
def test_the_skill_carries_the_licence_functions_of_the_library_page() -> None:
    page, skill = (path.read_text(encoding="utf-8") for path in (_PAGE, _SKILL))
    functions = page[page.index("def machine_hashes") : page.index("issued = machine_hashes()")].strip()
    assert "def can_issue" in functions
    assert functions in skill
