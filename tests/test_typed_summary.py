"""The typed summary: a reading's ``summary`` dictionary as records with fixed, checked fields."""

from __future__ import annotations

import sys
from dataclasses import fields
from typing import TYPE_CHECKING, Any, cast

import pytest

import fingerprint_machine as fm
from fingerprint_machine.adapters.live_reading import read_live
from fingerprint_machine.composition import build_testing
from fingerprint_machine.domain.schema import SCHEMA_VERSION

if TYPE_CHECKING:
    from pathlib import Path

    from _typeshed import DataclassInstance

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_READABLE = sys.platform == "win32" or sys.platform.startswith("linux")
_SAMPLES: dict[str, object] = {
    "str | None": "text",
    "int | None": 7,
    "int": 3,
    "tuple[str, ...]": ("a", "b"),
    "tuple[int | None, ...]": (1, None),
}


def _filled[R: DataclassInstance](record: type[R]) -> R:
    """A record whose every field holds a value other than its default."""
    values: dict[str, Any] = {f.name: _SAMPLES[str(f.type)] for f in fields(record)}
    return record(**values)


def _reading(summary: JsonValue) -> JsonObject:
    return {"meta": {"schema_version": SCHEMA_VERSION}, "summary": summary}


def _full_summary() -> fm.Summary:
    return fm.Summary(
        system=_filled(fm.SystemSummary),
        cpu=_filled(fm.CpuSummary),
        memory=_filled(fm.MemorySummary),
        nics=(_filled(fm.NicSummary), fm.NicSummary(mac="00:00:5e:00:53:01")),
        scsi_controllers=(_filled(fm.ScsiControllerSummary),),
        disks=(_filled(fm.DiskSummary),),
        graphics_cards=(_filled(fm.GraphicsCardSummary),),
        monitors=(_filled(fm.MonitorSummary),),
        os=_filled(fm.OsSummary),
        windows=_filled(fm.WindowsSummary),
        security=_filled(fm.SecuritySummary),
    )


@pytest.mark.os_agnostic
def test_every_field_of_every_record_comes_back() -> None:
    summary = _full_summary()
    assert fm.typed_summary(_reading(summary.as_json())) == summary


@pytest.mark.os_agnostic
@pytest.mark.parametrize("meta", [{"schema_version": 5}, {"schema_version": 7}, {}])
def test_a_reading_of_another_schema_version_is_refused(meta: JsonObject) -> None:
    with pytest.raises(fm.NotAReadingError, match=r"^meta.schema_version: "):
        fm.typed_summary({"meta": meta, "summary": fm.Summary().as_json()})


def _changed(path: tuple[str, ...], *, drop: str | None = None, add: str | None = None) -> JsonObject:
    summary = _full_summary().as_json()
    target: Any = summary
    for step in path:
        target = target[int(step)] if step.isdigit() else target[step]
    if drop is not None:
        del target[drop]
    if add is not None:
        target[add] = "x"
    return _reading(summary)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("path", "drop", "add", "refused_at"),
    [
        ((), "monitors", None, "summary.monitors"),
        ((), None, "printers", "summary.printers"),
        (("os",), "name", None, "summary.os.name"),
        (("os",), None, "flavour", "summary.os.flavour"),
        (("nics", "0"), "mac", None, r"summary.nics\[0\].mac"),
    ],
)
def test_a_summary_with_other_fields_than_the_record_is_refused(
    path: tuple[str, ...], drop: str | None, add: str | None, refused_at: str
) -> None:
    with pytest.raises(fm.NotAReadingError, match=rf"^{refused_at}: "):
        fm.typed_summary(_changed(path, drop=drop, add=add))


def _empty_record(key: str) -> JsonObject:
    """The JSON of one empty record, as the list under ``key`` holds it."""
    summary = fm.Summary(nics=(fm.NicSummary(),), monitors=(fm.MonitorSummary(),))
    return cast("list[JsonObject]", summary.as_json()[key])[0]


_NIC = _empty_record("nics")
_MONITOR = _empty_record("monitors")


def _merged(base: JsonValue, patch: JsonValue) -> JsonValue:
    """``patch`` laid over a complete summary; a list entry is laid over an empty record of its kind."""
    if isinstance(base, dict) and isinstance(patch, dict):
        return {**base, **{k: _merged(base.get(k), v) for k, v in patch.items()}}
    return patch


_WRONG_TYPES: list[tuple[JsonValue, str]] = [
    ({"system": {"uuid": 5}}, "summary.system.uuid"),
    ({"cpu": {"cores": "4"}}, "summary.cpu.cores"),
    ({"cpu": {"cores": True}}, "summary.cpu.cores"),
    ({"cpu": {"cores": 4.0}}, "summary.cpu.cores"),
    ({"cpu": {"hypervisors": "KVM"}}, "summary.cpu.hypervisors"),
    ({"cpu": {"hypervisors": ["KVM", None]}}, "summary.cpu.hypervisors[1]"),
    ({"memory": {"modules": None}}, "summary.memory.modules"),
    ({"memory": {"module_sizes": [1, "2"]}}, "summary.memory.module_sizes[1]"),
    ({"nics": [_NIC, {**_NIC, "mac": []}]}, "summary.nics[1].mac"),
    ({"nics": {}}, "summary.nics"),
    ({"disks": [None]}, "summary.disks[0]"),
    ({"monitors": [{**_MONITOR, "year": "2020"}]}, "summary.monitors[0].year"),
    ({"windows": None}, "summary.windows"),
    ([], "summary"),
    (None, "summary"),
]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("summary", "path"), _WRONG_TYPES)
def test_a_value_of_the_wrong_type_is_refused_by_its_path(summary: JsonValue, path: str) -> None:
    with pytest.raises(fm.NotAReadingError) as refused:
        fm.typed_summary(_reading(_merged(fm.Summary().as_json(), summary)))
    assert str(refused.value).startswith(f"{path}: ")


@pytest.mark.os_agnostic
def test_a_document_without_a_summary_is_refused() -> None:
    with pytest.raises(fm.NotAReadingError, match=r"^summary: "):
        fm.typed_summary({"meta": {"schema_version": SCHEMA_VERSION}})


@pytest.mark.os_agnostic
def test_text_the_kernel_did_not_write_as_utf8_is_kept() -> None:
    summary = fm.Summary(system=fm.SystemSummary(serial="A\udc80"))
    assert fm.typed_summary(_reading(summary.as_json())).system.serial == "A\udc80"


@pytest.mark.os_agnostic
def test_a_saved_reading_gives_the_same_typed_summary(tmp_path: Path) -> None:
    reading = read_live(build_testing().machine_sources())
    fm.save_json(tmp_path / "a.json", reading)
    assert fm.typed_summary(fm.load_reading(tmp_path / "a.json")) == fm.typed_summary(reading)


@pytest.mark.os_agnostic
@pytest.mark.skipif(not _READABLE, reason="reading a machine needs Windows or Linux")
def test_the_typed_summary_of_this_machine_holds_what_its_dictionary_holds() -> None:
    reading = fm.read_machine(sections=[fm.Section.PLATFORM, fm.Section.NETWORK, fm.Section.CPU], cpuid=False)
    assert fm.typed_summary(reading).as_json() == reading["summary"]
