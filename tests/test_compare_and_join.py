"""Comparing readings and joining network adapter rows."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.application.readings import compare_files
from fingerprint_machine.domain.compare import FieldStatus, compare_readings, score
from fingerprint_machine.domain.machine_errors import NotAReadingError
from fingerprint_machine.domain.network import join_adapters
from fingerprint_machine.domain.schema import SCHEMA_VERSION

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


_OLD: JsonObject = {"schema_version": SCHEMA_VERSION - 1}
_CURRENT: JsonObject = {"schema_version": SCHEMA_VERSION}
_NEWER: JsonObject = {"schema_version": SCHEMA_VERSION + 1}
#: The two ``meta`` objects, and the reading the message names. Two readings that agree with each
#: other are still refused when neither has the current version.
_REFUSED_PAIRS = [
    pytest.param(_OLD, _OLD, "original", id="old-old"),
    pytest.param({}, {}, "original", id="none-none"),
    pytest.param(_NEWER, _NEWER, "original", id="newer-newer"),
    pytest.param(_OLD, _CURRENT, "original", id="old-current"),
    pytest.param(_CURRENT, _OLD, "actual", id="current-old"),
    pytest.param({}, _CURRENT, "original", id="none-current"),
    pytest.param(_CURRENT, {}, "actual", id="current-none"),
]


def _statuses(a: JsonObject, b: JsonObject) -> dict[str, FieldStatus]:
    return {r.path: r.status for r in compare_readings(a, b).rows}


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


@pytest.mark.os_agnostic
def test_a_counter_property_is_shown_but_not_scored() -> None:
    a: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "cpu": {"wmi": [{"LoadPercentage": 3, "Name": "X"}]}}
    b: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "cpu": {"wmi": [{"LoadPercentage": 97, "Name": "X"}]}}
    cmp = compare_readings(a, b)
    assert _statuses(a, b)["cpu.wmi[0].LoadPercentage"] is FieldStatus.VOLATILE
    assert cmp.differences() == []
    assert score(cmp).identical_pct == 100.0


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("original", "actual", "refused"), _REFUSED_PAIRS)
def test_a_reading_of_another_schema_version_is_refused_on_either_side(
    tmp_path: Path, original: JsonObject, actual: JsonObject, refused: str
) -> None:
    a: JsonObject = {"meta": original, "x": 1}
    b: JsonObject = {"meta": actual, "x": 1}
    message = rf"^meta\.schema_version: the {refused} reading has .*take a new reading"
    with pytest.raises(NotAReadingError, match=message):
        compare_readings(a, b)
    files = tmp_path / "a.json", tmp_path / "b.json"
    for path, reading in zip(files, (a, b), strict=True):
        path.write_text(json.dumps(reading), encoding="utf-8")
    with pytest.raises(NotAReadingError, match=message):
        compare_files(*files)


@pytest.mark.os_agnostic
def test_within_one_schema_a_missing_field_is_a_difference() -> None:
    a: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "x": 1}
    b: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "x": 1, "y": 2}
    assert _statuses(a, b)["y"] is FieldStatus.ONLY_ACTUAL
    assert compare_readings(a, b).differences() == ["y"]


@pytest.mark.os_agnostic
def test_rows_join_their_adapter_by_name_by_index_and_by_class_key() -> None:
    adapters: list[JsonObject] = [
        {"Name": "A", "InterfaceIndex": 1, "DeviceID": "{aa}"},
        {"Name": "B", "InterfaceIndex": 2, "DeviceID": "{bb}"},
    ]
    categories: dict[str, list[JsonObject]] = {
        "hardware": [{"Name": "B", "BusNumber": 5}, {"Name": "A", "BusNumber": 4}],
        "advanced_properties": [{"Name": "A", "RegistryKeyword": "*RSS"}, {"Name": "Hidden", "RegistryKeyword": "*X"}],
        "ip_addresses": [{"InterfaceIndex": 2, "IPAddress": "192.0.2.2"}],
    }
    out = join_adapters(adapters, categories, {"{BB}": {"number": "0003", "values": {}}})
    records = out["adapters"]
    assert isinstance(records, list)
    first, second = _obj(records[0]), _obj(records[1])
    assert first["hardware"] == [{"Name": "A", "BusNumber": 4}]
    assert first["ip_addresses"] == []
    assert first["class_key"] is None
    assert second["ip_addresses"] == [{"InterfaceIndex": 2, "IPAddress": "192.0.2.2"}]
    assert second["class_key"] == {"number": "0003", "values": {}}
    assert "rss" not in first  # a category not read is left out, never shown as empty
    assert out["unmatched"] == {"advanced_properties": [{"Name": "Hidden", "RegistryKeyword": "*X"}]}
