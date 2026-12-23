"""Comparing readings and joining network adapter rows."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.compare import FieldStatus, compare_readings, score
from fingerprint_machine.domain.machine_errors import NotAReadingError
from fingerprint_machine.domain.network import join_adapters

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


def _statuses(a: JsonObject, b: JsonObject) -> dict[str, FieldStatus]:
    return {r.path: r.status for r in compare_readings(a, b).rows}


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


@pytest.mark.os_agnostic
def test_a_counter_property_is_shown_but_not_scored() -> None:
    a: JsonObject = {"meta": {"schema_version": 2}, "cpu": {"wmi": [{"LoadPercentage": 3, "Name": "X"}]}}
    b: JsonObject = {"meta": {"schema_version": 2}, "cpu": {"wmi": [{"LoadPercentage": 97, "Name": "X"}]}}
    cmp = compare_readings(a, b)
    assert _statuses(a, b)["cpu.wmi[0].LoadPercentage"] is FieldStatus.VOLATILE
    assert cmp.differences() == []
    assert score(cmp).identical_pct == 100.0


@pytest.mark.os_agnostic
@pytest.mark.parametrize("original", [{"schema_version": 5}, {}])
def test_readings_of_different_schema_versions_are_refused(original: JsonObject) -> None:
    a: JsonObject = {"meta": original, "x": 1}
    b: JsonObject = {"meta": {"schema_version": 6}, "x": 1}
    with pytest.raises(NotAReadingError, match="take a new baseline"):
        compare_readings(a, b)


@pytest.mark.os_agnostic
def test_within_one_schema_a_missing_field_is_a_difference() -> None:
    a: JsonObject = {"meta": {"schema_version": 2}, "x": 1}
    b: JsonObject = {"meta": {"schema_version": 2}, "x": 1, "y": 2}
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
