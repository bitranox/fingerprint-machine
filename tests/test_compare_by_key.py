"""Comparing readings whose lists hold the same entries in another order, or one entry more."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.compare import FieldStatus, compare_readings, is_volatile, score
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.sources import path_shape, source_of

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_VMXNET3_KEY = "=0x15ad/0x07b0/0x15ad/0x07b0/0x020000"


def _device(vendor: str, device: str, class_code: str, address: str) -> JsonObject:
    return {
        "vendor_id": vendor,
        "device_id": device,
        "subsystem_vendor_id": vendor,
        "subsystem_id": device,
        "class_code": class_code,
        "address": address,
    }


_VMXNET3 = _device("0x15ad", "0x07b0", "0x020000", "0000:0b:00.0")
_PVSCSI = _device("0x15ad", "0x07c0", "0x010700", "0000:03:00.0")
_RNG = _device("0x1af4", "0x1044", "0x00ff00", "0000:00:05.0")


def _reading(*devices: JsonObject) -> JsonObject:
    listed: list[JsonValue] = list(devices)
    return {"meta": {"schema_version": SCHEMA_VERSION}, "pci": {"devices": listed}}


@pytest.mark.os_agnostic
def test_a_device_added_in_front_differs_only_in_its_own_rows() -> None:
    cmp = compare_readings(_reading(_VMXNET3, _PVSCSI), _reading(_RNG, _VMXNET3, _PVSCSI))
    differing = cmp.differences()
    assert len(differing) == len(_RNG)
    assert all(path.startswith("pci.devices[=0x1af4/0x1044/") for path in differing)


@pytest.mark.os_agnostic
def test_the_same_devices_in_another_order_are_identical() -> None:
    cmp = compare_readings(_reading(_VMXNET3, _PVSCSI), _reading(_PVSCSI, _VMXNET3))
    assert cmp.differences() == []
    assert score(cmp).identical_pct == 100.0


@pytest.mark.os_agnostic
def test_a_moved_device_differs_in_its_address_only() -> None:
    moved = {**_VMXNET3, "address": "0000:02:01.0"}
    cmp = compare_readings(_reading(_VMXNET3), _reading(moved))
    assert cmp.differences() == [f"pci.devices[{_VMXNET3_KEY}].address"]


@pytest.mark.os_agnostic
def test_two_identical_devices_meet_in_their_order() -> None:
    first, second = {**_VMXNET3, "address": "A"}, {**_VMXNET3, "address": "B"}
    cmp = compare_readings(_reading(first, second), _reading(first, second))
    addresses = {row.path: row.original for row in cmp.rows if row.path.endswith(".address")}
    assert addresses == {f"pci.devices[{_VMXNET3_KEY}].address": "A", f"pci.devices[{_VMXNET3_KEY}#2].address": "B"}
    assert cmp.differences() == []


@pytest.mark.os_agnostic
def test_a_driver_property_is_paired_by_its_keyword() -> None:
    jumbo: JsonObject = {"RegistryKeyword": "*JumboPacket", "DisplayValue": "1514"}
    rss: JsonObject = {"RegistryKeyword": "*RSS", "DisplayValue": "Enabled"}

    def reading(*properties: JsonObject) -> JsonObject:
        listed: list[JsonValue] = list(properties)
        return {"meta": {"schema_version": SCHEMA_VERSION}, "network": {"adapters": [{"advanced_properties": listed}]}}

    assert compare_readings(reading(jumbo, rss), reading(rss, jumbo)).differences() == []


@pytest.mark.os_agnostic
def test_a_list_without_a_key_is_still_paired_by_position() -> None:
    a: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "cpu": {"wmi": [{"Name": "X"}, {"Name": "Y"}]}}
    b: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION}, "cpu": {"wmi": [{"Name": "Y"}, {"Name": "X"}]}}
    assert compare_readings(a, b).differences() == ["cpu.wmi[0].Name", "cpu.wmi[1].Name"]


@pytest.mark.os_agnostic
def test_volatile_and_source_rules_see_through_a_key() -> None:
    assert path_shape("pci.devices[=a.b/c].config") == "pci.devices[].config"
    assert is_volatile(f"pci.devices[{_VMXNET3_KEY}].power_state")
    assert source_of(f"pci.devices[{_VMXNET3_KEY}].dsn") == "pci device serial number"


@pytest.mark.os_agnostic
def test_a_changed_power_state_under_a_key_is_shown_but_not_scored() -> None:
    awake, asleep = {**_VMXNET3, "power_state": "D0"}, {**_VMXNET3, "power_state": "D3"}
    statuses = {row.path: row.status for row in compare_readings(_reading(awake), _reading(asleep)).rows}
    assert statuses[f"pci.devices[{_VMXNET3_KEY}].power_state"] is FieldStatus.VOLATILE


def _nested(path: str, entries: list[JsonValue]) -> JsonObject:
    """A reading holding ``entries`` at the dotted ``path``."""
    node: JsonValue = entries
    for name in reversed(path.split(".")):
        node = {name: node}
    assert isinstance(node, dict)
    return {"meta": {"schema_version": SCHEMA_VERSION}, **node}


_RESOURCE_LISTS = [
    pytest.param("pci.irq_descriptors", "IRQNumber", id="windows-irq"),
    pytest.param("pci.ioports", "StartingAddress", id="windows-ioports"),
    pytest.param("pci.iomem", "StartingAddress", id="windows-iomem"),
    pytest.param("pci.irq_descriptors", "irq", id="linux-irq"),
    pytest.param("pci.ioports.entries", "start", id="linux-ioports"),
    pytest.param("pci.iomem.entries", "start", id="linux-iomem"),
]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("path", "key"), _RESOURCE_LISTS)
def test_a_resource_added_in_front_differs_only_in_its_own_rows(path: str, key: str) -> None:
    old: list[JsonValue] = [{key: "0x10", "Caption": "ten"}, {key: "0x20", "Caption": "twenty"}]
    new: list[JsonValue] = [{key: "0x08", "Caption": "eight"}, *old]
    differing = compare_readings(_nested(path, old), _nested(path, new)).differences()
    assert sorted(differing) == sorted([f"{path}[=0x08].{key}", f"{path}[=0x08].Caption"])


def _profiles(*guids: str) -> JsonObject:
    listed: list[JsonValue] = [{"guid": g, "values": {"ProfileName": g[1:5], "Category": 1}} for g in guids]
    return {
        "meta": {"schema_version": SCHEMA_VERSION},
        "windows": {"network_list": {"profiles": listed, "signatures": []}},
    }


@pytest.mark.os_agnostic
def test_a_new_network_profile_differs_in_its_own_rows_only() -> None:
    old, new = "{0A1B2C3D-0000-4000-8000-0000000000C1}", "{0A1B2C3D-0000-4000-8000-0000000000C2}"
    differing = compare_readings(_profiles(old), _profiles(new, old)).differences()
    assert differing
    assert all(path.startswith(f"windows.network_list.profiles[={new}]") for path in differing)
