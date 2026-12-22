"""The Windows OS bindings: what Windows itself keyed to a disk, a network or a TPM.

MountedDevices: the mount manager stores, per drive letter and volume, the identity of the
partition it belongs to - an MBR disk signature and byte offset, a GPT partition GUID, or a
device path. A moved VM whose disks were rebuilt gets new letters for the same data.
"""

from __future__ import annotations

import json
import struct
import uuid
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner
from json_shapes import json_list, json_object
from machine_builder import machine_document

from fingerprint_machine.adapters.cli.root import cli
from fingerprint_machine.adapters.fixture import FixtureSources
from fingerprint_machine.application.machine_ports import WindowsSources
from fingerprint_machine.composition import build_testing
from fingerprint_machine.domain.machine_errors import SourceError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from fingerprint_machine.application.machine_ports import RegistryData, RegistrySource
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_MOUNTED = r"HKLM\SYSTEM\MountedDevices"
_GUID = "0A1B2C3D-0000-4000-8000-000000000001"


def _mounted(values: dict[str, bytes] | None) -> JsonValue:
    """The ``disks.mounted_devices`` row of a reading whose registry holds ``values`` (None: no key)."""
    document = machine_document()
    if values is not None:
        registry = json_object(document["registry"])
        registry[_MOUNTED] = {"values": {k: {"hex": v.hex()} for k, v in values.items()}, "subkeys": []}
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "disks"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return json_object(json_object(json_object(json.loads(result.stdout))["data"])["disks"])["mounted_devices"]


@pytest.mark.os_agnostic
def test_a_gpt_drive_letter_records_its_partition_guid() -> None:
    row = json_object(_mounted({r"\DosDevices\C:": b"DMIO:ID:" + uuid.UUID(_GUID).bytes_le}))
    assert row[r"\DosDevices\C:"] == {"kind": "gpt", "partition_guid": _GUID}


@pytest.mark.os_agnostic
def test_an_mbr_drive_letter_records_signature_and_offset() -> None:
    row = json_object(_mounted({r"\DosDevices\Y:": struct.pack("<IQ", 0x0A1B2C3D, 1048576)}))
    assert row[r"\DosDevices\Y:"] == {"kind": "mbr", "disk_signature": "0x0A1B2C3D", "partition_offset": 1048576}


@pytest.mark.os_agnostic
def test_a_cd_volume_records_its_device_path() -> None:
    path = r"\??\SCSI#CdRom&Ven_Example&Prod_Disc#5&0a1b2c3d&0&000000#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
    name = r"\??\Volume{0a1b2c3d-0000-4000-8000-000000000002}"
    row = json_object(_mounted({name: path.encode("utf-16-le")}))
    assert row[name] == {"kind": "device_path", "path": path}


@pytest.mark.os_agnostic
def test_data_of_no_known_shape_is_kept_as_hex() -> None:
    """Odd-length bytes, and even-length text without the device-path prefix, are both kept as hex."""
    text = "ABC".encode("utf-16-le")
    row = json_object(_mounted({r"\DosDevices\Z:": bytes.fromhex("0102030405"), r"\DosDevices\X:": text}))
    assert row[r"\DosDevices\Z:"] == {"kind": "unknown", "hex": "0102030405"}
    assert row[r"\DosDevices\X:"] == {"kind": "unknown", "hex": text.hex()}


@pytest.mark.os_agnostic
def test_a_device_path_in_the_kernel_form_is_recorded_as_a_path() -> None:
    path = "_??_USBSTOR#Disk&Ven_Example&Prod_Stick#0a1b2c3d&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
    row = json_object(_mounted({r"\DosDevices\E:": path.encode("utf-16-le")}))
    assert row[r"\DosDevices\E:"] == {"kind": "device_path", "path": path}


@pytest.mark.os_agnostic
def test_a_value_that_is_not_binary_is_kept_as_stored() -> None:
    registry: dict[str, JsonValue] = {_MOUNTED: {"values": {r"\DosDevices\Q:": "junk"}, "subkeys": []}}
    row = json_object(_collect_item("disks", "mounted_devices", registry))
    assert row == {r"\DosDevices\Q:": {"kind": "unknown", "value": "junk"}}


@pytest.mark.os_agnostic
def test_the_entries_are_ordered_by_name_without_case() -> None:
    gpt = b"DMIO:ID:" + uuid.UUID(_GUID).bytes_le
    row = json_object(_mounted({r"\DosDevices\D:": gpt, r"\DosDevices\c:": gpt, r"#{0a1b}": gpt}))
    # A plain sort would put "D:" (0x44) before "c:" (0x63).
    assert list(row) == [r"#{0a1b}", r"\DosDevices\c:", r"\DosDevices\D:"]


@pytest.mark.os_agnostic
def test_a_missing_key_is_recorded_as_an_error() -> None:
    """The key exists on every Windows, so its absence is a refusal row, never an empty object."""
    row = json_object(_mounted(None))
    assert row == {"error": r"MissingKeyError: HKLM\SYSTEM\MountedDevices: key not found"}


# ---- BCD: the boot configuration's device elements ------------------------------------------

_OBJECTS = r"HKLM\BCD00000000\Objects"
_OS_LOADER = "{0a1b2c3d-0000-4000-8000-0000000000aa}"
_BOOT_MANAGER = "{0a1b2c3d-0000-4000-8000-0000000000ab}"
_DISK_GUID = "0A1B2C3D-0000-4000-8000-000000000009"


def _gpt_device(part: str = _GUID, disk: str = _DISK_GUID, *, style: int = 0) -> bytes:
    """A type-6 partition device blob as Windows writes it (88 bytes)."""
    head = bytes(16) + struct.pack("<IIII", 6, 0, 72, 0)
    return head + uuid.UUID(part).bytes_le + struct.pack("<II", style, 0) + uuid.UUID(disk).bytes_le + bytes(16)


def _boot_configuration(elements: dict[str, JsonValue] | None, *, object_type: JsonValue = 0x10200003) -> JsonValue:
    """The ``windows.boot_configuration`` row for one BCD object holding ``elements`` (None: no store)."""
    document = machine_document()
    if elements is not None:
        registry = json_object(document["registry"])
        obj = rf"{_OBJECTS}\{_OS_LOADER}"
        registry[_OBJECTS] = {"values": {}, "subkeys": [_OS_LOADER]}
        registry[obj] = {"values": {}, "subkeys": ["Description", "Elements"]}
        registry[obj + r"\Description"] = {"values": {"Type": object_type}, "subkeys": []}
        element_ids: list[JsonValue] = [*sorted(elements)]
        registry[obj + r"\Elements"] = {"values": {}, "subkeys": element_ids}
        for element_id, data in elements.items():
            registry[rf"{obj}\Elements\{element_id}"] = {"values": {"Element": data}, "subkeys": []}
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "windows"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return json_object(json_object(json_object(json.loads(result.stdout))["data"])["windows"])["boot_configuration"]


@pytest.mark.os_agnostic
def test_a_gpt_os_device_decodes_to_partition_and_disk_guids() -> None:
    row = json_object(_boot_configuration({"21000001": {"hex": _gpt_device().hex()}, "12000004": "Windows Boot"}))
    assert row[_OS_LOADER] == {
        "type": "0x10200003",
        "description": "Windows Boot",
        "devices": {
            "21000001": {"device": "partition", "style": "gpt", "partition_guid": _GUID, "disk_guid": _DISK_GUID}
        },
    }


@pytest.mark.os_agnostic
def test_a_device_this_tool_cannot_read_is_kept_as_hex() -> None:
    options = uuid.UUID("0A1B2C3D-0000-4000-8000-0000000000BB")
    blob = options.bytes_le + struct.pack("<III", 0, 1, 180) + bytes(200 - 28)
    row = json_object(_boot_configuration({"11000001": {"hex": blob.hex()}}))
    device = json_object(json_object(json_object(row[_OS_LOADER])["devices"])["11000001"])
    assert device == {"device_type": 0, "flags": 1, "options": str(options).upper(), "hex": blob.hex()}


@pytest.mark.os_agnostic
def test_an_mbr_partition_device_is_not_guessed() -> None:
    blob = _gpt_device(style=1)
    row = json_object(_boot_configuration({"21000001": {"hex": blob.hex()}}))
    device = json_object(json_object(json_object(row[_OS_LOADER])["devices"])["21000001"])
    assert device == {"device_type": 6, "flags": 0, "options": None, "hex": blob.hex()}


def _first_device(blob: bytes) -> JsonObject:
    """The decoded ``21000001`` element of a store whose loader boots from ``blob``."""
    row = json_object(_boot_configuration({"21000001": {"hex": blob.hex()}}))
    return json_object(json_object(json_object(row[_OS_LOADER])["devices"])["21000001"])


@pytest.mark.os_agnostic
def test_a_gpt_partition_device_with_options_or_flags_is_kept_whole() -> None:
    """The decoded row has no place for either, so a device that carries one keeps all its bytes."""
    options = uuid.UUID("0A1B2C3D-0000-4000-8000-0000000000BB")
    plain = _gpt_device()
    with_options = options.bytes_le + plain[16:]
    with_flags = plain[:20] + struct.pack("<I", 1) + plain[24:]
    assert _first_device(with_options) == {
        "device_type": 6,
        "flags": 0,
        "options": str(options).upper(),
        "hex": with_options.hex(),
    }
    assert _first_device(with_flags) == {"device_type": 6, "flags": 1, "options": None, "hex": with_flags.hex()}


@pytest.mark.os_agnostic
def test_a_partition_device_decodes_only_when_the_disk_guid_is_complete() -> None:
    blob = _gpt_device()
    assert _first_device(blob[:72])["disk_guid"] == _DISK_GUID
    assert _first_device(blob[:71]) == {"device_type": 6, "flags": 0, "options": None, "hex": blob[:71].hex()}


@pytest.mark.os_agnostic
def test_a_device_element_that_is_not_binary_is_kept_as_stored() -> None:
    row = json_object(_boot_configuration({"11000001": "0011", "21000001": {"hex": _gpt_device().hex()}}))
    devices = json_object(json_object(row[_OS_LOADER])["devices"])
    assert devices["11000001"] == {"kind": "unknown", "value": "0011"}
    assert json_object(devices["21000001"])["partition_guid"] == _GUID


@pytest.mark.os_agnostic
def test_only_device_elements_are_read() -> None:
    elements: dict[str, JsonValue] = {
        "12000004": "Windows Boot",
        "25000004": {"hex": "1e00000000000000"},
        "31000003": {"hex": _gpt_device().hex()},
    }
    row = json_object(_boot_configuration(elements))
    assert list(json_object(json_object(row[_OS_LOADER])["devices"])) == ["31000003"]


@pytest.mark.os_agnostic
def test_an_object_without_a_description_string_records_none() -> None:
    row = json_object(_boot_configuration({"21000001": {"hex": _gpt_device().hex()}}, object_type=0x10100002))
    assert json_object(row[_OS_LOADER])["type"] == "0x10100002"
    assert json_object(row[_OS_LOADER])["description"] is None


@pytest.mark.os_agnostic
def test_a_type_or_description_of_another_kind_is_kept_as_stored() -> None:
    row = json_object(_boot_configuration({"12000004": 7}, object_type="0x10200003"))
    assert json_object(row[_OS_LOADER]) == {
        "type": {"kind": "unknown", "value": "0x10200003"},
        "description": {"kind": "unknown", "value": 7},
        "devices": {},
    }


@pytest.mark.os_agnostic
def test_an_element_key_that_is_no_hex_id_costs_only_itself() -> None:
    elements: dict[str, JsonValue] = {"21000001": {"hex": _gpt_device().hex()}, "zz": {"hex": "00"}}
    devices = json_object(json_object(json_object(_boot_configuration(elements))[_OS_LOADER])["devices"])
    assert json_object(devices["21000001"])["partition_guid"] == _GUID
    assert devices["zz"] == {"error": "SourceError: zz is not a BCD element id"}


@pytest.mark.os_agnostic
def test_a_refused_store_is_recorded_as_an_error() -> None:
    row = json_object(_boot_configuration(None))
    assert str(row["error"]).startswith("MissingKeyError: HKLM\\BCD00000000\\Objects")


# ---- NetworkList profiles and Hyper-V KVP ------------------------------------------------------

_NETLIST = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList"
_PROFILE = "{0A1B2C3D-0000-4000-8000-0000000000C1}"
_SIGNATURE = "0A1B2C3D00000000000000000000000000000000000000000000000000000001"
_KVP = r"HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters"


def _network_registry(*, managed: bool = True) -> dict[str, JsonValue]:
    """A NetworkList with one profile and one unmanaged signature (invented values)."""
    keys: dict[str, JsonValue] = {
        _NETLIST + r"\Profiles": {"values": {}, "subkeys": [_PROFILE]},
        rf"{_NETLIST}\Profiles\{_PROFILE}": {
            "values": {
                "ProfileName": "Network 2",
                "Category": 1,
                "DateCreated": {"hex": "ea070c0001001500000000000000"},
                "DateLastConnected": {"hex": "ea070c0001001500010000000000"},
            },
            "subkeys": [],
        },
        _NETLIST + r"\Signatures\Unmanaged": {"values": {}, "subkeys": [_SIGNATURE]},
        rf"{_NETLIST}\Signatures\Unmanaged\{_SIGNATURE}": {
            "values": {
                "ProfileGuid": _PROFILE,
                "DnsSuffix": "example.test",
                "DefaultGatewayMac": {"hex": "020000000001"},
            },
            "subkeys": [],
        },
    }
    if managed:
        keys[_NETLIST + r"\Signatures\Managed"] = {"values": {}, "subkeys": []}
    return keys


def _collect_item(section: str, item: str, registry: dict[str, JsonValue], *, refuse: str | None = None) -> JsonValue:
    """One item of ``section`` from a reading whose registry also holds ``registry``.

    ``refuse`` names a key whose subkeys the registry port refuses to list, as Windows does for a
    key whose ACL the reading's token may not read: the fixture block cannot record a refusal.
    """
    document = machine_document()
    json_object(document["registry"]).update(registry)
    recorded = FixtureSources(document)
    port: RegistrySource = recorded if refuse is None else _RefusingRegistry(recorded, refuse)
    sources = WindowsSources(platform=recorded, registry=port, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", section], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return json_object(json_object(json_object(json.loads(result.stdout))["data"])[section])[item]


class _RefusingRegistry:
    """A registry port that refuses one key, delegating everything else to the recorded registry."""

    def __init__(self, inner: RegistrySource, refused: str) -> None:
        self._inner = inner
        self._refused = refused.casefold()

    def values(self, key: str) -> Mapping[str, RegistryData]:
        if key.casefold() == self._refused:
            raise SourceError(f"{key}: access denied")
        return self._inner.values(key)

    def subkeys(self, key: str) -> list[str]:
        if key.casefold() == self._refused:
            raise SourceError(f"{key}: access denied")
        return self._inner.subkeys(key)


@pytest.mark.os_agnostic
def test_network_profiles_are_recorded_as_windows_stores_them() -> None:
    row = json_object(_collect_item("windows", "network_list", _network_registry()))
    assert row["profiles"] == [
        {
            "guid": _PROFILE,
            "values": {
                "ProfileName": "Network 2",
                "Category": 1,
                "DateCreated": "ea070c0001001500000000000000",
                "DateLastConnected": "ea070c0001001500010000000000",
            },
        }
    ]
    assert row["signatures"] == [
        {
            "kind": "unmanaged",
            "key": _SIGNATURE,
            "values": {"ProfileGuid": _PROFILE, "DnsSuffix": "example.test", "DefaultGatewayMac": "020000000001"},
        }
    ]


@pytest.mark.os_agnostic
def test_a_missing_managed_signature_key_is_an_empty_list_not_an_error() -> None:
    row = json_object(_collect_item("windows", "network_list", _network_registry(managed=False)))
    assert [s for s in json_list(row["signatures"]) if json_object(s)["kind"] == "managed"] == []
    assert "error" not in row


@pytest.mark.os_agnostic
def test_a_refused_network_list_is_an_error_not_an_empty_list() -> None:
    row = json_object(_collect_item("windows", "network_list", _network_registry(), refuse=_NETLIST + r"\Profiles"))
    assert row == {"error": rf"SourceError: {_NETLIST}\Profiles: access denied"}


@pytest.mark.os_agnostic
def test_a_refused_profile_or_signature_costs_only_its_own_values() -> None:
    other = "{0A1B2C3D-0000-4000-8000-0000000000C2}"
    registry = _network_registry()
    registry[_NETLIST + r"\Profiles"] = {"values": {}, "subkeys": [_PROFILE, other]}
    registry[rf"{_NETLIST}\Profiles\{other}"] = {"values": {"ProfileName": "Network 3"}, "subkeys": []}
    profile_key, signature_key = rf"{_NETLIST}\Profiles\{_PROFILE}", rf"{_NETLIST}\Signatures\Unmanaged\{_SIGNATURE}"

    row = json_object(_collect_item("windows", "network_list", registry, refuse=profile_key))
    assert row["profiles"] == [
        {"guid": _PROFILE, "values": {"error": f"SourceError: {profile_key}: access denied"}},
        {"guid": other, "values": {"ProfileName": "Network 3"}},
    ]
    assert "error" not in json_object(json_object(json_list(row["signatures"])[0])["values"])

    row = json_object(_collect_item("windows", "network_list", registry, refuse=signature_key))
    assert len(json_list(row["profiles"])) == 2
    assert row["signatures"] == [
        {
            "kind": "unmanaged",
            "key": _SIGNATURE,
            "values": {"error": f"SourceError: {signature_key}: access denied"},
        }
    ]


@pytest.mark.os_agnostic
def test_a_refused_signature_kind_leaves_the_profiles_and_the_other_kind() -> None:
    managed_key = _NETLIST + r"\Signatures\Managed"
    row = json_object(_collect_item("windows", "network_list", _network_registry(), refuse=managed_key))
    assert len(json_list(row["profiles"])) == 1
    signatures = [json_object(s) for s in json_list(row["signatures"])]
    assert signatures[0] == {"kind": "managed", "error": f"SourceError: {managed_key}: access denied"}
    assert [s["kind"] for s in signatures] == ["managed", "unmanaged"]


def _two_boot_objects(refuse: str) -> JsonObject:
    """``windows.boot_configuration`` of a boot manager and a loader, one key refused."""
    registry: dict[str, JsonValue] = {_OBJECTS: {"values": {}, "subkeys": [_BOOT_MANAGER, _OS_LOADER]}}
    for object_id in (_BOOT_MANAGER, _OS_LOADER):
        key = rf"{_OBJECTS}\{object_id}"
        registry[key + r"\Description"] = {"values": {"Type": 0x10200003}, "subkeys": []}
        registry[key + r"\Elements"] = {"values": {}, "subkeys": ["11000001", "12000004", "21000001"]}
        registry[key + r"\Elements\12000004"] = {"values": {"Element": "Windows Boot"}, "subkeys": []}
        for element_id in ("11000001", "21000001"):
            element: JsonValue = {"hex": _gpt_device().hex()}
            registry[rf"{key}\Elements\{element_id}"] = {"values": {"Element": element}, "subkeys": []}
    return json_object(_collect_item("windows", "boot_configuration", registry, refuse=refuse))


@pytest.mark.os_agnostic
def test_a_refused_boot_object_costs_only_that_object() -> None:
    refused = rf"{_OBJECTS}\{_BOOT_MANAGER}\Elements"
    row = _two_boot_objects(refused)
    assert row[_BOOT_MANAGER] == {"error": f"SourceError: {refused}: access denied"}
    assert json_object(row[_OS_LOADER])["description"] == "Windows Boot"


@pytest.mark.os_agnostic
@pytest.mark.parametrize("element_id", ["11000001", "12000004"])
def test_a_refused_boot_element_costs_only_that_element(element_id: str) -> None:
    refused = rf"{_OBJECTS}\{_OS_LOADER}\Elements\{element_id}"
    loader = json_object(_two_boot_objects(refused)[_OS_LOADER])
    devices = json_object(loader["devices"])
    error = {"error": f"SourceError: {refused}: access denied"}
    assert (loader["description"] if element_id == "12000004" else devices[element_id]) == error
    assert json_object(devices["21000001"])["partition_guid"] == _GUID


@pytest.mark.os_agnostic
def test_a_guest_without_kvp_records_none() -> None:
    assert _collect_item("platform", "hyperv_kvp", {}) is None


@pytest.mark.os_agnostic
def test_kvp_parameters_are_recorded() -> None:
    kvp: dict[str, JsonValue] = {_KVP: {"values": {"HostName": "host-a", "VirtualMachineName": "vm-a"}, "subkeys": []}}
    assert _collect_item("platform", "hyperv_kvp", kvp) == {"HostName": "host-a", "VirtualMachineName": "vm-a"}


@pytest.mark.os_agnostic
def test_a_missing_profiles_key_is_recorded_as_missing_not_as_no_networks() -> None:
    """A reading cannot tell "never on a network" from a removed key, so it records what it saw."""
    row = json_object(_collect_item("windows", "network_list", {}))
    assert row == {"error": rf"MissingKeyError: {_NETLIST}\Profiles: key not found"}
