"""The Windows OS bindings (M4): what Windows itself keyed to a disk, a network or a TPM.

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
from machine_builder import machine_document

from fingerprint_machine.adapters.cli.root import cli
from fingerprint_machine.adapters.fixture import FixtureSources
from fingerprint_machine.application.machine_ports import WindowsSources
from fingerprint_machine.composition import build_testing

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_MOUNTED = r"HKLM\SYSTEM\MountedDevices"
_GUID = "0A1B2C3D-0000-4000-8000-000000000001"


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


def _mounted(values: dict[str, bytes] | None) -> JsonValue:
    """The ``disks.mounted_devices`` row of a reading whose registry holds ``values`` (None: no key)."""
    document = machine_document()
    if values is not None:
        registry = _obj(document["registry"])
        registry[_MOUNTED] = {"values": {k: {"hex": v.hex()} for k, v in values.items()}, "subkeys": []}
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "disks"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return _obj(_obj(_obj(json.loads(result.stdout))["data"])["disks"])["mounted_devices"]


@pytest.mark.os_agnostic
def test_a_gpt_drive_letter_records_its_partition_guid() -> None:
    row = _obj(_mounted({r"\DosDevices\C:": b"DMIO:ID:" + uuid.UUID(_GUID).bytes_le}))
    assert row[r"\DosDevices\C:"] == {"kind": "gpt", "partition_guid": _GUID}


@pytest.mark.os_agnostic
def test_an_mbr_drive_letter_records_signature_and_offset() -> None:
    row = _obj(_mounted({r"\DosDevices\Y:": struct.pack("<IQ", 0x0A1B2C3D, 1048576)}))
    assert row[r"\DosDevices\Y:"] == {"kind": "mbr", "disk_signature": "0x0A1B2C3D", "partition_offset": 1048576}


@pytest.mark.os_agnostic
def test_a_cd_volume_records_its_device_path() -> None:
    path = r"\??\SCSI#CdRom&Ven_Example&Prod_Disc#5&0a1b2c3d&0&000000#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
    name = r"\??\Volume{0a1b2c3d-0000-4000-8000-000000000002}"
    row = _obj(_mounted({name: path.encode("utf-16-le")}))
    assert row[name] == {"kind": "device_path", "path": path}


@pytest.mark.os_agnostic
def test_data_of_no_known_shape_is_kept_as_hex() -> None:
    """Odd-length bytes, and even-length text without the device-path prefix, are both kept as hex."""
    text = "ABC".encode("utf-16-le")
    row = _obj(_mounted({r"\DosDevices\Z:": bytes.fromhex("0102030405"), r"\DosDevices\X:": text}))
    assert row[r"\DosDevices\Z:"] == {"kind": "unknown", "hex": "0102030405"}
    assert row[r"\DosDevices\X:"] == {"kind": "unknown", "hex": text.hex()}


@pytest.mark.os_agnostic
def test_the_entries_are_ordered_by_name_without_case() -> None:
    gpt = b"DMIO:ID:" + uuid.UUID(_GUID).bytes_le
    row = _obj(_mounted({r"\DosDevices\D:": gpt, r"\DosDevices\c:": gpt, r"#{0a1b}": gpt}))
    # A plain sort would put "D:" (0x44) before "c:" (0x63).
    assert list(row) == [r"#{0a1b}", r"\DosDevices\c:", r"\DosDevices\D:"]


@pytest.mark.os_agnostic
def test_a_missing_key_is_recorded_as_an_error() -> None:
    """The key exists on every Windows, so its absence is a refusal row, never an empty object."""
    row = _obj(_mounted(None))
    assert row == {"error": r"MissingKeyError: HKLM\SYSTEM\MountedDevices: key not found"}


# ---- BCD: the boot configuration's device elements ------------------------------------------

_OBJECTS = r"HKLM\BCD00000000\Objects"
_OS_LOADER = "{0a1b2c3d-0000-4000-8000-0000000000aa}"
_DISK_GUID = "0A1B2C3D-0000-4000-8000-000000000009"


def _gpt_device(part: str = _GUID, disk: str = _DISK_GUID, *, style: int = 0) -> bytes:
    """A type-6 partition device blob as Windows writes it (88 bytes)."""
    head = bytes(16) + struct.pack("<IIII", 6, 0, 72, 0)
    return head + uuid.UUID(part).bytes_le + struct.pack("<II", style, 0) + uuid.UUID(disk).bytes_le + bytes(16)


def _boot_configuration(elements: dict[str, JsonValue] | None, *, object_type: int = 0x10200003) -> JsonValue:
    """The ``windows.boot_configuration`` row for one BCD object holding ``elements`` (None: no store)."""
    document = machine_document()
    if elements is not None:
        registry = _obj(document["registry"])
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
    return _obj(_obj(_obj(json.loads(result.stdout))["data"])["windows"])["boot_configuration"]


@pytest.mark.os_agnostic
def test_a_gpt_os_device_decodes_to_partition_and_disk_guids() -> None:
    row = _obj(_boot_configuration({"21000001": {"hex": _gpt_device().hex()}, "12000004": "Windows Boot"}))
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
    row = _obj(_boot_configuration({"11000001": {"hex": blob.hex()}}))
    device = _obj(_obj(_obj(row[_OS_LOADER])["devices"])["11000001"])
    assert device == {"device_type": 0, "flags": 1, "options": str(options).upper(), "hex": blob.hex()}


@pytest.mark.os_agnostic
def test_an_mbr_partition_device_is_not_guessed() -> None:
    blob = _gpt_device(style=1)
    row = _obj(_boot_configuration({"21000001": {"hex": blob.hex()}}))
    device = _obj(_obj(_obj(row[_OS_LOADER])["devices"])["21000001"])
    assert device == {"device_type": 6, "flags": 0, "options": None, "hex": blob.hex()}


@pytest.mark.os_agnostic
def test_only_device_elements_are_read() -> None:
    elements: dict[str, JsonValue] = {
        "12000004": "Windows Boot",
        "25000004": {"hex": "1e00000000000000"},
        "31000003": {"hex": _gpt_device().hex()},
    }
    row = _obj(_boot_configuration(elements))
    assert list(_obj(_obj(row[_OS_LOADER])["devices"])) == ["31000003"]


@pytest.mark.os_agnostic
def test_an_object_without_a_description_string_records_none() -> None:
    row = _obj(_boot_configuration({"21000001": {"hex": _gpt_device().hex()}}, object_type=0x10100002))
    assert _obj(row[_OS_LOADER])["type"] == "0x10100002"
    assert _obj(row[_OS_LOADER])["description"] is None


@pytest.mark.os_agnostic
def test_a_refused_store_is_recorded_as_an_error() -> None:
    row = _obj(_boot_configuration(None))
    assert str(row["error"]).startswith("MissingKeyError: HKLM\\BCD00000000\\Objects")
