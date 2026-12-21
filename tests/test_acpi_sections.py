"""The ``acpi`` section's WAET answer, its DSDT/SSDT name scan and the Windows table list, on both OSes."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest
from linux_builder import linux_answers, write_linux_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.collect import ITEM_SECTIONS, WindowsSources
from fingerprint_machine.application.linux_firmware_tables import read_linux_acpi
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.application.sections import Section
from fingerprint_machine.domain.acpi_tables import decode_waet
from fingerprint_machine.domain.compare import FieldStatus, compare_readings, score
from fingerprint_machine.domain.json_types import JsonValue

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject

_BASE = r"HKLM\HARDWARE\ACPI"


def _table(signature: bytes, table_id: bytes, body: bytes = b"") -> bytes:
    header = struct.pack("<4sIBB6s8sI4sI", signature, 36 + len(body), 2, 0, b"OEMID ", table_id, 1, b"TOOL", 1)
    return header + body


def _device(name: bytes, hid: int) -> bytes:
    body = name + b"\x08_HID\x0c" + hid.to_bytes(4, "little")
    return b"\x5b\x82" + bytes([len(body) + 1]) + body


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


_DSDT = _table(b"DSDT", b"MAIN    ", _device(b"PWRB", 0x0C0CD041) + _device(b"SLPB", 0x0E0CD041))
_SSDT_CPU = _table(b"SSDT", b"CpuSsdt ", _device(b"CPU0", 0x080AD041))
_SSDT_USB = _table(b"SSDT", b"UsbSsdt ", _device(b"USBC", 0x030AD041))
_WAET = _table(b"WAET", b"BXPC    ", (2).to_bytes(4, "little"))


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("flags", "rtc", "pm"), [(2, False, True), (1, True, False), (0, False, False)])
def test_waet_flags_name_the_timers_that_need_no_workaround(flags: int, rtc: bool, pm: bool) -> None:
    table = _table(b"WAET", b"BXPC    ", flags.to_bytes(4, "little"))
    assert decode_waet(table) == {"present": True, "flags": flags, "rtc_good": rtc, "pm_timer_good": pm}


@pytest.mark.os_agnostic
def test_a_waet_without_its_flags_is_an_error_not_a_guess() -> None:
    assert decode_waet(_table(b"WAET", b"BXPC    ")) == {
        "present": True,
        "error": "WAET is 36 bytes, shorter than the 40 its flags need",
    }


def _linux_acpi(tmp_path: Path, files: dict[str, bytes]) -> JsonObject:
    root = write_linux_tree(tmp_path)
    tables = root / "sys/firmware/acpi/tables"
    (tables / "dynamic").mkdir(parents=True)
    for name, data in files.items():
        (tables / name).write_bytes(data)
    source = FixtureLinuxSource(root, linux_answers())
    return _obj(read_linux_acpi(LinuxSources(system=source, cpuid=source)))


@pytest.mark.os_posix
def test_linux_scans_the_dsdt_and_every_ssdt_and_reads_waet(tmp_path: Path) -> None:
    files = {
        "DSDT": _DSDT,
        "SSDT1": _SSDT_CPU,
        "dynamic/SSDT12": _SSDT_USB,
        "WAET": _WAET,
        "FACP": _table(b"FACP", b"X"),
    }
    acpi = _linux_acpi(tmp_path, files)
    names = [_obj(n) for n in _list(acpi["names"])]
    assert [(n["file"], n["signature"], n["oem_table_id"]) for n in names] == [
        ("DSDT", "DSDT", "MAIN"),
        ("SSDT1", "SSDT", "CpuSsdt"),
        ("dynamic/SSDT12", "SSDT", "UsbSsdt"),
    ]
    assert [_obj(o)["path"] for o in _list(names[0]["objects"])] == ["\\PWRB", "\\SLPB"]
    assert _obj(_list(names[2]["objects"])[0])["hid"] == "PNP0A03"
    assert acpi["waet"] == {"present": True, "flags": 2, "rtc_good": False, "pm_timer_good": True}


@pytest.mark.os_posix
def test_linux_records_an_unreadable_table_in_its_place_and_an_absent_waet(tmp_path: Path) -> None:
    acpi = _linux_acpi(tmp_path, {"SSDT1": b"short"})
    assert _list(acpi["names"]) == [
        {"file": "SSDT1", "error": "ACPI table is 5 bytes, shorter than its 36-byte header"}
    ]
    assert acpi["waet"] == {"present": False}


def _registry(blocks: dict[str, bytes]) -> JsonObject:
    keys: JsonObject = {_BASE: {"values": {}, "subkeys": list[JsonValue](blocks)}}
    for name, table in blocks.items():
        path = rf"{_BASE}\{name}"
        for sub in ("OEMID", "TID", "00000001"):
            keys[path] = {"values": {}, "subkeys": [sub]}
            path = rf"{path}\{sub}"
        keys[path] = {"values": {"00000000": {"hex": table.hex()}}, "subkeys": []}
    return keys


def _windows(document: JsonObject) -> WindowsSources:
    recorded = FixtureSources(document)
    return WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)


def _windows_item(document: JsonObject, item: str) -> JsonValue:
    return ITEM_SECTIONS[Section.ACPI][item](_windows(document))


# GetSystemFirmwareTable answers an SSDT request with the first SSDT only; the registry holds each
# one, the second under SSD1, the third under SSD2.
_FIRMWARE: JsonObject = {"acpi_hex": [t.hex() for t in (_table(b"FACP", b"X"), _WAET, _DSDT, _SSDT_CPU)]}


@pytest.mark.os_agnostic
def test_windows_lists_every_ssdt_the_registry_holds() -> None:
    document: JsonObject = {
        "firmware": _FIRMWARE,
        "registry": _registry({"DSDT": _DSDT, "SSDT": _SSDT_CPU, "SSD1": _SSDT_USB}),
    }
    tables = [_obj(t) for t in _list(_windows_item(document, "tables"))]
    assert [(t["signature"], t["oem_table_id"]) for t in tables] == [
        ("FACP", "X"),
        ("WAET", "BXPC"),
        ("DSDT", "MAIN"),
        ("SSDT", "UsbSsdt"),
        ("SSDT", "CpuSsdt"),
    ]
    names = [_obj(n) for n in _list(_windows_item(document, "names"))]
    assert [n["oem_table_id"] for n in names] == ["MAIN", "UsbSsdt", "CpuSsdt"]
    assert _windows_item(document, "waet") == {"present": True, "flags": 2, "rtc_good": False, "pm_timer_good": True}


@pytest.mark.os_agnostic
def test_windows_without_the_registry_copies_keeps_the_firmware_tables_and_records_the_refusal() -> None:
    document: JsonObject = {"firmware": _FIRMWARE, "registry": {}}
    tables = [_obj(t) for t in _list(_windows_item(document, "tables"))]
    assert [t.get("signature") for t in tables[:-1]] == ["FACP", "WAET", "DSDT", "SSDT"]
    assert set(tables[-1]) == {"error"}
    names = [_obj(n) for n in _list(_windows_item(document, "names"))]
    assert [n.get("oem_table_id") for n in names[:-1]] == ["MAIN", "CpuSsdt"]
    assert set(names[-1]) == {"error"}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("held", "expected"),
    [({}, ["MAIN", "CpuSsdt"]), ({"DSDT": _DSDT}, ["CpuSsdt", "MAIN"]), ({"SSDT": _SSDT_CPU}, ["MAIN", "CpuSsdt"])],
)
def test_windows_keeps_a_firmware_block_the_registry_does_not_hold(held: dict[str, bytes], expected: list[str]) -> None:
    document: JsonObject = {"firmware": _FIRMWARE, "registry": _registry(held)}
    names = [_obj(n) for n in _list(_windows_item(document, "names"))]
    assert [n["oem_table_id"] for n in names] == expected


def _names_reading(dsdt_body: bytes) -> JsonObject:
    document: JsonObject = {
        "firmware": {"acpi_hex": [_table(b"DSDT", b"MAIN    ", dsdt_body).hex()]},
        "registry": _registry({}),
    }
    return {"meta": {"schema_version": 5}, "acpi": {"names": _windows_item(document, "names")}}


@pytest.mark.os_agnostic
def test_a_conditional_device_only_one_machine_declares_is_shown_but_not_scored() -> None:
    always = _device(b"PWRB", 0x0C0CD041)
    maybe = _device(b"CPU7", 0x070AD041)
    in_an_if = b"\xa0" + bytes([len(maybe) + 2]) + b"\x01" + maybe
    comparison = compare_readings(_names_reading(always + in_an_if), _names_reading(always))
    shown = [r for r in comparison.rows if "CPU7" in r.path]
    assert shown
    assert {r.status for r in shown} == {FieldStatus.VOLATILE}
    assert score(comparison).identical_pct == 100.0


@pytest.mark.os_agnostic
def test_conditional_devices_are_paired_by_path_whatever_their_order() -> None:
    first, second = _device(b"CPU7", 0x070AD041), _device(b"PWRB", 0x0C0CD041)

    def in_an_if(body: bytes) -> bytes:
        return b"\xa0" + bytes([len(body) + 2]) + b"\x01" + body

    comparison = compare_readings(_names_reading(in_an_if(first + second)), _names_reading(in_an_if(second + first)))
    hids = [r for r in comparison.rows if "conditional_objects[" in r.path and r.path.endswith(".hid")]
    assert [r.original == r.actual for r in hids] == [True, True]


@pytest.mark.os_agnostic
def test_a_device_only_one_machine_always_declares_is_a_difference() -> None:
    always = _device(b"PWRB", 0x0C0CD041)
    comparison = compare_readings(_names_reading(always + _device(b"SLPB", 0x0E0CD041)), _names_reading(always))
    assert {r.status for r in comparison.rows if "SLPB" in r.path} == {FieldStatus.ONLY_ORIGINAL}


def _header_reading(**changed: JsonValue) -> JsonObject:
    boot_logo: JsonObject = {"signature": "BGRT", "oem_table_id": "A M I", "checksum": 1, "oem_revision": 1, **changed}
    fixed: JsonObject = {"signature": "APIC", "oem_table_id": "A M I", "checksum": 1}
    return {"meta": {"schema_version": 5}, "acpi": {"tables": [boot_logo, fixed]}}


@pytest.mark.os_agnostic
def test_the_boot_logo_table_s_checksum_is_not_scored_and_the_rest_of_it_is() -> None:
    comparison = compare_readings(_header_reading(), _header_reading(checksum=2, oem_revision=2))
    status = {r.path: r.status for r in comparison.rows if r.path.startswith("acpi.")}
    assert status["acpi.tables[=BGRT/A M I].checksum"] == FieldStatus.VOLATILE
    assert status["acpi.tables[=BGRT/A M I].oem_revision"] == FieldStatus.DIFF
    assert status["acpi.tables[=APIC/A M I].checksum"] == FieldStatus.SAME


@pytest.mark.os_agnostic
def test_compare_pairs_ssdts_by_table_id_and_objects_by_path() -> None:
    def reading(tables: list[bytes]) -> JsonObject:
        document: JsonObject = {
            "firmware": {"acpi_hex": [_table(b"FACP", b"X").hex()]},
            "registry": _registry(dict(zip(("DSDT", "SSDT", "SSD1"), tables, strict=True))),
        }
        section: JsonObject = {name: _windows_item(document, name) for name in ("tables", "names")}
        return {"meta": {"schema_version": 5}, "acpi": section}

    swapped_dsdt = _table(b"DSDT", b"MAIN    ", _device(b"SLPB", 0x0E0CD041) + _device(b"PWRB", 0x0C0CD041))
    rows = compare_readings(reading([_DSDT, _SSDT_CPU, _SSDT_USB]), reading([swapped_dsdt, _SSDT_USB, _SSDT_CPU])).rows
    scored = [r for r in rows if r.path.startswith("acpi.") and "conditional_objects" not in r.path]
    assert scored
    assert {r.status for r in scored} == {FieldStatus.SAME}
