"""The ``acpi`` section's WAET answer, its DSDT/SSDT name scan and the Windows table list, on both OSes."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest
from json_shapes import json_list, json_object
from linux_builder import linux_answers, write_linux_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.adapters.windows.firmware import acpi_tables_from
from fingerprint_machine.application.collect import ITEM_SECTIONS, WindowsSources
from fingerprint_machine.application.linux_firmware_tables import read_linux_acpi
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.application.sections import Section
from fingerprint_machine.domain.acpi_tables import decode_waet
from fingerprint_machine.domain.compare import FieldStatus, compare_readings, score
from fingerprint_machine.domain.firmware_tables import RefusedTable, table_signature
from fingerprint_machine.domain.json_types import JsonValue
from fingerprint_machine.domain.machine_errors import SourceError
from fingerprint_machine.domain.schema import SCHEMA_VERSION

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
    return json_object(read_linux_acpi(LinuxSources(system=source, cpuid=source)))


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
    names = [json_object(n) for n in json_list(acpi["names"])]
    assert [(n["file"], n["signature"], n["oem_table_id"]) for n in names] == [
        ("DSDT", "DSDT", "MAIN"),
        ("SSDT1", "SSDT", "CpuSsdt"),
        ("dynamic/SSDT12", "SSDT", "UsbSsdt"),
    ]
    assert [json_object(o)["path"] for o in json_list(names[0]["objects"])] == ["\\PWRB", "\\SLPB"]
    assert json_object(json_list(names[2]["objects"])[0])["hid"] == "PNP0A03"
    assert acpi["waet"] == {"present": True, "flags": 2, "rtc_good": False, "pm_timer_good": True}


@pytest.mark.os_posix
def test_linux_records_an_unreadable_table_in_its_place_and_an_absent_waet(tmp_path: Path) -> None:
    acpi = _linux_acpi(tmp_path, {"SSDT1": b"short"})
    assert json_list(acpi["names"]) == [
        {
            "file": "SSDT1",
            "signature": "SSDT",
            "error": "ACPI table is 5 bytes, shorter than its 36-byte header",
        }
    ]
    assert acpi["waet"] == {"present": False}


def _refused_on_linux(tmp_path: Path, *files: str) -> JsonObject:
    acpi = _linux_acpi(tmp_path, dict.fromkeys(files, b"short"))
    return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": acpi}


@pytest.mark.os_posix
def test_a_refused_linux_table_one_machine_lacks_shifts_no_other(tmp_path: Path) -> None:
    held = ("DSDT", "FACP", "SSDT2", "dynamic/SSDT12")
    original = _refused_on_linux(tmp_path / "a", "APIC", "SSDT1", *held)
    actual = _refused_on_linux(tmp_path / "b", *held)
    statuses = _acpi_statuses(original, actual)
    moved = {path.rsplit(".", 1)[0] for path, status in statuses.items() if status is not FieldStatus.SAME}
    assert moved == {"acpi.tables[=APIC]", "acpi.tables[=SSDT/SSDT1]", "acpi.names[=SSDT/SSDT1]"}
    assert statuses["acpi.names[=SSDT/dynamic/SSDT12].file"] is FieldStatus.SAME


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
    tables = [json_object(t) for t in json_list(_windows_item(document, "tables"))]
    assert [(t["signature"], t["oem_table_id"]) for t in tables] == [
        ("FACP", "X"),
        ("WAET", "BXPC"),
        ("DSDT", "MAIN"),
        ("SSDT", "UsbSsdt"),
        ("SSDT", "CpuSsdt"),
    ]
    names = [json_object(n) for n in json_list(_windows_item(document, "names"))]
    assert [n["oem_table_id"] for n in names] == ["MAIN", "UsbSsdt", "CpuSsdt"]
    assert _windows_item(document, "waet") == {"present": True, "flags": 2, "rtc_good": False, "pm_timer_good": True}


@pytest.mark.os_agnostic
def test_windows_without_the_registry_copies_keeps_the_firmware_tables_and_records_the_refusal() -> None:
    document: JsonObject = {"firmware": _FIRMWARE, "registry": {}}
    tables = [json_object(t) for t in json_list(_windows_item(document, "tables"))]
    assert [t.get("signature") for t in tables[:-1]] == ["FACP", "WAET", "DSDT", "SSDT"]
    assert set(tables[-1]) == {"error"}
    names = [json_object(n) for n in json_list(_windows_item(document, "names"))]
    assert [n.get("oem_table_id") for n in names[:-1]] == ["MAIN", "CpuSsdt"]
    assert set(names[-1]) == {"error"}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("held", "expected"),
    [({}, ["MAIN", "CpuSsdt"]), ({"DSDT": _DSDT}, ["CpuSsdt", "MAIN"]), ({"SSDT": _SSDT_CPU}, ["MAIN", "CpuSsdt"])],
)
def test_windows_keeps_a_firmware_block_the_registry_does_not_hold(held: dict[str, bytes], expected: list[str]) -> None:
    document: JsonObject = {"firmware": _FIRMWARE, "registry": _registry(held)}
    names = [json_object(n) for n in json_list(_windows_item(document, "names"))]
    assert [n["oem_table_id"] for n in names] == expected


def _refused(signature: str) -> JsonObject:
    return {"signature": signature, "error": "Windows error 5"}


def _refused_row(signature: str) -> JsonObject:
    return {"signature": signature, "error": "SourceError: Windows error 5"}


@pytest.mark.os_agnostic
def test_a_table_windows_refuses_keeps_its_place_and_costs_no_other() -> None:
    def read(table_id: int) -> bytes:
        signature = table_id.to_bytes(4, "little")
        if signature == b"DSDT":
            raise SourceError("Windows error 5")
        return signature

    listed = [int.from_bytes(s, "little") for s in (b"FACP", b"DSDT", b"WAET")]
    tables = acpi_tables_from(listed, read=read)
    assert [table_signature(t) for t in tables] == [b"DSDT", b"FACP", b"WAET"]
    assert isinstance(tables[0], RefusedTable)
    assert tables[0].message == "Windows error 5"
    assert tables[1:] == [b"FACP", b"WAET"]


@pytest.mark.os_agnostic
def test_a_refused_firmware_table_costs_only_its_own_row() -> None:
    firmware: JsonObject = {"acpi_hex": [_refused("FACP"), _refused("DSDT"), _SSDT_CPU.hex(), _WAET.hex()]}
    document: JsonObject = {"firmware": firmware, "registry": _registry({})}
    tables = [json_object(t) for t in json_list(_windows_item(document, "tables"))]
    assert [t["signature"] for t in tables[:2]] == ["SSDT", "WAET"]
    assert tables[2:] == [_refused_row("FACP"), _refused_row("DSDT")]
    names = [json_object(n) for n in json_list(_windows_item(document, "names"))]
    assert names[0]["oem_table_id"] == "CpuSsdt"
    assert names[1:] == [_refused_row("DSDT")]
    assert json_object(_windows_item(document, "waet"))["flags"] == 2


@pytest.mark.os_agnostic
def test_the_registry_copy_answers_for_a_dsdt_the_firmware_call_refused() -> None:
    document: JsonObject = {
        "firmware": {"acpi_hex": [_refused("DSDT"), _WAET.hex()]},
        "registry": _registry({"DSDT": _DSDT}),
    }
    for item, expected in (("tables", ["WAET", "DSDT"]), ("names", ["DSDT"])):
        rows = [json_object(r) for r in json_list(_windows_item(document, item))]
        assert [r["signature"] for r in rows] == expected
        assert not [r for r in rows if "error" in r]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("item", "signature"), [("waet", "WAET"), ("msdm", "MSDM")])
def test_a_refused_waet_or_msdm_is_an_error_not_an_absent_table(item: str, signature: str) -> None:
    document: JsonObject = {"firmware": {"acpi_hex": [_DSDT.hex(), _refused(signature)]}, "registry": _registry({})}
    with pytest.raises(SourceError, match="Windows error 5"):
        _windows_item(document, item)


def _names_reading(dsdt_body: bytes) -> JsonObject:
    document: JsonObject = {
        "firmware": {"acpi_hex": [_table(b"DSDT", b"MAIN    ", dsdt_body).hex()]},
        "registry": _registry({}),
    }
    return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": {"names": _windows_item(document, "names")}}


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
    return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": {"tables": [boot_logo, fixed]}}


@pytest.mark.os_agnostic
def test_the_boot_logo_table_s_checksum_is_not_scored_and_the_rest_of_it_is() -> None:
    comparison = compare_readings(_header_reading(), _header_reading(checksum=2, oem_revision=2))
    status = {r.path: r.status for r in comparison.rows if r.path.startswith("acpi.")}
    assert status["acpi.tables[=BGRT].checksum"] == FieldStatus.VOLATILE
    assert status["acpi.tables[=BGRT].oem_revision"] == FieldStatus.DIFF
    assert status["acpi.tables[=APIC].checksum"] == FieldStatus.SAME


@pytest.mark.os_agnostic
def test_compare_pairs_ssdts_by_table_id_and_objects_by_path() -> None:
    def reading(tables: list[bytes]) -> JsonObject:
        document: JsonObject = {
            "firmware": {"acpi_hex": [_table(b"FACP", b"X").hex()]},
            "registry": _registry(dict(zip(("DSDT", "SSDT", "SSD1"), tables, strict=True))),
        }
        section: JsonObject = {name: _windows_item(document, name) for name in ("tables", "names")}
        return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": section}

    swapped_dsdt = _table(b"DSDT", b"MAIN    ", _device(b"SLPB", 0x0E0CD041) + _device(b"PWRB", 0x0C0CD041))
    rows = compare_readings(reading([_DSDT, _SSDT_CPU, _SSDT_USB]), reading([swapped_dsdt, _SSDT_USB, _SSDT_CPU])).rows
    scored = [r for r in rows if r.path.startswith("acpi.") and "conditional_objects" not in r.path]
    assert scored
    assert {r.status for r in scored} == {FieldStatus.SAME}


def _entry(signature: str, table_id: str, **fields: JsonValue) -> JsonObject:
    return {"signature": signature, "oem_table_id": table_id, "checksum": 1, **fields}


def _acpi_reading(item: str, *entries: JsonObject) -> JsonObject:
    listed: list[JsonValue] = list(entries)
    return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": {item: listed}}


def _acpi_statuses(original: JsonObject, actual: JsonObject) -> dict[str, FieldStatus]:
    rows = compare_readings(original, actual).rows
    return {r.path: r.status for r in rows if r.path.startswith("acpi.")}


@pytest.mark.os_agnostic
@pytest.mark.parametrize("item", ["tables", "names"])
def test_a_table_that_is_no_ssdt_pairs_whatever_its_table_id(item: str) -> None:
    original = _acpi_reading(item, _entry("DSDT", "OLDBOARD"))
    actual = _acpi_reading(item, _entry("DSDT", "NEWBOARD"))
    assert _acpi_statuses(original, actual) == {
        f"acpi.{item}[=DSDT].checksum": FieldStatus.SAME,
        f"acpi.{item}[=DSDT].oem_table_id": FieldStatus.DIFF,
        f"acpi.{item}[=DSDT].signature": FieldStatus.SAME,
    }


@pytest.mark.os_agnostic
@pytest.mark.parametrize("item", ["tables", "names"])
def test_an_extra_ssdt_listed_first_differs_in_its_own_rows_only(item: str) -> None:
    cpu, usb = _entry("SSDT", "CpuSsdt", checksum=2), _entry("SSDT", "UsbSsdt", checksum=3)
    statuses = _acpi_statuses(_acpi_reading(item, cpu), _acpi_reading(item, usb, cpu))
    assert {p: s for p, s in statuses.items() if "CpuSsdt" in p} == {
        f"acpi.{item}[=SSDT/CpuSsdt].{name}": FieldStatus.SAME for name in ("checksum", "oem_table_id", "signature")
    }
    assert {s for p, s in statuses.items() if "UsbSsdt" in p} == {FieldStatus.ONLY_ACTUAL}


@pytest.mark.os_agnostic
@pytest.mark.parametrize("item", ["tables", "names"])
def test_tables_sharing_a_key_are_numbered_and_never_merged(item: str) -> None:
    reading = _acpi_reading(
        item, _entry("UEFI", "FIRST"), _entry("UEFI", "SECOND"), _entry("SSDT", "Same"), _entry("SSDT", "Same")
    )
    entries = {path.rsplit(".", 1)[0] for path in _acpi_statuses(reading, reading)}
    assert entries == {f"acpi.{item}[{label}]" for label in ("=UEFI", "=UEFI#2", "=SSDT/Same", "=SSDT/Same#2")}


@pytest.mark.os_agnostic
def test_the_objects_of_a_dsdt_with_another_table_id_are_compared_path_by_path() -> None:
    def reading(table_id: bytes, second: bytes) -> JsonObject:
        table = _table(b"DSDT", table_id, _device(b"PWRB", 0x0C0CD041) + second)
        document: JsonObject = {"firmware": {"acpi_hex": [table.hex()]}, "registry": _registry({})}
        return {"meta": {"schema_version": SCHEMA_VERSION}, "acpi": {"names": _windows_item(document, "names")}}

    statuses = _acpi_statuses(
        reading(b"OLDBOARD", _device(b"SLPB", 0x0E0CD041)), reading(b"NEWBOARD", _device(b"SLPB", 0x030AD041))
    )
    assert statuses["acpi.names[=DSDT].objects[=\\PWRB].hid"] == FieldStatus.SAME
    assert statuses["acpi.names[=DSDT].objects[=\\SLPB].hid"] == FieldStatus.DIFF
    assert statuses["acpi.names[=DSDT].oem_table_id"] == FieldStatus.DIFF


@pytest.mark.os_agnostic
def test_every_boot_logo_table_s_checksum_is_volatile_and_no_other_field_is() -> None:
    def reading(checksum: int) -> JsonObject:
        changed: JsonObject = {"checksum": checksum, "oem_revision": checksum}
        signatures = ("BGRT", "BGRT", "BGRTX", "SSDT")
        return _acpi_reading("tables", *(_entry(s, "BGRT", **changed) for s in signatures))

    statuses = _acpi_statuses(reading(1), reading(2))
    assert {p for p, s in statuses.items() if s == FieldStatus.VOLATILE} == {
        "acpi.tables[=BGRT].checksum",
        "acpi.tables[=BGRT#2].checksum",
    }
    assert {p for p, s in statuses.items() if s == FieldStatus.DIFF} == {
        "acpi.tables[=BGRT].oem_revision",
        "acpi.tables[=BGRT#2].oem_revision",
        "acpi.tables[=BGRTX].checksum",
        "acpi.tables[=BGRTX].oem_revision",
        "acpi.tables[=SSDT/BGRT].checksum",
        "acpi.tables[=SSDT/BGRT].oem_revision",
    }
