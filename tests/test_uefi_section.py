"""The ``uefi`` section: the allowlisted variables read on both OSes, and the efivarfs listing on Linux.

One table of variables is written both as a recorded Linux efivarfs tree and as a recorded Windows
``uefi_variables`` block, so the two readers are checked against the same bytes.
"""

from __future__ import annotations

import struct
import uuid
from typing import TYPE_CHECKING, NamedTuple

import pytest

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.application.uefi import read_linux_uefi, read_windows_uefi
from fingerprint_machine.domain.compare import compare_readings
from fingerprint_machine.domain.machine_errors import SourceError
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.uefi_variables import EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_EFIVARS = "sys/firmware/efi/efivars"
_UNKNOWN_GUID = "3cc24e96-22c7-41d8-8863-8e39dcdcc2cf"
_SHA256_TYPE = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
_OWNER = uuid.UUID("77fa9abd-0359-4d32-bd60-28f4e78f784b").bytes_le


class _Var(NamedTuple):
    name: str
    guid: str
    attributes: int
    data: bytes

    @property
    def key(self) -> str:
        return f"{self.name}-{self.guid}"


def _sha256_list(*hashes: bytes) -> bytes:
    body = b"".join(_OWNER + h for h in hashes)
    return _SHA256_TYPE + struct.pack("<III", 28 + len(body), 0, 48) + body


def _load_option(description: str) -> bytes:
    path = bytes([0x7F, 0xFF, 4, 0])
    return struct.pack("<IH", 1, len(path)) + description.encode("utf-16-le") + b"\0\0" + path


def _boot_order(*numbers: int) -> bytes:
    return b"".join(struct.pack("<H", n) for n in numbers)


_HASH = bytes(range(32))
_TABLE = (
    _Var("SecureBoot", EFI_GLOBAL_VARIABLE, 0x06, b"\x01"),
    _Var("SetupMode", EFI_GLOBAL_VARIABLE, 0x06, b"\x00"),
    _Var("db", EFI_IMAGE_SECURITY_DATABASE, 0x27, _sha256_list(_HASH)),
    _Var("BootOrder", EFI_GLOBAL_VARIABLE, 0x07, _boot_order(1, 3)),
    _Var("Boot0001", EFI_GLOBAL_VARIABLE, 0x07, _load_option("OS")),
    _Var("Foo", _UNKNOWN_GUID, 0x07, b"bar"),
)
_ALLOWLISTED = ("SecureBoot", "SetupMode", "PK", "KEK", "db", "dbx", "BootOrder", "Boot0001", "Boot0003")


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _rows(value: JsonValue) -> list[JsonObject]:
    assert isinstance(value, list), value
    return [_obj(v) for v in value]


def _write_efivars(root: Path, table: tuple[_Var, ...]) -> Path:
    efivars = root / _EFIVARS
    efivars.mkdir(parents=True)
    for var in table:
        (efivars / var.key).write_bytes(struct.pack("<I", var.attributes) + var.data)
    return root


def _linux(root: Path) -> JsonObject:
    source = FixtureLinuxSource(root, {})
    return _obj(read_linux_uefi(LinuxSources(system=source, cpuid=source)))


def _windows(block: JsonValue, *, firmware_type: str = "UEFI") -> JsonObject:
    recorded = FixtureSources({"firmware": {"firmware_type": firmware_type}, "uefi_variables": block})
    return _obj(read_windows_uefi(WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)))


def _recorded_block(table: tuple[_Var, ...]) -> JsonObject:
    return {var.key: {"attributes": var.attributes, "hex": var.data.hex()} for var in table}


def _by_name(rows: list[JsonObject]) -> dict[str, JsonObject]:
    return {str(row["name"]): row for row in rows}


# Linux ------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_the_allowlist_is_read_in_order_then_the_boot_entries_boot_order_names(tmp_path: Path) -> None:
    rows = _rows(_linux(_write_efivars(tmp_path, _TABLE))["allowlisted"])
    assert [row["name"] for row in rows] == list(_ALLOWLISTED)
    by_name = _by_name(rows)
    assert [by_name[n]["present"] for n in ("PK", "KEK", "dbx", "Boot0003")] == [False] * 4
    assert by_name["SecureBoot"]["value"] is True
    assert by_name["SetupMode"]["value"] is False
    assert by_name["BootOrder"]["value"] == ["0001", "0003"]
    assert _obj(by_name["Boot0001"]["value"])["description"] == "OS"
    (entry,) = _rows(_obj(by_name["db"]["value"])["entries"])
    assert (entry["type"], entry["hash"]) == ("sha256", _HASH.hex().upper())


@pytest.mark.os_agnostic
def test_the_attributes_are_the_files_first_four_bytes_little_endian(tmp_path: Path) -> None:
    by_name = _by_name(_rows(_linux(_write_efivars(tmp_path, _TABLE))["allowlisted"]))
    assert (by_name["db"]["attributes"], by_name["db"]["size"]) == (0x27, len(_TABLE[2].data))
    assert by_name["db"]["attribute_names"] == [
        "non_volatile",
        "bootservice_access",
        "runtime_access",
        "time_based_authenticated_write_access",
    ]


@pytest.mark.os_agnostic
def test_every_variable_file_is_listed_by_name_and_hash_without_its_value(tmp_path: Path) -> None:
    rows = _rows(_linux(_write_efivars(tmp_path, _TABLE))["variables"])
    assert [(row["name"], row["guid"]) for row in rows] == sorted((var.name, var.guid) for var in _TABLE)
    foo = _by_name(rows)["Foo"]
    assert (foo["present"], foo["attributes"], foo["size"]) == (True, 0x07, 3)
    assert foo["sha256"] == "FCDE2B2EDBA56BF408601FB721FE9B5C338D10EE429EA04FAE5511B68FBF8FB9"
    assert all("value" not in row for row in rows)


@pytest.mark.os_agnostic
def test_an_empty_variable_file_is_one_not_yet_committed(tmp_path: Path) -> None:
    root = _write_efivars(tmp_path, _TABLE)
    (root / _EFIVARS / f"SetupMode-{EFI_GLOBAL_VARIABLE}").write_bytes(b"")
    section = _linux(root)
    assert _by_name(_rows(section["allowlisted"]))["SetupMode"] == {
        "name": "SetupMode",
        "guid": EFI_GLOBAL_VARIABLE,
        "present": False,
    }
    assert _by_name(_rows(section["variables"]))["SetupMode"]["present"] is False


@pytest.mark.os_agnostic
def test_a_variable_larger_than_one_mib_records_an_error_and_is_not_truncated(tmp_path: Path) -> None:
    big = _Var("dbx", EFI_IMAGE_SECURITY_DATABASE, 0x27, bytes((1 << 20) + 1))
    section = _linux(_write_efivars(tmp_path, (*_TABLE, big)))
    for rows in (section["allowlisted"], section["variables"]):
        row = _by_name(_rows(rows))["dbx"]
        assert set(row) == {"name", "guid", "error"}, row
        assert str(row["error"]).startswith("SourceError:"), row


@pytest.mark.os_agnostic
def test_a_file_name_without_a_vendor_guid_is_refused_not_split(tmp_path: Path) -> None:
    root = _write_efivars(tmp_path, _TABLE)
    (root / _EFIVARS / "NoGuidHere-1234").write_bytes(b"\x07\0\0\0x")
    (odd,) = [row for row in _rows(_linux(root)["variables"]) if "name" not in row]
    assert odd["file"] == "NoGuidHere-1234"
    assert str(odd["error"]).startswith("ValueError:"), odd


@pytest.mark.os_agnostic
def test_an_empty_efivars_directory_under_a_uefi_boot_is_efivarfs_not_mounted(tmp_path: Path) -> None:
    (tmp_path / _EFIVARS).mkdir(parents=True)
    source = FixtureLinuxSource(tmp_path, {})
    with pytest.raises(SourceError, match="efivarfs is not mounted"):
        read_linux_uefi(LinuxSources(system=source, cpuid=source))


@pytest.mark.os_agnostic
def test_a_bios_boot_has_no_variables(tmp_path: Path) -> None:
    (tmp_path / "sys").mkdir()
    assert _linux(tmp_path) == {"allowlisted": [], "variables": []}


# Windows ----------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_windows_records_the_same_allowlisted_variables_as_linux_from_the_same_bytes(tmp_path: Path) -> None:
    windows = _windows(_recorded_block(_TABLE))
    assert set(windows) == {"allowlisted"}
    assert windows["allowlisted"] == _linux(_write_efivars(tmp_path, _TABLE))["allowlisted"]


@pytest.mark.os_agnostic
def test_a_refused_variable_records_its_error_and_the_others_still_read() -> None:
    block: JsonObject = {**_recorded_block(_TABLE), f"SecureBoot-{EFI_GLOBAL_VARIABLE}": {"error": "run elevated"}}
    by_name = _by_name(_rows(_windows(block)["allowlisted"]))
    assert by_name["SecureBoot"] == {
        "name": "SecureBoot",
        "guid": EFI_GLOBAL_VARIABLE,
        "error": "SourceError: run elevated",
    }
    assert by_name["SetupMode"]["value"] is False
    assert by_name["Boot0001"]["present"] is True


@pytest.mark.os_agnostic
def test_a_refused_boot_order_asks_no_boot_entry() -> None:
    block: JsonObject = {**_recorded_block(_TABLE), f"BootOrder-{EFI_GLOBAL_VARIABLE}": {"error": "run elevated"}}
    names = [row["name"] for row in _rows(_windows(block)["allowlisted"])]
    assert names == list(_ALLOWLISTED[:7])


@pytest.mark.os_agnostic
def test_a_boot_entry_boot_order_names_twice_is_read_once() -> None:
    table = (*_TABLE[:3], _Var("BootOrder", EFI_GLOBAL_VARIABLE, 0x07, _boot_order(1, 1)), _TABLE[4])
    names = [row["name"] for row in _rows(_windows(_recorded_block(table))["allowlisted"])]
    assert names == [*_ALLOWLISTED[:7], "Boot0001"]


@pytest.mark.os_agnostic
def test_a_windows_bios_boot_has_no_variables() -> None:
    assert _windows(_recorded_block(_TABLE), firmware_type="BIOS") == {"allowlisted": []}


# Comparing ---------------------------------------------------------------------------------------


def _reading(section: JsonObject) -> JsonObject:
    return {"meta": {"schema_version": SCHEMA_VERSION}, "uefi": section}


@pytest.mark.os_agnostic
def test_a_boot_entry_added_in_front_differs_only_in_its_own_rows() -> None:
    boot0000 = _Var("Boot0000", EFI_GLOBAL_VARIABLE, 0x07, _load_option("PXE"))
    before = _windows(_recorded_block(_TABLE))
    order = _Var("BootOrder", EFI_GLOBAL_VARIABLE, 0x07, _boot_order(0, 1, 3))
    after = _windows(_recorded_block((*_TABLE[:3], order, boot0000, _TABLE[4])))
    differing = compare_readings(_reading(before), _reading(after)).differences()
    assert all(path.startswith(("uefi.allowlisted[=BootOrder/", "uefi.allowlisted[=Boot0000/")) for path in differing)


@pytest.mark.os_agnostic
def test_a_hash_added_in_front_of_a_key_database_differs_only_in_its_own_rows() -> None:
    before = _windows(_recorded_block(_TABLE))
    db = _Var("db", EFI_IMAGE_SECURITY_DATABASE, 0x27, _sha256_list(bytes(32), _HASH))
    after = _windows(_recorded_block((*_TABLE[:2], db, *_TABLE[3:])))
    differing = compare_readings(_reading(before), _reading(after)).differences()
    entries = f"uefi.allowlisted[=db/{EFI_IMAGE_SECURITY_DATABASE}].value.entries"
    assert differing
    assert all(
        path.startswith(f"{entries}[={bytes(32).hex().upper()}]") or not path.startswith(entries) for path in differing
    )


@pytest.mark.os_agnostic
def test_a_variable_added_in_front_of_the_listing_differs_only_in_its_own_rows(tmp_path: Path) -> None:
    before = _linux(_write_efivars(tmp_path / "a", _TABLE))
    added = _Var("Aaa", _UNKNOWN_GUID, 0x07, b"x")
    after = _linux(_write_efivars(tmp_path / "b", (added, *_TABLE)))
    differing = compare_readings(_reading(before), _reading(after)).differences()
    assert differing
    assert all(path.startswith(f"uefi.variables[=Aaa/{_UNKNOWN_GUID}]") for path in differing)
