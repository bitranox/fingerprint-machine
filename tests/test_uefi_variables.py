"""UEFI variable decoding from hand-built bytes, laid out as EDK2's MdePkg headers declare them."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest
from machine_builder import ek_certificate_der

from fingerprint_machine.domain.uefi_variables import (
    BOOT_ORDER,
    SECURE_BOOT,
    FirmwareVariable,
    VariableId,
    attribute_names,
    boot_option_id,
    decode_boot_order,
    decode_load_option,
    describe_variable,
    iter_signatures,
)

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

# EFI_GUID {Data1 u32, Data2 u16, Data3 u16, Data4[8]} written little-endian field by field, the way
# firmware stores it: EFI_GLOBAL_VARIABLE, EFI_CERT_X509_GUID, EFI_CERT_SHA256_GUID and an owner.
_GLOBAL_LE = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
_X509_LE = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")
_SHA256_LE = bytes.fromhex("2616c4c14c509240aca941f936934328")
_OWNER = "77fa9abd-0359-4d32-bd60-28f4e78f784b"
_OWNER_LE = bytes.fromhex("bd9afa775903324dbd6028f4e78f784b")
_DB = VariableId("db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f")


def _list(type_le: bytes, payloads: list[bytes]) -> bytes:
    size = 16 + len(payloads[0])
    body = b"".join(_OWNER_LE + p for p in payloads)
    return type_le + struct.pack("<III", 28 + len(body), 0, size) + body


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


@pytest.mark.os_agnostic
def test_attribute_bits_are_named_as_uefimultiphase_h_names_them() -> None:
    assert attribute_names(0x07) == ["non_volatile", "bootservice_access", "runtime_access"]
    assert attribute_names(0x40 | 0x08) == ["hardware_error_record", "append_write"]
    assert attribute_names(0) == []


@pytest.mark.os_agnostic
def test_boot_order_is_read_as_little_endian_u16_option_numbers() -> None:
    assert decode_boot_order(bytes([0x03, 0x00, 0x01, 0x00, 0x0A, 0x10])) == ["0003", "0001", "100A"]
    assert boot_option_id("100A") == VariableId("Boot100A", "8be4df61-93ca-11d2-aa0d-00e098032b8c")
    with pytest.raises(ValueError, match="not a list of u16"):
        decode_boot_order(b"\x01")


@pytest.mark.os_agnostic
def test_a_load_option_keeps_its_description_device_path_and_optional_data() -> None:
    path = bytes([0x04, 0x01, 0x2A, 0x00]) + bytes(38) + bytes([0x7F, 0xFF, 0x04, 0x00])
    option = struct.pack("<IH", 0x09, len(path)) + "Windows Boot Manager".encode("utf-16-le") + b"\0\0"
    option += path + b"WINDOWS\0"
    decoded = decode_load_option(option)
    assert decoded == {
        "attributes": 9,
        "active": True,
        "force_reconnect": False,
        "hidden": True,
        "category": "boot",
        "description": "Windows Boot Manager",
        "file_path_list": path.hex(),
        "optional_data": b"WINDOWS\0".hex(),
    }


@pytest.mark.os_agnostic
def test_an_app_category_and_an_unknown_one_are_told_apart() -> None:
    def category(attributes: int) -> JsonValue:
        return decode_load_option(struct.pack("<IH", attributes, 0) + b"\0\0")["category"]

    assert (category(0x101), category(0x201)) == ("app", "0x0200")


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("option", "message"),
    [
        (b"\x01\x00", "load option is 2 bytes"),
        (struct.pack("<IH", 1, 0) + "OS".encode("utf-16-le"), "no terminating NUL"),
        (struct.pack("<IH", 1, 9) + b"\0\0" + bytes(4), "device path runs past"),
    ],
)
def test_a_broken_load_option_is_refused(option: bytes, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        decode_load_option(option)


@pytest.mark.os_agnostic
def test_a_signature_database_yields_every_entry_with_its_type_and_owner() -> None:
    der = ek_certificate_der()
    data = _list(_X509_LE, [der]) + _list(_SHA256_LE, [bytes(range(32)), bytes(32)])
    entries = list(iter_signatures(data))
    assert [(e.signature_type, e.owner) for e in entries] == [
        ("a5c059a1-94e4-4aa7-87b5-ab155c2bf072", _OWNER),
        ("c1c41626-504c-4092-aca9-41f936934328", _OWNER),
        ("c1c41626-504c-4092-aca9-41f936934328", _OWNER),
    ]
    assert [e.data for e in entries] == [der, bytes(range(32)), bytes(32)]


@pytest.mark.os_agnostic
def test_a_recorded_database_names_certificates_by_their_public_fields_and_hashes_by_value() -> None:
    der = ek_certificate_der()
    data = _list(_X509_LE, [der]) + _list(_SHA256_LE, [bytes(range(32))])
    record = describe_variable(_DB, FirmwareVariable(0x27, data), decode=True)
    entries = _obj(record["value"])["entries"]
    assert isinstance(entries, list)
    cert, digest = _obj(entries[0]), _obj(entries[1])
    assert (cert["type"], cert["owner"], cert["subject"]) == ("x509", _OWNER, "CN=Synthetic EK")
    assert digest == {"type": "sha256", "owner": _OWNER, "hash": bytes(range(32)).hex().upper()}


@pytest.mark.os_agnostic
def test_a_broken_list_keeps_the_entries_before_it_and_says_where_it_broke() -> None:
    good = _list(_SHA256_LE, [bytes(32)])
    broken = _SHA256_LE + struct.pack("<III", 28 + 47, 0, 48) + bytes(47)
    value = _obj(describe_variable(_DB, FirmwareVariable(0x27, good + broken), decode=True)["value"])
    assert value["error"] == f"ValueError: signature list at byte {len(good)} has inconsistent sizes"
    entries = value["entries"]
    assert isinstance(entries, list) and len(entries) == 1


@pytest.mark.os_agnostic
def test_a_variable_guid_is_read_in_the_specifications_byte_order() -> None:
    entry = next(iter_signatures(_GLOBAL_LE + struct.pack("<III", 28 + 17, 0, 17) + _GLOBAL_LE + b"x"))
    assert (entry.signature_type, entry.owner) == ("8be4df61-93ca-11d2-aa0d-00e098032b8c",) * 2


@pytest.mark.os_agnostic
def test_a_variable_record_holds_attributes_size_and_hash_and_a_bad_value_its_error() -> None:
    absent = describe_variable(BOOT_ORDER, None, decode=True)
    assert absent == {"name": "BootOrder", "guid": BOOT_ORDER.guid, "present": False}
    listed = describe_variable(SECURE_BOOT, FirmwareVariable(0x07, b"\x01"), decode=False)
    assert "value" not in listed
    assert listed["sha256"] == "4BF5122F344554C53BDE2EBB8CD2B7E3D1600AD631C385A5D7CCE23C7785459A"
    bad = describe_variable(SECURE_BOOT, FirmwareVariable(0x07, b"\x01\x00"), decode=True)
    assert bad["error"] == "ValueError: a flag variable is one byte, this one 2"
    assert "value" not in bad


@pytest.mark.os_agnostic
def test_a_list_header_is_skipped_by_its_declared_size() -> None:
    header = b"HDR!"
    data = _SHA256_LE + struct.pack("<III", 28 + 4 + 48, 4, 48) + header + _OWNER_LE + bytes(range(32))
    assert [e.data for e in iter_signatures(data)] == [bytes(range(32))]
