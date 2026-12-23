"""SMBIOS types 8 (Port Connector), 32 (System Boot) and 43 (TPM Device), DSP0134 7.9, 7.33, 7.44."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from machine_builder import b, d, q, structure

from fingerprint_machine.domain.compare import FieldStatus, compare_readings
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.smbios import decode_smbios

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_END = structure(127, 0xFEFF, 0x04, {}, [])
_TPM_FIRMWARE_1 = 0x0007_0055
_TPM_FIRMWARE_2 = 0x0002_0001
_TPM_CHARACTERISTICS = 0x18
_TPM_OEM = 0xCAFE


def _port(handle: int, internal: str, external: str, port_type: int) -> bytes:
    fields = {0x04: b(1), 0x05: b(0x16), 0x06: b(2), 0x07: b(0x0B), 0x08: b(port_type)}
    return structure(8, handle, 0x09, fields, [internal, external])


def _tpm(vendor: bytes, *, length: int = 0x1F) -> bytes:
    fields = {
        0x04: vendor,
        0x08: b(2),
        0x09: b(0),
        0x0A: d(_TPM_FIRMWARE_1),
        0x0E: d(_TPM_FIRMWARE_2),
        0x12: b(1),
        0x13: q(_TPM_CHARACTERISTICS),
        0x1B: d(_TPM_OEM),
    }
    return structure(43, 0x2B00, length, {k: v for k, v in fields.items() if k < length}, ["TPM 2.0"])


def _rows(decoded: JsonObject, key: str) -> list[JsonObject]:
    rows = decoded[key]
    assert isinstance(rows, list)
    return [row for row in rows if isinstance(row, dict)]


@pytest.mark.os_agnostic
def test_a_port_connector_is_decoded() -> None:
    ports = _rows(decode_smbios(_port(0x800, "J1A1", "Ethernet", 0x1F) + _END, "3.1"), "port_connectors")
    assert ports == [
        {
            "internal_reference": "J1A1",
            "internal_connector_type": 0x16,
            "external_reference": "Ethernet",
            "external_connector_type": 0x0B,
            "port_type": 0x1F,
        }
    ]


@pytest.mark.os_agnostic
def test_two_readings_pair_port_connectors_by_their_designators() -> None:
    # Same port type on both, so only the designators can tell the two ports apart.
    a, c = _port(0x800, "J1A1", "LAN 1", 0x1F), _port(0x801, "J2A1", "LAN 2", 0x1F)
    meta: JsonValue = {"schema_version": SCHEMA_VERSION}
    first: JsonValue = decode_smbios(a + c + _END, "3.1")
    second: JsonValue = decode_smbios(c + a + _END, "3.1")
    rows = compare_readings({"meta": meta, "smbios": first}, {"meta": meta, "smbios": second}).rows
    port_rows = [r for r in rows if r.path.startswith("smbios.port_connectors")]
    assert port_rows
    assert {r.status for r in port_rows} == {FieldStatus.SAME}


@pytest.mark.os_agnostic
def test_system_boot_status_and_its_additional_data() -> None:
    plain = decode_smbios(structure(32, 0x2000, 0x0B, {}, []) + _END, "3.1")["system_boot"]
    assert plain == {"boot_status": 0, "boot_status_data_hex": ""}
    extra = structure(32, 0x2000, 0x0D, {0x0A: b(7), 0x0B: b(0xAB), 0x0C: b(0xCD)}, [])
    assert decode_smbios(extra + _END, "3.1")["system_boot"] == {"boot_status": 7, "boot_status_data_hex": "abcd"}


@pytest.mark.os_agnostic
def test_a_table_without_system_boot_records_none() -> None:
    assert decode_smbios(_END, "3.1")["system_boot"] is None


@pytest.mark.os_agnostic
def test_a_tpm_device_is_decoded() -> None:
    tpm = _rows(decode_smbios(_tpm(b"IFX\0") + _END, "3.1"), "tpm_devices")
    assert tpm == [
        {
            "vendor_id": "IFX",
            "vendor_id_hex": "49465800",
            "spec_major": 2,
            "spec_minor": 0,
            "firmware_version_1": _TPM_FIRMWARE_1,
            "firmware_version_2": _TPM_FIRMWARE_2,
            "description": "TPM 2.0",
            "characteristics": _TPM_CHARACTERISTICS,
            "oem_defined": _TPM_OEM,
        }
    ]


@pytest.mark.os_agnostic
def test_a_tpm_vendor_id_shows_unprintable_bytes_as_dots_and_keeps_them_in_hex() -> None:
    tpm = _rows(decode_smbios(_tpm(b"A\x01\xffB") + _END, "3.1"), "tpm_devices")[0]
    assert (tpm["vendor_id"], tpm["vendor_id_hex"]) == ("A..B", "4101ff42")


@pytest.mark.os_agnostic
def test_a_tpm_structure_ending_before_its_oem_field_records_none_there() -> None:
    # dmidecode accepts a type 43 of 1Bh bytes, though DSP0134 states 1Fh.
    tpm = _rows(decode_smbios(_tpm(b"IFX\0", length=0x1B) + _END, "3.1"), "tpm_devices")[0]
    assert (tpm["characteristics"], tpm["oem_defined"]) == (_TPM_CHARACTERISTICS, None)
