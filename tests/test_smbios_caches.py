"""SMBIOS type 7 (Cache Information) and the cache handles a type 4 processor names (DSP0134 7.5, 7.8)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from machine_builder import b, d, structure, w

from fingerprint_machine.domain.compare import FieldStatus, compare_readings
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.smbios import decode_smbios

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_END = structure(127, 0xFEFF, 0x04, {}, [])
# Level 3 (bits 2:0 = 2), not socketed, location 2 (reserved), enabled, operational mode 1: location
# and mode differ so a decoder reading one from the other's bits is caught.
_CONFIG = (1 << 8) | 0x80 | (2 << 5) | 2


def _cache(handle: int, *, length: int = 0x1B, config: int = _CONFIG) -> bytes:
    fields = {
        0x04: b(1),
        0x05: w(config),
        0x07: w(0x8200),
        0x09: w(0x8100),
        0x0B: w(0x0020),
        0x0D: w(0x0002),
        0x0F: b(5),
        0x10: b(6),
        0x11: b(5),
        0x12: b(8),
        0x13: d(0x8000_0200),
        0x17: d(0x8000_0100),
    }
    return structure(7, handle, length, {k: v for k, v in fields.items() if k < length}, ["L3-Cache"])


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("bits", "socketed", "enabled"),
    [(0x00, False, False), (0x08, True, False), (0x80, False, True), (0x88, True, True)],
)
def test_the_socketed_and_enabled_bits_are_read_apart(bits: int, socketed: bool, enabled: bool) -> None:
    (cache,) = _rows(decode_smbios(_cache(0x0010, config=(1 << 8) | 2 | bits) + _END, "3.1"), "caches")
    assert (cache["socketed"], cache["enabled"]) == (socketed, enabled)
    assert (cache["level"], cache["operational_mode"]) == (3, 1)


def _cpu(l1: int, l2: int, l3: int) -> bytes:
    return structure(4, 0x0400, 0x2A, {0x04: b(1), 0x1A: w(l1), 0x1C: w(l2), 0x1E: w(l3)}, ["CPU 0"])


def _rows(decoded: JsonObject, key: str) -> list[JsonObject]:
    rows = decoded[key]
    assert isinstance(rows, list)
    return [row for row in rows if isinstance(row, dict)]


@pytest.mark.os_agnostic
def test_a_cache_structure_is_decoded_with_its_handle() -> None:
    decoded = decode_smbios(_cache(0x0010) + _END, "3.1")
    assert _rows(decoded, "caches") == [
        {
            "handle": 0x10,
            "socket": "L3-Cache",
            "level": 3,
            "socketed": False,
            "location": 2,
            "enabled": True,
            "operational_mode": 1,
            "maximum_size_raw": 0x8200,
            "installed_size_raw": 0x8100,
            "supported_sram_type": 0x20,
            "current_sram_type": 0x02,
            "speed_ns": 5,
            "error_correction": 6,
            "system_cache_type": 5,
            "associativity": 8,
            "maximum_size_2_raw": 0x8000_0200,
            "installed_size_2_raw": 0x8000_0100,
        }
    ]


@pytest.mark.os_agnostic
def test_a_version_2_0_cache_has_no_later_fields() -> None:
    cache = _rows(decode_smbios(_cache(0x0010, length=0x0F) + _END, "2.0"), "caches")[0]
    later = ("speed_ns", "error_correction", "system_cache_type", "associativity")
    assert [cache[k] for k in (*later, "maximum_size_2_raw", "installed_size_2_raw")] == [None] * 6
    assert cache["supported_sram_type"] == 0x20


@pytest.mark.os_agnostic
def test_a_processor_names_its_caches_by_handle_and_ffff_names_none() -> None:
    cpu = _rows(decode_smbios(_cpu(0x0010, 0x0011, 0xFFFF) + _END, "3.1"), "cpu")[0]
    assert (cpu["l1_cache_handle"], cpu["l2_cache_handle"], cpu["l3_cache_handle"]) == (16, 17, None)


@pytest.mark.os_agnostic
def test_a_processor_too_short_for_cache_handles_records_none() -> None:
    cpu = _rows(decode_smbios(structure(4, 0x0400, 0x1A, {}, []) + _END, "2.0"), "cpu")[0]
    assert (cpu["l1_cache_handle"], cpu["l2_cache_handle"], cpu["l3_cache_handle"]) == (None, None, None)


@pytest.mark.os_agnostic
def test_two_readings_pair_their_caches_by_handle_not_by_position() -> None:
    first = decode_smbios(_cache(0x10, config=0x80) + _cache(0x11, config=0x82) + _END, "3.1")
    second = decode_smbios(_cache(0x11, config=0x82) + _cache(0x10, config=0x80) + _END, "3.1")
    meta: JsonValue = {"schema_version": SCHEMA_VERSION}
    rows = compare_readings({"meta": meta, "smbios": first}, {"meta": meta, "smbios": second}).rows
    cache_rows = [r for r in rows if r.path.startswith("smbios.caches")]
    assert cache_rows
    assert {r.status for r in cache_rows} == {FieldStatus.SAME}
