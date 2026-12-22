"""Decode a raw SMBIOS structure table (DMTF DSP0134) into JSON.

Windows hands out the firmware's SMBIOS table as one block of bytes
(``GetSystemFirmwareTable('RSMB')``). WMI's own classes expose only part of it: no OEM strings (type 11),
no slots (type 9), no onboard devices (type 41), and on older builds not even the system family
or SKU. This module reads the block itself, so every structure is kept, and the types that carry
identity or device numbers are decoded field by field.

Every decoder reads with bounds-checked helpers: a structure shorter than its type's current
length (an older SMBIOS version, or a firmware that leaves fields out) yields None for the missing
fields rather than raising.

Contents:
    * :class:`SmbiosType` - the structure types decoded here.
    * :class:`SmbiosStructure` - one structure with bounds-checked field readers.
    * :func:`parse_smbios_structures` - split a table into its structures.
    * :func:`decode_smbios` - the whole table as JSON.
    * :class:`RawSmbios` - a structure table and the SMBIOS version it was written to.
    * :func:`split_raw_smbios` - the table and version from Windows' RawSMBIOSData block.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Final, NamedTuple

from .chid import chid_inputs_from_structures, computer_hardware_ids
from .windows_guid import windows_guid

if TYPE_CHECKING:
    from collections.abc import Callable

    from .json_types import JsonObject, JsonValue

# Every structure starts with a 4-byte header: type, length, handle.
_HEADER = 4
_UUID_BYTES = 16
# Type 4 offset 08h: the CPUID signature and feature flags, 8 bytes.
_CPUID_BYTES = 8
# Type 9/41 device/function byte: device in bits 7:3, function in bits 2:0.
_FUNCTION_BITS = 0x07
_DEVICE_SHIFT = 3
# Type 41 device type byte: bit 7 says enabled, bits 6:0 the type. Type 3's chassis type byte
# has the same layout, its bit 7 meaning "chassis lock present".
_ENABLED_BIT = 0x80
_TYPE_BITS = 0x7F
_CHASSIS_LOCK_BIT = 0x80
# Type 7 cache configuration word: level - 1 in bits 2:0, socketed bit 3, location bits 6:5,
# enabled bit 7, operational mode bits 9:8.
_CACHE_LEVEL_BITS = 0x07
_CACHE_SOCKETED_BIT = 0x08
_CACHE_LOCATION_SHIFT = 5
_CACHE_MODE_SHIFT = 8
_TWO_BITS = 0x03
# A type 4 Lx cache handle of FFFFh names no cache (DSP0134 7.5, 2.3+): recorded as None so no
# row joins a cache that does not exist.
_NO_HANDLE = 0xFFFF
# Type 32: the boot status byte, then any additional data to the end of the structure.
_BOOT_STATUS = 0x0A
# Type 43: the TCG vendor id, 4 ASCII bytes padded with NUL. Bytes outside printable ASCII show
# as "." (as dmidecode prints them, so the two agree); the hex beside keeps the exact bytes.
_TPM_VENDOR = slice(0x04, 0x08)
_PRINTABLE = range(0x20, 0x7F)
# The little-endian integer widths the field readers decode, compiled once.
_U16: Final = struct.Struct("<H")
_U32: Final = struct.Struct("<I")
_U64: Final = struct.Struct("<Q")


class SmbiosType(IntEnum):
    """The SMBIOS structure types decoded field by field (DSP0134 section 7)."""

    BIOS = 0
    SYSTEM = 1
    BOARD = 2
    CHASSIS = 3
    PROCESSOR = 4
    CACHE = 7
    PORT_CONNECTOR = 8
    SYSTEM_SLOTS = 9
    OEM_STRINGS = 11
    PHYSICAL_MEMORY_ARRAY = 16
    MEMORY_DEVICE = 17
    MEMORY_ARRAY_MAPPED_ADDRESS = 19
    SYSTEM_BOOT = 32
    ONBOARD_DEVICES_EXTENDED = 41
    TPM_DEVICE = 43
    END_OF_TABLE = 127


@dataclass(frozen=True)
class SmbiosStructure:
    """One SMBIOS structure: its type, the formatted area and its string set (1-based)."""

    type: int
    handle: int
    formatted: bytes
    strings: tuple[str, ...]

    def string(self, offset: int) -> str | None:
        """Return the string the byte at ``offset`` points to, or None when absent or 0.

        Examples:
            >>> s = SmbiosStructure(1, 0, bytes([1, 4, 0, 0, 1, 2]), ("A",))
            >>> s.string(4), s.string(5), s.string(9)
            ('A', None, None)
        """
        index = self.byte(offset)
        if not index or index > len(self.strings):
            return None
        return self.strings[index - 1]

    def byte(self, offset: int) -> int | None:
        """Return the byte at ``offset`` of the formatted area, or None past its end."""
        return self.formatted[offset] if offset < len(self.formatted) else None

    def word(self, offset: int) -> int | None:
        """Return the little-endian u16 at ``offset``, or None past the formatted area's end."""
        return self._unpack(_U16, offset)

    def dword(self, offset: int) -> int | None:
        """Return the little-endian u32 at ``offset``, or None past the formatted area's end."""
        return self._unpack(_U32, offset)

    def qword(self, offset: int) -> int | None:
        """Return the little-endian u64 at ``offset``, or None past the formatted area's end."""
        return self._unpack(_U64, offset)

    def _unpack(self, layout: struct.Struct, offset: int) -> int | None:
        if offset + layout.size > len(self.formatted):
            return None
        return int(layout.unpack_from(self.formatted, offset)[0])


def parse_smbios_structures(table: bytes) -> list[SmbiosStructure]:
    """Split a raw SMBIOS structure table into its structures, stopping at type 127.

    A structure whose length runs past the table, or whose string set has no terminator, ends
    the walk: what came before it is kept.

    Examples:
        >>> t = bytes([1, 4, 0, 0]) + b"A\\0\\0" + bytes([127, 4, 1, 0]) + b"\\0\\0"
        >>> [s.type for s in parse_smbios_structures(t)], parse_smbios_structures(t)[0].strings
        ([1, 127], ('A',))
        >>> parse_smbios_structures(bytes([1, 40, 0, 0]))
        []
    """
    out: list[SmbiosStructure] = []
    pos = 0
    while pos + _HEADER <= len(table):
        parsed = _structure_at(table, pos)
        if parsed is None:
            break
        pos = parsed.next_pos
        out.append(parsed.structure)
        if parsed.structure.type == SmbiosType.END_OF_TABLE:
            break
    return out


class _Parsed(NamedTuple):
    """One structure read from the table, and the offset where the next one starts."""

    structure: SmbiosStructure
    next_pos: int


def _structure_at(table: bytes, pos: int) -> _Parsed | None:
    stype, length = table[pos], table[pos + 1]
    if length < _HEADER or pos + length > len(table):
        return None
    end = table.find(b"\0\0", pos + length)
    if end < 0:
        return None
    raw = table[pos + length : end]
    strings = tuple(s.decode("latin-1") for s in raw.split(b"\0")) if raw else ()
    handle = int(_U16.unpack_from(table, pos + 2)[0])
    return _Parsed(structure=SmbiosStructure(stype, handle, table[pos : pos + length], strings), next_pos=end + 2)


def _smbios_uuid(raw: bytes) -> str | None:
    # SMBIOS 2.6+: the first three fields are little-endian, the rest as stored. All-zero means
    # "not set", all-FF "not present" (DSP0134 7.2.1).
    if len(raw) != _UUID_BYTES or raw in (b"\0" * _UUID_BYTES, b"\xff" * _UUID_BYTES):
        return None
    return windows_guid(raw)


def _bus_location(s: SmbiosStructure, segment: int, bus: int, devfn: int) -> JsonObject:
    raw = s.byte(devfn)
    return {
        "segment": s.word(segment),
        "bus": s.byte(bus),
        "device": raw >> _DEVICE_SHIFT if raw is not None else None,
        "function": raw & _FUNCTION_BITS if raw is not None else None,
    }


def _type0(s: SmbiosStructure) -> JsonObject:
    major, minor = s.byte(0x14), s.byte(0x15)
    return {
        "vendor": s.string(0x04),
        "version": s.string(0x05),
        "starting_segment": s.word(0x06),
        "release_date": s.string(0x08),
        "rom_size_64k": s.byte(0x09),
        "characteristics": s.qword(0x0A),
        "bios_revision": f"{major}.{minor}" if major is not None and minor is not None else None,
    }


def _type1(s: SmbiosStructure) -> JsonObject:
    return {
        "manufacturer": s.string(0x04),
        "product": s.string(0x05),
        "version": s.string(0x06),
        "serial": s.string(0x07),
        "uuid": _smbios_uuid(s.formatted[0x08:0x18]),
        "wakeup_type": s.byte(0x18),
        "sku": s.string(0x19),
        "family": s.string(0x1A),
    }


def _type2(s: SmbiosStructure) -> JsonObject:
    return {
        "manufacturer": s.string(0x04),
        "product": s.string(0x05),
        "version": s.string(0x06),
        "serial": s.string(0x07),
        "asset_tag": s.string(0x08),
        "feature_flags": s.byte(0x09),
        "location_in_chassis": s.string(0x0A),
        "board_type": s.byte(0x0D),
    }


def _type3(s: SmbiosStructure) -> JsonObject:
    chassis = s.byte(0x05)
    return {
        "manufacturer": s.string(0x04),
        "type": chassis & _TYPE_BITS if chassis is not None else None,
        "lock_present": bool(chassis & _CHASSIS_LOCK_BIT) if chassis is not None else None,
        "version": s.string(0x06),
        "serial": s.string(0x07),
        "asset_tag": s.string(0x08),
        "bootup_state": s.byte(0x09),
        "oem_defined": s.dword(0x0D),
    }


def _type4(s: SmbiosStructure) -> JsonObject:
    cpuid = s.formatted[0x08:0x10]
    return {
        "socket": s.string(0x04),
        "processor_type": s.byte(0x05),
        "family": s.byte(0x06),
        "manufacturer": s.string(0x07),
        "processor_id": cpuid[::-1].hex().upper() if len(cpuid) == _CPUID_BYTES else None,
        "version": s.string(0x10),
        "max_speed_mhz": s.word(0x14),
        "current_speed_mhz": s.word(0x16),
        "status": s.byte(0x18),
        "serial": s.string(0x20),
        "asset_tag": s.string(0x21),
        "part_number": s.string(0x22),
        "core_count": s.byte(0x23),
        "core_enabled": s.byte(0x24),
        "thread_count": s.byte(0x25),
        "characteristics": s.word(0x26),
        "l1_cache_handle": _handle(s.word(0x1A)),
        "l2_cache_handle": _handle(s.word(0x1C)),
        "l3_cache_handle": _handle(s.word(0x1E)),
    }


def _handle(value: int | None) -> int | None:
    return None if value is None or value == _NO_HANDLE else value


def _type7(s: SmbiosStructure) -> JsonObject:
    config = s.word(0x05)
    return {
        "handle": s.handle,
        "socket": s.string(0x04),
        "level": (config & _CACHE_LEVEL_BITS) + 1 if config is not None else None,
        "socketed": bool(config & _CACHE_SOCKETED_BIT) if config is not None else None,
        "location": (config >> _CACHE_LOCATION_SHIFT) & _TWO_BITS if config is not None else None,
        "enabled": bool(config & _ENABLED_BIT) if config is not None else None,
        "operational_mode": (config >> _CACHE_MODE_SHIFT) & _TWO_BITS if config is not None else None,
        "maximum_size_raw": s.word(0x07),
        "installed_size_raw": s.word(0x09),
        "supported_sram_type": s.word(0x0B),
        "current_sram_type": s.word(0x0D),
        "speed_ns": s.byte(0x0F),
        "error_correction": s.byte(0x10),
        "system_cache_type": s.byte(0x11),
        "associativity": s.byte(0x12),
        "maximum_size_2_raw": s.dword(0x13),
        "installed_size_2_raw": s.dword(0x17),
    }


def _type8(s: SmbiosStructure) -> JsonObject:
    return {
        "internal_reference": s.string(0x04),
        "internal_connector_type": s.byte(0x05),
        "external_reference": s.string(0x06),
        "external_connector_type": s.byte(0x07),
        "port_type": s.byte(0x08),
    }


def _type32(s: SmbiosStructure) -> JsonObject:
    return {
        "boot_status": s.byte(_BOOT_STATUS),
        "boot_status_data_hex": s.formatted[_BOOT_STATUS + 1 :].hex(),
    }


def _tpm_vendor(raw: bytes) -> str | None:
    if len(raw) != _TPM_VENDOR.stop - _TPM_VENDOR.start:
        return None
    text = raw.split(b"\0", 1)[0]
    return "".join(chr(c) if c in _PRINTABLE else "." for c in text)


def _type43(s: SmbiosStructure) -> JsonObject:
    vendor = s.formatted[_TPM_VENDOR]
    return {
        "vendor_id": _tpm_vendor(vendor),
        "vendor_id_hex": vendor.hex() if len(vendor) == _TPM_VENDOR.stop - _TPM_VENDOR.start else None,
        "spec_major": s.byte(0x08),
        "spec_minor": s.byte(0x09),
        "firmware_version_1": s.dword(0x0A),
        "firmware_version_2": s.dword(0x0E),
        "description": s.string(0x12),
        "characteristics": s.qword(0x13),
        "oem_defined": s.dword(0x1B),
    }


def _type9(s: SmbiosStructure) -> JsonObject:
    return {
        "designation": s.string(0x04),
        "slot_type": s.byte(0x05),
        "data_bus_width": s.byte(0x06),
        "current_usage": s.byte(0x07),
        "slot_length": s.byte(0x08),
        "slot_id": s.word(0x09),
        "characteristics_1": s.byte(0x0B),
        "characteristics_2": s.byte(0x0C),
        **_bus_location(s, 0x0D, 0x0F, 0x10),
    }


def _type16(s: SmbiosStructure) -> JsonObject:
    return {
        "location": s.byte(0x04),
        "use": s.byte(0x05),
        "error_correction": s.byte(0x06),
        "maximum_capacity_kib": s.dword(0x07),
        "memory_devices": s.word(0x0D),
        "extended_maximum_capacity_bytes": s.qword(0x0F),
    }


def _type17(s: SmbiosStructure) -> JsonObject:
    return {
        "locator": s.string(0x10),
        "bank": s.string(0x11),
        "size_raw": s.word(0x0C),
        "form_factor": s.byte(0x0E),
        "memory_type": s.byte(0x12),
        "speed_mts": s.word(0x15),
        "manufacturer": s.string(0x17),
        "serial": s.string(0x18),
        "asset_tag": s.string(0x19),
        "part_number": s.string(0x1A),
        "extended_size_mib": s.dword(0x1C),
        "configured_speed_mts": s.word(0x20),
    }


def _type19(s: SmbiosStructure) -> JsonObject:
    return {
        "starting_address_kib": s.dword(0x04),
        "ending_address_kib": s.dword(0x08),
        "memory_array_handle": s.word(0x0C),
        "partition_width": s.byte(0x0E),
        "extended_starting_address": s.qword(0x0F),
        "extended_ending_address": s.qword(0x17),
    }


def _type41(s: SmbiosStructure) -> JsonObject:
    raw = s.byte(0x05)
    return {
        "reference_designation": s.string(0x04),
        "device_type": raw & _TYPE_BITS if raw is not None else None,
        "enabled": bool(raw & _ENABLED_BIT) if raw is not None else None,
        "device_type_instance": s.byte(0x06),
        **_bus_location(s, 0x07, 0x09, 0x0A),
    }


def _raw(s: SmbiosStructure) -> JsonObject:
    return {
        "type": s.type,
        "handle": s.handle,
        "length": len(s.formatted),
        "formatted_hex": s.formatted.hex(),
        "strings": list(s.strings),
    }


# One decoder per type that is returned as a list (a machine may carry several of each).
class _Decoder(NamedTuple):
    """The reading key one structure type is decoded under, and its decoder."""

    key: str
    structure_type: SmbiosType
    decode: Callable[[SmbiosStructure], JsonObject]


_LIST_DECODERS: Final[tuple[_Decoder, ...]] = (
    _Decoder(key="cpu", structure_type=SmbiosType.PROCESSOR, decode=_type4),
    _Decoder(key="caches", structure_type=SmbiosType.CACHE, decode=_type7),
    _Decoder(key="port_connectors", structure_type=SmbiosType.PORT_CONNECTOR, decode=_type8),
    _Decoder(key="slots", structure_type=SmbiosType.SYSTEM_SLOTS, decode=_type9),
    _Decoder(key="memory_arrays", structure_type=SmbiosType.PHYSICAL_MEMORY_ARRAY, decode=_type16),
    _Decoder(key="memory", structure_type=SmbiosType.MEMORY_DEVICE, decode=_type17),
    _Decoder(key="memory_mapped", structure_type=SmbiosType.MEMORY_ARRAY_MAPPED_ADDRESS, decode=_type19),
    _Decoder(key="onboard_devices", structure_type=SmbiosType.ONBOARD_DEVICES_EXTENDED, decode=_type41),
    _Decoder(key="tpm_devices", structure_type=SmbiosType.TPM_DEVICE, decode=_type43),
)
# The types the specification allows once: the first structure is decoded.
_SINGLE_DECODERS: Final[tuple[_Decoder, ...]] = (
    _Decoder(key="bios", structure_type=SmbiosType.BIOS, decode=_type0),
    _Decoder(key="system", structure_type=SmbiosType.SYSTEM, decode=_type1),
    _Decoder(key="board", structure_type=SmbiosType.BOARD, decode=_type2),
    _Decoder(key="chassis", structure_type=SmbiosType.CHASSIS, decode=_type3),
    _Decoder(key="system_boot", structure_type=SmbiosType.SYSTEM_BOOT, decode=_type32),
)


def decode_smbios(table: bytes, version: str) -> JsonObject:
    """Decode the whole table: every structure raw, the identity-bearing types field by field.

    Args:
        table: the raw structure table (what follows the RSMB header, see :func:`split_raw_smbios`).
        version: the SMBIOS version Windows reports, e.g. ``"3.1"``.

    Returns:
        ``version``, ``type_counts``, one key per decoded type, ``oem_strings``, the computer
        hardware ids under ``chids`` (:func:`~.chid.computer_hardware_ids`), every structure under
        ``structures`` and the whole table as ``raw_hex``.

    Examples:
        >>> t = bytes([1, 0x1B, 0, 0]) + bytes(0x17) + b"\\0\\0" + bytes([127, 4, 1, 0]) + b"\\0\\0"
        >>> d = decode_smbios(t, "3.1")
        >>> d["type_counts"], d["system"]["uuid"], len(d["structures"])
        ({'1': 1, '127': 1}, None, 2)
    """
    structures = parse_smbios_structures(table)
    by_type: dict[int, list[SmbiosStructure]] = {}
    for st in structures:
        by_type.setdefault(st.type, []).append(st)
    decoded: JsonObject = {
        "version": version,
        "type_counts": {str(t): len(v) for t, v in sorted(by_type.items())},
    }
    for single in _SINGLE_DECODERS:
        found = by_type.get(single.structure_type)
        decoded[single.key] = single.decode(found[0]) if found else None
    for listed in _LIST_DECODERS:
        items: list[JsonValue] = [listed.decode(s) for s in by_type.get(listed.structure_type, [])]
        decoded[listed.key] = items
    oem: list[JsonValue] = [x for s in by_type.get(SmbiosType.OEM_STRINGS, []) for x in s.strings]
    decoded["oem_strings"] = oem
    decoded["chids"] = computer_hardware_ids(chid_inputs_from_structures(structures))
    raw: list[JsonValue] = [_raw(s) for s in structures]
    decoded["structures"] = raw
    decoded["raw_hex"] = table.hex()
    return decoded


# GetSystemFirmwareTable('RSMB') returns RawSMBIOSData: Used20CallingMethod, major, minor,
# DmiRevision (one byte each), Length (u32), then the structure table.
_RAW_SMBIOS_HEADER = struct.Struct("<BBBBI")


class RawSmbios(NamedTuple):
    """A firmware's SMBIOS structure table and the SMBIOS version, e.g. ``"3.1"``."""

    table: bytes
    version: str


def split_raw_smbios(raw: bytes) -> RawSmbios:
    """Return the structure table and the SMBIOS version from a RawSMBIOSData block.

    Raises:
        ValueError: the block is shorter than its header or than the length it states.

    Examples:
        >>> split_raw_smbios(bytes([0, 3, 1, 0]) + (3).to_bytes(4, "little") + b"abc")
        RawSmbios(table=b'abc', version='3.1')
        >>> split_raw_smbios(b"\\0")
        Traceback (most recent call last):
        ...
        ValueError: RawSMBIOSData is 1 bytes, shorter than its 8-byte header
    """
    if len(raw) < _RAW_SMBIOS_HEADER.size:
        msg = f"RawSMBIOSData is {len(raw)} bytes, shorter than its {_RAW_SMBIOS_HEADER.size}-byte header"
        raise ValueError(msg)
    _method, major, minor, _dmi, length = _RAW_SMBIOS_HEADER.unpack_from(raw)
    table = raw[_RAW_SMBIOS_HEADER.size : _RAW_SMBIOS_HEADER.size + length]
    if len(table) != length:
        msg = f"RawSMBIOSData states {length} table bytes, holds {len(table)}"
        raise ValueError(msg)
    return RawSmbios(table=table, version=f"{major}.{minor}")


__all__ = ["RawSmbios", "SmbiosStructure", "SmbiosType", "decode_smbios", "parse_smbios_structures", "split_raw_smbios"]
