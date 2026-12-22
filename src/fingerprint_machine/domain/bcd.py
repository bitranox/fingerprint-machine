"""Device elements of the Windows boot configuration (BCD): which disk and partition Windows boots.

The system BCD store is a registry hive mounted at ``HKLM\\BCD00000000``. Each object (the boot
manager, a Windows loader, the memory test, the recovery environment) is a subkey of ``Objects``
named by its GUID, and each element is a subkey of the object's ``Elements`` named by its 8-digit
hex id, its data in the value ``Element``. Bits 24-27 of the id give the element's format; format
1 is a device, stored as a binary blob.

A partition device on a GPT disk is 88 bytes (layout measured on a Windows 11 test VM, its
partition GUID matching the ``DMIO:ID:`` entries of ``MountedDevices``):

* 0-15: the GUID of an options object, all zero for a plain partition;
* 16: u32 device type (6 = partition), 20: u32 flags, 24: u32 size of what follows;
* 32-47: the partition GUID, 48: u32 partition style (0 = GPT), 56-71: the disk GUID
  (both in the byte order of a Windows ``GUID`` structure).

Only that shape is decoded, and only without an options object and without flags: the decoded row
has no place for either, so a partition device that carries one keeps all its bytes. It, MBR
partition devices (style 1) and the ramdisk devices the recovery environment uses (type 0 with an
options GUID) are kept as their type, flags, options GUID and hex, never guessed at.

Contents:
    * :func:`is_device_element` - whether an element id names a device element.
    * :func:`decode_bcd_device` - one device element's data as a reading records it.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Final

from .windows_guid import windows_guid

if TYPE_CHECKING:
    from .json_types import JsonObject

_DEVICE_FORMAT: Final = 1
_PARTITION: Final = 6
_GPT_STYLE: Final = 0
_HEADER_BYTES: Final = 32
# The disk GUID, the last field read, ends at byte 72.
_GPT_PARTITION_MIN_BYTES: Final = 72
_NO_OPTIONS: Final = bytes(16)


def is_device_element(element_id: str) -> bool:
    """Return whether the hex element id has the device format (bits 24-27 equal 1).

    Examples:
        >>> is_device_element("21000001"), is_device_element("12000004")
        (True, False)
    """
    return (int(element_id, 16) >> 24) & 0xF == _DEVICE_FORMAT


def _guid(data: bytes, offset: int) -> str:
    return windows_guid(data[offset : offset + 16])


def _is_plain_gpt_partition(blob: bytes, *, device_type: int, flags: int) -> bool:
    """Whether the decoded row can hold all this blob says: a GPT partition, no options, no flags."""
    if device_type != _PARTITION or flags or len(blob) < _GPT_PARTITION_MIN_BYTES:
        return False
    return blob[:16] == _NO_OPTIONS and struct.unpack_from("<I", blob, 48)[0] == _GPT_STYLE


def decode_bcd_device(blob: bytes) -> JsonObject:
    """Return one device element's data: a plain GPT partition decoded, anything else kept as hex.

    Examples:
        >>> import uuid
        >>> part, disk = uuid.UUID(int=1), uuid.UUID(int=2)
        >>> blob = bytes(16) + struct.pack("<IIII", 6, 0, 72, 0) + part.bytes_le + bytes(8) + disk.bytes_le + bytes(16)
        >>> decode_bcd_device(blob)["disk_guid"]
        '00000000-0000-0000-0000-000000000002'
        >>> decode_bcd_device(b"\\x01")
        {'device_type': None, 'flags': None, 'options': None, 'hex': '01'}
    """
    if len(blob) < _HEADER_BYTES:
        return {"device_type": None, "flags": None, "options": None, "hex": blob.hex()}
    device_type, flags = struct.unpack_from("<II", blob, 16)
    if _is_plain_gpt_partition(blob, device_type=device_type, flags=flags):
        return {"device": "partition", "style": "gpt", "partition_guid": _guid(blob, 32), "disk_guid": _guid(blob, 56)}
    options = None if blob[:16] == _NO_OPTIONS else _guid(blob, 0)
    return {"device_type": device_type, "flags": flags, "options": options, "hex": blob.hex()}


__all__ = ["decode_bcd_device", "is_device_element"]
