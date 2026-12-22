"""The Windows mount manager's record of which partition a drive letter or volume belongs to.

``HKLM\\SYSTEM\\MountedDevices`` holds one binary value per drive letter (``\\DosDevices\\C:``) and
per volume (``\\??\\Volume{...}``). Its data names the partition the way the mount manager found
it, in one of three shapes:

* 12 bytes: an MBR disk - the disk signature (u32, little-endian) and the partition's byte offset
  on the disk (u64, little-endian).
* 24 bytes starting ``DMIO:ID:``: a GPT disk - the partition's GUID, stored in the byte order of
  a Windows ``GUID`` structure (``uuid.UUID(bytes_le=...)``).
* UTF-16-LE text starting ``\\??\\`` or ``_??_``: a device path (a CD drive, a removable volume).

Anything else is kept as hex, never guessed at. A moved VM whose disks were rebuilt or re-signed
keeps the letters' old identities here, which is what makes Windows hand out new letters.

Contents:
    * :func:`decode_mounted_device` - one value's data as a reading records it.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Final

from .windows_guid import windows_guid

if TYPE_CHECKING:
    from .json_types import JsonObject

_MBR_BYTES: Final = 12
_GPT_MARK: Final = b"DMIO:ID:"
_GPT_BYTES: Final = len(_GPT_MARK) + 16
# The two spellings of the NT object-manager prefix a device path starts with.
_PATH_PREFIXES: Final = ("\\??\\", "_??_")


def _device_path(data: bytes) -> str | None:
    """The data as a device path, or None when it is not UTF-16-LE text starting with the prefix."""
    if len(data) % 2:
        return None
    try:
        text = data.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return text if text.startswith(_PATH_PREFIXES) else None


def decode_mounted_device(data: bytes) -> JsonObject:
    """Return one ``MountedDevices`` value's data as a reading records it.

    Examples:
        >>> import uuid
        >>> decode_mounted_device(b"DMIO:ID:" + uuid.UUID("0A1B2C3D-0000-4000-8000-000000000001").bytes_le)
        {'kind': 'gpt', 'partition_guid': '0A1B2C3D-0000-4000-8000-000000000001'}
        >>> decode_mounted_device(struct.pack("<IQ", 0x0A1B2C3D, 1048576))
        {'kind': 'mbr', 'disk_signature': '0x0A1B2C3D', 'partition_offset': 1048576}
        >>> decode_mounted_device(b"\\x01\\x02")
        {'kind': 'unknown', 'hex': '0102'}
    """
    if len(data) == _GPT_BYTES and data.startswith(_GPT_MARK):
        return {"kind": "gpt", "partition_guid": windows_guid(data[len(_GPT_MARK) :])}
    if len(data) == _MBR_BYTES:
        signature, offset = struct.unpack("<IQ", data)
        return {"kind": "mbr", "disk_signature": f"0x{signature:08X}", "partition_offset": offset}
    path = _device_path(data)
    if path is not None:
        return {"kind": "device_path", "path": path}
    return {"kind": "unknown", "hex": data.hex()}


__all__ = ["decode_mounted_device"]
