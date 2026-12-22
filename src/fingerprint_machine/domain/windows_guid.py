"""The text of a GUID stored in the byte order of a Windows ``GUID`` structure.

That layout keeps the first three fields little-endian and the rest as stored, unlike the
network byte order of RFC 9562. The boot configuration, the mount manager, the SMBIOS system UUID
and the VM Generation ID all store one this way, and a reading records each of them upper case.

Contents:
    * :func:`windows_guid` - the 16 bytes as an upper-case GUID string.
"""

from __future__ import annotations

import uuid


def windows_guid(raw: bytes) -> str:
    """Return the 16 bytes of a ``GUID`` structure as its upper-case string.

    Raises:
        ValueError: ``raw`` is not 16 bytes.

    Examples:
        >>> windows_guid(bytes.fromhex("d10058736802f5468d35cb557c6a3623"))
        '735800D1-0268-46F5-8D35-CB557C6A3623'
    """
    return str(uuid.UUID(bytes_le=raw)).upper()


__all__ = ["windows_guid"]
