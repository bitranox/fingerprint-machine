"""Read ``/etc/fstab`` and ``/etc/crypttab`` into the ``disks`` section.

Contents:
    * :func:`read_fstab` - ``disks.fstab``, the mount lines and what each refers to.
    * :func:`read_crypttab` - ``disks.crypttab``, the encrypted volumes and their devices.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.mounts import parse_crypttab, parse_fstab
from .linux_files import optional_text

if TYPE_CHECKING:
    from ..domain.json_types import JsonValue
    from .machine_ports import LinuxSource


def read_fstab(src: LinuxSource) -> JsonValue:
    """Return each fstab line, or None when the machine has no ``/etc/fstab``."""
    text = optional_text(src, "/etc/fstab")
    if text is None:
        return None
    entries: list[JsonValue] = [entry.as_json() for entry in parse_fstab(text)]
    return entries


def read_crypttab(src: LinuxSource) -> JsonValue:
    """Return each crypttab line, or None when the machine has no ``/etc/crypttab``.

    The key file is recorded as the path the line names; it is never opened.
    """
    text = optional_text(src, "/etc/crypttab")
    if text is None:
        return None
    entries: list[JsonValue] = [entry.as_json() for entry in parse_crypttab(text)]
    return entries


__all__ = ["read_crypttab", "read_fstab"]
