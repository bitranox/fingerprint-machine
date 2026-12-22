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
    from collections.abc import Callable, Sequence

    from ..domain.json_types import JsonValue
    from ..domain.mounts import CrypttabEntry, FstabEntry, Malformed
    from .machine_ports import LinuxSource


def _rows(
    src: LinuxSource, path: str, parse: Callable[[str], Sequence[FstabEntry | CrypttabEntry | Malformed]]
) -> JsonValue:
    text = optional_text(src, path)
    return None if text is None else [entry.as_json() for entry in parse(text)]


def read_fstab(src: LinuxSource) -> JsonValue:
    """Return each fstab line, or None when the machine has no ``/etc/fstab``."""
    return _rows(src, "/etc/fstab", parse_fstab)


def read_crypttab(src: LinuxSource) -> JsonValue:
    """Return each crypttab line, or None when the machine has no ``/etc/crypttab``.

    The key file is recorded as the path the line names; it is never opened.
    """
    return _rows(src, "/etc/crypttab", parse_crypttab)


__all__ = ["read_crypttab", "read_fstab"]
