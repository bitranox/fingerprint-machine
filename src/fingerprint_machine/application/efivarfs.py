"""What the Linux readers share about efivarfs: how the machine booted, and whether its variables show.

A machine that booted UEFI has ``/sys/firmware/efi``; its variables are files under
:data:`~fingerprint_machine.domain.efivars.EFIVARS` only once efivarfs is mounted there. An
empty directory on a UEFI boot means it is not mounted (common in a container), which is a
refusal, not "no variables": a UEFI machine always has some.

Contents:
    * :func:`firmware_type` - UEFI when ``/sys/firmware/efi`` exists, else BIOS.
    * :func:`efivar_names` - the variable file names, refusing when there are none.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.efivars import EFIVARS, FirmwareType
from ..domain.machine_errors import SourceError
from .linux_files import optional_dir

if TYPE_CHECKING:
    from .machine_ports import LinuxSource

_EFI = "/sys/firmware/efi"


def firmware_type(src: LinuxSource) -> FirmwareType:
    """Return UEFI when the kernel shows ``/sys/firmware/efi``, else BIOS."""
    return FirmwareType.UEFI if optional_dir(src, _EFI) else FirmwareType.BIOS


def efivar_names(src: LinuxSource) -> list[str]:
    """Return the variable file names under :data:`EFIVARS`, sorted.

    Raises:
        SourceError: there are none (efivarfs is not mounted here).
    """
    names = src.list_dir(EFIVARS)
    if not names:
        msg = f"{EFIVARS}: no UEFI variables visible (efivarfs is not mounted)"
        raise SourceError(msg)
    return names


__all__ = ["efivar_names", "firmware_type"]
