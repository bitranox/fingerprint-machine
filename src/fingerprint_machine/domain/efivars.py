"""UEFI variables as Linux exposes them under ``/sys/firmware/efi/efivars``.

Each file is named ``<Name>-<vendor GUID>`` and holds the variable's 32-bit attributes followed by
its data. The variables read here are one-byte flags: Secure Boot on (``SecureBoot``), setup mode
(``SetupMode``), and shim's MOK state (``MokSBStateRT``: present when Secure Boot validation was
turned off in shim).

Contents:
    * :class:`FirmwareType` - UEFI or BIOS.
    * :data:`EFI_GLOBAL`, :data:`SHIM_LOCK` - the vendor GUIDs.
    * :class:`EfiVariable` - the variables read here, each with its vendor GUID.
    * :data:`VARIABLE_GUIDS` - which vendor GUID each variable belongs to.
    * :func:`efivar_path` - the file a variable sits in.
    * :func:`decode_efivar_flag` - a one-byte flag variable.
"""

from __future__ import annotations

from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Mapping


class FirmwareType(StrEnum):
    """How the machine booted, spelled as Windows reports it."""

    UEFI = "UEFI"
    BIOS = "BIOS"


#: The UEFI global variable vendor GUID (SecureBoot, SetupMode).
EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
#: shim's vendor GUID (MokSBStateRT and the other MOK variables).
SHIM_LOCK = "605dab50-e046-4300-abb6-3dd810dd8b23"
EFIVARS = "/sys/firmware/efi/efivars"
_ATTRIBUTES = 4


class EfiVariable(StrEnum):
    """The UEFI variables read here, by name; each belongs to one vendor GUID."""

    SECURE_BOOT = "SecureBoot"
    SETUP_MODE = "SetupMode"
    MOK_SB_STATE_RT = "MokSBStateRT"
    MOK_LIST_RT = "MokListRT"

    @property
    def guid(self) -> str:
        """The vendor GUID the variable is defined under."""
        return VARIABLE_GUIDS[self]

    @property
    def file_name(self) -> str:
        """The variable's file name under :data:`EFIVARS`: ``<Name>-<vendor GUID>``.

        Example:
            >>> EfiVariable.MOK_SB_STATE_RT.file_name
            'MokSBStateRT-605dab50-e046-4300-abb6-3dd810dd8b23'
        """
        return f"{self.value}-{self.guid}"


#: The vendor GUID each variable in :class:`EfiVariable` is defined under.
VARIABLE_GUIDS: Final[Mapping[EfiVariable, str]] = MappingProxyType(
    {
        EfiVariable.SECURE_BOOT: EFI_GLOBAL,
        EfiVariable.SETUP_MODE: EFI_GLOBAL,
        EfiVariable.MOK_SB_STATE_RT: SHIM_LOCK,
        EfiVariable.MOK_LIST_RT: SHIM_LOCK,
    }
)


def efivar_path(variable: EfiVariable) -> str:
    """Return the path of one variable.

    Example:
        >>> efivar_path(EfiVariable.SECURE_BOOT)
        '/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'
    """
    return f"{EFIVARS}/{variable.file_name}"


def decode_efivar_flag(raw: bytes) -> bool:
    """Return a one-byte flag variable: True when its first data byte is 1.

    Raises:
        ValueError: the file holds the attributes and no data.

    Example:
        >>> decode_efivar_flag(b"\\x06\\0\\0\\0\\x01")
        True
    """
    if len(raw) <= _ATTRIBUTES:
        msg = f"efivar holds {len(raw)} bytes, no data after its 4-byte attributes"
        raise ValueError(msg)
    return raw[_ATTRIBUTES] == 1


__all__ = [
    "EFIVARS",
    "EFI_GLOBAL",
    "SHIM_LOCK",
    "VARIABLE_GUIDS",
    "EfiVariable",
    "FirmwareType",
    "decode_efivar_flag",
    "efivar_path",
]
