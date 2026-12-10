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
    * :func:`decode_efivar_file` - any variable file: its attributes and data.
    * :func:`variable_from_file_name` - the name and vendor GUID a file name holds.
"""

from __future__ import annotations

import re
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from .uefi_variables import FirmwareVariable, VariableId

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
# "<Name>-<vendor GUID>": a variable name may itself hold dashes, so the GUID is the 36 characters
# after the last-but-four dash, and is checked rather than assumed.
_FILE_NAME = re.compile(r"(?P<name>.+)-(?P<guid>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.I)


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


def decode_efivar_file(raw: bytes) -> FirmwareVariable | None:
    """Return a variable file's attributes (its first four bytes, little-endian) and data.

    efivarfs shows a variable that is being created, before the firmware committed it, as an
    empty file; that, and any file shorter than the attributes, is no variable (None).

    Example:
        >>> decode_efivar_file(b"\\x27\\0\\0\\0ab")
        FirmwareVariable(attributes=39, data=b'ab')
        >>> decode_efivar_file(b"") is None
        True
    """
    if len(raw) < _ATTRIBUTES:
        return None
    return FirmwareVariable(int.from_bytes(raw[:_ATTRIBUTES], "little"), raw[_ATTRIBUTES:])


def variable_from_file_name(file_name: str) -> VariableId:
    """Return the variable name and vendor GUID (lower case) a file under :data:`EFIVARS` is named by.

    Raises:
        ValueError: the name does not end in ``-<vendor GUID>``; it is not split by guessing.

    Example:
        >>> variable_from_file_name("Boot-Next-8BE4DF61-93CA-11D2-AA0D-00E098032B8C")
        VariableId(name='Boot-Next', guid='8be4df61-93ca-11d2-aa0d-00e098032b8c')
    """
    match = _FILE_NAME.fullmatch(file_name)
    if match is None:
        msg = f"{file_name!r} does not end in -<vendor GUID>"
        raise ValueError(msg)
    return VariableId(match["name"], match["guid"].lower())


__all__ = [
    "EFIVARS",
    "EFI_GLOBAL",
    "SHIM_LOCK",
    "VARIABLE_GUIDS",
    "EfiVariable",
    "FirmwareType",
    "decode_efivar_file",
    "decode_efivar_flag",
    "efivar_path",
    "variable_from_file_name",
]
