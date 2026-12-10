"""Compute Microsoft's computer hardware ids (CHIDs) from SMBIOS values.

Windows matches drivers and firmware updates to a machine by fifteen GUIDs, each a SHA-1 name-based
UUID (version 5) over a fixed combination of SMBIOS fields. Microsoft documents the combinations and
the fields (learn.microsoft.com, "Specifying hardware IDs for a computer") but not the namespace, the
text encoding, how a field is written, or what happens when one is missing. This module reproduces
the list Windows itself writes at boot (the registry value ``ComputerHardwareIds`` under
``HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation``), measured on Windows 11 build 26100
against fourteen SMBIOS tables that vary one rule each (the vectors in the test suite) and checked
on a physical machine (build 26300), where all ten listed ids matched:

* namespace ``70ffd812-4c7f-4c7d-0000-000000000000``, the fields joined by ``&``, hashed as UTF-16LE;
* a string's bytes are read one character each through Windows-1252, the ANSI code page of the
  machine measured (``0x80`` is the euro sign); whether Windows uses the system's ANSI code page or
  always 1252 is not measured, nor are the five bytes 1252 leaves undefined (taken here as the
  same code point, as Latin-1 reads them);
* only trailing spaces are cut. Leading spaces, tabs and vertical tabs at either end, and leading
  ``0`` characters all stay (fwupd, whose rules this module first followed, cuts all of them);
* a string with nothing left is missing, like a string index of 0, an absent structure or an offset
  past the structure;
* a missing Family is hashed as an empty string in HardwareID-00, -01, -03, -04 and -05, and a
  missing ProductName in -00, -01 and -02; any other missing field leaves out every CHID that
  needs it;
* BIOS major and minor release as two lower-case hex digits (``%02x``), leading zeros kept;
* the enclosure as the whole type-3 byte at 05h in lower-case hex (``%x``), the chassis-lock bit
  included, then its leading zeros cut (a byte of 0 gives an empty string).

Windows' own list never carries the five ids built on the baseboard (-03, -06, -08, -10, -13),
not on the VM and not on the physical machine, though both had a full type-2 structure. The
Microsoft tool ``ComputerHardwareIds.exe`` (WDK 10.0.26100) does compute them, and so does this
module, by the tool's rules (measured: they match it in all five baseboard variants), so that a
changed baseboard still changes an id. The reading names the ids Windows lists under
``listed_by_windows``. Elsewhere the tool agrees with the registry except for a missing
ProductName, where it lists none of -00 to -02; Windows' own list is followed there.

Contents:
    * :data:`CHID_NAMESPACE` - the namespace every CHID is derived in.
    * :data:`LISTED_BY_WINDOWS` - the key naming the ids Windows lists itself.
    * :class:`ChidField` - the SMBIOS values CHIDs combine.
    * :class:`ChidSource` - what a set of values was read from.
    * :data:`CHID_COMBINATIONS` - the fields of HardwareID-00 to HardwareID-14.
    * :class:`ChidInputs` - the normalised values one machine's CHIDs are computed from.
    * :func:`normalise_smbios_text` - an SMBIOS string as CHIDs hash it.
    * :func:`chid_inputs_from_structures` - the values from a decoded structure table.
    * :func:`chid_inputs_from_dmi_id` - the values from Linux ``/sys/class/dmi/id``.
    * :func:`chid` - one CHID from its joined values.
    * :func:`computer_hardware_ids` - all fifteen CHIDs as reading JSON.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from .json_types import JsonObject, JsonValue
    from .smbios import SmbiosStructure

#: The namespace every CHID is derived in, the one Windows and ``ComputerHardwareIds.exe`` use.
CHID_NAMESPACE: Final = uuid.UUID("70ffd812-4c7f-4c7d-0000-000000000000")

# Windows cuts trailing spaces only: a trailing tab or vertical tab stays (measured).
_TRAILING: Final = " "
_JOIN: Final = "&"
_BIOS, _SYSTEM, _BOARD, _CHASSIS = 0, 1, 2, 3
_LATIN1: Final = "latin-1"
# Windows-1252 differs from Latin-1 only in 80h-9Fh; Latin-1 then this table gives 1252 without
# failing on the five bytes 1252 leaves undefined (81h, 8Dh, 8Fh, 90h, 9Dh), which keep their code.
_CP1252_C1: Final = str.maketrans(
    {
        chr(byte): bytes([byte]).decode("cp1252")
        for byte in range(0x80, 0xA0)
        if byte not in (0x81, 0x8D, 0x8F, 0x90, 0x9D)
    }
)


class ChidField(StrEnum):
    """One SMBIOS value CHIDs combine, named as fwupd and ``ComputerHardwareIds.exe`` print it."""

    MANUFACTURER = "Manufacturer"
    FAMILY = "Family"
    PRODUCT_NAME = "ProductName"
    PRODUCT_SKU = "ProductSku"
    BIOS_VENDOR = "BiosVendor"
    BIOS_VERSION = "BiosVersion"
    BIOS_MAJOR_RELEASE = "BiosMajorRelease"
    BIOS_MINOR_RELEASE = "BiosMinorRelease"
    ENCLOSURE_KIND = "EnclosureKind"
    BASEBOARD_MANUFACTURER = "BaseboardManufacturer"
    BASEBOARD_PRODUCT = "BaseboardProduct"


class ChidSource(StrEnum):
    """What one machine's CHID values were read from."""

    TABLE = "smbios table"
    DMI_ID = "dmi id"


_F = ChidField
#: The fields of HardwareID-00 to HardwareID-14, in Microsoft's order (fwupd ``fu-hwids.c``).
CHID_COMBINATIONS: Final[tuple[tuple[ChidField, ...], ...]] = (
    (
        _F.MANUFACTURER,
        _F.FAMILY,
        _F.PRODUCT_NAME,
        _F.PRODUCT_SKU,
        _F.BIOS_VENDOR,
        _F.BIOS_VERSION,
        _F.BIOS_MAJOR_RELEASE,
        _F.BIOS_MINOR_RELEASE,
    ),
    (
        _F.MANUFACTURER,
        _F.FAMILY,
        _F.PRODUCT_NAME,
        _F.BIOS_VENDOR,
        _F.BIOS_VERSION,
        _F.BIOS_MAJOR_RELEASE,
        _F.BIOS_MINOR_RELEASE,
    ),
    (_F.MANUFACTURER, _F.PRODUCT_NAME, _F.BIOS_VENDOR, _F.BIOS_VERSION, _F.BIOS_MAJOR_RELEASE, _F.BIOS_MINOR_RELEASE),
    (_F.MANUFACTURER, _F.FAMILY, _F.PRODUCT_NAME, _F.PRODUCT_SKU, _F.BASEBOARD_MANUFACTURER, _F.BASEBOARD_PRODUCT),
    (_F.MANUFACTURER, _F.FAMILY, _F.PRODUCT_NAME, _F.PRODUCT_SKU),
    (_F.MANUFACTURER, _F.FAMILY, _F.PRODUCT_NAME),
    (_F.MANUFACTURER, _F.PRODUCT_SKU, _F.BASEBOARD_MANUFACTURER, _F.BASEBOARD_PRODUCT),
    (_F.MANUFACTURER, _F.PRODUCT_SKU),
    (_F.MANUFACTURER, _F.PRODUCT_NAME, _F.BASEBOARD_MANUFACTURER, _F.BASEBOARD_PRODUCT),
    (_F.MANUFACTURER, _F.PRODUCT_NAME),
    (_F.MANUFACTURER, _F.FAMILY, _F.BASEBOARD_MANUFACTURER, _F.BASEBOARD_PRODUCT),
    (_F.MANUFACTURER, _F.FAMILY),
    (_F.MANUFACTURER, _F.ENCLOSURE_KIND),
    (_F.MANUFACTURER, _F.BASEBOARD_MANUFACTURER, _F.BASEBOARD_PRODUCT),
    (_F.MANUFACTURER,),
)
# HardwareID index -> fields Windows hashes as "" when missing instead of leaving the id out
# (measured; see the module docstring). Every other field of an id is required.
_EMPTY_WHEN_MISSING: Final[Mapping[int, frozenset[ChidField]]] = MappingProxyType(
    {
        0: frozenset({_F.FAMILY, _F.PRODUCT_NAME}),
        1: frozenset({_F.FAMILY, _F.PRODUCT_NAME}),
        2: frozenset({_F.PRODUCT_NAME}),
        3: frozenset({_F.FAMILY}),
        4: frozenset({_F.FAMILY}),
        5: frozenset({_F.FAMILY}),
    }
)
_NONE_EMPTY: Final[frozenset[ChidField]] = frozenset()
# The ids built on the baseboard: ComputerHardwareIds.exe computes them, Windows' own registry list
# never carries them (measured on a VM and on physical hardware with a full type-2 structure).
_BASEBOARD_IDS: Final = frozenset({3, 6, 8, 10, 13})
#: The key of the list naming the ids Windows itself lists for the machine.
LISTED_BY_WINDOWS: Final = "listed_by_windows"

# (structure type, offset, field) for each string field, Microsoft's table.
_STRINGS: Final = (
    (_SYSTEM, 0x04, _F.MANUFACTURER),
    (_SYSTEM, 0x05, _F.PRODUCT_NAME),
    (_SYSTEM, 0x19, _F.PRODUCT_SKU),
    (_SYSTEM, 0x1A, _F.FAMILY),
    (_BIOS, 0x04, _F.BIOS_VENDOR),
    (_BIOS, 0x05, _F.BIOS_VERSION),
    (_BOARD, 0x04, _F.BASEBOARD_MANUFACTURER),
    (_BOARD, 0x05, _F.BASEBOARD_PRODUCT),
)
_RELEASES: Final = ((0x14, _F.BIOS_MAJOR_RELEASE), (0x15, _F.BIOS_MINOR_RELEASE))
_ENCLOSURE_OFFSET: Final = 0x05
# /sys/class/dmi/id file -> field; bios_release and chassis_type are converted, not copied.
_DMI_STRINGS: Final[Mapping[str, ChidField]] = MappingProxyType(
    {
        "sys_vendor": _F.MANUFACTURER,
        "product_name": _F.PRODUCT_NAME,
        "product_sku": _F.PRODUCT_SKU,
        "product_family": _F.FAMILY,
        "bios_vendor": _F.BIOS_VENDOR,
        "bios_version": _F.BIOS_VERSION,
        "board_vendor": _F.BASEBOARD_MANUFACTURER,
        "board_name": _F.BASEBOARD_PRODUCT,
    }
)


@dataclass(frozen=True, slots=True)
class ChidInputs:
    """The normalised values one machine's CHIDs are computed from; a field it lacks is absent."""

    source: ChidSource
    values: Mapping[ChidField, str]


def normalise_smbios_text(raw: bytes) -> str | None:
    """Return an SMBIOS string as Windows hashes it, or None when nothing is left (a missing field).

    Examples:
        >>> normalise_smbios_text(b" GJET75WW (2.25 )  "), normalise_smbios_text(b"007 Corp")
        (' GJET75WW (2.25 )', '007 Corp')
        >>> normalise_smbios_text(b"P\\x80\\xa0\\t") == "P" + chr(0x20AC) + "\\xa0\\t"
        True
        >>> normalise_smbios_text(b"   ") is None
        True
    """
    text = raw.decode(_LATIN1).translate(_CP1252_C1).rstrip(_TRAILING)
    return text or None


def _hex_byte(value: int) -> str:
    return f"{value:02x}"


def _enclosure(value: int) -> str:
    return f"{value:x}".lstrip("0")


def _first_of_each_type(structures: Iterable[SmbiosStructure]) -> dict[int, SmbiosStructure]:
    wanted = {_BIOS, _SYSTEM, _BOARD, _CHASSIS}
    found: dict[int, SmbiosStructure] = {}
    for st in structures:
        if st.type in wanted and st.type not in found:
            found[st.type] = st
            if len(found) == len(wanted):
                break
    return found


def chid_inputs_from_structures(structures: Iterable[SmbiosStructure]) -> ChidInputs:
    """Return the CHID values of a structure table: the first structure of types 0, 1, 2 and 3.

    The table's strings were decoded as latin-1 (:func:`~.smbios.parse_smbios_structures`), so
    encoding them back gives the firmware's bytes.

    Examples:
        >>> from .smbios import SmbiosStructure
        >>> s = SmbiosStructure(1, 0, bytes([1, 0x1B, 0, 0, 1]), ("LENOVO  ",))
        >>> dict(chid_inputs_from_structures([s]).values)
        {<ChidField.MANUFACTURER: 'Manufacturer'>: 'LENOVO'}
    """
    first = _first_of_each_type(structures)
    values: dict[ChidField, str] = {}
    for stype, offset, field in _STRINGS:
        st = first.get(stype)
        text = st.string(offset) if st is not None else None
        normal = normalise_smbios_text(text.encode(_LATIN1)) if text is not None else None
        if normal is not None:
            values[field] = normal
    bios = first.get(_BIOS)
    for offset, field in _RELEASES:
        byte = bios.byte(offset) if bios is not None else None
        if byte is not None:
            values[field] = _hex_byte(byte)
    chassis = first.get(_CHASSIS)
    kind = chassis.byte(_ENCLOSURE_OFFSET) if chassis is not None else None
    if kind is not None:
        values[_F.ENCLOSURE_KIND] = _enclosure(kind)
    return ChidInputs(source=ChidSource.TABLE, values=MappingProxyType(values))


def _decimal(text: str) -> int | None:
    return int(text) if text.isascii() and text.isdecimal() else None


def _release_fields(text: str) -> dict[ChidField, str]:
    major, _, minor = text.partition(".")
    major_value, minor_value = _decimal(major), _decimal(minor)
    if major_value is None or minor_value is None:
        return {}
    return {_F.BIOS_MAJOR_RELEASE: _hex_byte(major_value), _F.BIOS_MINOR_RELEASE: _hex_byte(minor_value)}


def chid_inputs_from_dmi_id(dmi_id: Mapping[str, JsonValue]) -> ChidInputs:
    """Return the CHID values of the ``smbios.dmi_id`` block a Linux reading holds.

    The kernel writes ``bios_release`` as ``<major>.<minor>`` and ``chassis_type`` in decimal, the
    chassis-lock bit masked; they are turned into the table's hex form. What the reading already
    lost cannot be restored: the lock bit (``HardwareID-12`` of a machine whose chassis has a lock
    differs from the table's), leading whitespace (the reading strips it) and bytes that are not
    UTF-8 (the reading replaces them). A value that is plain ASCII with no leading whitespace gives
    the table's ids.

    Examples:
        >>> v = chid_inputs_from_dmi_id({"sys_vendor": "LENOVO", "bios_release": "2.25", "chassis_type": "10"})
        >>> sorted((f.value, s) for f, s in v.values.items())
        [('BiosMajorRelease', '02'), ('BiosMinorRelease', '19'), ('EnclosureKind', 'a'), ('Manufacturer', 'LENOVO')]
    """
    values: dict[ChidField, str] = {}
    for name, field in _DMI_STRINGS.items():
        text = dmi_id.get(name)
        normal = text.rstrip(_TRAILING) if isinstance(text, str) else ""
        if normal:
            values[field] = normal
    release = dmi_id.get("bios_release")
    if isinstance(release, str):
        values.update(_release_fields(release.strip()))
    chassis = dmi_id.get("chassis_type")
    kind = _decimal(chassis.strip()) if isinstance(chassis, str) else None
    if kind is not None:
        values[_F.ENCLOSURE_KIND] = _enclosure(kind)
    return ChidInputs(source=ChidSource.DMI_ID, values=MappingProxyType(values))


def chid(values: Sequence[str]) -> str:
    """Return the CHID of one combination's values, lower case without braces.

    Example:
        >>> chid(["LENOVO"])
        '6de5d951-d755-576b-bd09-c5cf66b27234'
    """
    return str(uuid.uuid5(CHID_NAMESPACE, _JOIN.join(values).encode("utf-16-le")))


def _label(index: int) -> str:
    return f"HardwareID-{index:02d}"


def computer_hardware_ids(inputs: ChidInputs) -> JsonObject:
    """Return the fifteen CHIDs as reading JSON.

    The object holds ``computed_from``, ``HardwareID-00`` to ``-14`` and :data:`LISTED_BY_WINDOWS`,
    the labels of the ids Windows writes to its own list (every id that is not null and not built
    on the baseboard). A CHID that needs a field the machine lacks is null, except where Windows
    hashes that field as an empty string (a missing Family in -00, -01, -03, -04, -05; a missing
    ProductName in -00 to -02).

    Example:
        >>> ids = computer_hardware_ids(ChidInputs(ChidSource.TABLE, {ChidField.MANUFACTURER: "LENOVO"}))
        >>> ids["computed_from"], ids["HardwareID-14"], ids["HardwareID-13"], ids["listed_by_windows"]
        ('smbios table', '6de5d951-d755-576b-bd09-c5cf66b27234', None, ['HardwareID-14'])
    """
    out: JsonObject = {"computed_from": inputs.source.value}
    listed: list[JsonValue] = []
    for index, fields in enumerate(CHID_COMBINATIONS):
        value = _combination_chid(inputs.values, fields, _EMPTY_WHEN_MISSING.get(index, _NONE_EMPTY))
        out[_label(index)] = value
        if value is not None and index not in _BASEBOARD_IDS:
            listed.append(_label(index))
    out[LISTED_BY_WINDOWS] = listed
    return out


def _combination_chid(
    values: Mapping[ChidField, str], fields: Sequence[ChidField], empty_when_missing: frozenset[ChidField]
) -> str | None:
    parts: list[str] = []
    for field in fields:
        value = values.get(field)
        if value is None and field not in empty_when_missing:
            return None
        parts.append(value or "")
    return chid(parts)


__all__ = [
    "CHID_COMBINATIONS",
    "CHID_NAMESPACE",
    "LISTED_BY_WINDOWS",
    "ChidField",
    "ChidInputs",
    "ChidSource",
    "chid",
    "chid_inputs_from_dmi_id",
    "chid_inputs_from_structures",
    "computer_hardware_ids",
    "normalise_smbios_text",
]
