"""Decode the ACPI tables whose body a reading reports beyond their header.

Contents:
    * :func:`decode_waet` - which emulated timers the hypervisor says need no workaround.
    * :func:`is_definition_block` - whether a table is a DSDT or SSDT.
    * :func:`definition_block_names` - the names one DSDT or SSDT declares, with the table's id.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from .aml_names import scan_aml_names
from .identity import decode_acpi_header

if TYPE_CHECKING:
    from .json_types import JsonObject

# Windows ACPI Emulated Devices Table (Microsoft, WAET specification, table 2; Linux actbl3.h
# struct acpi_table_waet): the 36-byte header, then 32 flag bits.
_WAET_FLAGS: Final = slice(36, 40)
_RTC_GOOD, _PM_TIMER_GOOD = 0x1, 0x2
_DEFINITION_BLOCKS: Final = frozenset({b"DSDT", b"SSDT"})


def decode_waet(table: bytes) -> JsonObject:
    """Return the WAET flags: a hypervisor's word that its RTC and PM timer behave like hardware.

    ``rtc_good``: the RTC's interrupt needs no acknowledge read. ``pm_timer_good``: one read of
    the ACPI PM timer is enough. A table too short for its flags is an error, never a guess.

    Example:
        >>> decode_waet(b"WAET" + bytes(32) + bytes([2, 0, 0, 0]))
        {'present': True, 'flags': 2, 'rtc_good': False, 'pm_timer_good': True}
    """
    if len(table) < _WAET_FLAGS.stop:
        return {
            "present": True,
            "error": f"WAET is {len(table)} bytes, shorter than the {_WAET_FLAGS.stop} its flags need",
        }
    flags = int.from_bytes(table[_WAET_FLAGS], "little")
    return {
        "present": True,
        "flags": flags,
        "rtc_good": bool(flags & _RTC_GOOD),
        "pm_timer_good": bool(flags & _PM_TIMER_GOOD),
    }


def is_definition_block(table: bytes) -> bool:
    """Return whether ``table`` is a DSDT or an SSDT, the two kinds that declare names."""
    return table[:4] in _DEFINITION_BLOCKS


def definition_block_names(table: bytes) -> JsonObject:
    """Return the names a DSDT or SSDT declares, under the table's signature and OEM table id.

    The id tells one SSDT from another: every one has the same signature. A table shorter than its
    header returns that error alone.
    """
    header = decode_acpi_header(table)
    if "error" in header:
        return header
    return {"signature": header["signature"], "oem_table_id": header["oem_table_id"], **scan_aml_names(table)}


__all__ = ["decode_waet", "definition_block_names", "is_definition_block"]
