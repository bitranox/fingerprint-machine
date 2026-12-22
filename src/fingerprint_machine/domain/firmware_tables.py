"""What asking the firmware for one ACPI table gave: the table, or the refusal in its place.

Contents:
    * :class:`RefusedTable` - a listed table the operating system would not hand over.
    * :data:`AcpiTable` - a table's raw bytes, or its refusal.
    * :func:`table_signature` - the four characters naming either.
"""

from __future__ import annotations

from dataclasses import dataclass

from .machine_errors import SourceError


@dataclass(frozen=True, slots=True)
class RefusedTable:
    """An ACPI table the firmware has and the read of which was refused.

    Attributes:
        signature: the table's four-byte signature, known from the list although the table is not.
        message: why it could not be read.
    """

    signature: bytes
    message: str

    def as_error(self) -> SourceError:
        """Return the error asking for this table raises.

        Example:
            >>> RefusedTable(b"WAET", "Windows error 5").as_error()
            SourceError('Windows error 5')
        """
        return SourceError(self.message)


#: One ACPI table as raw bytes, or the refusal of it.
type AcpiTable = bytes | RefusedTable


def table_signature(table: AcpiTable) -> bytes:
    """Return the four-byte signature of a table, read or refused.

    Example:
        >>> table_signature(b"FACP" + bytes(32))
        b'FACP'
    """
    return table.signature if isinstance(table, RefusedTable) else table[:4]


__all__ = ["AcpiTable", "RefusedTable", "table_signature"]
