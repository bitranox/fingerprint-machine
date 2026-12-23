"""The version of the reading layout this package writes and reads.

A reading records it as ``meta.schema_version``. A reading of any other version is neither compared
nor read as a typed summary: a field one layout has and the other lacks says nothing about the
machine, so the answer to another version is a new reading.

Contents:
    * :data:`SCHEMA_VERSION` - the layout version.
    * :func:`require_current_schema` - refuse a reading of another version.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .machine_errors import NotAReadingError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .json_types import JsonValue

#: The reading layout version.
SCHEMA_VERSION = 6


def require_current_schema(reading: Mapping[str, JsonValue], *, name: str = "the reading") -> None:
    """Refuse a reading that does not record :data:`SCHEMA_VERSION`.

    Args:
        reading: the reading to check.
        name: what the message calls the reading.

    Raises:
        NotAReadingError: the reading records another version, or none.

    Examples:
        >>> require_current_schema({"meta": {"schema_version": SCHEMA_VERSION}})
        >>> require_current_schema({"meta": {"schema_version": 1}}, name="the baseline")  # doctest: +ELLIPSIS
        Traceback (most recent call last):
        ...
        fingerprint_machine.domain.machine_errors.NotAReadingError: meta.schema_version: the baseline has 1, ...
    """
    meta = reading.get("meta")
    found = meta.get("schema_version") if isinstance(meta, dict) else None
    if found != SCHEMA_VERSION:
        has = "none" if found is None else repr(found)
        raise NotAReadingError(
            f"meta.schema_version: {name} has {has}, this version of the tool reads only {SCHEMA_VERSION}; "
            "take a new reading with it"
        )


__all__ = ["SCHEMA_VERSION", "require_current_schema"]
