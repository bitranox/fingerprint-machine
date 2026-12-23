"""The version of the reading layout this package writes and reads.

A reading records it as ``meta.schema_version``. Readings of two versions are not compared, and
the typed summary reads this version only: a field one layout has and the other lacks says nothing
about the machine, so the answer to another version is a new baseline.

Contents:
    * :data:`SCHEMA_VERSION` - the layout version.
    * :func:`schema_version` - the version a reading records.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .json_types import JsonValue

#: The reading layout version.
SCHEMA_VERSION = 6


def schema_version(reading: Mapping[str, JsonValue]) -> JsonValue:
    """Return the schema version a reading records, or None for one that records none.

    Examples:
        >>> schema_version({"meta": {"schema_version": 6}}), schema_version({})
        (6, None)
    """
    meta = reading.get("meta")
    return meta.get("schema_version") if isinstance(meta, dict) else None


__all__ = ["SCHEMA_VERSION", "schema_version"]
