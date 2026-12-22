"""Narrow a JSON value to the object or list a test expects, failing with the value it got instead.

Contents:
    * :func:`json_object` - the value as an object.
    * :func:`json_list` - the value as a list.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


def json_object(value: JsonValue) -> JsonObject:
    """Return ``value`` as an object, or fail showing what it is."""
    assert isinstance(value, dict), value
    return value


def json_list(value: JsonValue) -> list[JsonValue]:
    """Return ``value`` as a list, or fail showing what it is."""
    assert isinstance(value, list), value
    return value


__all__ = ["json_list", "json_object"]
