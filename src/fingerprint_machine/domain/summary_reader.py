"""A reading's ``summary`` dictionary as the typed records it was written from.

A reading can come from a file, so nothing in it is taken on trust: a value of another type is
refused by its path. A field that is missing keeps the record's default and a field no record has
is ignored, so readings of older and newer versions load.

Each value is checked by its field's annotation, so a field added to :mod:`.summary_model` is read
without a change here; one of a type not listed in ``_READERS`` fails its round-trip test.

Contents:
    * :func:`typed_summary` - the summary of a reading as a :class:`~.summary_model.Summary`.
"""

from __future__ import annotations

from dataclasses import fields
from typing import TYPE_CHECKING, Any

from .machine_errors import NotAReadingError
from .summary_model import (
    CpuSummary,
    DiskSummary,
    GraphicsCardSummary,
    MemorySummary,
    MonitorSummary,
    NicSummary,
    OsSummary,
    ScsiControllerSummary,
    SecuritySummary,
    Summary,
    SystemSummary,
    WindowsSummary,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from _typeshed import DataclassInstance

    from .json_types import JsonObject, JsonValue


def _refusal(path: str, wanted: str, value: JsonValue) -> NotAReadingError:
    return NotAReadingError(f"{path}: expected {wanted}, found {type(value).__name__}")


def _text(value: JsonValue, path: str) -> str:
    if isinstance(value, str):
        return value
    raise _refusal(path, "text", value)


def _integer(value: JsonValue, path: str) -> int:
    # bool is a subclass of int, and no summary field holds one.
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise _refusal(path, "a whole number", value)


def _optional_text(value: JsonValue, path: str) -> str | None:
    return None if value is None else _text(value, path)


def _optional_integer(value: JsonValue, path: str) -> int | None:
    return None if value is None else _integer(value, path)


def _items[T](value: JsonValue, path: str, read: Callable[[JsonValue, str], T]) -> tuple[T, ...]:
    if not isinstance(value, list):
        raise _refusal(path, "a list", value)
    return tuple(read(item, f"{path}[{index}]") for index, item in enumerate(value))


_READERS: dict[str, Callable[[JsonValue, str], object]] = {
    "str | None": _optional_text,
    "int | None": _optional_integer,
    "int": _integer,
    "tuple[str, ...]": lambda value, path: _items(value, path, _text),
    "tuple[int | None, ...]": lambda value, path: _items(value, path, _optional_integer),
}


def _object(value: JsonValue, path: str) -> JsonObject:
    if isinstance(value, dict):
        return value
    raise _refusal(path, "an object", value)


def _record[R: DataclassInstance](record: type[R], value: JsonValue, path: str) -> R:
    given = _object(value, path)
    # The model's annotations are strings (postponed evaluation), so they key the readers as written.
    checked: dict[str, Any] = {
        f.name: _READERS[str(f.type)](given[f.name], f"{path}.{f.name}") for f in fields(record) if f.name in given
    }
    return record(**checked)


def typed_summary(reading: JsonObject) -> Summary:
    """Return a reading's ``summary`` as records with fixed, typed fields.

    Args:
        reading: a reading from ``read_machine`` or ``load_reading``.

    Returns:
        The same values as ``reading["summary"]``; lists are tuples.

    Raises:
        NotAReadingError: there is no ``summary`` object, or a value in it has another type than
            its field.

    Example:
        >>> summary = typed_summary({"summary": {"nics": [{"mac": "00:00:5e:00:53:01"}]}})
        >>> summary.nics[0].mac, summary.system.uuid
        ('00:00:5e:00:53:01', None)
    """
    given = _object(reading.get("summary"), "summary")

    def one[R: DataclassInstance](record: type[R], name: str) -> R:
        return _record(record, given.get(name, {}), f"summary.{name}")

    def many[R: DataclassInstance](record: type[R], name: str) -> tuple[R, ...]:
        return _items(given.get(name, []), f"summary.{name}", lambda value, path: _record(record, value, path))

    return Summary(
        system=one(SystemSummary, "system"),
        cpu=one(CpuSummary, "cpu"),
        memory=one(MemorySummary, "memory"),
        nics=many(NicSummary, "nics"),
        scsi_controllers=many(ScsiControllerSummary, "scsi_controllers"),
        disks=many(DiskSummary, "disks"),
        graphics_cards=many(GraphicsCardSummary, "graphics_cards"),
        monitors=many(MonitorSummary, "monitors"),
        os=one(OsSummary, "os"),
        windows=one(WindowsSummary, "windows"),
        security=one(SecuritySummary, "security"),
    )


__all__ = ["typed_summary"]
