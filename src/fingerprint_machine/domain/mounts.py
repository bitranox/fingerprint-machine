"""How ``/etc/fstab`` and ``/etc/crypttab`` name the disks a machine mounts and unlocks.

A machine moved to new disks (a restore, a clone, a VMware import) boots only if every
reference in these two files still finds its disk. A UUID or label reference survives a copy that
keeps the filesystem; a ``PARTUUID`` reference needs the partition table copied too; a path such
as ``/dev/sda1`` depends on the order the new controller enumerates the disks. The reading
records what each line refers to and by which kind of name, and never checks that it resolves:
the ``/dev/disk/by-*`` links are recorded elsewhere, so a comparison shows both sides.

Both files are whitespace-separated with ``#`` comments. A space, tab, newline or backslash inside
a field is written as an octal escape (``\\040``, ``\\011``, ``\\012``, ``\\134``), and a tag value
may be in double quotes (fstab(5)). A password a network mount names inline is replaced while the
line is parsed (:mod:`.mount_credentials`), so no entry ever holds it.

Contents:
    * :func:`reference` - what one spec field refers to.
    * :class:`FstabEntry` / :func:`parse_fstab` - the mount lines.
    * :class:`CrypttabEntry` / :func:`parse_crypttab` - the encrypted-volume lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from .mount_credentials import redact_options, redact_spec

if TYPE_CHECKING:
    from collections.abc import Callable

    from .json_types import JsonObject

#: The tags fstab(5) and crypttab(5) document, upper case exactly as they write them.
_TAGS: Final = {"UUID": "uuid", "LABEL": "label", "PARTUUID": "partuuid", "PARTLABEL": "partlabel"}
_OCTAL_ESCAPE: Final = re.compile(r"\\([0-7]{3})")
#: The fields without which a line of either file names no entry: fstab's source and target,
#: crypttab's name and device.
_MIN_FIELDS: Final = 2


def _unescape(field: str) -> str:
    return _OCTAL_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), field)


def _unquote(value: str) -> str:
    if len(value) > 1 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def reference(spec: str) -> JsonObject:
    """Return what a spec field refers to: by tag, by path, or something else.

    Examples:
        >>> reference("UUID=0a1b-2c3d")
        {'kind': 'uuid', 'value': '0a1b-2c3d'}
        >>> reference('LABEL="data disk"')
        {'kind': 'label', 'value': 'data disk'}
        >>> reference("/dev/sda1")
        {'kind': 'path', 'value': '/dev/sda1'}
        >>> reference("uuid=x")
        {'kind': 'other', 'value': 'uuid=x'}
        >>> reference("//server/share")
        {'kind': 'other', 'value': '//server/share'}
    """
    tag, sep, value = spec.partition("=")
    if sep and tag in _TAGS:
        return {"kind": _TAGS[tag], "value": _unquote(value)}
    # A leading // is a CIFS share on another machine (//server/share), not a local path.
    if spec.startswith("/") and not spec.startswith("//"):
        return {"kind": "path", "value": spec}
    return {"kind": "other", "value": spec}


def _records(text: str) -> list[tuple[int, list[str]]]:
    rows: list[tuple[int, list[str]]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            rows.append((number, [_unescape(field) for field in stripped.split()]))
    return rows


@dataclass(frozen=True, slots=True)
class FstabEntry:
    """One mount line of ``/etc/fstab``."""

    spec: str
    target: str
    fstype: str | None
    options: str | None

    def as_json(self) -> JsonObject:
        """Return the entry as a reading's row."""
        return {
            "spec": self.spec,
            "reference": reference(self.spec),
            "target": self.target,
            "type": self.fstype,
            "options": self.options,
        }


@dataclass(frozen=True, slots=True)
class CrypttabEntry:
    """One encrypted-volume line of ``/etc/crypttab``; the key file is a path, never opened."""

    name: str
    device: str
    key_file: str | None
    options: str | None

    def as_json(self) -> JsonObject:
        """Return the entry as a reading's row."""
        return {
            "name": self.name,
            "device": self.device,
            "reference": reference(self.device),
            "key_file": self.key_file,
            "options": self.options,
        }


def _field(fields: list[str], index: int) -> str | None:
    return fields[index] if len(fields) > index else None


def _options(fields: list[str], index: int) -> str | None:
    value = _field(fields, index)
    return None if value is None else redact_options(value)


@dataclass(frozen=True, slots=True)
class Malformed:
    """A line that has too few fields to be an entry, kept so it shows in a comparison.

    Only its position and field count are kept: its text may be a password the line was meant
    to carry in a field that is not there.
    """

    line: int
    fields: int

    def as_json(self) -> JsonObject:
        """Return the line as an error row; its number stands apart, so compare can leave it unscored."""
        return {"line": self.line, "error": f"{self.fields} field(s), an entry needs at least {_MIN_FIELDS}"}


def _entries[E](text: str, build: Callable[[list[str]], E]) -> list[E | Malformed]:
    """Return ``build(fields)`` for each line, or :class:`Malformed` for one with too few fields."""
    return [
        build(fields) if len(fields) >= _MIN_FIELDS else Malformed(number, len(fields))
        for number, fields in _records(text)
    ]


def _fstab_entry(fields: list[str]) -> FstabEntry:
    return FstabEntry(redact_spec(fields[0]), fields[1], _field(fields, 2), _options(fields, 3))


def _crypttab_entry(fields: list[str]) -> CrypttabEntry:
    return CrypttabEntry(fields[0], redact_spec(fields[1]), _field(fields, 2), _options(fields, 3))


def parse_fstab(text: str) -> list[FstabEntry | Malformed]:
    """Return the mount lines of an fstab, comments and blank lines left out.

    Examples:
        >>> parse_fstab("# c\\nLABEL=a\\\\040b /mnt/x ext4 defaults 0 2\\n")[0].spec
        'LABEL=a b'
    """
    return _entries(text, _fstab_entry)


def parse_crypttab(text: str) -> list[CrypttabEntry | Malformed]:
    """Return the encrypted-volume lines of a crypttab; the key file and options are optional.

    Examples:
        >>> parse_crypttab("cdisk0 UUID=1234 none luks,discard\\n")[0].key_file
        'none'
    """
    return _entries(text, _crypttab_entry)


__all__ = ["CrypttabEntry", "FstabEntry", "Malformed", "parse_crypttab", "parse_fstab", "reference"]
