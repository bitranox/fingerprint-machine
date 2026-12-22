"""Read the fixed ``_HID``, ``_CID``, ``_UID`` and ``_ADR`` values of an ACPI DSDT or SSDT, without running it.

A definition block is AML byte code. Devices and their names are declarations the scan can read;
an id a method computes depends on the running machine, so it is counted and never guessed, and a
declaration inside an ``If`` or ``Else`` is listed apart, since it may not exist there. Every
scope carries its own length (a PkgLength), so a construct the scan cannot read costs the rest of
that one scope: the walk goes on after its end.

Encoding (ACPICA amlcode.h, acopcode.h, psargs.c; ACPI 6.5 section 20): a PkgLength's lead byte
says in bits 7:6 how many bytes follow and counts its own bytes; a NameString is an optional root
or parent prefixes, then one 4-byte segment, a dual or multi prefix with its segments, or a null
name; an EISA id is a 32-bit integer read big-endian as three 5-bit letters and four hex digits
(acpi_ex_eisa_id_to_string).

Contents:
    * :class:`ScopeKind` - what kind of declaration a named object is.
    * :func:`scan_aml_names` - the named objects of one table, and what the scan could not read.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from .json_types import JsonObject, JsonValue

_HEADER: Final = 36
_REVISION_OFFSET: Final = 8
_LENGTH_BYTES: Final = 4
# AML opcodes (ACPICA amlcode.h).
_ZERO, _ONE, _ONES = 0x00, 0x01, 0xFF
_ALIAS, _NAME = 0x06, 0x08
_BYTE, _WORD, _DWORD, _STRING, _QWORD = 0x0A, 0x0B, 0x0C, 0x0D, 0x0E
_SCOPE, _BUFFER, _PACKAGE, _VAR_PACKAGE, _METHOD, _EXTERNAL = 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
_DUAL, _MULTI, _ROOT, _PARENT, _EXT = 0x2E, 0x2F, 0x5C, 0x5E, 0x5B
_IF, _ELSE, _WHILE, _NOOP = 0xA0, 0xA1, 0xA2, 0xA3
_EXT_MUTEX, _EXT_EVENT, _EXT_OPREGION = 0x01, 0x02, 0x80
_EXT_FIELD, _EXT_INDEX_FIELD, _EXT_BANK_FIELD = 0x81, 0x86, 0x87
_EXT_DEVICE, _EXT_PROCESSOR, _EXT_POWER_RES, _EXT_THERMAL_ZONE = 0x82, 0x83, 0x84, 0x85
# Fixed bytes between a scope's name and its body: Processor has ProcId, PblkAddr, PblkLen;
# PowerResource has SystemLevel and ResourceOrder.
_PROCESSOR_FIXED, _POWER_RES_FIXED = 6, 3
_SEG = 4
_PKG_COUNT_SHIFT, _PKG_SHORT_BITS, _PKG_LONG_BITS = 6, 0x3F, 0x0F
_INT_WIDTHS: Final = {_BYTE: 1, _WORD: 2, _DWORD: 4, _QWORD: 8}
# Revision 1 tables use 32-bit integers (ACPI 19.6.142 DefinitionBlock ComplianceRevision).
_ONES_32, _ONES_64 = 0xFFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF
_INT64_REVISION = 2
# Deeper than any firmware nests; a hostile table cannot exhaust the interpreter's stack.
_MAX_DEPTH: Final = 64
# The longest path read. Names are relative, so nested scopes add up to paths far longer than the
# bytes that spell them, and every object keeps its own: unbounded, a table of a few
# hundred KB can exhaust the memory. Real firmware stays below ten segments.
_MAX_SEGMENTS: Final = 64
_SEG_LEAD: Final = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_SEG_REST: Final = _SEG_LEAD | frozenset(b"0123456789")
_EISA_LETTER_BITS, _EISA_LETTER_BASE, _EISA_NUMBER = 0x1F, 0x40, 0xFFFF
# External(Name, ObjectType, ArgCount): ObjectType 8 is a method (ACPI 19.6.45, Table 19.38).
_EXTERNAL_METHOD = 8
_NAME_START: Final = _SEG_LEAD | {_ROOT, _PARENT, _DUAL, _MULTI}
_METHOD_ARGS = 0x07
# Operators the scan steps over without evaluating (ACPI 20.2.5): how many operands, then how
# many targets follow. Store and CondRefOf write their result, so their last part is a target.
_STORE, _COND_REF_OF = 0x70, 0x12
_OPERATORS: Final = {
    **dict.fromkeys((0x72, 0x74, 0x77, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x85), (2, 1)),
    0x78: (2, 2),  # Divide: remainder and quotient
    0x80: (1, 1),  # Not
    **dict.fromkeys((0x90, 0x91, 0x93, 0x94, 0x95), (2, 0)),  # LAnd LOr LEqual LGreater LLess
    0x92: (1, 0),  # LNot
    _STORE: (1, 1),
}
# CreateByte/Word/DWord/Bit/QWordField: source buffer, index, then the new field's name.
_CREATE_FIELDS: Final = frozenset({0x8A, 0x8B, 0x8C, 0x8D, 0x8F})
_EXT_CREATE_FIELD, _EXT_DEBUG = 0x13, 0x31
_LOCAL_OR_ARG: Final = range(0x60, 0x6F)


class ScopeKind(StrEnum):
    """What declares a named object; the reading shows the value as ``scope_kind``."""

    SCOPE = "scope"
    DEVICE = "device"
    PROCESSOR = "processor"
    POWER_RESOURCE = "power_resource"
    THERMAL_ZONE = "thermal_zone"


class _IdName(StrEnum):
    """The objects that identify a device (ACPI 6.5 section 6.1)."""

    HID = "_HID"
    CID = "_CID"
    UID = "_UID"
    ADR = "_ADR"


_ID_BY_SEGMENT: Final[Mapping[str, _IdName]] = MappingProxyType({name.value: name for name in _IdName})


class _UnreadableError(Exception):
    """A construct the scan cannot read, or bytes running past their scope."""


@dataclass
class _Object:
    path: str
    kind: ScopeKind
    conditional: bool
    hid: str | None = None
    cids: list[str] = field(default_factory=list[str])
    uid: int | str | None = None
    adr: int | None = None

    def as_json(self) -> JsonObject:
        cids: list[JsonValue] = list(self.cids)
        return {
            "path": self.path,
            "scope_kind": self.kind.value,
            "hid": self.hid,
            "cids": cids,
            "uid": self.uid,
            "adr": self.adr,
        }


@dataclass
class _Scan:
    """The walk's state: the bytes, the integer width, and what it found and could not read."""

    data: bytes
    ones: int
    objects: dict[str, _Object] = field(default_factory=dict[str, _Object])
    computed: dict[_IdName, int] = field(default_factory=lambda: dict.fromkeys(_IdName, 0))
    # Last segments of every method this table declares or names External. A name read as an
    # argument is a plain reference only if it is not a method call, whose arguments follow it
    # and cannot be counted without the method; one sharing a method's name stops the scope.
    # Argument count per method name; None when two methods of that name disagree.
    methods: dict[str, int | None] = field(default_factory=dict[str, int | None])
    conditional_skipped: int = 0
    stops: int = 0


@dataclass(frozen=True)
class _Scope:
    path: tuple[str, ...]
    end: int
    depth: int
    # Inside an If or Else body: what is declared here exists only when the condition holds.
    conditional: bool = False

    def child(self, path: tuple[str, ...], *, end: int) -> _Scope:
        """Return the scope a declaration at ``path`` opens inside this one, one level deeper."""
        return replace(self, path=path, end=end, depth=self.depth + 1)

    def inside_if(self, end: int) -> _Scope:
        """Return this same scope inside an If or Else body, one level deeper."""
        return replace(self, end=end, depth=self.depth + 1, conditional=True)


class _Package(NamedTuple):
    """Where a PkgLength's construct ends, and where its content starts after the length bytes."""

    end: int
    body: int


def _byte(scan: _Scan, pos: int, end: int) -> int:
    if pos >= end:
        raise _UnreadableError
    return scan.data[pos]


def _package(scan: _Scan, pos: int, end: int) -> _Package:
    """Read the PkgLength at ``pos``, which may not reach past ``end``."""
    lead = _byte(scan, pos, end)
    count = lead >> _PKG_COUNT_SHIFT
    if count == 0:
        length = lead & _PKG_SHORT_BITS
    else:
        length = lead & _PKG_LONG_BITS
        for i in range(count):
            length |= _byte(scan, pos + 1 + i, end) << (4 + 8 * i)
    stop = pos + length
    if length <= count or stop > end:
        raise _UnreadableError
    return _Package(end=stop, body=pos + 1 + count)


def _segment(scan: _Scan, pos: int, end: int) -> str:
    raw = scan.data[pos : pos + _SEG]
    if pos + _SEG > end or raw[0] not in _SEG_LEAD or any(c not in _SEG_REST for c in raw[1:]):
        raise _UnreadableError
    return raw.decode("ascii")


def _name_string(scan: _Scan, pos: int, end: int, scope: tuple[str, ...]) -> tuple[tuple[str, ...], int]:
    """Return the absolute path a NameString at ``pos`` names, relative to ``scope``, and the position after it."""
    base = scope
    if _byte(scan, pos, end) == _ROOT:
        base, pos = (), pos + 1
    while _byte(scan, pos, end) == _PARENT:
        if not base:
            raise _UnreadableError
        base, pos = base[:-1], pos + 1
    lead = _byte(scan, pos, end)
    if lead == _ZERO:
        return base, pos + 1
    count, pos = (2, pos + 1) if lead == _DUAL else (_byte(scan, pos + 1, end), pos + 2) if lead == _MULTI else (1, pos)
    if len(base) + count > _MAX_SEGMENTS:
        raise _UnreadableError
    segments = tuple(_segment(scan, pos + _SEG * i, end) for i in range(count))
    return base + segments, pos + _SEG * count


def _integer(scan: _Scan, pos: int, end: int) -> tuple[int, int] | None:
    """Return a constant integer at ``pos`` and the position after it, or None when it is not one."""
    op = _byte(scan, pos, end)
    if op in (_ZERO, _ONE):
        return op, pos + 1
    if op == _ONES:
        return scan.ones, pos + 1
    width = _INT_WIDTHS.get(op)
    if width is None:
        return None
    if pos + 1 + width > end:
        raise _UnreadableError
    return int.from_bytes(scan.data[pos + 1 : pos + 1 + width], "little"), pos + 1 + width


def _string(scan: _Scan, pos: int, end: int) -> tuple[str, int]:
    nul = scan.data.find(b"\0", pos + 1, end)
    if nul < 0:
        raise _UnreadableError
    return scan.data[pos + 1 : nul].decode("latin-1"), nul + 1


def _constant(scan: _Scan, pos: int, end: int) -> tuple[int | str | None, int]:
    """Return a constant integer or string at ``pos``, or None (and its end) for a Buffer or Package."""
    if _byte(scan, pos, end) == _STRING:
        return _string(scan, pos, end)
    number = _integer(scan, pos, end)
    if number is not None:
        return number
    if scan.data[pos] in (_BUFFER, _PACKAGE, _VAR_PACKAGE):
        return None, _package(scan, pos + 1, end).end
    raise _UnreadableError


def _eisa_id(value: int) -> str:
    """Return the text of a compressed EISA id, as ACPICA's acpi_ex_eisa_id_to_string spells it.

    Example:
        >>> _eisa_id(0x080AD041)
        'PNP0A08'
    """
    s = int.from_bytes(value.to_bytes(4, "little"), "big")
    letters = "".join(chr(_EISA_LETTER_BASE + ((s >> shift) & _EISA_LETTER_BITS)) for shift in (26, 21, 16))
    return f"{letters}{s & _EISA_NUMBER:04X}"


def _id_text(value: int | str) -> str | None:
    if isinstance(value, str):
        return value
    return _eisa_id(value) if value <= _ONES_32 else None


def _record(scan: _Scan, path: tuple[str, ...], kind: ScopeKind, *, conditional: bool) -> _Object:
    """Return the object at ``path``; one declared unconditionally anywhere is unconditional."""
    text = _record_text(path)
    found = scan.objects.get(text)
    if found is None:
        found = scan.objects[text] = _Object(path=text, kind=kind, conditional=conditional)
    found.conditional = found.conditional and conditional
    return found


def _cid_list(scan: _Scan, pos: int, end: int) -> tuple[list[str] | None, int]:
    """Read a _CID Package of constant ids; None when any element is not a constant id."""
    package = _package(scan, pos + 1, end)
    count, pos = _byte(scan, package.body, package.end), package.body + 1
    ids: list[str] = []
    for _ in range(count):
        value, pos = _constant(scan, pos, package.end)
        text = _id_text(value) if value is not None else None
        if text is None:
            return None, package.end
        ids.append(text)
    return ids, package.end


def _count_computed(scan: _Scan, name: _IdName | None) -> None:
    """Count one more declaration of the id ``name`` whose value the scan does not know."""
    if name is not None:
        scan.computed[name] += 1


def _store_id(target: _Object, name: _IdName, value: int | str | list[str]) -> bool:
    """Store ``value`` on ``target`` and return True, or return False when it cannot be that id."""
    text = None if isinstance(value, list) else _id_text(value)
    if name == _IdName.HID and text is not None:
        target.hid = text
    elif name == _IdName.CID and (text is not None or isinstance(value, list)):
        target.cids = value if isinstance(value, list) else [str(text)]
    elif name == _IdName.UID and not isinstance(value, list):
        target.uid = value
    elif name == _IdName.ADR and isinstance(value, int):
        target.adr = value
    else:
        return False
    return True


def _id_name(path: tuple[str, ...]) -> _IdName | None:
    """Return which id ``path`` names, or None when its last segment is no id."""
    return _ID_BY_SEGMENT.get(path[-1]) if path else None


def _assign(scan: _Scan, path: tuple[str, ...], value: int | str | list[str] | None, *, conditional: bool) -> None:
    """Store the constant ``path`` is declared with when it is an id, or count one the scan could not read.

    The object is the one ``path`` names, not the block the declaration stands in: a Name of
    ``DEV1._CID`` inside DEV0 is DEV1's. An object no declaration here named is recorded as a plain
    scope, since another table declares it. An id set under a condition on an object that exists
    without one depends on the condition, so it is counted as computed rather than stored.
    """
    name = _id_name(path)
    if name is None:
        return
    target = _record(scan, path[:-1], ScopeKind.SCOPE, conditional=conditional)
    depends = conditional and not target.conditional
    if value is None or depends or not _store_id(target, name, value):
        _count_computed(scan, name)


def _name(scan: _Scan, pos: int, scope: _Scope) -> int:
    path, pos = _name_string(scan, pos + 1, scope.end, scope.path)
    name = _id_name(path)
    value: int | str | list[str] | None
    if name == _IdName.CID and _byte(scan, pos, scope.end) == _PACKAGE:
        value, pos = _cid_list(scan, pos, scope.end)
    else:
        try:
            value, pos = _constant(scan, pos, scope.end)
        except _UnreadableError:
            _count_computed(scan, name)
            raise
    _assign(scan, path, value, conditional=scope.conditional)
    return pos


_SCOPE_KINDS: Final = {
    _EXT_DEVICE: (ScopeKind.DEVICE, 0),
    _EXT_PROCESSOR: (ScopeKind.PROCESSOR, _PROCESSOR_FIXED),
    _EXT_POWER_RES: (ScopeKind.POWER_RESOURCE, _POWER_RES_FIXED),
    _EXT_THERMAL_ZONE: (ScopeKind.THERMAL_ZONE, 0),
}
# Declarations recorded even when they hold no id: their paths are the machine's device tree
# (Linux lists each of these kinds as a device under /sys/bus/acpi/devices).
_RECORDED_KINDS: Final = frozenset(kind for kind, _ in _SCOPE_KINDS.values())


def _enter(scan: _Scan, pos: int, scope: _Scope, kind: ScopeKind, fixed: int) -> int:
    """Walk one nested scope whose PkgLength starts at ``pos``; return the position after it."""
    package = _package(scan, pos, scope.end)
    path, pos = _name_string(scan, package.body, package.end, scope.path)
    _record(scan, path, kind, conditional=scope.conditional)
    _walk(scan, scope.child(path, end=package.end), pos + fixed)
    return package.end


def _method(scan: _Scan, pos: int, scope: _Scope) -> int:
    package = _package(scan, pos + 1, scope.end)
    path, at = _name_string(scan, package.body, package.end, scope.path)
    if path:
        _note_method(scan, path[-1], _byte(scan, at, package.end) & _METHOD_ARGS)
    _count_computed(scan, _id_name(path))
    return package.end


def _skip_package(scan: _Scan, pos: int, scope: _Scope) -> int:
    return _package(scan, pos + 1, scope.end).end


def _skip_counted(scan: _Scan, pos: int, scope: _Scope) -> int:
    scan.conditional_skipped += 1
    return _skip_package(scan, pos, scope)


def _if(scan: _Scan, pos: int, scope: _Scope) -> int:
    """Walk an If body as conditional; a predicate the scan cannot step over skips the block."""
    package = _package(scan, pos + 1, scope.end)
    inner = scope.inside_if(package.end)
    try:
        body = _term_arg(scan, package.body, inner)
    except _UnreadableError:
        scan.conditional_skipped += 1
        return package.end
    _walk(scan, inner, body)
    return package.end


def _else(scan: _Scan, pos: int, scope: _Scope) -> int:
    package = _package(scan, pos + 1, scope.end)
    _walk(scan, scope.inside_if(package.end), package.body)
    return package.end


def _alias(scan: _Scan, pos: int, scope: _Scope) -> int:
    _, pos = _name_string(scan, pos + 1, scope.end, scope.path)
    return _name_string(scan, pos, scope.end, scope.path)[1]


def _external(scan: _Scan, pos: int, scope: _Scope) -> int:
    path, pos = _name_string(scan, pos + 1, scope.end, scope.path)
    if _byte(scan, pos, scope.end) == _EXTERNAL_METHOD and path:
        _note_method(scan, path[-1], _byte(scan, pos + 1, scope.end) & _METHOD_ARGS)
    return pos + 2


def _scope_op(scan: _Scan, pos: int, scope: _Scope) -> int:
    package = _package(scan, pos + 1, scope.end)
    path, body = _name_string(scan, package.body, package.end, scope.path)
    _walk(scan, scope.child(path, end=package.end), body)
    return package.end


def _record_text(path: tuple[str, ...]) -> str:
    return "\\" + ".".join(path)


def _op_region(scan: _Scan, pos: int, scope: _Scope) -> int:
    _, pos = _name_string(scan, pos, scope.end, scope.path)
    pos += 1
    for _ in range(2):
        pos = _term_arg(scan, pos, scope)
    return pos


def _note_method(scan: _Scan, name: str, args: int) -> None:
    known = scan.methods.get(name, args)
    scan.methods[name] = args if known == args else None


def _term_arg(scan: _Scan, pos: int, scope: _Scope, depth: int = 0) -> int:
    """Step over one TermArg without evaluating it; a form the scan does not know is unreadable."""
    if depth > _MAX_DEPTH:
        raise _UnreadableError
    op = _byte(scan, pos, scope.end)
    number = _integer(scan, pos, scope.end)
    if number is not None:
        return number[1]
    if op == _STRING:
        return _string(scan, pos, scope.end)[1]
    if op in _NAME_START:
        return _call(scan, pos, scope, depth)
    if op in _OPERATORS:
        operands, targets = _OPERATORS[op]
        pos += 1
        for _ in range(operands):
            pos = _term_arg(scan, pos, scope, depth + 1)
        for _ in range(targets):
            pos = _target(scan, pos, scope)
        return pos
    if op == _EXT and _byte(scan, pos + 1, scope.end) == _COND_REF_OF:
        return _target(scan, _target(scan, pos + 2, scope), scope)
    raise _UnreadableError


def _call(scan: _Scan, pos: int, scope: _Scope, depth: int) -> int:
    """Step over a name: a plain reference, or a call followed by the method's arguments."""
    path, pos = _name_string(scan, pos, scope.end, scope.path)
    if not path:
        raise _UnreadableError
    if path[-1] not in scan.methods:
        return pos
    args = scan.methods[path[-1]]
    if args is None:
        raise _UnreadableError
    for _ in range(args):
        pos = _term_arg(scan, pos, scope, depth + 1)
    return pos


def _target(scan: _Scan, pos: int, scope: _Scope) -> int:
    """Step over a Target: the null name, a Local or Arg, Debug, or a name that is not a call."""
    op = _byte(scan, pos, scope.end)
    if op == _ZERO or op in _LOCAL_OR_ARG:
        return pos + 1
    if op == _EXT and _byte(scan, pos + 1, scope.end) == _EXT_DEBUG:
        return pos + 2
    if op not in _NAME_START:
        raise _UnreadableError
    path, pos = _name_string(scan, pos, scope.end, scope.path)
    if not path or path[-1] in scan.methods:
        raise _UnreadableError
    return pos


def _store(scan: _Scan, pos: int, scope: _Scope) -> int:
    """Step over a Store run at load time; one writing an id makes that id computed."""
    target = _term_arg(scan, pos + 1, scope)
    if _byte(scan, target, scope.end) in _NAME_START:
        path, _ = _name_string(scan, target, scope.end, scope.path)
        _count_computed(scan, _id_name(path))
    return _target(scan, target, scope)


def _create_field(scan: _Scan, pos: int, scope: _Scope, arguments: int) -> int:
    for _ in range(arguments):
        pos = _term_arg(scan, pos, scope)
    return _name_string(scan, pos, scope.end, scope.path)[1]


def _extended(scan: _Scan, pos: int, scope: _Scope) -> int:
    op = _byte(scan, pos + 1, scope.end)
    if op in _SCOPE_KINDS:
        kind, fixed = _SCOPE_KINDS[op]
        return _enter(scan, pos + 2, scope, kind, fixed)
    if op in (_EXT_FIELD, _EXT_INDEX_FIELD, _EXT_BANK_FIELD):
        return _package(scan, pos + 2, scope.end).end
    if op == _EXT_MUTEX:
        return _name_string(scan, pos + 2, scope.end, scope.path)[1] + 1
    if op == _EXT_EVENT:
        return _name_string(scan, pos + 2, scope.end, scope.path)[1]
    if op == _EXT_OPREGION:
        return _op_region(scan, pos + 2, scope)
    if op == _EXT_CREATE_FIELD:
        return _create_field(scan, pos + 2, scope, 3)
    raise _UnreadableError


_OPS: Final[dict[int, Callable[[_Scan, int, _Scope], int]]] = {
    _NAME: _name,
    _SCOPE: _scope_op,
    _METHOD: _method,
    _ALIAS: _alias,
    _EXTERNAL: _external,
    _IF: _if,
    _ELSE: _else,
    _WHILE: _skip_counted,
    _NOOP: lambda _scan, pos, _scope: pos + 1,
    _STORE: _store,
    **dict.fromkeys(_CREATE_FIELDS, lambda scan, pos, scope: _create_field(scan, pos + 1, scope, 2)),
    _EXT: _extended,
}


def _walk(scan: _Scan, scope: _Scope, pos: int) -> None:
    """Read the declarations of one scope up to its end; an unreadable one ends this scope only."""
    if scope.depth > _MAX_DEPTH:
        scan.stops += 1
        return
    while pos < scope.end:
        handler = _OPS.get(scan.data[pos])
        try:
            if handler is None:
                raise _UnreadableError
            pos = handler(scan, pos, scope)
        except _UnreadableError:
            scan.stops += 1
            return
        if pos > scope.end:
            scan.stops += 1
            return


def scan_aml_names(table: bytes) -> JsonObject:
    """Return the named objects of one DSDT or SSDT and the count of what the scan could not read.

    Args:
        table: the whole table, its 36-byte header included.

    Returns:
        ``objects`` (each device, processor, power resource and thermal zone, and any other
        scope holding an id: ``path``, ``scope_kind``, ``hid``, ``cids``, ``uid``, ``adr``),
        ``conditional_objects`` (the same for one declared only inside an ``If`` or ``Else``, so
        it may not exist on the running machine), ``computed`` (ids a method or an expression
        sets, or that depend on a condition, by ``hid``, ``cid``, ``uid`` and ``adr``),
        ``skipped_conditional`` (``While`` blocks, and ``If`` blocks whose condition the scan cannot step over, left
        unread) and ``stops`` (scopes whose rest could not be read; a cut table counts one).

    Examples:
        >>> body = bytes([0x5B, 0x82, 0x0F]) + b"DEV0" + bytes([0x08]) + b"_HID" + bytes([0x0C, 0x41, 0xD0, 0x0A, 0x08])
        >>> head = b"SSDT" + (36 + len(body)).to_bytes(4, "little") + bytes([2]) + bytes(27)
        >>> found = scan_aml_names(head + body)["objects"][0]
        >>> found["path"], found["scope_kind"], found["hid"]
        ('\\\\DEV0', 'device', 'PNP0A08')
    """
    stated = int.from_bytes(table[_LENGTH_BYTES : 2 * _LENGTH_BYTES], "little") if len(table) >= _HEADER else 0
    revision = table[_REVISION_OFFSET] if len(table) > _REVISION_OFFSET else 0
    ones = _ONES_64 if revision >= _INT64_REVISION else _ONES_32
    end = min(stated, len(table))
    root = _Scope(path=(), end=end, depth=0)
    # A method may be called above its declaration: a first walk learns every argument count,
    # the second reads the table with all of them known.
    first = _Scan(data=table, ones=ones)
    _walk(first, root, _HEADER)
    scan = _Scan(data=table, ones=ones, methods=first.methods)
    if stated > len(table) or end < _HEADER:
        scan.stops += 1
    _walk(scan, root, _HEADER)
    kept = [o for o in scan.objects.values() if _kept(o)]
    objects: list[JsonValue] = [o.as_json() for o in kept if not o.conditional]
    conditional: list[JsonValue] = [o.as_json() for o in kept if o.conditional]
    computed: JsonObject = {name.lstrip("_").lower(): count for name, count in scan.computed.items()}
    return {
        "objects": objects,
        "conditional_objects": conditional,
        "computed": computed,
        "skipped_conditional": scan.conditional_skipped,
        "stops": scan.stops,
    }


def _kept(found: _Object) -> bool:
    """Return whether ``found`` is listed: every device-like kind is, and any other scope that holds an id."""
    holds_id = bool(found.cids) or any(value is not None for value in (found.hid, found.uid, found.adr))
    return found.kind in _RECORDED_KINDS or holds_id


__all__ = ["ScopeKind", "scan_aml_names"]
