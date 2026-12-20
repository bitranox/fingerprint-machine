"""Decode the UEFI variables a reading records: their attributes, boot entries and key databases.

The layouts are the UEFI specification's, as EDK2 declares them (``MdePkg/Include``):
``Uefi/UefiMultiPhase.h`` for the attribute bits, ``Uefi/UefiSpec.h`` for ``EFI_LOAD_OPTION``
(``Boot####``) and ``Guid/ImageAuthentication.h`` for ``EFI_SIGNATURE_LIST`` (``PK``, ``KEK``,
``db``, ``dbx``). An ``EFI_GUID`` in a variable is stored as the specification's mixed-endian
structure (``Data1`` to ``Data3`` little-endian), which :func:`uuid.UUID` reads as ``bytes_le``.

Only the variables :data:`ALLOWLIST` names are decoded; every other variable a Linux reading lists
is recorded by name, attributes, size and SHA-256. A certificate in a key database is recorded by
its public fields (:func:`~.certificates.describe_certificate`); a variable holds no secret.

Contents:
    * :data:`EFI_GLOBAL_VARIABLE`, :data:`EFI_IMAGE_SECURITY_DATABASE` - the vendor GUIDs.
    * :class:`VariableId` - a variable's name and vendor GUID.
    * :class:`FirmwareVariable` - one variable's attributes and data.
    * :data:`MAX_VARIABLE_BYTES` - the largest variable read whole.
    * :data:`ALLOWLIST` - the variables decoded on both OSes (``Boot####`` follow ``BootOrder``).
    * :func:`attribute_names` - the attribute bits a value sets.
    * :func:`boot_option_id` - the ``Boot####`` variable for one ``BootOrder`` entry.
    * :func:`decode_boot_order` - ``BootOrder`` as option numbers.
    * :func:`decode_load_option` - one ``Boot####`` entry.
    * :class:`SignatureEntry` - one entry of a signature-list database.
    * :func:`iter_signatures` - the entries of a signature-list database, one at a time.
    * :func:`decode_variable` - an allowlisted variable's decoded value.
    * :func:`describe_variable` - the record of one variable in a reading.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NamedTuple

from .certificates import describe_certificate

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from .json_types import JsonObject, JsonValue

#: EFI_GLOBAL_VARIABLE (UEFI spec 3.3): PK, KEK, SecureBoot, SetupMode, BootOrder, Boot####.
EFI_GLOBAL_VARIABLE: Final = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
#: EDK2 gMtcVendorGuid (MdeModulePkg Guid/MtcVendor.h): the ``MTC`` monotonic-counter variable.
MTC_VENDOR: Final = "eb704011-1402-11d3-8e77-00a0c969723b"
#: EFI_IMAGE_SECURITY_DATABASE_GUID (ImageAuthentication.h): db, dbx, dbt.
EFI_IMAGE_SECURITY_DATABASE: Final = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
#: The largest variable read whole, on both OSes; a key database runs to tens of KiB. A variable
#: past this is refused rather than truncated, so a reading never records half of one.
MAX_VARIABLE_BYTES: Final = 1 << 20

# EFI_VARIABLE_* bits, UefiMultiPhase.h.
_ATTRIBUTES: Final[tuple[tuple[int, str], ...]] = (
    (0x01, "non_volatile"),
    (0x02, "bootservice_access"),
    (0x04, "runtime_access"),
    (0x08, "hardware_error_record"),
    (0x10, "authenticated_write_access"),
    (0x20, "time_based_authenticated_write_access"),
    (0x40, "append_write"),
)
# LOAD_OPTION_* bits and categories, UefiSpec.h.
_ACTIVE, _FORCE_RECONNECT, _HIDDEN, _CATEGORY = 0x1, 0x2, 0x8, 0x1F00
_CATEGORIES: Final[Mapping[int, str]] = MappingProxyType({0x0000: "boot", 0x0100: "app"})
# EFI_CERT_*_GUID, ImageAuthentication.h; any other signature type is named by its GUID.
_X509: Final = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
_SIGNATURE_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "c1c41626-504c-4092-aca9-41f936934328": "sha256",
        "3c5766e8-269c-4e34-aa14-ed776e85b3b6": "rsa2048",
        _X509: "x509",
        "3bd2a492-96c0-4079-b420-fcf98ef103ed": "x509_sha256",
    }
)
_GUID_BYTES = 16
_LIST_HEADER = struct.Struct("<16sIII")
_LOAD_OPTION_HEADER = struct.Struct("<IH")
_U16 = struct.Struct("<H")
_UCS2_NUL = b"\0\0"


@dataclass(frozen=True, slots=True)
class VariableId:
    """A UEFI variable's name and vendor GUID (lower case, no braces)."""

    name: str
    guid: str


class FirmwareVariable(NamedTuple):
    """One variable as the firmware returns it: its attribute bits and its data."""

    attributes: int
    data: bytes


SECURE_BOOT: Final = VariableId("SecureBoot", EFI_GLOBAL_VARIABLE)
SETUP_MODE: Final = VariableId("SetupMode", EFI_GLOBAL_VARIABLE)
BOOT_ORDER: Final = VariableId("BootOrder", EFI_GLOBAL_VARIABLE)
#: The variables decoded on both OSes, in reading order; the ``Boot####`` entries ``BootOrder``
#: names follow it.
ALLOWLIST: Final[tuple[VariableId, ...]] = (
    SECURE_BOOT,
    SETUP_MODE,
    VariableId("PK", EFI_GLOBAL_VARIABLE),
    VariableId("KEK", EFI_GLOBAL_VARIABLE),
    VariableId("db", EFI_IMAGE_SECURITY_DATABASE),
    VariableId("dbx", EFI_IMAGE_SECURITY_DATABASE),
    BOOT_ORDER,
)
_SIGNATURE_DATABASES: Final = frozenset(v.name for v in ALLOWLIST if v.name in {"PK", "KEK", "db", "dbx"})


def attribute_names(attributes: int) -> list[JsonValue]:
    """Return the names of the attribute bits ``attributes`` sets.

    Example:
        >>> attribute_names(0x27)
        ['non_volatile', 'bootservice_access', 'runtime_access', 'time_based_authenticated_write_access']
    """
    return [name for bit, name in _ATTRIBUTES if attributes & bit]


def boot_option_id(number: str) -> VariableId:
    """Return the ``Boot####`` variable of one ``BootOrder`` entry (four upper-case hex digits).

    Example:
        >>> boot_option_id("000A").name
        'Boot000A'
    """
    return VariableId(f"Boot{number}", EFI_GLOBAL_VARIABLE)


def decode_boot_order(data: bytes) -> list[str]:
    """Return ``BootOrder`` as option numbers, four upper-case hex digits each.

    Raises:
        ValueError: the data is not a whole number of u16 entries.

    Example:
        >>> decode_boot_order(bytes([1, 0, 0x0A, 0]))
        ['0001', '000A']
    """
    if len(data) % _U16.size:
        msg = f"BootOrder is {len(data)} bytes, not a list of u16"
        raise ValueError(msg)
    return [f"{n:04X}" for (n,) in _U16.iter_unpack(data)]


def _description_end(data: bytes) -> int:
    for pos in range(_LOAD_OPTION_HEADER.size, len(data) - 1, 2):
        if data[pos : pos + 2] == _UCS2_NUL:
            return pos
    msg = "load option description has no terminating NUL"
    raise ValueError(msg)


def decode_load_option(data: bytes) -> JsonObject:
    """Return one ``EFI_LOAD_OPTION`` (a ``Boot####`` variable).

    The device path list is kept as hex: it names the disk partition (GPT GUID or MBR signature)
    or the NIC (MAC) the entry boots from, which is what identifies it across a move.

    Raises:
        ValueError: the option is truncated or its description is not UTF-16.

    Example:
        >>> opt = struct.pack("<IH", 1, 4) + "OS".encode("utf-16-le") + b"\\0\\0" + bytes([0x7F, 0xFF, 4, 0]) + b"x"
        >>> d = decode_load_option(opt)
        >>> d["description"], d["active"], d["category"], d["file_path_list"], d["optional_data"]
        ('OS', True, 'boot', '7fff0400', '78')
    """
    if len(data) < _LOAD_OPTION_HEADER.size:
        msg = f"load option is {len(data)} bytes"
        raise ValueError(msg)
    attributes, path_length = _LOAD_OPTION_HEADER.unpack_from(data)
    end = _description_end(data)
    description = data[_LOAD_OPTION_HEADER.size : end].decode("utf-16-le")
    path_start = end + len(_UCS2_NUL)
    path_end = path_start + path_length
    if path_end > len(data):
        msg = f"load option device path runs past its {len(data)} bytes"
        raise ValueError(msg)
    category = attributes & _CATEGORY
    return {
        "attributes": attributes,
        "active": bool(attributes & _ACTIVE),
        "force_reconnect": bool(attributes & _FORCE_RECONNECT),
        "hidden": bool(attributes & _HIDDEN),
        "category": _CATEGORIES.get(category, f"0x{category:04x}"),
        "description": description,
        "file_path_list": data[path_start:path_end].hex(),
        "optional_data": data[path_end:].hex(),
    }


class SignatureEntry(NamedTuple):
    """One ``EFI_SIGNATURE_DATA``: its list's signature type, its owner and its data."""

    signature_type: str
    owner: str
    data: bytes


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def iter_signatures(data: bytes) -> Iterator[SignatureEntry]:
    """Yield every entry of a signature-list database (``PK``, ``KEK``, ``db``, ``dbx``) in order.

    Raises:
        ValueError: a list header is truncated or its sizes do not add up; the entries before it
            have been yielded.

    Example:
        >>> owner = uuid.UUID("77fa9abd-0359-4d32-bd60-28f4e78f784b").bytes_le
        >>> sha = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328").bytes_le
        >>> one = sha + struct.pack("<III", 28 + 48, 0, 48) + owner + bytes(32)
        >>> [(e.signature_type, e.owner, len(e.data)) for e in iter_signatures(one)]
        [('c1c41626-504c-4092-aca9-41f936934328', '77fa9abd-0359-4d32-bd60-28f4e78f784b', 32)]
    """
    pos = 0
    while pos < len(data):
        if len(data) - pos < _LIST_HEADER.size:
            msg = f"signature list header truncated at byte {pos}"
            raise ValueError(msg)
        raw_type, list_size, header_size, entry_size = _LIST_HEADER.unpack_from(data, pos)
        start = pos + _LIST_HEADER.size + header_size
        end = pos + list_size
        body = end - start
        if end > len(data) or body < 0 or entry_size <= _GUID_BYTES or body % entry_size:
            msg = f"signature list at byte {pos} has inconsistent sizes"
            raise ValueError(msg)
        signature_type = _guid(raw_type)
        for off in range(start, end, entry_size):
            owner = _guid(data[off : off + _GUID_BYTES])
            yield SignatureEntry(signature_type, owner, data[off + _GUID_BYTES : off + entry_size])
        pos = end


def _signature_json(entry: SignatureEntry) -> JsonObject:
    kind = _SIGNATURE_TYPES.get(entry.signature_type, entry.signature_type)
    head: JsonObject = {"type": kind, "owner": entry.owner}
    if entry.signature_type == _X509:
        return {**head, **describe_certificate(entry.data)}
    return {**head, "hash": entry.data.hex().upper()}


def _signature_database(data: bytes) -> JsonObject:
    entries: list[JsonValue] = []
    try:
        # extend keeps the entries appended before a broken list raises.
        entries.extend(_signature_json(entry) for entry in iter_signatures(data))
    except ValueError as exc:
        return {"entries": entries, "error": f"ValueError: {exc}"}
    return {"entries": entries}


def _flag(data: bytes) -> JsonValue:
    if len(data) != 1:
        msg = f"a flag variable is one byte, this one {len(data)}"
        raise ValueError(msg)
    return bool(data[0])


def decode_variable(variable: VariableId, data: bytes) -> JsonValue:
    """Return an allowlisted variable's decoded value; a variable not in :data:`ALLOWLIST` is a ``Boot####``.

    Raises:
        ValueError: the data does not have the variable's layout (a key database's own error is
            recorded inside its value, with the entries before it).

    Example:
        >>> decode_variable(SECURE_BOOT, b"\\x01"), decode_variable(BOOT_ORDER, b"\\x02\\x00")
        (True, ['0002'])
    """
    if variable in {SECURE_BOOT, SETUP_MODE}:
        return _flag(data)
    if variable == BOOT_ORDER:
        boot_order: list[JsonValue] = list(decode_boot_order(data))
        return boot_order
    if variable.name in _SIGNATURE_DATABASES:
        return _signature_database(data)
    return decode_load_option(data)


def describe_variable(variable: VariableId, found: FirmwareVariable | None, *, decode: bool) -> JsonObject:
    """Return the record of one variable in a reading.

    Args:
        variable: its name and vendor GUID.
        found: what the firmware returned, or None when the variable does not exist.
        decode: add the decoded ``value`` (allowlisted variables only).

    Example:
        >>> r = describe_variable(SECURE_BOOT, FirmwareVariable(0x06, b"\\x01"), decode=True)
        >>> r["present"], r["attribute_names"], r["size"], r["value"]
        (True, ['bootservice_access', 'runtime_access'], 1, True)
        >>> describe_variable(SECURE_BOOT, None, decode=True)
        {'name': 'SecureBoot', 'guid': '8be4df61-93ca-11d2-aa0d-00e098032b8c', 'present': False}
    """
    head: JsonObject = {"name": variable.name, "guid": variable.guid, "present": found is not None}
    if found is None:
        return head
    record: JsonObject = {
        **head,
        "attributes": found.attributes,
        "attribute_names": attribute_names(found.attributes),
        "size": len(found.data),
        "sha256": hashlib.sha256(found.data).hexdigest().upper(),
    }
    if not decode:
        return record
    try:
        return {**record, "value": decode_variable(variable, found.data)}
    except ValueError as exc:
        return {**record, "error": f"{type(exc).__name__}: {exc}"}


__all__ = [
    "ALLOWLIST",
    "BOOT_ORDER",
    "EFI_GLOBAL_VARIABLE",
    "EFI_IMAGE_SECURITY_DATABASE",
    "MAX_VARIABLE_BYTES",
    "MTC_VENDOR",
    "SECURE_BOOT",
    "SETUP_MODE",
    "FirmwareVariable",
    "SignatureEntry",
    "VariableId",
    "attribute_names",
    "boot_option_id",
    "decode_boot_order",
    "decode_load_option",
    "decode_variable",
    "describe_variable",
    "iter_signatures",
]
