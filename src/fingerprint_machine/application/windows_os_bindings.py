"""The Windows OS bindings: what Windows itself keyed to a disk or a network.

These rows record the identities the installed OS remembered for the hardware it ran on. They
are the part of a machine a move most often breaks without anyone noticing: a drive letter that
moves, a network that turns Public.

Contents:
    * :func:`read_mounted_devices` - ``disks.mounted_devices``, the mount manager's partition ids.
    * :func:`read_boot_configuration` - ``windows.boot_configuration``, the BCD device elements.
    * :func:`read_network_list` - ``windows.network_list``, the network location profiles.
"""

from __future__ import annotations

import string
from enum import StrEnum
from typing import TYPE_CHECKING, Final

from ..domain.bcd import decode_bcd_device, is_device_element
from ..domain.machine_errors import SourceError
from ..domain.mounted_devices import decode_mounted_device
from .guard import Refusal, ask, guarded
from .windows_values import optional_subkeys, registry_json, values

if TYPE_CHECKING:
    from ..domain.json_types import JsonObject, JsonValue
    from .machine_ports import RegistryData, WindowsSources

MOUNTED_DEVICES: Final = r"HKLM\SYSTEM\MountedDevices"
#: The system BCD store as Windows mounts it. Administrators may only read it.
BCD_OBJECTS: Final = r"HKLM\BCD00000000\Objects"
#: BcdLibraryString_Description, the object's display name (localized, recorded as stored).
_DESCRIPTION_ELEMENT: Final = "12000004"
NETWORK_LIST: Final = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList"


def _as_stored(data: RegistryData) -> JsonObject:
    """Data of a type Windows never writes there, kept as it is stored instead of dropped."""
    return {"kind": "unknown", "value": registry_json(data)}


def _mounted_entry(data: RegistryData) -> JsonObject:
    return decode_mounted_device(data) if isinstance(data, bytes) else _as_stored(data)


def read_mounted_devices(src: WindowsSources) -> JsonValue:
    """Read ``MountedDevices``: each drive letter and volume with the partition it is bound to.

    Keyed by value name, sorted without case: compare pairs object keys by name, so a letter that
    moved to another partition shows as that letter's change. The key exists on every Windows, so
    its absence is a refusal, not an empty row.

    Raises:
        SourceError: the key does not exist or cannot be opened.
    """
    found = src.registry.values(MOUNTED_DEVICES)
    return {name: _mounted_entry(found[name]) for name in sorted(found, key=str.casefold)}


def _element(src: WindowsSources, key: str) -> RegistryData:
    return src.registry.values(key).get("Element")


def _description(src: WindowsSources, elements_key: str) -> JsonValue:
    text = _element(src, rf"{elements_key}\{_DESCRIPTION_ELEMENT}")
    return text if text is None or isinstance(text, str) else _as_stored(text)


def _object_type(data: RegistryData) -> JsonValue:
    if data is None:
        return None
    return f"0x{data:08x}" if isinstance(data, int) else _as_stored(data)


def _is_element_id(name: str) -> bool:
    return bool(name) and all(c in string.hexdigits for c in name)


def _device_element(src: WindowsSources, elements_key: str, element_id: str) -> JsonObject:
    if not _is_element_id(element_id):
        raise SourceError(f"{element_id} is not a BCD element id")
    data = _element(src, rf"{elements_key}\{element_id}")
    return decode_bcd_device(data) if isinstance(data, bytes) else _as_stored(data)


def _bcd_object(src: WindowsSources, object_id: str) -> JsonObject:
    """One BCD object: its type, its description and its device elements decoded.

    An element Windows refuses is recorded as that refusal in its own place, and so is one whose
    key is no element id, because nothing says what it holds.

    Raises:
        SourceError: the object's ``Description`` or its list of elements cannot be read.
    """
    key = rf"{BCD_OBJECTS}\{object_id}"
    object_type = src.registry.values(key + r"\Description").get("Type")
    elements_key = key + r"\Elements"
    element_ids = src.registry.subkeys(elements_key)
    devices: JsonObject = {
        element_id: guarded(lambda name=element_id: _device_element(src, elements_key, name))
        for element_id in element_ids
        if not _is_element_id(element_id) or is_device_element(element_id)
    }
    return {
        "type": _object_type(object_type),
        "description": guarded(lambda: _description(src, elements_key))
        if _DESCRIPTION_ELEMENT in element_ids
        else None,
        "devices": devices,
    }


def read_boot_configuration(src: WindowsSources) -> JsonValue:
    """Read the system BCD store: each object with its type, description and device elements.

    Keyed by the object GUIDs BCD uses itself. Only Administrators may read the store, so an
    unelevated reading records this item's refusal rather than an empty store. An object that is
    refused on its own costs only its own row.

    Raises:
        SourceError: the store cannot be opened (not elevated, or not mounted).
    """
    return {
        object_id: guarded(lambda object_id=object_id: _bcd_object(src, object_id))
        for object_id in src.registry.subkeys(BCD_OBJECTS)
    }


class _SignatureKind(StrEnum):
    """How Windows files a network signature; the value is what a reading records."""

    MANAGED = "managed"
    UNMANAGED = "unmanaged"


def _signatures(src: WindowsSources, kind: _SignatureKind) -> list[JsonValue]:
    """The signatures of one kind; a missing ``Managed`` or ``Unmanaged`` key means none of that kind.

    A kind Windows refuses to list is one row with the reason, so it does not read as "none".
    """
    key = rf"{NETWORK_LIST}\Signatures\{kind.value.capitalize()}"
    listed = ask(lambda: optional_subkeys(src, key))
    if isinstance(listed, Refusal):
        return [{"kind": kind.value, **listed.as_json()}]
    return [
        {"kind": kind.value, "key": sig, "values": guarded(lambda sig=sig: values(src, rf"{key}\{sig}"))}
        for sig in listed.value
    ]


def read_network_list(src: WindowsSources) -> JsonValue:
    """Read the network location profiles and the signatures that select them, as Windows stores them.

    A signature names the network Windows recognised (its gateway MAC and DNS suffix); its profile
    holds the name and category (Public, Private, Domain) the network got. A moved machine that
    meets an unknown gateway gets a new profile, which is how a firewall rule bound to "Private"
    stops applying. ``DateCreated`` and ``DateLastConnected`` (SYSTEMTIME, kept as hex) change by
    themselves and compare as volatile. ``Profiles`` grants only Administrators and the network
    list service, so an unelevated reading records the refusal rather than "no networks". A single
    profile or signature that is refused keeps its row, with the reason in place of its values.

    Raises:
        SourceError: ``Profiles`` cannot be listed.
    """
    profiles_key = NETWORK_LIST + r"\Profiles"
    profiles: list[JsonValue] = [
        {"guid": guid, "values": guarded(lambda guid=guid: values(src, rf"{profiles_key}\{guid}"))}
        for guid in src.registry.subkeys(profiles_key)
    ]
    signatures = [row for kind in _SignatureKind for row in _signatures(src, kind)]
    return {"profiles": profiles, "signatures": signatures}


__all__ = [
    "BCD_OBJECTS",
    "MOUNTED_DEVICES",
    "NETWORK_LIST",
    "read_boot_configuration",
    "read_mounted_devices",
    "read_network_list",
]
