"""The Windows OS bindings: what Windows itself keyed to a disk, a network or a TPM.

These rows record the identities the installed OS remembered for the hardware it ran on. They
are the part of a machine a move most often breaks without anyone noticing: a drive letter that
moves, a network that turns Public, a key bound to the old TPM.

Contents:
    * :func:`read_mounted_devices` - ``disks.mounted_devices``, the mount manager's partition ids.
    * :func:`read_boot_configuration` - ``windows.boot_configuration``, the BCD device elements.
    * :func:`read_network_list` - ``windows.network_list``, the network location profiles.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from ..domain.bcd import decode_bcd_device, is_device_element
from ..domain.mounted_devices import decode_mounted_device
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


def _mounted_entry(data: RegistryData) -> JsonObject:
    """One value decoded; data that is not binary (never written by the mount manager) kept as is."""
    if isinstance(data, bytes):
        return decode_mounted_device(data)
    return {"kind": "unknown", "value": registry_json(data)}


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


def _bcd_object(src: WindowsSources, object_id: str) -> JsonObject:
    """One BCD object: its type, its description and its device elements decoded."""
    key = rf"{BCD_OBJECTS}\{object_id}"
    object_type = src.registry.values(key + r"\Description").get("Type")
    elements_key = key + r"\Elements"
    element_ids = src.registry.subkeys(elements_key)
    description = (
        _element(src, rf"{elements_key}\{_DESCRIPTION_ELEMENT}") if _DESCRIPTION_ELEMENT in element_ids else None
    )
    devices: JsonObject = {}
    for element_id in element_ids:
        data = _element(src, rf"{elements_key}\{element_id}") if is_device_element(element_id) else None
        if isinstance(data, bytes):
            devices[element_id] = decode_bcd_device(data)
    return {
        "type": f"0x{object_type:08x}" if isinstance(object_type, int) else None,
        "description": description if isinstance(description, str) else None,
        "devices": devices,
    }


def read_boot_configuration(src: WindowsSources) -> JsonValue:
    """Read the system BCD store: each object with its type, description and device elements.

    Keyed by the object GUIDs BCD uses itself. Only Administrators may read the store, so an
    unelevated reading records this item's refusal rather than an empty store.

    Raises:
        SourceError: the store cannot be opened (not elevated, or not mounted).
    """
    return {object_id: _bcd_object(src, object_id) for object_id in src.registry.subkeys(BCD_OBJECTS)}


def _signatures(src: WindowsSources, kind: str) -> list[JsonValue]:
    """The signatures of one kind; a missing ``Managed`` or ``Unmanaged`` key means none of that kind."""
    key = rf"{NETWORK_LIST}\Signatures\{kind.capitalize()}"
    return [{"kind": kind, "key": sig, "values": values(src, rf"{key}\{sig}")} for sig in optional_subkeys(src, key)]


def read_network_list(src: WindowsSources) -> JsonValue:
    """Read the network location profiles and the signatures that select them, as Windows stores them.

    A signature names the network Windows recognised (its gateway MAC and DNS suffix); its profile
    holds the name and category (Public, Private, Domain) the network got. A moved machine that
    meets an unknown gateway gets a new profile, which is how a firewall rule bound to "Private"
    stops applying. ``DateCreated`` and ``DateLastConnected`` (SYSTEMTIME, kept as hex) change by
    themselves and compare as volatile. ``Profiles`` grants only Administrators and the network
    list service, so an unelevated reading records the refusal rather than "no networks".

    Raises:
        SourceError: ``Profiles`` cannot be listed.
    """
    profiles_key = NETWORK_LIST + r"\Profiles"
    profiles: list[JsonValue] = [
        {"guid": guid, "values": values(src, rf"{profiles_key}\{guid}")} for guid in src.registry.subkeys(profiles_key)
    ]
    return {"profiles": profiles, "signatures": [*_signatures(src, "managed"), *_signatures(src, "unmanaged")]}


__all__ = [
    "BCD_OBJECTS",
    "MOUNTED_DEVICES",
    "NETWORK_LIST",
    "read_boot_configuration",
    "read_mounted_devices",
    "read_network_list",
]
