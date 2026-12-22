"""Pair the entries of a list in two readings by what each entry describes, not by its position.

Two readings list the same devices, tables and drivers, but one machine can hold an entry more
than the other (a hypervisor adds a device, a driver is installed on one side only). Paired by
position, every entry after the extra one meets a different entry on the other side and each of
its fields reads as a difference. A list named in :data:`LIST_KEYS` is paired by a key read from
the entry instead: what identifies the thing it describes (a PCI device's vendor, device,
subsystem and class ids, an ACPI table's signature), never a value a comparison exists to check
(an address, a serial number, a MAC address).

An ACPI table's OEM table id is such a value: a machine has one DSDT, one FADT, one BGRT, and another
id in it is a changed field of that table. Only the SSDTs, which all share one signature, need the id
to be told apart, so it is part of their key alone (:class:`OnlyWhen`).

A keyed label starts with :data:`KEY_MARK`, so ``pci.devices[=0x15ad/...]`` never reads as an
index. Entries sharing a key are numbered in list order (the second is ``<key>#2``). If labels
still collide (a key that itself ends in ``#2``), the whole list falls back to indexes: two
entries under one path would silently merge in the comparison.

The summary's lists are not keyed. They are sorted the same way on both OSes (PCI address, then
VMBus channel instance id), so the n-th NIC of a Windows and a Linux reading of one machine meet,
and their driver names differ by OS.

Contents:
    * :data:`KeyPart` - the field paths one key component may be read from.
    * :class:`OnlyWhen` - a key component that only some entries of a list have.
    * :data:`KeyComponent` - one component of a list's key: either of the two.
    * :data:`LIST_KEYS` - the keyed lists, by path shape, and their key components.
    * :data:`NO_KEYS` - no keyed list: every list paired by position.
    * :data:`KEY_MARK` - the first character of a keyed label.
    * :func:`entry_labels` - the label of each entry of one list.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from .json_types import JsonValue

#: Dotted field paths inside an entry that may hold one key component; the first present wins,
#: because Windows and Linux name some fields differently.
type KeyPart = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OnlyWhen:
    """A key component only the entries whose ``field`` holds ``value`` have.

    Every other entry's key leaves the component out, so what it would hold is compared as a field.
    """

    field: str
    value: str
    part: KeyPart


#: One component of a list's key.
type KeyComponent = KeyPart | OnlyWhen

#: The first character of a keyed label, so a key never reads as a list index.
KEY_MARK: Final = "="
_DUPLICATE: Final = "#"
_MISSING: Final = "?"
_JOIN: Final = "/"
# A label sits inside the path's brackets; a bracket in a value would end it early.
_BRACKETS: Final = str.maketrans("[]", "()")

# One rule for both lists of ACPI tables: every SSDT has the same signature, and the OEM table id tells
# one from another; any other table is the same table whatever its id says. An SSDT that could not be
# read has no id, and on Linux its file name stands in.
_ACPI_TABLE: Final[tuple[KeyComponent, ...]] = (
    ("signature",),
    OnlyWhen(field="signature", value="SSDT", part=("oem_table_id", "file")),
)

#: The keyed lists, by path shape (list indexes stripped), and the components of their key.
LIST_KEYS: Final[Mapping[str, tuple[KeyComponent, ...]]] = MappingProxyType(
    {
        # The ids, never the address: a moved guest's device keeps its ids and changes its slot.
        "pci.devices": (
            ("vendor_id",),
            ("device_id",),
            ("subsystem_vendor_id",),
            ("subsystem_id",),
            ("class_code",),
        ),
        "smbios.structures": (("type",),),
        # A cache by the handle its processor names it with, so caches pair as the firmware links them.
        "smbios.caches": (("handle",),),
        # A port by its two designators: the board names each connector, the handle is the firmware's.
        "smbios.port_connectors": (("internal_reference",), ("external_reference",)),
        "smbios.tpm_devices": (("vendor_id_hex",),),
        "acpi.tables": _ACPI_TABLE,
        "acpi.names": _ACPI_TABLE,
        "acpi.names[].objects": (("path",),),
        "acpi.names[].conditional_objects": (("path",),),
        # Linux names a device by its sysfs name, which moves with the address; its modalias does not.
        "devices.instances": (("modalias", "name"),),
        "devices.system_drivers": (("Name",),),
        "services.all": (("Name", "name"),),
        "network.adapters[].advanced_properties": (("RegistryKeyword",),),
        "network.adapters[].bindings": (("ComponentID",),),
        # By name, not line number, so a comment inserted above a rule does not re-pair every rule.
        "network.naming_rules": (("file",), ("name",)),
        "network.config_files": (("path",),),
        # A resource keeps its number or start address when another one is added before it.
        "pci.irq_descriptors": (("IRQNumber", "irq"),),
        "pci.ioports": (("StartingAddress",),),
        "pci.iomem": (("StartingAddress",),),
        # Linux hides these addresses from a reader that is not root; such entries pair as ``=?``.
        "pci.ioports.entries": (("start",),),
        "pci.iomem.entries": (("start",),),
        # A boot entry or a variable added before another must not shift it; an efivarfs file
        # whose name could not be split pairs by that file name.
        "uefi.allowlisted": (("name",), ("guid",)),
        "uefi.variables": (("name", "file"), ("guid",)),
        # Windows network location profiles pair by their own GUID, signatures by kind and key, so a
        # network met for the first time differs in its own rows only.
        "windows.network_list.profiles": (("guid",),),
        "windows.network_list.signatures": (("kind",), ("key",)),
        "security.ssh_host_keys": (("type",),),
        # A mount pairs by where it is mounted, an encrypted volume by its mapper name: a line added
        # or a device renamed then differs in its own rows only.
        "disks.fstab": (("target",),),
        "disks.crypttab": (("name",),),
        # A dbx update adds hashes; a certificate pairs by its own hash.
        "uefi.allowlisted[].value.entries": (("hash", "sha256"),),
    }
)

#: No keyed list: every list paired by position.
NO_KEYS: Final[Mapping[str, tuple[KeyComponent, ...]]] = MappingProxyType({})


def _field(entry: JsonValue, dotted: str) -> JsonValue:
    value = entry
    for name in dotted.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(name)
    return value


def _component(entry: JsonValue, part: KeyPart) -> str:
    for dotted in part:
        value = _field(entry, dotted)
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (str, int, float)):
            return str(value)
    return _MISSING


def _parts_of(entry: JsonValue, parts: Sequence[KeyComponent]) -> Iterator[KeyPart]:
    for part in parts:
        if not isinstance(part, OnlyWhen):
            yield part
        elif _field(entry, part.field) == part.value:
            yield part.part


def _key(entry: JsonValue, parts: Sequence[KeyComponent]) -> str:
    return _JOIN.join(_component(entry, part) for part in _parts_of(entry, parts)).translate(_BRACKETS)


def _indexes(count: int) -> list[str]:
    return [str(i) for i in range(count)]


def entry_labels(items: Sequence[JsonValue], parts: Sequence[KeyComponent] | None) -> list[str]:
    """Return the label of each entry of one list: its key, or its index when the list has none.

    Args:
        items: the list's entries, in the reading's order.
        parts: the list's key components from :data:`LIST_KEYS`, or None for a list paired by
            position.

    Returns:
        One label per entry, all distinct.

    Examples:
        >>> entry_labels([{"type": 17}, {"type": 0}, {"type": 17}], (("type",),))
        ['=17', '=0', '=17#2']
        >>> entry_labels([{"type": 17}], None)
        ['0']
        >>> tables = [{"signature": "DSDT", "oem_table_id": "A"}, {"signature": "SSDT", "oem_table_id": "B"}]
        >>> entry_labels(tables, LIST_KEYS["acpi.tables"])
        ['=DSDT', '=SSDT/B']
    """
    if parts is None:
        return _indexes(len(items))
    seen: Counter[str] = Counter()
    labels: list[str] = []
    for item in items:
        key = KEY_MARK + _key(item, parts)
        seen[key] += 1
        labels.append(key if seen[key] == 1 else f"{key}{_DUPLICATE}{seen[key]}")
    if len(set(labels)) < len(labels):
        return _indexes(len(items))
    return labels


__all__ = ["KEY_MARK", "LIST_KEYS", "NO_KEYS", "KeyComponent", "KeyPart", "OnlyWhen", "entry_labels"]
