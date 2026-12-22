"""Compare two readings field by field, and score how much of the machine is identical.

A reading is a tree of JSON. Comparing flattens both trees into ``dotted.path -> value`` pairs
and gives every path one :class:`FieldStatus`.

List entries are paired by position, except in the lists
:data:`~fingerprint_machine.domain.list_keys.LIST_KEYS` names (devices, tables, drivers): those
are paired by what each entry describes, so one extra device on one side differs in its own rows
only, instead of shifting every entry after it.

Two kinds of path are shown but not scored, because their difference says nothing about the
machine:

* volatile paths: mostly counters and clocks that change between two readings of the same machine
  (free memory, uptime, lease expiry, interrupt counts), and a few paths left out for another
  reason, given beside each (devices the firmware declares only under a condition, the line number
  of a udev rule). They are named in four ways: by path prefix, matched on the path's shape (list
  indexes stripped, so one entry covers every device); by leaf name for a property that turns up
  in many WMI classes; by name and vendor GUID for a UEFI variable the firmware rewrites on every
  boot; and by a pattern for the checksum of the boot logo's ACPI table.
* paths only one side has when the two readings come from different schema versions: a newer
  reader collects fields an older one never asked for, and the older baseline cannot be
  re-collected once the machine it came from is gone.

Contents:
    * :class:`FieldStatus` - the status of one compared field.
    * :class:`FieldRow` - one compared field.
    * :class:`Comparison` - all compared fields.
    * :func:`flatten` - a JSON tree as ``(path, value)`` pairs.
    * :func:`compare_readings` - compare two readings.
    * :class:`Score` - the status counts and the identical share.
    * :class:`ReadingLabels` - the names of the two compared readings.
    * :func:`score` - the counts and the identical share.
    * :func:`comparison_document` - the comparison as JSON.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING

from .list_keys import LIST_KEYS, NO_KEYS, entry_labels
from .sources import path_shape, source_of
from .uefi_variables import EFI_GLOBAL_VARIABLE, MTC_VENDOR, VariableId

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from .json_types import JsonObject, JsonValue
    from .list_keys import KeyComponent

# /proc/meminfo counters; the sizes beside them (MemTotal, SwapTotal, Hugepagesize, ...) stay scored.
_MEMINFO_COUNTERS = (
    "Active",
    "AnonHugePages",
    "AnonPages",
    "Bounce",
    "Buffers",
    "Cached",
    "CmaFree",
    "Committed_AS",
    "Dirty",
    "FileHugePages",
    "FilePmdMapped",
    "HugePages_Free",
    "HugePages_Rsvd",
    "HugePages_Surp",
    "Inactive",
    "KReclaimable",
    "KernelStack",
    "Mapped",
    "MemAvailable",
    "MemFree",
    "Mlocked",
    "NFS_Unstable",
    "PageTables",
    "Percpu",
    "SReclaimable",
    "SUnreclaim",
    "SecPageTables",
    "Shmem",
    "Slab",
    "SwapCached",
    "SwapFree",
    "Unaccepted",
    "Unevictable",
    "VmallocUsed",
    "Writeback",
    "Zswap",
)

#: Paths that are shown but not scored, each with everything below it, matched on the path's shape
#: (list indexes stripped). Most change between readings of one machine; an entry left out for
#: another reason says so beside it. Leaf 1 EBX is volatile whole: bits 31:24 are the initial APIC
#: id of whichever CPU ran the read, and a raw register is recorded as read, never masked.
VOLATILE_PREFIXES = (
    "meta.",
    "windows.last_boot",
    "windows.uptime_s",
    "platform.boot_id",
    # The kernel numbers disks in the order they attach, so these link names change on reboot.
    "disks.disk_links.by-diskseq",
    # Firmware declares devices under an If that may not exist here: one firmware declares 2048
    # processors that way for a machine with 16, which would outweigh every real difference.
    "acpi.names[].conditional_objects",
    "cpuid.raw.0x00000001:0.ebx",
    "pci.devices[].power_state",
    "pci.devices[].config.header.status",
    "network.adapters[].neighbours",
    "network.tables.neighbours",
    # Where a udev rule, or a mount line that is no entry, stands in its file: a comment added above
    # it moves the number and leaves the line as it was. What the line says stays scored.
    "network.naming_rules[].line",
    "disks.fstab[].line",
    "disks.crypttab[].line",
    "devices.modules[].refcount",
    "security.ima.runtime_measurements_count",
    # A service's run state, not its configuration: trigger-start services start and stop on an
    # idle machine, and each start gets a new process id. StartMode and the rest stay scored.
    "services.all[].ProcessId",
    "services.all[].State",
    "services.all[].Started",
    "services.all[].AcceptStop",
    "services.all[].AcceptPause",
    # Windows stamps a network profile with when it was created and last connected (SYSTEMTIME);
    # both move by themselves, the profile's name and category stay scored.
    "windows.network_list.profiles[].values.DateCreated",
    "windows.network_list.profiles[].values.DateLastConnected",
    "windows.licensing_products[].TrustedTime",
    # Measured changing on every reading of one idle Windows VM; Microsoft does not document it.
    "cpu.cpus[].registry.Patch Configuration Used",
    *(f"memory.meminfo.{name}" for name in _MEMINFO_COUNTERS),
)

#: Property names that are counters or clocks wherever they occur.
VOLATILE_KEYS = frozenset(
    {
        "AntispywareSignatureAge",
        "AntispywareSignatureLastUpdated",
        "AntivirusSignatureAge",
        "AntivirusSignatureLastUpdated",
        "CurrentClockSpeed",
        "CurrentUsage",
        "CurrentVoltage",
        "DHCPLeaseExpires",
        "DHCPLeaseObtained",
        "FreePhysicalMemory",
        "FreeSpace",
        "FreeSpaceInPagingFiles",
        "FreeVirtualMemory",
        "FullScanAge",
        "FullScanEndTime",
        "FullScanStartTime",
        "GracePeriodRemaining",
        "LastBootUpTime",
        "LoadPercentage",
        "LocalDateTime",
        "LsaPid",
        "NISSignatureAge",
        "NISSignatureLastUpdated",
        "NumberOfProcesses",
        "NumberOfUsers",
        "PeakUsage",
        "PreferredLifetime",
        "QuickScanAge",
        "QuickScanEndTime",
        "QuickScanStartTime",
        "SizeRemaining",
        "TimeOfLastReset",
        "ValidLifetime",
        "cpu_mhz",
        "cpuinfo_cur_freq",
        "per_cpu_counts",
        "scaling_cur_freq",
    }
)

#: UEFI variables the firmware rewrites on every boot: ``BootCurrent``
#: holds the Boot#### entry this boot started from (UEFI 2.10, section 3.3, global variable GUID)
#: and ``MTC`` the high half of the monotonic counter, which EDK2's MonotonicCounterRuntimeDxe
#: raises at every boot. Measured: two readings of one VM across a reboot differed in exactly these
#: two rows. The GUID is part of the rule because a variable of the same name under another vendor
#: is that vendor's own data and stays scored.
VOLATILE_UEFI_VARIABLES: tuple[VariableId, ...] = (
    VariableId("BootCurrent", EFI_GLOBAL_VARIABLE),
    VariableId("MTC", MTC_VENDOR),
)

# A prefix match on the path shape cannot name one entry (the shape strips list keys, so it would
# silence every variable). The entry's own label is built by the same function that labels the
# reading's entries, so the two can never disagree on its spelling; the closing bracket ends the
# match at the label, so only that entry's own fields match.
_VOLATILE_ENTRY_PREFIXES: tuple[str, ...] = tuple(
    f"uefi.variables[{label}]"
    for label in entry_labels(
        [{"name": var.name, "guid": var.guid} for var in VOLATILE_UEFI_VARIABLES],
        LIST_KEYS["uefi.variables"],
    )
)


#: The boot logo's table (BGRT) holds the memory address the firmware put the image at on this boot,
#: so its checksum moves on a reboot of an unchanged machine. That one field, of every BGRT entry
#: (a second one is numbered ``#2``); the closing bracket keeps a longer signature out.
_BOOT_LOGO_CHECKSUM = re.compile(r"acpi\.tables\[=BGRT(?:#[0-9]+)?\]\.checksum")


class FieldStatus(StrEnum):
    """How one field of the two readings compares."""

    SAME = "same"
    DIFF = "diff"
    ONLY_ORIGINAL = "only-original"
    ONLY_ACTUAL = "only-actual"
    VOLATILE = "volatile"
    NEWER_PROBE_ONLY = "newer-probe-only"


#: The statuses that count towards the score.
SCORED = (FieldStatus.SAME, FieldStatus.DIFF, FieldStatus.ONLY_ORIGINAL, FieldStatus.ONLY_ACTUAL)
#: The statuses that mean the machine looks different.
DIFFERING = (FieldStatus.DIFF, FieldStatus.ONLY_ORIGINAL, FieldStatus.ONLY_ACTUAL)


@dataclass(frozen=True)
class FieldRow:
    """One compared field: its path, both values, its status and the hardware field it comes from."""

    path: str
    original: JsonValue
    actual: JsonValue
    status: FieldStatus
    source: str | None = None


@dataclass
class Comparison:
    """Every compared field, in path order."""

    rows: list[FieldRow] = field(default_factory=list["FieldRow"])

    def counts(self) -> Counter[FieldStatus]:
        """Return how many fields have each status, in the order the statuses first occur."""
        return Counter(row.status for row in self.rows)

    def differences(self) -> list[str]:
        """Return the paths whose status says the machine looks different."""
        return [row.path for row in self.rows if row.status in DIFFERING]


def flatten(
    data: JsonValue,
    prefix: str = "",
    *,
    keys: Mapping[str, tuple[KeyComponent, ...]] = NO_KEYS,
) -> Iterator[tuple[str, JsonValue]]:
    """Yield ``(dotted.path, value)`` pairs; a list of scalars stays one value.

    Args:
        data: the JSON tree.
        prefix: the path of ``data`` itself.
        keys: the lists whose entries are labelled by a key instead of an index, by path shape;
            :data:`~fingerprint_machine.domain.list_keys.LIST_KEYS` to compare. By default every
            list is labelled by index, which locates an entry inside one document.

    Examples:
        >>> list(flatten({"a": {"b": 1, "c": [1, 2]}, "d": [{"e": 3}]}))
        [('a.b', 1), ('a.c', [1, 2]), ('d[0].e', 3)]
        >>> list(flatten({"d": [{"e": 3}]}, keys={"d": (("e",),)}))
        [('d[=3].e', 3)]
    """
    if isinstance(data, dict):
        for key, value in data.items():
            yield from flatten(value, f"{prefix}.{key}" if prefix else key, keys=keys)
    elif isinstance(data, list) and any(isinstance(x, (dict, list)) for x in data):
        labels = entry_labels(data, keys.get(path_shape(prefix)))
        for label, value in zip(labels, data, strict=True):
            yield from flatten(value, f"{prefix}[{label}]", keys=keys)
    else:
        yield prefix, data


def is_volatile(path: str) -> bool:
    """Return whether a path changes between readings of one machine.

    Examples:
        >>> is_volatile("meta.collected_at"), is_volatile("platform.os[0].FreePhysicalMemory")
        (True, True)
        >>> is_volatile("smbios.system.uuid")
        False
        >>> is_volatile("uefi.variables[=MTC/eb704011-1402-11d3-8e77-00a0c969723b].sha256")
        True
    """
    if path_shape(path).startswith(VOLATILE_PREFIXES) or path.startswith(_VOLATILE_ENTRY_PREFIXES):
        return True
    if _BOOT_LOGO_CHECKSUM.fullmatch(path):
        return True
    leaf = path.rsplit(".", 1)[-1].split("[", 1)[0]
    return leaf in VOLATILE_KEYS


def schema_version(reading: Mapping[str, JsonValue]) -> JsonValue:
    """Return the schema version a reading records, or None for one that records none.

    Version-1 readings (the predecessor script) recorded it as ``probe_version``.

    Examples:
        >>> schema_version({"meta": {"schema_version": 2}}), schema_version({"meta": {"probe_version": 1}})
        (2, 1)
        >>> schema_version({}) is None
        True
    """
    meta = reading.get("meta")
    if not isinstance(meta, dict):
        return None
    return meta.get("schema_version", meta.get("probe_version"))


def _status(path: str, *, in_a: bool, in_b: bool, same_schema: bool) -> FieldStatus:
    if is_volatile(path):
        return FieldStatus.VOLATILE
    if in_a and in_b:
        return FieldStatus.SAME
    if not same_schema:
        return FieldStatus.NEWER_PROBE_ONLY
    return FieldStatus.ONLY_ACTUAL if in_b else FieldStatus.ONLY_ORIGINAL


def compare_readings(a: JsonObject, b: JsonObject) -> Comparison:
    """Compare two readings path by path.

    Examples:
        >>> c = compare_readings({"x": {"y": 1, "z": 2}}, {"x": {"y": 1, "z": 3, "w": 4}})
        >>> [(r.path, r.status.value) for r in c.rows]
        [('x.w', 'only-actual'), ('x.y', 'same'), ('x.z', 'diff')]
        >>> old = {"meta": {"probe_version": 1}, "x": 1}
        >>> new = {"meta": {"schema_version": 2}, "x": 1, "y": 2}
        >>> [(r.path, r.status.value) for r in compare_readings(old, new).rows if r.path == "y"]
        [('y', 'newer-probe-only')]
    """
    fa, fb = dict(flatten(a, keys=LIST_KEYS)), dict(flatten(b, keys=LIST_KEYS))
    same_schema = schema_version(a) == schema_version(b)
    out = Comparison()
    for path in sorted(set(fa) | set(fb)):
        va, vb = fa.get(path), fb.get(path)
        status = _status(path, in_a=path in fa, in_b=path in fb, same_schema=same_schema)
        if status == FieldStatus.SAME and va != vb:
            status = FieldStatus.DIFF
        out.rows.append(FieldRow(path, va, vb, status, source_of(path)))
    return out


@dataclass(frozen=True, slots=True)
class Score:
    """How many fields have each status, how many were scored, and the identical share."""

    #: Fields per status, in the order the statuses first occur among the rows.
    counts: Mapping[FieldStatus, int]
    #: Fields whose status counts towards the score (:data:`SCORED`).
    scored: int
    #: Scored fields that are the same on both sides.
    identical: int
    #: ``identical`` as a percentage of ``scored``, one decimal; 0.0 when nothing was scored.
    identical_pct: float

    def as_json(self) -> JsonObject:
        """Return the score as the comparison document records it."""
        counts: JsonObject = {status.value: n for status, n in self.counts.items()}
        return {
            "counts": counts,
            "scored": self.scored,
            "identical": self.identical,
            "identical_pct": self.identical_pct,
        }


@dataclass(frozen=True, slots=True)
class ReadingLabels:
    """The names of the two compared readings, as the report shows them."""

    original: str
    actual: str


def score(cmp: Comparison) -> Score:
    """Return the status counts, how many fields were scored, and the identical share.

    Examples:
        >>> s = score(compare_readings({"a": 1, "b": 2}, {"a": 1, "b": 3}))
        >>> s.scored, s.identical, s.identical_pct
        (2, 1, 50.0)
    """
    counts = cmp.counts()
    scored = sum(counts[status] for status in SCORED)
    same = counts[FieldStatus.SAME]
    return Score(
        counts=MappingProxyType(dict(counts)),
        scored=scored,
        identical=same,
        identical_pct=round(100.0 * same / scored, 1) if scored else 0.0,
    )


def comparison_document(cmp: Comparison, labels: ReadingLabels, *, summary: Score) -> JsonObject:
    """Return the comparison as JSON: the score, the differing paths and every row.

    Args:
        cmp: the compared rows.
        labels: the names of the two readings.
        summary: the score of ``cmp``, as :func:`score` returns it; the caller computes it once
            and keeps it beside the document.

    Returns:
        The comparison document: labels, score fields, differing paths, then every row.

    Examples:
        >>> cmp = compare_readings({"x": 1}, {"x": 2})
        >>> doc = comparison_document(cmp, ReadingLabels("vmware", "kvm"), summary=score(cmp))
        >>> doc["rows"], doc["differences"]
        ([{'field': 'x', 'original': 1, 'actual': 2, 'status': 'diff', 'source': None}], ['x'])
    """
    rows: list[JsonValue] = [
        {"field": r.path, "original": r.original, "actual": r.actual, "status": r.status.value, "source": r.source}
        for r in cmp.rows
    ]
    differences: list[JsonValue] = list(cmp.differences())
    return {
        "original": labels.original,
        "actual": labels.actual,
        **summary.as_json(),
        "differences": differences,
        "rows": rows,
    }


__all__ = [
    "DIFFERING",
    "SCORED",
    "VOLATILE_KEYS",
    "VOLATILE_PREFIXES",
    "VOLATILE_UEFI_VARIABLES",
    "Comparison",
    "FieldRow",
    "FieldStatus",
    "ReadingLabels",
    "Score",
    "compare_readings",
    "comparison_document",
    "flatten",
    "is_volatile",
    "schema_version",
    "score",
]
