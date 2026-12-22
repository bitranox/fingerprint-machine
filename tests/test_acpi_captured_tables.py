"""The ACPI name scan on tables captured from real machines, against the device list the OS built from them."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.acpi_tables import definition_block_names

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_FIXTURES = Path(__file__).parent / "fixtures" / "acpi"
# Namespace roots every machine has; no table declares them.
_ROOTS = {"\\", "\\_SB_", "\\_TZ_"}
# The kernel makes up an id with this prefix for an object that has no _HID.
_KERNEL_MADE = "LNX"
_DEVICE_OP = b"\x5b\x82"
_NAME_OP, _METHOD_OP = b"\x08", rb"\x14"
# A PkgLength: its lead byte says in the top two bits how many bytes follow (ACPI 20.2.4).
_PKG_LENGTH = rb"(?:[\x00-\x3f]|[\x40-\x4f].|[\x80-\x8f]..|[\xc0-\xcf]...)"
# What a shared table must not hold. Serial numbers have no form of their own to search for.
_IDENTIFIERS = {
    "uuid": r"(?i)(?<![0-9a-f])[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![0-9a-f])",
    "mac": r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])",
    "ipv4": r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])",
    "e-mail": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}",
    "product key": r"(?<![A-Z0-9])(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}(?![A-Z0-9])",
}

pytestmark = [
    pytest.mark.os_agnostic,
    pytest.mark.skipif(not _FIXTURES.is_dir(), reason="the source distribution leaves the captured tables out"),
]


def _scans(machine: str) -> dict[str, JsonObject]:
    return {p.stem: definition_block_names(p.read_bytes()) for p in sorted((_FIXTURES / machine).glob("*.aml"))}


def _declared(machine: str, *keys: str) -> dict[str, JsonObject]:
    found: dict[str, JsonObject] = {}
    for scan in _scans(machine).values():
        for key in keys:
            objects = scan[key]
            assert isinstance(objects, list)
            found.update({str(o["path"]): o for o in objects if isinstance(o, dict)})
    return found


def _linux_devices(machine: str) -> dict[str, tuple[str, str]]:
    lines = (_FIXTURES / machine / "linux_devices.txt").read_text(encoding="utf-8").splitlines()
    rows = [line.split("|") for line in lines]
    return {path: (hid, uid) for path, hid, uid in rows if path and path not in _ROOTS}


@pytest.mark.parametrize(("machine", "least"), [("openvmm", 25), ("physical", 400)])
def test_every_device_the_kernel_lists_is_declared(machine: str, least: int) -> None:
    kernel = _linux_devices(machine)
    assert len(kernel) >= least
    assert set(kernel) - set(_declared(machine, "objects", "conditional_objects")) == set()


@pytest.mark.parametrize(("machine", "least"), [("openvmm", 5), ("physical", 300)])
def test_every_device_declared_without_a_condition_is_in_the_kernel_list(machine: str, least: int) -> None:
    devices = {path for path, o in _declared(machine, "objects").items() if o["scope_kind"] == "device"}
    assert len(devices) >= least
    assert devices - set(_linux_devices(machine)) == set()


@pytest.mark.parametrize("machine", ["openvmm", "physical"])
def test_the_ids_match_the_kernel_s(machine: str) -> None:
    kernel = _linux_devices(machine)
    declared = _declared(machine, "objects", "conditional_objects")
    both = [(path, declared[path], *kernel[path]) for path in kernel if path in declared]
    hids = [(path, o["hid"], hid) for path, o, hid, _ in both if o["hid"] and not hid.startswith(_KERNEL_MADE)]
    uids = [(path, str(o["uid"]), uid) for path, o, _, uid in both if o["uid"] is not None and uid]
    assert hids
    assert uids
    assert [h for h in hids if h[1] != h[2]] == []
    assert [u for u in uids if u[1] != u[2]] == []


def test_every_id_windows_lists_on_qemu_is_declared() -> None:
    lines = (_FIXTURES / "qemu" / "windows_devices.txt").read_text(encoding="utf-8").splitlines()
    listed = {line.split("\\")[1] for line in lines} - {"FixedButton"}  # Windows makes that one up
    assert len(listed) >= 10
    assert listed - {str(o["hid"]) for o in _declared("qemu", "objects").values()} == set()


def test_a_virtual_machine_s_tables_are_read_to_the_end() -> None:
    scans = {**_scans("qemu"), **{f"openvmm {name}": scan for name, scan in _scans("openvmm").items()}}
    assert len(scans) == 5
    assert {name for name, scan in scans.items() if scan["stops"] or scan["skipped_conditional"]} == set()


def _tables() -> dict[str, tuple[bytes, JsonObject]]:
    raws = {f"{p.parent.name} {p.stem}": p.read_bytes() for p in sorted(_FIXTURES.glob("*/*.aml"))}
    assert len(raws) >= 22
    return {name: (raw, definition_block_names(raw)) for name, raw in raws.items()}


def _scanned(scan: JsonObject) -> list[JsonObject]:
    rows: list[JsonObject] = []
    for key in ("objects", "conditional_objects"):
        listed = scan[key]
        assert isinstance(listed, list)
        rows += [o for o in listed if isinstance(o, dict)]
    return rows


def _number(value: JsonValue) -> int:
    assert isinstance(value, int)
    return value


def test_only_the_physical_dsdt_and_one_ssdt_are_not_read_to_the_end() -> None:
    unread = {
        name: (_number(scan["stops"]), _number(scan["skipped_conditional"])) for name, (_, scan) in _tables().items()
    }
    assert {name: counts for name, counts in unread.items() if any(counts)} == {
        "physical DSDT": (2, 1),
        "physical SSDT7": (18, 0),
    }


def test_every_device_opcode_in_the_bytes_is_a_scanned_device() -> None:
    unseen = {
        name: raw.count(_DEVICE_OP) - sum(o["scope_kind"] == "device" for o in _scanned(scan))
        for name, (raw, scan) in _tables().items()
    }
    # The one missing device sits in the block whose condition the scan cannot step over.
    assert {name: count for name, count in unseen.items() if count} == {"physical DSDT": 1}


@pytest.mark.parametrize(
    ("name", "key", "unseen", "more_computed"),
    [
        # The unread parts of the physical DSDT hold the unseen Names and one _ADR method, and it
        # stores an _ADR twice while it loads: one computed value more than it has methods.
        (b"_HID", "hid", {"physical DSDT": 3}, {}),
        (b"_CID", "cids", {"physical DSDT": 1}, {}),
        (b"_UID", "uid", {}, {}),
        (b"_ADR", "adr", {}, {"physical DSDT": 1}),
    ],
)
def test_every_id_in_the_bytes_is_stored_or_counted_as_computed(
    name: bytes, key: str, unseen: dict[str, int], more_computed: dict[str, int]
) -> None:
    missing: dict[str, int] = {}
    for table, (raw, scan) in _tables().items():
        methods = len(re.findall(_METHOD_OP + _PKG_LENGTH + name, raw, re.DOTALL))
        stored = sum(o[key] not in (None, []) for o in _scanned(scan))
        computed = scan["computed"]
        assert isinstance(computed, dict)
        assert computed[name.decode().strip("_").lower()] == methods + more_computed.get(table, 0), table
        missing[table] = raw.count(_NAME_OP + name) - stored
    assert {table: count for table, count in missing.items() if count} == unseen


def _identifiers(raw: bytes) -> list[tuple[str, str]]:
    """Find what looks like an identifier in ``raw``, read as ASCII and as UTF-16 at either alignment."""
    texts = (raw.decode("latin-1"), raw.decode("utf-16-le", "replace"), raw[1:].decode("utf-16-le", "replace"))
    return [(kind, hit) for text in texts for kind, form in _IDENTIFIERS.items() for hit in re.findall(form, text)]


def test_no_captured_file_holds_an_identifier() -> None:
    files = [p for p in sorted(_FIXTURES.glob("*/*")) if p.is_file()]
    assert len(files) >= 25
    assert {f"{p.parent.name}/{p.name}": hits for p in files if (hits := _identifiers(p.read_bytes()))} == {}


def test_only_definition_blocks_are_captured() -> None:
    assert {raw[:4] for raw, _ in _tables().values()} == {b"DSDT", b"SSDT"}


@pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
@pytest.mark.parametrize("lead", [b"\x0d", b"\x0d\x00"])
@pytest.mark.parametrize(
    ("kind", "text"),
    [
        ("uuid", "00000000-1111-2222-3333-444444444444"),
        ("mac", "02:00:00:00:00:01"),
        ("ipv4", "192.0.2.1"),
        ("e-mail", "someone@example.com"),
        ("product key", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"),
    ],
)
def test_the_identifier_search_finds_a_planted_one(kind: str, text: str, lead: bytes, encoding: str) -> None:
    assert (kind, text) in _identifiers(lead + text.encode(encoding) + b"\0\0")
