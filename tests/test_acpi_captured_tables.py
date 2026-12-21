"""The ACPI name scan on tables captured from real machines, against the device list the OS built from them."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.acpi_tables import definition_block_names

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject

_FIXTURES = Path(__file__).parent / "fixtures" / "acpi"
# Namespace roots every machine has; no table declares them.
_ROOTS = {"\\", "\\_SB_", "\\_TZ_"}
# The kernel makes up an id with this prefix for an object that has no _HID.
_KERNEL_MADE = "LNX"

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
