"""A refusal that stands for one shared read is recorded the same way in every place it lands.

``/proc/interrupts`` is read once for every PCI device and for the system's interrupt counters;
when that read is refused, each device's ``rows`` and the ``interrupts`` section carry the same
refusal, whichever device asked first. The Windows readers keep their output while their records
gain types: a refused device property takes its place in the output and decides nothing, and a
volume with no ``DeviceID`` is recorded in the words the guard writes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from linux_builder import linux_answers, write_linux_tree
from linux_pci_builder import Flavour, write_pci_tree
from machine_builder import machine_document

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.linux_pci import read_pci
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.application.windows_cim_methods import bitlocker_volumes
from fingerprint_machine.application.windows_hardware import read_cpus
from fingerprint_machine.application.windows_pci import read_windows_pci
from fingerprint_machine.domain.machine_errors import SourceError

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.devprops import DeviceProperty
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


def _pci(root: Path) -> JsonObject:
    source = FixtureLinuxSource(root, linux_answers())
    return _obj(read_pci(LinuxSources(system=source, cpuid=source)))


def _rows_of_every_device(pci: JsonObject) -> list[JsonValue]:
    return [_obj(_obj(d)["interrupts"])["rows"] for d in _list(pci["devices"])]


def _pci_tree(root: Path) -> Path:
    write_pci_tree(write_linux_tree(root), Flavour.VMWARE, privileged=True)
    return root


# ---------------------------------------------------------------------------------------------
# Linux: one /proc/interrupts refusal, the same in every record
# ---------------------------------------------------------------------------------------------


@pytest.mark.os_posix
def test_an_unparseable_interrupt_table_is_the_same_refusal_in_every_device_and_the_counters(tmp_path: Path) -> None:
    root = _pci_tree(tmp_path)
    (root / "proc/interrupts").write_text("not a table\n")
    pci = _pci(root)
    refusal = {"error": "ValueError: /proc/interrupts does not start with the header of CPU names"}
    rows = _rows_of_every_device(pci)
    assert len(rows) == 3
    assert rows == [refusal] * len(rows)
    assert pci["interrupts"] == refusal


@pytest.mark.os_posix
def test_a_missing_interrupt_table_is_the_same_refusal_in_every_device_and_the_counters(tmp_path: Path) -> None:
    root = _pci_tree(tmp_path)
    (root / "proc/interrupts").unlink()
    pci = _pci(root)
    refusal = {"error": "MissingPathError: /proc/interrupts: does not exist (ENOENT)"}
    assert _rows_of_every_device(pci) == [refusal] * 3
    assert pci["interrupts"] == refusal


@pytest.mark.os_posix
def test_a_readable_interrupt_table_still_gives_each_device_its_own_rows(tmp_path: Path) -> None:
    pci = _pci(_pci_tree(tmp_path))
    rows = [[_obj(r)["irq"] for r in _list(found)] for found in _rows_of_every_device(pci)]
    assert rows == [[], [24], [56, 57]]
    assert _obj(pci["interrupts"])["cpus"] == ["CPU0", "CPU1"]


# ---------------------------------------------------------------------------------------------
# Windows: the records gained types, the output did not change
# ---------------------------------------------------------------------------------------------

_PVSCSI = "DEV_07C0"
_BITLOCKER = "root/cimv2/Security/MicrosoftVolumeEncryption:Win32_EncryptableVolume"


def _windows(document: JsonObject) -> WindowsSources:
    recorded = FixtureSources(document)
    return WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)


@pytest.mark.os_agnostic
def test_a_volume_without_a_device_id_records_the_refusal_in_the_guard_s_words() -> None:
    document = machine_document()
    volumes = _list(_obj(document["cim"])[_BITLOCKER])
    del _obj(volumes[0])["DeviceID"]
    found = _obj(_list(bitlocker_volumes(_windows(document)))[0])
    assert found["methods"] == {"error": "SourceError: the volume has no DeviceID to select it by"}


@pytest.mark.os_agnostic
def test_processors_are_listed_in_numeric_order_with_their_number() -> None:
    # The recording names CentralProcessor 0, 1, 2 and 10: text order would put 10 before 2.
    cpus = _list(read_cpus(_windows(machine_document())))
    assert [_obj(c)["cpu"] for c in cpus] == [0, 1, 2, 10]


class _RefusingProperties(FixtureSources):
    """A recording whose device properties are all refused, as a driver that will not answer."""

    def device_property(self, instance_id: str, prop: DeviceProperty) -> JsonValue:
        raise SourceError(f"{instance_id}: {prop.value} refused")


def _pvscsi(pci: JsonValue) -> JsonObject:
    return next(_obj(d) for d in _list(_obj(pci)["devices"]) if _PVSCSI in str(_obj(d)["instance_id"]))


@pytest.mark.os_agnostic
def test_answered_device_properties_place_the_device_and_name_its_interrupt_support() -> None:
    pvscsi = _pvscsi(read_windows_pci(_windows(machine_document())))
    assert (pvscsi["address"], pvscsi["parent"]) == (
        "0000:03:00.0",
        r"PCI\VEN_15AD&DEV_07A0&SUBSYS_07A015AD&REV_01\3&61AAA01&0&A8",
    )
    assert _obj(pvscsi["link"])["current_width"] == 32
    interrupts = _obj(pvscsi["interrupts"])
    assert (interrupts["interrupt_support"], interrupts["interrupt_message_maximum"]) == (["msi", "msi_x"], 32)


@pytest.mark.os_agnostic
def test_a_refused_device_property_is_recorded_in_its_place_and_decides_nothing() -> None:
    recorded = _RefusingProperties(machine_document())
    pvscsi = _pvscsi(read_windows_pci(WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)))
    instance_id = pvscsi["instance_id"]
    assert pvscsi["parent"] == {"error": f"SourceError: {instance_id}: parent refused"}
    assert _obj(pvscsi["link"])["current_width"] == {"error": f"SourceError: {instance_id}: current_link_width refused"}
    # The bus number and address were refused, so the registry's location string places the device.
    assert pvscsi["address"] == "0000:03:00.0"
    interrupts = _obj(pvscsi["interrupts"])
    assert interrupts["interrupt_support"] is None
    assert interrupts["interrupt_message_maximum"] == {
        "error": f"SourceError: {instance_id}: interrupt_message_maximum refused"
    }
