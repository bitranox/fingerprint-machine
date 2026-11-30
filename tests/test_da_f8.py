"""A refusal that stands for one shared read is recorded the same way in every place it lands.

``/proc/interrupts`` is read once for every PCI device and for the system's interrupt counters;
when that read is refused, each device's ``rows`` and the ``interrupts`` section carry the same
refusal, whichever device asked first.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from linux_builder import linux_answers, write_linux_tree
from linux_pci_builder import Flavour, write_pci_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_pci import read_pci
from fingerprint_machine.application.machine_ports import LinuxSources

if TYPE_CHECKING:
    from pathlib import Path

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
