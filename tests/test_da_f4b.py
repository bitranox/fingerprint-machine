"""Typed records behind the Linux devices, disks, PCI and network sections, and their pinned tables."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

import pytest
from linux_builder import linux_answers, write_linux_tree
from linux_pci_builder import PVSCSI_ADDRESS, VMWARE_ROOT_PORT, write_pci_tree
from linux_pci_builder import Flavour as PciFlavour
from linux_storage_net_builder import Flavour as StorageFlavour
from linux_storage_net_builder import storage_net_answers, write_storage_net_tree
from netlink_messages import address, link, message, neighbour, route
from pci_bytes import endpoint_config, root_port_config

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_devices import DeviceBus
from fingerprint_machine.application.linux_disks import STORAGE_CLASS_LEAVES, StorageClass
from fingerprint_machine.application.linux_leaves import pci_function, read_pci_function
from fingerprint_machine.application.linux_network import read_linux_network
from fingerprint_machine.application.linux_pci import read_pci
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.netlink import (
    REQUEST_HEADER_BYTES,
    DumpKind,
    InterfaceRow,
    address_row,
    decode_address,
    decode_link,
    decode_neighbour,
    decode_route,
    link_row,
    neighbour_row,
    route_row,
)
from fingerprint_machine.domain.pci_config import BridgeBuses, SubsystemIds, decode_header, parse_header

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


# ---------------------------------------------------------------------------------------------
# Pinned tables.
# ---------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_every_storage_class_names_its_leaves_in_a_read_only_table() -> None:
    assert isinstance(STORAGE_CLASS_LEAVES, MappingProxyType)
    assert set(STORAGE_CLASS_LEAVES) == set(StorageClass)
    assert {c.value for c in StorageClass} == {"scsi_host", "fc_host", "sas_phy", "sas_device"}


@pytest.mark.os_agnostic
def test_every_netlink_dump_has_its_request_body_in_a_read_only_table() -> None:
    assert isinstance(REQUEST_HEADER_BYTES, MappingProxyType)
    assert set(REQUEST_HEADER_BYTES) == set(DumpKind)


@pytest.mark.os_agnostic
def test_input_devices_are_listed_from_their_class_and_every_other_bus_from_its_bus() -> None:
    assert DeviceBus.INPUT.directory == "/sys/class/input"
    assert DeviceBus.PCI.directory == "/sys/bus/pci/devices"


# ---------------------------------------------------------------------------------------------
# netlink rows carry the interface they name.
# ---------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_each_netlink_row_names_its_interface_and_records_what_the_json_decoder_returns() -> None:
    one_link = link(index=2, name="eth0", mac="00:50:56:00:00:01")
    one_address = address(index=3, ip="192.0.2.10", prefix=24, label="eth0")
    one_route = route(destination="198.51.100.0", gateway=None, out_index=4, prefix=24)
    one_neighbour = neighbour(index=5, ip="192.0.2.1", mac="02:00:00:00:00:fe")
    assert link_row(one_link) == InterfaceRow(interface_index=2, fields=decode_link(one_link))
    assert address_row(one_address) == InterfaceRow(interface_index=3, fields=decode_address(one_address))
    assert route_row(one_route) == InterfaceRow(interface_index=4, fields=decode_route(one_route))
    assert neighbour_row(one_neighbour) == InterfaceRow(interface_index=5, fields=decode_neighbour(one_neighbour))


@pytest.mark.os_agnostic
def test_a_route_without_an_output_interface_names_none() -> None:
    # RTM_NEWROUTE (24) with an rtmsg header for an IPv4 default route and no attributes.
    bare = message(24, bytes([2, 0, 0, 0, 254, 4, 0, 1]) + bytes(4))
    row = route_row(bare)
    assert row.interface_index is None
    assert "output_index" not in row.fields


@pytest.mark.os_posix
def test_a_netlink_row_is_joined_to_the_interface_it_names_and_a_bad_one_to_none(tmp_path: Path) -> None:
    answers = storage_net_answers(StorageFlavour.KVM)
    tables = _obj(answers["netlink"])
    tables["routes"] = [
        route(destination="203.0.113.0", gateway=None, out_index=9999, prefix=24).hex(),
        "00",  # shorter than a header: recorded as the error, naming no interface
    ]
    source = FixtureLinuxSource(write_storage_net_tree(tmp_path, StorageFlavour.KVM), answers)
    network = _obj(read_linux_network(LinuxSources(system=source, cpuid=source)))
    leftover = [_obj(r) for r in _list(_obj(network["unmatched"])["routes"])]
    assert leftover[0]["output_index"] == 9999
    assert str(leftover[1]["error"]).startswith("ValueError:")
    for adapter in _list(network["adapters"]):
        assert _list(_obj(adapter)["routes"]) == []


# ---------------------------------------------------------------------------------------------
# The PCI header as a typed record.
# ---------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_the_typed_header_is_what_the_reading_records() -> None:
    for config in (endpoint_config(), root_port_config()):
        cfg = config.bytes(64)
        assert parse_header(cfg).as_json() == decode_header(cfg)


@pytest.mark.os_agnostic
def test_the_typed_header_carries_the_pin_and_the_fields_its_type_has() -> None:
    endpoint = parse_header(endpoint_config().bytes(64))
    assert endpoint.interrupt_pin == "INTA"
    assert endpoint.buses is None
    assert isinstance(endpoint.subsystem, SubsystemIds)
    port = parse_header(root_port_config().bytes(64))
    assert isinstance(port.buses, BridgeBuses)
    assert port.subsystem is None
    cardbus = bytearray(64)
    cardbus[0x0E] = 2
    cardbus[0x3D] = 9
    header = parse_header(bytes(cardbus))
    assert (header.buses, header.subsystem, header.interrupt_pin) == (None, None, "unknown(9)")
    assert "subsystem_id" not in header.as_json()
    assert "primary_bus" not in header.as_json()


# ---------------------------------------------------------------------------------------------
# The pci section: pin, MSI numbers and slots from typed records.
# ---------------------------------------------------------------------------------------------


def _pci_guest(root: Path) -> tuple[Path, LinuxSources]:
    write_pci_tree(write_linux_tree(root), PciFlavour.VMWARE)
    source = FixtureLinuxSource(root, linux_answers())
    return root, LinuxSources(system=source, cpuid=source)


def _pci_device(pci: JsonObject, address_: str) -> JsonObject:
    return next(_obj(d) for d in _list(pci["devices"]) if _obj(d)["address"] == address_)


@pytest.mark.os_posix
def test_a_device_whose_config_cannot_be_read_records_the_error_and_no_pin(tmp_path: Path) -> None:
    root, sources = _pci_guest(tmp_path)
    (root / f"sys/bus/pci/devices/{PVSCSI_ADDRESS}/config").unlink()
    device = _pci_device(_obj(read_pci(sources)), PVSCSI_ADDRESS)
    assert "error" in _obj(device["config"])
    interrupts = _obj(device["interrupts"])
    assert interrupts["pin"] is None
    assert interrupts["irq"] == 56


@pytest.mark.os_posix
def test_the_msi_vectors_give_the_rows_and_affinity_and_a_device_without_them_records_none(tmp_path: Path) -> None:
    _, sources = _pci_guest(tmp_path)
    pci = _obj(read_pci(sources))
    pvscsi = _obj(_pci_device(pci, PVSCSI_ADDRESS)["interrupts"])
    assert [_obj(a)["irq"] for a in _list(pvscsi["affinity"])] == [56, 57]
    host = _obj(_pci_device(pci, "0000:00:00.0")["interrupts"])
    assert host["msi_irqs"] is None


@pytest.mark.os_posix
def test_a_slot_names_the_device_at_its_address_and_an_unreadable_address_names_none(tmp_path: Path) -> None:
    root, sources = _pci_guest(tmp_path)
    assert _pci_device(_obj(read_pci(sources)), PVSCSI_ADDRESS)["slot"] == "160"
    (root / "sys/bus/pci/slots/160/address").unlink()
    pci = _obj(read_pci(sources))
    assert _pci_device(pci, PVSCSI_ADDRESS)["slot"] is None
    (slot,) = [_obj(s) for s in _list(pci["slots"])]
    assert slot["name"] == "160"
    assert "error" in _obj(slot["address"])


# ---------------------------------------------------------------------------------------------
# A PCI function's identity, typed before it is recorded.
# ---------------------------------------------------------------------------------------------


@pytest.mark.os_posix
def test_a_pci_function_carries_its_ids_typed_and_records_them_unchanged(tmp_path: Path) -> None:
    _, sources = _pci_guest(tmp_path)
    function = read_pci_function(sources.system, PVSCSI_ADDRESS)
    assert (function.vendor, function.device) == ("0x15ad", "0x07c0")
    assert function.as_json() == pci_function(sources.system, PVSCSI_ADDRESS)
    keys = list(function.as_json())
    assert (keys[0], keys[-2:]) == ("address", ["driver", "device_serial_number"])
    port = read_pci_function(sources.system, VMWARE_ROOT_PORT)
    assert (port.vendor, port.device) == ("0x15ad", "0x07a0")
