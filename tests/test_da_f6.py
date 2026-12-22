"""A refused question is recorded where it always was, in the words the guard writes.

The readers that need a typed answer (a decoded CPUID leaf, a parsed PCI header, a netlink row's
interface index, a link target, a row list to join against) ask through
:func:`~fingerprint_machine.application.guard.ask` and tell an answer from a refusal by its type.
These tests pin what the reading records on both branches: the refusal text and the place it
appears, and what a refused answer withholds from the rest of the reading (a controller, a pin, a
slot name, a joined row, a decoded leaf).
"""

from __future__ import annotations

import shutil
import struct
from typing import TYPE_CHECKING

import pytest
from linux_builder import linux_answers, write_linux_tree
from linux_pci_builder import Flavour as PciFlavour
from linux_pci_builder import write_pci_tree
from linux_storage_net_builder import Flavour as StorageFlavour
from linux_storage_net_builder import storage_net_answers, write_storage_net_tree
from machine_builder import machine_document

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.collect import read_devices
from fingerprint_machine.application.collect_cpuid import read_cpuid
from fingerprint_machine.application.linux_disks import read_linux_disks
from fingerprint_machine.application.linux_firmware_tables import read_linux_acpi
from fingerprint_machine.application.linux_memory import read_linux_memory
from fingerprint_machine.application.linux_pci import read_pci
from fingerprint_machine.application.linux_platform import read_linux_platform
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.application.windows_hardware import read_scsi_map
from fingerprint_machine.application.windows_pci import read_windows_pci
from fingerprint_machine.domain.tpm2 import parse_nv_read, parse_nv_read_public

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

pytestmark = pytest.mark.os_agnostic

#: The PCI and storage trees name files with colons and use symbolic links, as sysfs does; Windows
#: refuses a colon in a file name (WinError 123), so a test that writes one runs on POSIX only.
_POSIX_TREE = pytest.mark.os_posix

_SCSI = r"HKLM\HARDWARE\DEVICEMAP\Scsi"
_ENUM_PCI = r"HKLM\SYSTEM\CurrentControlSet\Enum\PCI"
_PVSCSI_MODEL = "VEN_15AD&DEV_07C0&SUBSYS_07C015AD&REV_02"


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


def _windows(document: JsonObject) -> WindowsSources:
    recorded = FixtureSources(document)
    return WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)


def _linux(root: Path, answers: JsonObject) -> LinuxSources:
    source = FixtureLinuxSource(root, answers)
    return LinuxSources(system=source, cpuid=source)


def _key(document: JsonObject, path: str) -> JsonObject:
    return _obj(_obj(document["registry"])[path])


# ---------------------------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------------------------


def test_a_scsi_port_that_cannot_be_read_records_its_number_beside_the_refusal() -> None:
    document = machine_document()
    _list(_key(document, _SCSI)["subkeys"]).append("Scsi Port 1")
    ports = _list(read_scsi_map(_windows(document)))
    assert [_obj(p)["port"] for p in ports] == [0, 1]
    assert ports[1] == {"port": 1, "error": r"MissingKeyError: HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port 1: key not found"}
    assert list(_obj(ports[0])) == ["port", "values", "buses"]


def test_a_refused_irq_class_is_recorded_once_and_each_device_keeps_only_the_number_it_was_given() -> None:
    document = machine_document()
    del _obj(document["cim"])["root/cimv2:Win32_IRQResource"]
    pci = _obj(read_windows_pci(_windows(document)))
    assert pci["irq_descriptors"] == {"error": "SourceError: root/cimv2:Win32_IRQResource: not recorded"}
    nic = _obj(_list(pci["devices"])[0])
    assert _obj(nic["resources"])["irqs"] == [
        {"IRQNumber": "18", "TriggerType": None, "TriggerLevel": None, "Shareable": None}
    ]


def test_an_answered_irq_class_joins_its_rows_to_each_device() -> None:
    pci = _obj(read_windows_pci(_windows(machine_document())))
    nic = _obj(_list(pci["devices"])[0])
    assert _obj(nic["resources"])["irqs"] == [{"IRQNumber": 18, "TriggerType": 2, "TriggerLevel": 2, "Shareable": True}]


def test_a_device_model_whose_instances_cannot_be_listed_is_left_out_of_both_device_lists() -> None:
    document = machine_document()
    del _obj(document["registry"])[rf"{_ENUM_PCI}\{_PVSCSI_MODEL}"]
    sources = _windows(document)
    pci_ids = [_obj(d)["instance_id"] for d in _list(_obj(read_windows_pci(sources))["devices"])]
    device_ids = [_obj(d)["instance_id"] for d in _list(_obj(read_devices(sources))["instances"])]
    assert all(_PVSCSI_MODEL not in str(i) for i in [*pci_ids, *device_ids])
    assert len(pci_ids) == 2
    assert len([i for i in device_ids if str(i).startswith("PCI\\")]) == 2


def test_a_refused_driver_class_is_recorded_as_the_drivers_error_and_joins_no_driver() -> None:
    document = machine_document()
    del _obj(document["cim"])["root/cimv2:Win32_PnPSignedDriver"]
    devices = _obj(read_devices(_windows(document)))
    assert devices["drivers_error"] == {"error": "SourceError: root/cimv2:Win32_PnPSignedDriver: not recorded"}
    assert all(_obj(i)["driver"] is None for i in _list(devices["instances"]))


def test_an_answered_driver_class_has_no_drivers_error_and_joins_its_row() -> None:
    devices = _obj(read_devices(_windows(machine_document())))
    assert devices["drivers_error"] is None
    assert any(_obj(i)["driver"] is not None for i in _list(devices["instances"]))


def test_a_refused_cpuid_leaf_and_a_refused_hypervisor_probe_are_both_recorded_raw() -> None:
    document = machine_document()
    cpuid = _obj(document["cpuid"])
    cpuid["0x80000001:0"] = {"error": "denied"}
    cpuid["0x40000100:0"] = {"error": "denied"}
    raw = _obj(_obj(read_cpuid(_windows(document)))["raw"])
    assert raw["0x80000001:0"] == {"error": "SourceError: denied"}
    assert raw["0x40000100:0"] == {"error": "SourceError: denied"}
    assert "0x40000200:0" not in raw  # a probe that answers no signature is not recorded


# ---------------------------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------------------------


def test_a_refused_cpuid_leaf_is_the_platform_verdict_s_cpuid_record_and_leaves_dmi_alone(tmp_path: Path) -> None:
    answers = linux_answers()
    _obj(answers["cpuid"])["0x00000001:0"] = {"error": "denied"}
    platform = _obj(read_linux_platform(_linux(write_linux_tree(tmp_path), answers)))
    assert platform["virtualization"] == {
        "kind": "unknown",
        "source": "no signal read",
        "matched": None,
        "cpuid": {"error": "SourceError: denied"},
        "dmi": {"product_name": "Model K", "sys_vendor": "Example Systems"},
    }


def test_an_answered_cpuid_leaf_is_the_platform_verdict_s_cpuid_record(tmp_path: Path) -> None:
    platform = _obj(read_linux_platform(_linux(write_linux_tree(tmp_path), linux_answers())))
    virtualization = _obj(platform["virtualization"])
    assert virtualization["cpuid"] == {"hypervisor_present_bit": True, "hypervisor_vendor": "KVMKVMKVM"}
    assert virtualization["kind"] == "kvm"


def _pci_tree(root: Path) -> Path:
    write_pci_tree(write_linux_tree(root), PciFlavour.VMWARE, privileged=True)
    return root


def _pci_device(pci: JsonObject, address: str) -> JsonObject:
    return next(_obj(d) for d in _list(pci["devices"]) if _obj(d)["address"] == address)


@_POSIX_TREE
def test_a_config_space_that_does_not_parse_is_recorded_and_names_no_pin(tmp_path: Path) -> None:
    root = _pci_tree(tmp_path)
    (root / "sys/bus/pci/devices/0000:00:15.0/config").write_bytes(bytes(10))
    pci = _obj(read_pci(_linux(root, linux_answers())))
    port = _pci_device(pci, "0000:00:15.0")
    assert port["config"] == {"error": "ValueError: a PCI header is 64 bytes, got 10"}
    assert _obj(port["interrupts"])["pin"] is None
    assert _obj(_pci_device(pci, "0000:03:00.0")["interrupts"])["pin"] == "INTA"


@_POSIX_TREE
def test_a_slot_whose_address_cannot_be_read_names_no_device(tmp_path: Path) -> None:
    root = _pci_tree(tmp_path)
    answered = _obj(read_pci(_linux(root, linux_answers())))
    assert any(_obj(d)["slot"] == "160" for d in _list(answered["devices"]))
    (root / "sys/bus/pci/slots/160/address").unlink()
    refused = _obj(read_pci(_linux(root, linux_answers())))
    slot = _obj(_list(refused["slots"])[0])
    assert slot["address"] == {"error": "MissingPathError: /sys/bus/pci/slots/160/address: does not exist (ENOENT)"}
    assert all(_obj(d)["slot"] is None for d in _list(refused["devices"]))


@_POSIX_TREE
def test_a_block_device_whose_link_cannot_be_read_hangs_on_no_controller(tmp_path: Path) -> None:
    answers = storage_net_answers(StorageFlavour.VMWARE)
    root = write_storage_net_tree(tmp_path, StorageFlavour.VMWARE)
    answered = _obj(read_linux_disks(_linux(root, answers)))
    assert [_obj(c)["address"] for c in _list(answered["controllers"])] == ["0000:03:00.0"]
    links = _obj(answers["links"])
    del links["/sys/block/sda"]
    refused = _obj(read_linux_disks(_linux(root, answers)))
    sda = _obj(_list(refused["block_devices"])[0])
    assert sda["device_path"] == {"error": "SourceError: /sys/block/sda: not a link"}
    assert (sda["pci_chain"], sda["controller"]) == ([], None)
    # The PVSCSI controller is still found through its SCSI host.
    assert [_obj(c)["address"] for c in _list(refused["controllers"])] == ["0000:03:00.0"]


@_POSIX_TREE
def test_a_block_device_that_cannot_be_read_is_recorded_and_names_no_controller(tmp_path: Path) -> None:
    answers = storage_net_answers(StorageFlavour.KVM)
    root = write_storage_net_tree(tmp_path, StorageFlavour.KVM)
    answered = _obj(read_linux_disks(_linux(root, answers)))
    assert [_obj(c)["address"] for c in _list(answered["controllers"])] == [
        "0000:00:06.0",
        "0000:00:05.0",
        "0000:00:07.0",
    ]
    vda = root / "sys/block/vda"
    shutil.rmtree(vda)
    vda.write_bytes(b"")  # a file where the device's directory belongs: the device cannot be listed
    refused = _obj(read_linux_disks(_linux(root, answers)))
    assert _list(refused["block_devices"])[1] == {"error": "MissingPathError: /sys/block/vda: does not exist (ENOTDIR)"}
    assert [_obj(c)["address"] for c in _list(refused["controllers"])] == ["0000:00:06.0", "0000:00:07.0"]


@_POSIX_TREE
def test_a_udev_database_that_cannot_be_listed_is_recorded_and_names_no_entry(tmp_path: Path) -> None:
    answers = storage_net_answers(StorageFlavour.VMWARE)
    root = write_storage_net_tree(tmp_path, StorageFlavour.VMWARE)
    answered = _obj(read_linux_disks(_linux(root, answers)))
    assert answered["udev_database"] == {"entries": 3}  # b8:0, b8:1 and the NIC record n2
    for entry in (root / "run/udev/data").iterdir():
        entry.unlink()
    (root / "run/udev/data").rmdir()
    refused = _obj(read_linux_disks(_linux(root, answers)))
    assert refused["udev_database"] == {"error": "MissingPathError: /run/udev/data: does not exist (ENOENT)"}
    assert _obj(_list(refused["block_devices"])[0])["udev"] is None


def test_an_acpi_table_header_is_merged_into_its_record_and_a_refusal_takes_its_place(tmp_path: Path) -> None:
    root = write_linux_tree(tmp_path)
    tables = root / "sys/firmware/acpi/tables"
    tables.mkdir(parents=True)
    (tables / "FACP").write_bytes(
        struct.pack("<4sIBB6s8sI4sI", b"FACP", 36, 1, 0, b"OEMID ", b"TABLEID ", 1, b"TOOL", 1)
    )
    (tables / "SSDT").write_bytes(b"short")
    acpi = _obj(read_linux_acpi(_linux(root, linux_answers())))
    facp, ssdt = (_obj(t) for t in _list(acpi["tables"]))
    assert list(facp)[:3] == ["file", "signature", "length"]
    assert facp["file"] == "FACP"
    assert list(ssdt) == ["file", "signature", "error"]
    assert ssdt["signature"] == "SSDT"


def test_a_transparent_hugepage_choice_is_parsed_and_a_refusal_is_recorded(tmp_path: Path) -> None:
    root = write_linux_tree(tmp_path)
    thp = root / "sys/kernel/mm/transparent_hugepage"
    thp.mkdir(parents=True)
    (thp / "enabled").write_bytes(b"always [madvise] never\n")
    (thp / "defrag").mkdir()  # a directory where a value belongs: a refusal, not an absence
    memory = _obj(read_linux_memory(_linux(root, linux_answers())))
    transparent = _obj(_obj(memory["hugepages"])["transparent"])
    assert transparent["enabled"] == {"selected": "madvise", "choices": ["always", "madvise", "never"]}
    assert set(_obj(transparent["defrag"])) == {"error"}


def test_an_absent_transparent_hugepage_file_is_left_out(tmp_path: Path) -> None:
    memory = _obj(read_linux_memory(_linux(write_linux_tree(tmp_path), linux_answers())))
    assert _obj(memory["hugepages"])["transparent"] == {}


# ---------------------------------------------------------------------------------------------
# TPM 2.0 responses
# ---------------------------------------------------------------------------------------------


def _response(body: bytes) -> bytes:
    return struct.pack(">HII", 0x8001, 10 + len(body), 0) + body


def test_an_nv_public_area_parses_from_its_fixed_layout() -> None:
    body = struct.pack(">HIHIH", 0x10, 0x01C00002, 0xB, 0x60000, 0) + struct.pack(">H", 1234)
    public = parse_nv_read_public(_response(body))
    assert (public.index, public.name_alg, public.attributes, public.data_size) == (0x01C00002, 0xB, 0x60000, 1234)


def test_an_nv_read_returns_the_data_it_states() -> None:
    assert parse_nv_read(_response(struct.pack(">IH", 0, 3) + b"abc")) == b"abc"


@pytest.mark.parametrize(
    ("parse", "body", "message"),
    [
        (
            parse_nv_read_public,
            b"abc",
            "TPM response too short: unpack_from requires a buffer of at least 14 bytes for unpacking 14 bytes "
            "at offset 0 (actual buffer size is 3)",
        ),
        (
            parse_nv_read_public,
            struct.pack(">HIHIH", 0, 1, 2, 3, 4),
            "TPM response too short: unpack_from requires a buffer of at least 20 bytes for unpacking 2 bytes "
            "at offset 18 (actual buffer size is 14)",
        ),
        (
            parse_nv_read,
            b"ab",
            "TPM response too short: unpack_from requires a buffer of at least 6 bytes for unpacking 6 bytes "
            "at offset 0 (actual buffer size is 2)",
        ),
    ],
)
def test_a_short_tpm_response_is_refused_with_the_layout_it_fell_short_of(
    parse: object, body: bytes, message: str
) -> None:
    assert callable(parse)
    with pytest.raises(ValueError, match=r"^TPM response too short") as caught:
        parse(_response(body))
    assert str(caught.value) == message
