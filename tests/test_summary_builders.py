"""The per-OS summary builders on the inputs the cross-OS fixture does not reach."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.summary_linux import summarize_linux
from fingerprint_machine.domain.summary_windows import summarize_windows

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_PCI_NIC = "../../devices/pci0000:00/0000:00:03.0/virtio0/net/eth0"


@pytest.mark.os_agnostic
def test_a_nic_whose_permanent_address_reads_zero_takes_the_interface_address() -> None:
    nic: JsonObject = {"name": "eth0", "device_path": _PCI_NIC, "permanent_address": "00:00:00:00:00:00",
           "sysfs": {"address": "52:54:00:12:34:56"}}  # fmt: skip
    (summary_nic,) = summarize_linux({"network": {"adapters": [nic]}}).nics
    assert summary_nic.mac == "52:54:00:12:34:56"


@pytest.mark.os_agnostic
def test_the_dmi_fallback_writes_the_uuid_as_smbios_does_and_smbios_wins_over_it() -> None:
    dmi: JsonObject = {"product_uuid": "04030201-0605-0807-090a-0b0c0d0e0f10", "sys_vendor": "Vendor From DMI"}
    fallback = summarize_linux({"smbios": {"dmi_id": dmi}}).system
    assert (fallback.uuid, fallback.manufacturer) == ("04030201-0605-0807-090A-0B0C0D0E0F10", "Vendor From DMI")
    both = summarize_linux({"smbios": {"dmi_id": dmi, "system": {"manufacturer": "Vendor From Table"}}}).system
    assert (both.manufacturer, both.uuid) == ("Vendor From Table", "04030201-0605-0807-090A-0B0C0D0E0F10")


@pytest.mark.os_agnostic
def test_a_gpt_disk_gives_its_guid_and_no_mbr_signature_on_both_oses() -> None:
    guid = "aaaaaaaa-0000-0000-0000-000000000001"
    disk: JsonObject = {"name": "vda", "device_path": "../devices/pci0000:00/0000:00:04.0/virtio1/block/vda",
            "udev": {"properties": {"ID_PART_TABLE_TYPE": "gpt", "ID_PART_TABLE_UUID": guid}}}  # fmt: skip
    (linux,) = summarize_linux({"disks": {"block_devices": [disk]}}).disks
    windows_body: JsonObject = {
        "disks": {"wmi": [{"Index": 0}], "storage": [{"Number": 0, "Guid": "{" + guid.upper() + "}"}]}
    }
    (windows,) = summarize_windows(windows_body).disks
    assert (linux.gpt_guid, linux.mbr_signature) == (guid.upper(), None)
    assert (windows.gpt_guid, windows.mbr_signature) == (guid.upper(), None)


@pytest.mark.os_agnostic
def test_cpu_counts_stay_unknown_when_the_reading_cannot_tell_them() -> None:
    # cpuinfo without topology ids (common off x86) must not read as one socket with one core.
    body: JsonObject = {"cpu": {"cpuinfo": [{"vendor_id": "X"}, {"vendor_id": "X"}], "cpus": [{"cpu": 0}]}}
    linux = summarize_linux(body).cpu
    windows = summarize_windows({}).cpu
    assert (linux.sockets, linux.cores, linux.logical_processors) == (None, None, 2)
    assert (windows.sockets, windows.cores, windows.logical_processors) == (None, None, None)


@pytest.mark.os_agnostic
def test_linux_counts_sockets_and_cores_from_the_sysfs_topology() -> None:
    cpus: list[JsonValue] = [
        {"topology": {"physical_package_id": p, "core_id": c}}
        for p, c in (("0", "0"), ("0", "0"), ("0", "1"), ("1", "0"))
    ]
    cpuinfo: list[JsonValue] = [{}, {}, {}, {}]
    body: JsonObject = {"cpu": {"cpus": cpus, "cpuinfo": cpuinfo}}
    cpu = summarize_linux(body).cpu
    assert (cpu.sockets, cpu.cores, cpu.logical_processors) == (2, 3, 4)


@pytest.mark.os_agnostic
def test_logical_processors_follow_the_topology_when_cpuinfo_shows_fewer() -> None:
    # A container's /proc/cpuinfo can list only the CPUs it may use; sysfs still lists them all.
    cpus: list[JsonValue] = [{"topology": {"physical_package_id": "0", "core_id": str(n // 2)}} for n in range(8)]
    cpuinfo: list[JsonValue] = [{}, {}]
    body: JsonObject = {"cpu": {"cpus": cpus, "cpuinfo": cpuinfo}}
    cpu = summarize_linux(body).cpu
    assert (cpu.sockets, cpu.cores, cpu.logical_processors) == (1, 4, 8)


@pytest.mark.os_agnostic
def test_an_nvme_namespace_gives_its_own_identifier() -> None:
    disk: JsonObject = {
        "name": "nvme0n1",
        "device_path": "../devices/pci0000:00/0000:00:1a.0/0000:04:00.0/nvme/nvme0/nvme0n1",
        "wwid": "eui.00a0b0c0d0e0f001",
        "device": {"model": "Example NVMe", "serial": "NV-0001"},
    }
    (summary_disk,) = summarize_linux({"disks": {"block_devices": [disk]}}).disks
    assert (summary_disk.unique_id, summary_disk.serial) == ("eui.00a0b0c0d0e0f001", "NV-0001")


@pytest.mark.os_agnostic
def test_an_all_zero_device_serial_number_is_no_serial_on_both_oses() -> None:
    linux_body: JsonObject = {
        "disks": {"controllers": [{"address": "0000:04:00.0", "device_serial_number": "00-00-00-00-00-00-00-00"}]}
    }
    windows_body: JsonObject = {
        "hardware": {"scsi_controllers": [{"PNPDeviceID": "PCI\\VEN_1BB1&DEV_5018\\000000000000000000"}]}
    }
    (linux,) = summarize_linux(linux_body).scsi_controllers
    (windows,) = summarize_windows(windows_body).scsi_controllers
    assert (linux.pci_serial, windows.pci_serial) == (None, None)


@pytest.mark.os_agnostic
def test_windows_lists_hardware_adapters_and_leaves_software_storage_controllers_out() -> None:
    # A tunnel adapter and the Storage Spaces controller are software, as Linux's /sys/devices/virtual is.
    tunnel: JsonObject = {
        "adapter": {
            "Name": "Tunnel",
            "HardwareInterface": False,
            "Virtual": True,
            "PnPDeviceID": "SWD\\Wintun\\{00000000-0000-0000-0000-000000000001}",
        }
    }
    nic: JsonObject = {
        "adapter": {
            "Name": "Ethernet0",
            "HardwareInterface": True,
            "Virtual": False,
            "PnPDeviceID": "PCI\\VEN_1AF4&DEV_1000&SUBSYS_00011AF4&REV_00\\3&0&0&90",
        }
    }
    body: JsonObject = {
        "network": {"adapters": [tunnel, nic]},
        "hardware": {"scsi_controllers": [
            {"Name": "Example SCSI", "PNPDeviceID": "PCI\\VEN_1AF4&DEV_1004&SUBSYS_00081AF4&REV_00\\3&0&0&08"},
            {"Name": "Storage Spaces", "PNPDeviceID": "ROOT\\SPACEPORT\\0000"},
        ]},
    }  # fmt: skip
    summary = summarize_windows(body)
    assert [n.name for n in summary.nics] == ["Ethernet0"]
    assert [c.name for c in summary.scsi_controllers] == ["Example SCSI"]


@pytest.mark.os_agnostic
def test_a_windows_adapter_without_a_driver_file_name_takes_it_from_the_driver_path() -> None:
    path = "\\SystemRoot\\System32\\DriverStore\\FileRepository\\netkvm.inf_amd64_0001\\NetKVM.sys"
    record: JsonObject = {"adapter": {"Name": "Ethernet0", "HardwareInterface": True, "DriverName": path}}
    (nic,) = summarize_windows({"network": {"adapters": [record]}}).nics
    assert nic.driver == "netkvm"


_SCSI_PATH = "../devices/pci0000:00/0000:00:1c.0/0000:0a:01.0/virtio2/host0/target0:0:0/0:0:0:0/block/sda"


@pytest.mark.os_agnostic
def test_linux_leaves_optical_drives_out_as_windows_lists_disk_drives_only() -> None:
    dvd: JsonObject = {"name": "sr0", "device_path": "../devices/pci0000:00/0000:00:1f.2/ata1/host1/block/sr0",
                       "device": {"model": "Example DVD", "type": 5}}  # fmt: skip
    disk: JsonObject = {"name": "sda", "device_path": _SCSI_PATH, "device": {"model": "Example Disk", "type": 0}}
    summary = summarize_linux({"disks": {"block_devices": [dvd, disk]}})
    assert [d.model for d in summary.disks] == ["Example Disk"]


@pytest.mark.os_agnostic
def test_a_disk_with_only_a_vendor_specific_designator_gives_it_as_its_id_on_both_oses() -> None:
    # A virtual SCSI disk with no serial has no wwid; Windows reports that designator as its
    # UniqueId (format 0, vendor specific), so Linux takes it from VPD page 0x83 too.
    designator: JsonObject = {"type": "vendor_specific", "association": "logical_unit", "value": "drive-scsi0"}
    port: JsonObject = {"type": "vendor_specific", "association": "target_port", "value": "port-1"}
    disk: JsonObject = {"name": "sda", "device_path": _SCSI_PATH,
                        "device": {"wwid": {"error": "EINVAL"}, "vpd_identifiers": [port, designator]}}  # fmt: skip
    (linux,) = summarize_linux({"disks": {"block_devices": [disk]}}).disks
    windows_body: JsonObject = {"disks": {"wmi": [{"Index": 0}], "storage": [
        {"Number": 0, "UniqueId": "drive-scsi0", "UniqueIdFormat": 0}]}}  # fmt: skip
    (windows,) = summarize_windows(windows_body).disks
    assert (linux.unique_id, windows.unique_id) == ("drive-scsi0", "drive-scsi0")


@pytest.mark.os_agnostic
def test_a_linux_controller_names_the_scsi_driver_behind_a_generic_pci_driver() -> None:
    controller: JsonObject = {"address": "0000:0a:01.0", "driver": "virtio-pci"}
    host: JsonObject = {"name": "host0", "proc_name": "virtio_scsi", "controller": "0000:0a:01.0"}
    body: JsonObject = {"disks": {"controllers": [controller], "scsi_hosts": [host]}}
    (summary_controller,) = summarize_linux(body).scsi_controllers
    assert summary_controller.driver == "virtio_scsi"


@pytest.mark.os_agnostic
def test_windows_lists_pci_ahci_controllers_and_both_oses_order_by_pci_address() -> None:
    ahci_pnp = "PCI\\VEN_8086&DEV_2922&SUBSYS_11001AF4&REV_02\\3&0&0&FA"
    scsi_pnp = "PCI\\VEN_1AF4&DEV_1004&SUBSYS_00081AF4&REV_00\\3&0&0&08"
    windows_body: JsonObject = {
        "hardware": {
            "scsi_controllers": [{"Name": "Example SCSI", "PNPDeviceID": scsi_pnp}],
            "ide_controllers": [{"Name": "Example AHCI", "PNPDeviceID": ahci_pnp},
                                {"Name": "Example IDE", "PNPDeviceID": "ROOT\\IDE\\0000"}],
        },
        "pci": {"devices": [{"instance_id": scsi_pnp, "address": "0000:0a:01.0"},
                            {"instance_id": ahci_pnp, "address": "0000:00:1f.2"}]},
    }  # fmt: skip
    linux_body: JsonObject = {"disks": {"controllers": [{"address": "0000:0a:01.0"}, {"address": "0000:00:1f.2"}]}}
    windows = [c.pci_address for c in summarize_windows(windows_body).scsi_controllers]
    linux = [c.pci_address for c in summarize_linux(linux_body).scsi_controllers]
    assert windows == linux == ["0000:00:1f.2", "0000:0a:01.0"]


@pytest.mark.os_agnostic
def test_a_windows_disk_model_is_the_inquiry_product_as_linux_reads_it() -> None:
    # Win32_DiskDrive appends the vendor and "SCSI Disk Device"; MSFT_Disk keeps the INQUIRY product.
    windows_body: JsonObject = {"disks": {
        "wmi": [{"Index": 0, "Model": "Example Example Disk SCSI Disk Device"}],
        "storage": [{"Number": 0, "Model": "Example Disk    "}],
    }}  # fmt: skip
    linux_disk: JsonObject = {"name": "sda", "device_path": _SCSI_PATH, "device": {"model": "Example Disk    "}}
    (windows,) = summarize_windows(windows_body).disks
    (linux,) = summarize_linux({"disks": {"block_devices": [linux_disk]}}).disks
    assert windows.model == linux.model == "Example Disk"


@pytest.mark.os_agnostic
def test_a_windows_disk_names_its_controller_by_pci_address_as_linux_does() -> None:
    # MSFT_Disk.Location writes the controller's bus, device and function in decimal.
    location = "PCI Slot 1 : Bus 10 : Device 1 : Function 0 : Adapter 1 : Port 0 : Target 0 : LUN 0"
    windows_body: JsonObject = {"disks": {
        "wmi": [{"Index": 0}, {"Index": 1}],
        "storage": [{"Number": 0, "Location": location}, {"Number": 1, "Location": "Integrated : Adapter 0"}],
    }}  # fmt: skip
    linux_disk: JsonObject = {"name": "sda", "device_path": _SCSI_PATH, "controller": "0000:0a:01.0"}
    windows, unplaced = summarize_windows(windows_body).disks
    (linux,) = summarize_linux({"disks": {"block_devices": [linux_disk]}}).disks
    assert windows.controller == linux.controller == "0000:0a:01.0"
    assert unplaced.controller is None


_NETVSC_CLASS = "{F8615163-DF3E-46C5-913F-F2D2F965ED0E}"
_STORVSC_CLASS = "{BA6163D9-04A1-4D29-B605-72E2FFB1DC7F}"
# Made-up channel instance ids; a real one is per VM, so the order between them is the test's.
_NIC_A = "0A1B2C3D-0000-4000-8000-000000000001"
_NIC_B = "0A1B2C3D-0000-4000-8000-000000000003"
_SCSI_INSTANCE = "0A1B2C3D-0000-4000-8000-000000000002"
_VMXNET3_PNP = "PCI\\VEN_15AD&DEV_07B0&SUBSYS_07B015AD&REV_01\\000C29FFFF00000100"
_PVSCSI_PNP = "PCI\\VEN_15AD&DEV_07C0&SUBSYS_07C015AD&REV_02\\000C29FFFF00000200"


def _vmbus_pnp(device_class: str, instance: str) -> str:
    return f"VMBUS\\{device_class}\\{{{instance}}}"


def _windows_nic(name: str, pnp: str | None, *, hardware: JsonValue = None) -> JsonObject:
    adapter: JsonObject = {"Name": name, "HardwareInterface": True}
    if pnp is not None:
        adapter["PnPDeviceID"] = pnp
    record: JsonObject = {"adapter": adapter}
    if hardware is not None:
        record["hardware"] = [hardware]
    return record


_BUS_0_DEVICE_2: JsonObject = {"BusNumber": 0, "DeviceNumber": 2, "FunctionNumber": 0}


@pytest.mark.os_agnostic
def test_a_windows_nic_takes_its_pci_segment_from_the_pci_section() -> None:
    # The pci section's address carries the segment of a function on a second segment
    # (pci_location_from_address); the adapter's WMI BusNumber has only the bus.
    body: JsonObject = {
        "network": {"adapters": [_windows_nic("Ethernet0", _VMXNET3_PNP, hardware=_BUS_0_DEVICE_2)]},
        "pci": {"devices": [{"instance_id": _VMXNET3_PNP.lower(), "address": "0001:00:02.0"}]},
    }
    (nic,) = summarize_windows(body).nics
    assert (nic.pci_address, nic.vmbus_instance) == ("0001:00:02.0", None)


@pytest.mark.os_agnostic
def test_a_windows_nic_the_pci_section_does_not_list_and_with_no_segment_number_reads_segment_0() -> None:
    body: JsonObject = {"network": {"adapters": [_windows_nic("Ethernet0", _VMXNET3_PNP, hardware=_BUS_0_DEVICE_2)]}}
    (nic,) = summarize_windows(body).nics
    assert nic.pci_address == "0000:00:02.0"


# The shape of a MANA VF on an openvmm Windows 11 guest (measured): the NIC's PnP id is under
# mana_bus, not PCI\, and its MSFT_NetAdapterHardwareInfo record names segment 0xC9D0 (51664).
_MANA_PNP = "MANA_BUS\\VEN_1414&ROLE_004C\\6&1B1CAF84&0&BC2406400002"
_MANA_HARDWARE: JsonObject = {"BusNumber": 0, "DeviceNumber": 0, "FunctionNumber": 0, "SegmentNumber": 51664}


@pytest.mark.os_agnostic
def test_a_windows_nic_below_its_pci_function_takes_the_segment_its_hardware_record_names() -> None:
    body: JsonObject = {"network": {"adapters": [_windows_nic("Ethernet 67", _MANA_PNP, hardware=_MANA_HARDWARE)]}}
    (nic,) = summarize_windows(body).nics
    assert (nic.pci_address, nic.vmbus_instance) == ("c9d0:00:00.0", None)


@pytest.mark.os_agnostic
def test_a_windows_nic_under_vmbus_with_no_guid_instance_gets_no_pci_address() -> None:
    body: JsonObject = {
        "network": {
            "adapters": [
                _windows_nic("Ethernet 2", "VMBUS\\" + _NETVSC_CLASS + "\\5&1A2B&0&0", hardware=_BUS_0_DEVICE_2)
            ]
        }
    }
    (nic,) = summarize_windows(body).nics
    assert (nic.pci_address, nic.vmbus_instance) == (None, None)


@pytest.mark.os_agnostic
def test_a_windows_vmbus_nic_names_its_channel_instance_and_no_pci_address() -> None:
    # Measured on an openvmm Windows 11 guest: a netvsc adapter reports HardwareInterface true and
    # has no MSFT_NetAdapterHardwareInfo record. The bus numbers here check that numbers WMI might
    # give it still never make a PCI address.
    pnp = _vmbus_pnp(_NETVSC_CLASS, _NIC_A.lower())
    body: JsonObject = {"network": {"adapters": [_windows_nic("Ethernet 2", pnp, hardware=_BUS_0_DEVICE_2)]}}
    (nic,) = summarize_windows(body).nics
    assert (nic.vmbus_instance, nic.pci_address, nic.pci_serial) == (_NIC_A, None, None)


@pytest.mark.os_agnostic
def test_windows_keeps_a_vmbus_storage_controller_and_still_drops_a_root_one() -> None:
    storvsc: JsonObject = {"Name": "Microsoft Hyper-V SCSI Controller", "DriverName": "storvsc",
                           "PNPDeviceID": _vmbus_pnp(_STORVSC_CLASS, _SCSI_INSTANCE)}  # fmt: skip
    spaces: JsonObject = {"Name": "Storage Spaces", "DriverName": "spaceport", "PNPDeviceID": "ROOT\\SPACEPORT\\0000"}
    body: JsonObject = {"hardware": {"scsi_controllers": [storvsc, spaces]}}
    listed = [(c.name, c.driver, c.vmbus_instance, c.pci_address) for c in summarize_windows(body).scsi_controllers]
    assert listed == [("Microsoft Hyper-V SCSI Controller", "storvsc", _SCSI_INSTANCE, None)]


@pytest.mark.os_agnostic
def test_windows_orders_pci_devices_then_vmbus_devices_then_unplaced_ones() -> None:
    adapters: list[JsonValue] = [
        _windows_nic("Unplaced", None),
        _windows_nic("B", _vmbus_pnp(_NETVSC_CLASS, _NIC_B)),
        _windows_nic("A", _vmbus_pnp(_NETVSC_CLASS, _NIC_A)),
        _windows_nic("PCI", _VMXNET3_PNP),
    ]
    controllers: list[JsonValue] = [
        {"Name": "Hyper-V SCSI", "PNPDeviceID": _vmbus_pnp(_STORVSC_CLASS, _SCSI_INSTANCE)},
        {"Name": "PVSCSI", "PNPDeviceID": _PVSCSI_PNP},
    ]
    pci: list[JsonValue] = [
        {"instance_id": _VMXNET3_PNP, "address": "0000:0b:00.0"},
        {"instance_id": _PVSCSI_PNP, "address": "0000:03:00.0"},
    ]
    body: JsonObject = {
        "network": {"adapters": adapters},
        "hardware": {"scsi_controllers": controllers},
        "pci": {"devices": pci},
    }
    summary = summarize_windows(body)
    assert [n.name for n in summary.nics] == ["PCI", "A", "B", "Unplaced"]
    assert [c.name for c in summary.scsi_controllers] == ["PVSCSI", "Hyper-V SCSI"]


# What /sys/class/net/<if> and /sys/class/scsi_host/<host> link to on a Hyper-V-style guest: the
# VMBus root device (ACPI node VMBUS:00), then one directory per channel named by its instance id.
_VMBUS_ROOT = "../../devices/LNXSYSTM:00/LNXSYBUS:00/ACPI0004:00/VMBUS:00"
_VF_INSTANCE = "0a1b2c3d-0000-4000-8000-000000000009"


def _linux_vmbus_nic(name: str, instance: str) -> JsonObject:
    return {
        "name": name,
        "device_path": f"{_VMBUS_ROOT}/{instance.lower()}/net/{name}",
        "driver": {"driver": "hv_netvsc"},
    }


def _storvsc_host(host: str, instance: str) -> JsonObject:
    return {"name": host, "proc_name": "storvsc_host", "controller": None,
            "device_path": f"{_VMBUS_ROOT}/{instance.lower()}/{host}/scsi_host/{host}"}  # fmt: skip


@pytest.mark.os_agnostic
def test_a_linux_vmbus_nic_names_its_channel_instance() -> None:
    (nic,) = summarize_linux({"network": {"adapters": [_linux_vmbus_nic("eth0", _NIC_A)]}}).nics
    assert (nic.vmbus_instance, nic.pci_address, nic.driver) == (_NIC_A, None, "hv_netvsc")


@pytest.mark.os_agnostic
def test_a_linux_pci_nic_below_vmbus_keeps_its_pci_address_and_names_no_channel() -> None:
    # pci-hyperv hangs a passed-through function (an accelerated-networking VF) below a VMBus
    # channel's directory; it is a PCI device, as Windows files it under PCI\.
    vf: JsonObject = {"name": "eth1", "pci": {"address": "7870:00:02.0"},
                      "device_path": f"{_VMBUS_ROOT}/{_VF_INSTANCE}/pci7870:00/7870:00:02.0/net/eth1"}  # fmt: skip
    (nic,) = summarize_linux({"network": {"adapters": [vf]}}).nics
    assert (nic.pci_address, nic.vmbus_instance) == ("7870:00:02.0", None)


@pytest.mark.os_agnostic
def test_linux_lists_one_vmbus_storage_controller_per_channel() -> None:
    hosts: list[JsonValue] = [_storvsc_host("host0", _SCSI_INSTANCE), _storvsc_host("host1", _SCSI_INSTANCE)]
    listed = summarize_linux({"disks": {"scsi_hosts": hosts}}).scsi_controllers
    assert [(c.vmbus_instance, c.driver, c.pci_address, c.name) for c in listed] == [
        (_SCSI_INSTANCE, "storvsc_host", None, None)
    ]


@pytest.mark.os_agnostic
def test_linux_orders_pci_devices_then_vmbus_devices_then_unplaced_ones() -> None:
    unplaced: JsonObject = {"name": "eth9", "device_path": "../../devices/platform/example.0/net/eth9"}
    pci_nic: JsonObject = {"name": "ens192", "pci": {"address": "0000:0b:00.0"},
                           "device_path": "../../devices/pci0000:00/0000:00:15.0/0000:0b:00.0/net/ens192"}  # fmt: skip
    adapters: list[JsonValue] = [unplaced, _linux_vmbus_nic("eth2", _NIC_B), _linux_vmbus_nic("eth1", _NIC_A), pci_nic]
    disks: JsonObject = {
        "controllers": [{"address": "0000:03:00.0"}],
        "scsi_hosts": [_storvsc_host("host0", _SCSI_INSTANCE)],
    }
    summary = summarize_linux({"network": {"adapters": adapters}, "disks": disks})
    assert [n.name for n in summary.nics] == ["ens192", "eth1", "eth2", "eth9"]
    assert [(c.pci_address, c.vmbus_instance) for c in summary.scsi_controllers] == [
        ("0000:03:00.0", None),
        (None, _SCSI_INSTANCE),
    ]


@pytest.mark.os_agnostic
def test_one_machine_read_under_both_oses_places_its_devices_alike() -> None:
    # A VMware NIC and controller on PCI, a netvsc NIC and a storvsc controller on VMBus, each OS
    # listing them in its own order.
    windows_body: JsonObject = {
        "network": {"adapters": [
            _windows_nic("Ethernet 2", _vmbus_pnp(_NETVSC_CLASS, _NIC_A)),
            _windows_nic("Ethernet0", _VMXNET3_PNP, hardware={"BusNumber": 11, "DeviceNumber": 0, "FunctionNumber": 0}),
        ]},
        "hardware": {"scsi_controllers": [
            {"Name": "Hyper-V SCSI", "PNPDeviceID": _vmbus_pnp(_STORVSC_CLASS, _SCSI_INSTANCE)},
            {"Name": "PVSCSI", "PNPDeviceID": _PVSCSI_PNP},
        ]},
        "pci": {"devices": [{"instance_id": _VMXNET3_PNP, "address": "0000:0b:00.0"},
                            {"instance_id": _PVSCSI_PNP, "address": "0000:03:00.0"}]},
    }  # fmt: skip
    linux_body: JsonObject = {
        "network": {"adapters": [
            {"name": "ens192", "pci": {"address": "0000:0b:00.0"},
             "device_path": "../../devices/pci0000:00/0000:00:15.0/0000:0b:00.0/net/ens192"},
            _linux_vmbus_nic("eth1", _NIC_A),
        ]},
        "disks": {"controllers": [{"address": "0000:03:00.0"}], "scsi_hosts": [_storvsc_host("host2", _SCSI_INSTANCE)]},
    }  # fmt: skip
    windows, linux = summarize_windows(windows_body), summarize_linux(linux_body)
    expected_nics = [("0000:0b:00.0", None), (None, _NIC_A)]
    expected_controllers = [("0000:03:00.0", None), (None, _SCSI_INSTANCE)]
    assert [(n.pci_address, n.vmbus_instance) for n in windows.nics] == expected_nics
    assert [(n.pci_address, n.vmbus_instance) for n in linux.nics] == expected_nics
    assert [(c.pci_address, c.vmbus_instance) for c in windows.scsi_controllers] == expected_controllers
    assert [(c.pci_address, c.vmbus_instance) for c in linux.scsi_controllers] == expected_controllers


# OpenVMM's VMBus root is the ACPI node MSFT1000:00 (its _HID; Linux binds it through the _CID
# "VMBus"), so the root's name says nothing; the devices section records each channel on bus vmbus.
_MSFT1000_ROOT = "../../devices/LNXSYSTM:00/LNXSYBUS:00/ACPI0004:00/MSFT1000:00"
# A made-up storvsc channel; Windows's MSFT_Disk.Location writes its first 32 bits as
# "Device 23147 : Function 31885" (0x5A6B, 0x7C8D).
_DISK_CHANNEL = "5A6B7C8D-0000-4000-8000-000000000004"
_DISK_CHANNEL_LOCATION = "Integrated : Bus 0 : Device 23147 : Function 31885 : Adapter 2 : Port 0 : Target 0 : LUN 0"


def _vmbus_instances(*instances: str) -> JsonObject:
    return {"instances": [{"bus": "vmbus", "name": i.lower(), "instance_id": f"vmbus/{i.lower()}"} for i in instances]}


def _storvsc_disk(name: str, root: str, instance: str) -> JsonObject:
    return {"name": name, "controller": None,
            "device_path": f"{root}/{instance.lower()}/host0/target0:0:0/0:0:0:0/block/{name}"}  # fmt: skip


def _windows_vmbus_disk_body() -> JsonObject:
    """One disk on the Hyper-V SCSI controller of channel _DISK_CHANNEL, as Windows reads it."""
    controller: JsonObject = {"Name": "Hyper-V SCSI", "PNPDeviceID": _vmbus_pnp(_STORVSC_CLASS, _DISK_CHANNEL)}
    return {
        "disks": {"wmi": [{"Index": 0}], "storage": [{"Number": 0, "Location": _DISK_CHANNEL_LOCATION}]},
        "hardware": {"scsi_controllers": [controller]},
    }


@pytest.mark.os_agnostic
def test_a_linux_vmbus_device_below_an_msft1000_root_names_its_channel() -> None:
    nic: JsonObject = {"name": "eth0", "device_path": f"{_MSFT1000_ROOT}/{_NIC_A.lower()}/net/eth0"}
    host: JsonObject = {"name": "host0", "proc_name": "storvsc_host", "controller": None,
                        "device_path": f"{_MSFT1000_ROOT}/{_SCSI_INSTANCE.lower()}/host0/scsi_host/host0"}  # fmt: skip
    body: JsonObject = {
        "network": {"adapters": [nic]},
        "disks": {"scsi_hosts": [host]},
        "devices": _vmbus_instances(_NIC_A, _SCSI_INSTANCE),
    }
    summary = summarize_linux(body)
    assert [n.vmbus_instance for n in summary.nics] == [_NIC_A]
    assert [(c.vmbus_instance, c.driver) for c in summary.scsi_controllers] == [(_SCSI_INSTANCE, "storvsc_host")]


@pytest.mark.os_agnostic
def test_a_guid_directory_on_no_vmbus_names_no_channel() -> None:
    # A GUID-named device below a root that is no VMBus, with the devices section recording a
    # different channel: no instance is made up from the directory name alone.
    path = f"../../devices/platform/example.0/{_NIC_B.lower()}/net/eth0"
    body: JsonObject = {"network": {"adapters": [{"name": "eth0", "device_path": path}]},
                        "devices": _vmbus_instances(_NIC_A)}  # fmt: skip
    (nic,) = summarize_linux(body).nics
    assert nic.vmbus_instance is None


@pytest.mark.os_agnostic
def test_a_linux_disk_on_a_vmbus_controller_names_the_channel_and_no_pci_address() -> None:
    body: JsonObject = {
        "disks": {"block_devices": [_storvsc_disk("sda", _MSFT1000_ROOT, _DISK_CHANNEL)]},
        "devices": _vmbus_instances(_DISK_CHANNEL),
    }
    (disk,) = summarize_linux(body).disks
    assert (disk.controller, disk.controller_vmbus_instance) == (None, _DISK_CHANNEL)


@pytest.mark.os_agnostic
def test_a_windows_disk_on_a_vmbus_controller_names_the_channel_not_a_made_up_pci_address() -> None:
    # MSFT_Disk.Location writes a VMBus controller's instance halves where a PCI device and
    # function would stand; they are no PCI address (a device above 31, a function above 7).
    (disk,) = summarize_windows(_windows_vmbus_disk_body()).disks
    assert (disk.controller, disk.controller_vmbus_instance) == (None, _DISK_CHANNEL)


@pytest.mark.os_agnostic
def test_a_windows_location_out_of_pci_range_with_no_matching_channel_names_no_controller() -> None:
    body: JsonObject = {
        "disks": {"wmi": [{"Index": 0}], "storage": [{"Number": 0, "Location": _DISK_CHANNEL_LOCATION}]}
    }
    (disk,) = summarize_windows(body).disks
    assert (disk.controller, disk.controller_vmbus_instance) == (None, None)


@pytest.mark.os_agnostic
def test_an_integrated_windows_location_in_pci_range_is_a_pci_address() -> None:
    # Windows writes "Integrated" for an onboard PCI function too (a virtio-blk disk read on openvmm).
    location = "Integrated : Bus 3 : Device 0 : Function 0 : Adapter 1 : Port 0 : Target 0 : LUN 0"
    body: JsonObject = {"disks": {"wmi": [{"Index": 0}], "storage": [{"Number": 0, "Location": location}]}}
    (disk,) = summarize_windows(body).disks
    assert (disk.controller, disk.controller_vmbus_instance) == ("0000:03:00.0", None)


@pytest.mark.os_agnostic
def test_a_pci_controller_at_the_location_wins_over_a_channel_with_matching_numbers() -> None:
    # A channel whose first 32 bits read as a valid PCI device and function (0x0003, 0x0001)
    # must not take a disk that hangs on the PCI controller at that address.
    channel = "00030001-0000-4000-8000-000000000005"
    location = "PCI Slot 1 : Bus 0 : Device 3 : Function 1 : Adapter 0"
    pci_pnp = "PCI\\VEN_1AF4&DEV_1042&SUBSYS_11001AF4&REV_01\\3&11583659&0&19"
    body: JsonObject = {
        "disks": {"wmi": [{"Index": 0}], "storage": [{"Number": 0, "Location": location}]},
        "hardware": {"scsi_controllers": [
            {"Name": "Hyper-V SCSI", "PNPDeviceID": _vmbus_pnp(_STORVSC_CLASS, channel)},
            {"Name": "virtio", "PNPDeviceID": pci_pnp},
        ]},
        "pci": {"devices": [{"instance_id": pci_pnp, "address": "0000:00:03.1"}]},
    }  # fmt: skip
    (disk,) = summarize_windows(body).disks
    assert (disk.controller, disk.controller_vmbus_instance) == ("0000:00:03.1", None)


@pytest.mark.os_agnostic
def test_one_machine_read_under_both_oses_names_a_vmbus_disk_controller_alike() -> None:
    linux_body: JsonObject = {
        "disks": {"block_devices": [_storvsc_disk("sda", _MSFT1000_ROOT, _DISK_CHANNEL)]},
        "devices": _vmbus_instances(_DISK_CHANNEL),
    }
    (windows,) = summarize_windows(_windows_vmbus_disk_body()).disks
    (linux,) = summarize_linux(linux_body).disks
    expected = (None, _DISK_CHANNEL)
    assert (windows.controller, windows.controller_vmbus_instance) == expected
    assert (linux.controller, linux.controller_vmbus_instance) == expected
