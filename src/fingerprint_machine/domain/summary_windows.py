r"""The summary of a Windows reading: SMBIOS and CPUID first, WMI and the registry where they miss.

The SMBIOS and CPUID sections are decoded the same way on Linux, so taking them first keeps the
two OSes' summaries in step; WMI fills what they leave None (an older reading without a ``cpuid``
section, a table that failed to read).

Like the Linux summary, it lists hardware only: adapters that report ``HardwareInterface`` (a
tunnel or a VPN adapter does not) and storage controllers on the PCI bus or on VMBus (not the
Storage Spaces controller or another software controller under ``ROOT\``). Windows files an AHCI
controller under its IDE controllers, so those are read too, as Linux lists AHCI beside SCSI and
NVMe. On both OSes NICs and controllers on PCI come first in address order, then those on VMBus
in channel instance order. Graphics cards follow the same rule (a remote-session display adapter is
software), and a monitor counts only while Windows has it present. The full sections still hold everything.

Contents:
    * :func:`summarize_windows` - the summary of a Windows reading's sections.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, NamedTuple

from .identity import vmware_pvscsi_sas_wwid
from .summary_model import (
    CpuSummary,
    DiskSummary,
    GraphicsCardSummary,
    MemorySummary,
    MonitorSummary,
    NicSummary,
    OsSummary,
    ScsiControllerSummary,
    SecuritySummary,
    Summary,
    SystemSummary,
    WindowsSummary,
    fill_missing,
)
from .summary_shared import (
    card_order,
    cpuid_cpu,
    is_graphics_card,
    monitor_order,
    monitor_summary,
    pci_graphics_card,
    smbios_memory,
    smbios_system,
)
from .summary_values import (
    PciNumbers,
    canonical_disk_id,
    canonical_mac,
    canonical_uuid,
    device_order,
    dsn_from_instance,
    first,
    integer,
    node,
    obj,
    pci_address,
    rows,
    split_pci_address,
    text,
    vmbus_instance_from_pnp,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .json_types import JsonObject, JsonValue

_DRIVER_SUFFIX = ".sys"
# Storage controllers on these buses are hardware; one under ROOT\ is a software controller.
_VMBUS_ENUMERATOR = "VMBUS\\"
_HARDWARE_ENUMERATORS = ("PCI\\", _VMBUS_ENUMERATOR)
# MSFT_Disk.Location names the controller as "PCI Slot 1 : Bus 9 : Device 1 : Function 0 : Adapter 1 : ...",
# the numbers in decimal; a disk on a non-PCI adapter ("Integrated : Adapter 0") has no bus there.
# An onboard PCI function reads "Integrated : Bus 3 : ..." too, so the prefix tells nothing.
_DISK_LOCATION = re.compile(r"\bBus (\d+) : Device (\d+) : Function (\d+)\b")
# A PCI bus has 32 devices of 8 functions. On a VMBus SCSI controller Windows writes the first 32
# bits of the channel instance id there instead, high half as Device, low half as Function
# ("Device 36823 : Function 5052" for {8FD713BC-...}), numbers no PCI address can hold.
_PCI_DEVICES, _PCI_FUNCTIONS = 32, 8
_HALF_BITS = 16
_DATA1_DIGITS = 8


class _DiskController(NamedTuple):
    """Where a disk's controller sits: a PCI address or a VMBus channel instance id, or neither."""

    pci_address: str | None
    vmbus_instance: str | None


def _system(body: JsonObject) -> SystemSummary:
    bios = first(body, "platform", "bios")
    wmi = SystemSummary(
        uuid=canonical_uuid(first(body, "platform", "product").get("UUID")),
        bios_vendor=text(bios.get("Manufacturer")),
        bios_version=text(bios.get("SMBIOSBIOSVersion")),
    )
    return fill_missing(smbios_system(body), wmi)


def _total(cpus: list[JsonObject], key: str) -> int | None:
    values = [v for r in cpus if (v := integer(r.get(key))) is not None]
    return sum(values) if values else None


def _cpu(body: JsonObject) -> CpuSummary:
    cpus = rows(body, "cpu", "wmi")
    head = cpus[0] if cpus else {}
    wmi = CpuSummary(
        vendor=text(head.get("Manufacturer")),
        name=text(head.get("Name")),
        processor_id=text(head.get("ProcessorId")),
        sockets=len(cpus) or None,
        cores=_total(cpus, "NumberOfCores"),
        logical_processors=_total(cpus, "NumberOfLogicalProcessors"),
    )
    return fill_missing(cpuid_cpu(body, counts=wmi), wmi)


def _memory(body: JsonObject) -> MemorySummary:
    total = integer(first(body, "platform", "computer_system").get("TotalPhysicalMemory"))
    smbios = smbios_memory(body, total_bytes=total)
    if smbios.modules:
        return smbios
    sizes = tuple(integer(m.get("Capacity")) for m in rows(body, "memory", "modules"))
    return MemorySummary(total_bytes=total, modules=len(sizes), module_sizes=sizes)


def _driver(adapter: JsonObject) -> str | None:
    # DriverFileName is empty for some adapters (measured: netkvm on Windows 11); DriverName then
    # holds the driver's full path, whose file name is the same value.
    raw = text(adapter.get("DriverFileName")) or text(adapter.get("DriverName"))
    if raw is None:
        return None
    return raw.rsplit("\\", 1)[-1].lower().removesuffix(_DRIVER_SUFFIX)


def _is_hardware_adapter(record: JsonObject) -> bool:
    return obj(record, "adapter").get("HardwareInterface") is True


def _on_hardware_bus(row: JsonObject) -> bool:
    return (text(row.get("PNPDeviceID")) or "").upper().startswith(_HARDWARE_ENUMERATORS)


def _pci_by_instance(body: JsonObject) -> dict[str, JsonObject]:
    return {key.upper(): d for d in rows(body, "pci", "devices") if (key := text(d.get("instance_id"))) is not None}


def _listed(pnp: JsonValue, pci: dict[str, JsonObject]) -> JsonObject:
    """The ``pci`` section's entry for a device, matched by its PnP instance id; empty when none."""
    return pci.get((text(pnp) or "").upper(), {})


def _nic_address(
    adapter: JsonObject, *, numbers: PciNumbers, segment: int | None, pci: dict[str, JsonObject]
) -> str | None:
    pnp = adapter.get("PnPDeviceID")
    listed = text(_listed(pnp, pci).get("address"))
    # Any id under VMBUS\ is a VMBus adapter (netvsc), even one whose instance part is not a GUID:
    # it has no PCI address, whatever numbers WMI gives it.
    if listed is not None or (text(pnp) or "").upper().startswith(_VMBUS_ENUMERATOR):
        return listed
    # The adapter is not itself a PCI function the pci section lists (a MANA NIC hangs on the
    # mana_bus driver below its function). MSFT_NetAdapterHardwareInfo names that function, its
    # SegmentNumber included (measured: 0xC9D0 for a MANA VF); a record without one says 0.
    return pci_address(segment=segment or 0, bus=numbers.bus, device=numbers.device, function=numbers.function)


def _nic(record: JsonObject, pci: dict[str, JsonObject]) -> NicSummary:
    adapter = obj(record, "adapter")
    hardware = first(record, "hardware")
    bus, device, function = (integer(hardware.get(k)) for k in ("BusNumber", "DeviceNumber", "FunctionNumber"))
    numbers = PciNumbers(bus=bus, device=device, function=function)
    return NicSummary(
        name=text(adapter.get("Name")),
        description=text(adapter.get("InterfaceDescription")),
        mac=canonical_mac(adapter.get("PermanentAddress")),
        interface_index=integer(adapter.get("InterfaceIndex")),
        pci_serial=dsn_from_instance(adapter.get("PnPDeviceID")),
        # The pci section's address carries the segment (domain); a VMBus adapter has no PCI address.
        pci_address=_nic_address(adapter, numbers=numbers, segment=integer(hardware.get("SegmentNumber")), pci=pci),
        vmbus_instance=vmbus_instance_from_pnp(adapter.get("PnPDeviceID")),
        driver=_driver(adapter),
        bus=bus,
        device=device,
        function=function,
        slot=integer(hardware.get("SlotNumber")),
        class_key=text(obj(record, "class_key").get("number")),
    )


def _scsi(row: JsonObject, pci: dict[str, JsonObject]) -> ScsiControllerSummary:
    pnp = row.get("PNPDeviceID")
    function = _listed(pnp, pci)
    return ScsiControllerSummary(
        name=text(row.get("Name")),
        pci_serial=dsn_from_instance(pnp),
        pci_address=text(function.get("address")),
        vmbus_instance=vmbus_instance_from_pnp(pnp),
        driver=text(row.get("DriverName")) or text(function.get("driver")),
        sas_wwid=vmware_pvscsi_sas_wwid(pnp),
    )


def _services(body: JsonObject) -> dict[str, str]:
    """The driver service of each device, by its instance id, from the registry."""
    return {
        key.upper(): service
        for d in rows(body, "devices", "instances")
        if (key := text(d.get("instance_id"))) and (service := text(obj(d, "registry").get("Service")))
    }


def _graphics_cards(body: JsonObject, pci: dict[str, JsonObject]) -> list[GraphicsCardSummary]:
    """The display-class PCI functions present and the video controllers WMI names, each card once.

    A card without a working driver is missing from WMI, and a VMBus one from the ``pci`` section.
    """
    named = {
        pnp.upper(): text(row.get("Name"))
        for row in rows(body, "hardware", "video")
        if _on_hardware_bus(row) and (pnp := text(row.get("PNPDeviceID")))
    }
    present = {key for key, row in pci.items() if row.get("present") is True and is_graphics_card(row)}
    services = _services(body)
    cards: list[GraphicsCardSummary] = []
    for key in sorted(named.keys() | present):
        row = _listed(key, pci)
        given = GraphicsCardSummary(
            name=named.get(key), vmbus_instance=vmbus_instance_from_pnp(key), driver=services.get(key)
        )
        cards.append(fill_missing(given, pci_graphics_card(row)))
    return cards


def _monitor_name(display: JsonObject) -> str | None:
    """The name Windows gives the monitor; a localized one is stored as ``@file,%key%;name``."""
    name = text(display.get("name"))
    return text(name.rsplit(";", 1)[-1]) if name is not None and name.startswith("@") else name


def _monitors(body: JsonObject) -> list[MonitorSummary]:
    present = (d for d in rows(body, "devices", "displays") if d.get("present") is True)
    return [fill_missing(monitor_summary(obj(d, "edid")), MonitorSummary(name=_monitor_name(d))) for d in present]


def _only(candidates: list[str]) -> str | None:
    return candidates[0] if len(candidates) == 1 else None


def _disk_controller(location: JsonValue, controllers: Sequence[ScsiControllerSummary]) -> _DiskController:
    """The controller a disk hangs on, from its MSFT_Disk location and the summary's controllers.

    A PCI controller listed at the location's bus, device and function wins, with its segment.
    Otherwise a VMBus controller whose instance id starts with the location's device and function
    halves; otherwise the location's numbers as a segment 0 PCI address when they can be one.
    """
    match = _DISK_LOCATION.search(text(location) or "")
    if match is None:
        return _DiskController(pci_address=None, vmbus_instance=None)
    bus, device, function = (int(group) for group in match.groups())
    numbers = PciNumbers(bus=bus, device=device, function=function)
    listed = _only(
        [c.pci_address for c in controllers if c.pci_address and split_pci_address(c.pci_address) == numbers]
    )
    if listed is not None:
        return _DiskController(pci_address=listed, vmbus_instance=None)
    data1 = (device << _HALF_BITS) | function
    channel = _only(
        [
            c.vmbus_instance
            for c in controllers
            if c.vmbus_instance and int(c.vmbus_instance[:_DATA1_DIGITS], 16) == data1
        ]
    )
    if channel is not None:
        return _DiskController(pci_address=None, vmbus_instance=channel)
    on_pci = device < _PCI_DEVICES and function < _PCI_FUNCTIONS
    address = pci_address(segment=0, bus=bus, device=device, function=function) if on_pci else None
    return _DiskController(pci_address=address, vmbus_instance=None)


def _disks(body: JsonObject, controllers: Sequence[ScsiControllerSummary]) -> tuple[DiskSummary, ...]:
    storage = {integer(r.get("Number")): r for r in rows(body, "disks", "storage")}
    out: list[DiskSummary] = []
    for d in rows(body, "disks", "wmi"):
        msft = storage.get(integer(d.get("Index")), {})
        place = _disk_controller(msft.get("Location"), controllers)
        out.append(
            DiskSummary(
                model=text(msft.get("Model")) or text(d.get("Model")),
                serial=text(d.get("SerialNumber")),
                size=integer(d.get("Size")),
                mbr_signature=integer(d.get("Signature")),
                gpt_guid=canonical_uuid(msft.get("Guid")),
                unique_id=canonical_disk_id(msft.get("UniqueId"), id_format=integer(msft.get("UniqueIdFormat"))),
                controller=place.pci_address,
                controller_vmbus_instance=place.vmbus_instance,
            )
        )
    return tuple(out)


def _os(body: JsonObject) -> OsSummary:
    os_row = first(body, "windows", "operating_system")
    return OsSummary(
        name=text(os_row.get("Caption")),
        version=text(os_row.get("Version")),
        hostname=text(os_row.get("CSName")),
        machine_id=text(node(body, "windows", "machine_guid")),
    )


def _windows(body: JsonObject) -> WindowsSummary:
    version = obj(body, "windows", "current_version")
    os_row = first(body, "windows", "operating_system")
    licence = first(body, "windows", "licensing_products")
    return WindowsSummary(
        computer_name=text(os_row.get("CSName")),
        edition=text(version.get("EditionID")),
        build=f"{version.get('CurrentBuild')}.{version.get('UBR')}" if version else None,
        product_id=text(version.get("ProductId")) or text(os_row.get("SerialNumber")),
        device_id=text(node(body, "windows", "device_id")),
        machine_guid=text(node(body, "windows", "machine_guid")),
        machine_sid=text(node(body, "windows", "machine_sid")),
        license_status=integer(licence.get("LicenseStatus")),
        partial_product_key=text(licence.get("PartialProductKey")),
    )


def _security(body: JsonObject) -> SecuritySummary:
    tpm = first(body, "security", "tpm")
    return SecuritySummary(
        firmware_type=text(node(body, "security", "firmware_type")),
        secure_boot=integer(obj(body, "security", "secure_boot").get("UEFISecureBootEnabled")),
        tpm_version=text(obj(body, "security", "tbs").get("tpm_version")),
        tpm_manufacturer=text(tpm.get("ManufacturerIdTxt")),
        tpm_spec_version=text(tpm.get("SpecVersion")),
        vbs_status=integer(first(body, "security", "device_guard").get("VirtualizationBasedSecurityStatus")),
    )


def summarize_windows(body: JsonObject) -> Summary:
    """Return the summary of a Windows reading's sections; a section not read leaves its fields None.

    Example:
        >>> s = summarize_windows({"cpu": {"wmi": [{"Name": "Xeon", "NumberOfCores": 4}]}})
        >>> s.cpu.name, s.cpu.cores, s.cpu.logical_processors, s.nics, s.system.uuid
        ('Xeon', 4, None, (), None)
    """
    pci = _pci_by_instance(body)
    nics = (_nic(r, pci) for r in rows(body, "network", "adapters") if _is_hardware_adapter(r))
    storage = rows(body, "hardware", "scsi_controllers") + rows(body, "hardware", "ide_controllers")
    controllers = [_scsi(r, pci) for r in storage if _on_hardware_bus(r)]
    return Summary(
        system=_system(body),
        cpu=_cpu(body),
        memory=_memory(body),
        nics=tuple(sorted(nics, key=lambda n: device_order(n.pci_address, vmbus_instance=n.vmbus_instance))),
        scsi_controllers=tuple(
            sorted(controllers, key=lambda c: device_order(c.pci_address, vmbus_instance=c.vmbus_instance))
        ),
        disks=_disks(body, controllers),
        graphics_cards=tuple(sorted(_graphics_cards(body, pci), key=card_order)),
        monitors=tuple(sorted(_monitors(body), key=monitor_order)),
        os=_os(body),
        windows=_windows(body),
        security=_security(body),
    )


__all__ = ["summarize_windows"]
