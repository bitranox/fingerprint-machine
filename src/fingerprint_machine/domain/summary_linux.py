"""The summary of a Linux reading: SMBIOS and CPUID first, then sysfs and procfs.

An unprivileged reading cannot open the raw SMBIOS table, so the system fields fall back to
``/sys/class/dmi/id`` (whose serial and UUID files are root-only too: those stay None). Devices
under ``/sys/devices/virtual`` (loopback, bridges, veth, loop and device-mapper disks) are left
out: the summary lists hardware, as the Windows one lists physical adapters and disk drives.

Storage controllers are the PCI functions the ``disks`` section names, plus one per VMBus channel
that carries a SCSI host (storvsc), as Windows lists its Hyper-V SCSI controller. NICs and
controllers on PCI come first in address order, then those on VMBus in channel instance order.

A graphics card is a PCI function of the display class, or the VMBus channel of the synthetic
video device; a monitor is a display connector whose status is ``connected``.

Contents:
    * :func:`summarize_linux` - the summary of a Linux reading's sections.
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, NamedTuple

from .identity import TPM_VERSION_NAMES, vmware_pvscsi_sas_wwid_from_dsn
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
    canonical_disk_id,
    canonical_dsn,
    canonical_mac,
    canonical_uuid,
    device_order,
    first,
    integer,
    node,
    obj,
    rows,
    split_pci_address,
    text,
    vmbus_channels,
    vmbus_instance_from_path,
)
from .vpd import Association

if TYPE_CHECKING:
    from .json_types import JsonObject, JsonValue

_VIRTUAL = "/virtual/"
# SCSI peripheral device type 5 (CD/DVD): Windows lists optical drives apart from its disk drives.
_OPTICAL = 5
# The VMBus class of the synthetic video device (HV_SYNTHVID_GUID in include/linux/hyperv.h).
_SYNTHETIC_VIDEO = "{da0a7802-e377-4aac-8e77-0558eb1073f8}"
_CONNECTED = "connected"


def _system(body: JsonObject) -> SystemSummary:
    dmi = obj(body, "smbios", "dmi_id")
    fallback = SystemSummary(
        manufacturer=text(dmi.get("sys_vendor")),
        product=text(dmi.get("product_name")),
        serial=text(dmi.get("product_serial")),
        uuid=canonical_uuid(dmi.get("product_uuid")),
        sku=text(dmi.get("product_sku")),
        family=text(dmi.get("product_family")),
        bios_vendor=text(dmi.get("bios_vendor")),
        bios_version=text(dmi.get("bios_version")),
        bios_date=text(dmi.get("bios_date")),
        board_manufacturer=text(dmi.get("board_vendor")),
        board_product=text(dmi.get("board_name")),
        board_serial=text(dmi.get("board_serial")),
        chassis_type=integer(dmi.get("chassis_type")),
        chassis_serial=text(dmi.get("chassis_serial")),
    )
    return fill_missing(smbios_system(body), fallback)


class _CoreId(NamedTuple):
    """Where one logical CPU sits: its physical package (socket) and its core within it."""

    package: str
    core: str


def _topology(body: JsonObject) -> list[_CoreId]:
    """Package and core id of each logical CPU, from sysfs; empty when any CPU lacks them."""
    pairs: list[_CoreId] = []
    for cpu in rows(body, "cpu", "cpus"):
        topology = obj(cpu, "topology")
        package, core = text(topology.get("physical_package_id")), text(topology.get("core_id"))
        if package is None or core is None:
            return []
        pairs.append(_CoreId(package=package, core=core))
    return pairs


def _cpu(body: JsonObject) -> CpuSummary:
    cpuinfo = rows(body, "cpu", "cpuinfo")
    head = cpuinfo[0] if cpuinfo else {}
    topology = _topology(body)
    procfs = CpuSummary(
        vendor=text(head.get("vendor_id")),
        name=text(head.get("model_name")),
        sockets=len({cpu.package for cpu in topology}) or None,
        cores=len(set(topology)) or None,
        # Counted from the same sysfs list as the cores: inside a container /proc/cpuinfo can
        # show only the CPUs it may use, which would give fewer threads than cores.
        logical_processors=len(topology) or len(cpuinfo) or None,
    )
    return fill_missing(cpuid_cpu(body, counts=procfs), procfs)


def _memory(body: JsonObject) -> MemorySummary:
    return smbios_memory(body, total_bytes=integer(obj(body, "memory", "meminfo").get("MemTotal")))


def _hardware(records: list[JsonObject]) -> list[JsonObject]:
    # A record whose sysfs link could not be read cannot be placed on a bus, so it is not
    # listed as hardware either; the full section still holds it with its error.
    return [r for r in records if isinstance(path := r.get("device_path"), str) and _VIRTUAL not in path]


def _slots(body: JsonObject) -> dict[str, int | None]:
    return {str(d.get("address")): integer(d.get("slot")) for d in rows(body, "pci", "devices")}


def _nic(record: JsonObject, slots: dict[str, int | None], channels: frozenset[str]) -> NicSummary:
    pci = obj(record, "pci")
    address = text(pci.get("address"))
    numbers = split_pci_address(address)
    return NicSummary(
        name=text(record.get("name")),
        mac=canonical_mac(record.get("permanent_address")) or canonical_mac(obj(record, "sysfs").get("address")),
        interface_index=integer(record.get("index")),
        pci_serial=canonical_dsn(pci.get("device_serial_number")),
        pci_address=address,
        vmbus_instance=vmbus_instance_from_path(record.get("device_path"), channels=channels),
        driver=text(obj(record, "driver").get("driver")) or text(pci.get("driver")),
        bus=numbers.bus,
        device=numbers.device,
        function=numbers.function,
        slot=slots.get(address) if address is not None else None,
    )


def _dsn_number(dsn: str | None) -> int | None:
    return int(dsn.replace("-", ""), 16) if dsn is not None else None


def _sas_wwid(row: JsonObject, dsn: str | None) -> str | None:
    vendor, device, number = integer(row.get("vendor")), integer(row.get("device")), _dsn_number(dsn)
    if vendor is None or device is None or number is None:
        return None
    return vmware_pvscsi_sas_wwid_from_dsn(vendor=vendor, device=device, dsn=number)


def _host_drivers(body: JsonObject) -> dict[str, str]:
    """The SCSI driver of each controller, by its PCI address, from the SCSI hosts it carries."""
    drivers: dict[str, str] = {}
    for host in rows(body, "disks", "scsi_hosts"):
        address, name = text(host.get("controller")), text(host.get("proc_name"))
        if address is not None and name is not None:
            drivers.setdefault(address, name)
    return drivers


def _controller(row: JsonObject, host_drivers: dict[str, str]) -> ScsiControllerSummary:
    dsn = canonical_dsn(row.get("device_serial_number"))
    address = text(row.get("address"))
    return ScsiControllerSummary(
        pci_serial=dsn,
        pci_address=address,
        # A virtio controller's PCI driver is virtio-pci, the same for every virtio device; the
        # SCSI host it registers names the storage driver (virtio_scsi), as Windows does (vioscsi).
        driver=(host_drivers.get(address) if address is not None else None) or text(row.get("driver")),
        sas_wwid=_sas_wwid(row, dsn),
    )


def _vmbus_controllers(body: JsonObject, channels: frozenset[str]) -> list[ScsiControllerSummary]:
    """One controller per VMBus channel that carries SCSI hosts, in first-seen order.

    A storvsc channel is the controller; its SCSI host names the driver. The ``disks`` section's
    controllers are PCI functions only, so a VMBus controller is found from its hosts.
    """
    found: dict[str, ScsiControllerSummary] = {}
    for host in rows(body, "disks", "scsi_hosts"):
        instance = vmbus_instance_from_path(host.get("device_path"), channels=channels)
        if instance is not None:
            controller = ScsiControllerSummary(vmbus_instance=instance, driver=text(host.get("proc_name")))
            found.setdefault(instance, controller)
    return list(found.values())


class _PartitionTableType(StrEnum):
    """The udev ``ID_PART_TABLE_TYPE`` values the summary reads an identifier from."""

    DOS = "dos"
    GPT = "gpt"


def _partition_table_type(value: str | None) -> _PartitionTableType | None:
    """The partition table type udev named; None for none or one the summary does not read."""
    if value is None:
        return None
    try:
        return _PartitionTableType(value)
    except ValueError:
        return None


class _PartitionTable(NamedTuple):
    """What identifies a disk's partition table: an MBR signature or a GPT disk GUID."""

    mbr_signature: int | None
    gpt_guid: str | None


def _partition_table(record: JsonObject) -> _PartitionTable:
    """The MBR disk signature or the GPT disk GUID udev read from the partition table."""
    table = obj(record, "udev", "properties")
    kind = _partition_table_type(text(table.get("ID_PART_TABLE_TYPE")))
    uid = text(table.get("ID_PART_TABLE_UUID"))
    if kind == _PartitionTableType.DOS and uid is not None:
        return _PartitionTable(mbr_signature=integer(f"0x{uid}"), gpt_guid=None)
    if kind == _PartitionTableType.GPT:
        return _PartitionTable(mbr_signature=None, gpt_guid=canonical_uuid(uid))
    return _PartitionTable(mbr_signature=None, gpt_guid=None)


def _logical_unit_designator(device: JsonObject) -> str | None:
    """The first VPD page 0x83 designator naming the logical unit, as Windows takes it for UniqueId."""
    for designator in rows(device, "vpd_identifiers"):
        if designator.get("association") == Association.LOGICAL_UNIT.value:
            return text(designator.get("value"))
    return None


def _disk(record: JsonObject, channels: frozenset[str]) -> DiskSummary:
    device = obj(record, "device")
    table = _partition_table(record)
    return DiskSummary(
        model=text(device.get("model")),
        # NVMe names its serial in sysfs; a SCSI disk only through VPD page 0x80.
        serial=text(device.get("serial")) or text(device.get("vpd_serial")),
        size=integer(record.get("size_bytes")),
        mbr_signature=table.mbr_signature,
        gpt_guid=table.gpt_guid,
        # An NVMe namespace has its own wwid; a SCSI disk's is on its device. A disk whose only
        # designator is vendor specific has no kernel wwid, and Windows reports that designator.
        unique_id=canonical_disk_id(record.get("wwid"))
        or canonical_disk_id(device.get("wwid"))
        or _logical_unit_designator(device),
        controller=text(record.get("controller")),
        controller_vmbus_instance=vmbus_instance_from_path(record.get("device_path"), channels=channels),
    )


def _graphics_cards(body: JsonObject) -> list[GraphicsCardSummary]:
    cards = [pci_graphics_card(row) for row in rows(body, "pci", "devices") if is_graphics_card(row)]
    cards.extend(
        GraphicsCardSummary(vmbus_instance=canonical_uuid(row.get("name")), driver=text(row.get("driver")))
        for row in rows(body, "devices", "instances")
        if (text(obj(row, "ids").get("class_id")) or "").lower() == _SYNTHETIC_VIDEO
    )
    return cards


def _monitors(body: JsonObject) -> list[MonitorSummary]:
    connected = (d for d in rows(body, "devices", "displays") if text(d.get("status")) == _CONNECTED)
    return [monitor_summary(obj(d, "edid"), connector=text(d.get("connector"))) for d in connected]


def _is_optical(record: JsonObject) -> bool:
    return integer(obj(record, "device").get("type")) == _OPTICAL


def _os(body: JsonObject) -> OsSummary:
    release = obj(body, "platform", "os_release")
    return OsSummary(
        name=text(release.get("PRETTY_NAME")) or text(release.get("NAME")),
        version=text(release.get("VERSION_ID")),
        hostname=text(node(body, "platform", "hostname")),
        machine_id=text(node(body, "platform", "machine_id")),
    )


def _tpm_version(major: JsonValue) -> str | None:
    """tpm_version_major as the TPM Base Services name the version on Windows."""
    number = integer(major)
    if number is None:
        return text(major)
    return TPM_VERSION_NAMES.get(number, str(number))


def _security(body: JsonObject) -> SecuritySummary:
    tpm = first(body, "security", "tpm")
    return SecuritySummary(
        firmware_type=text(node(body, "security", "firmware_type")),
        secure_boot=integer(obj(body, "security", "secure_boot").get("UEFISecureBootEnabled")),
        # sysfs names no TPM 2.0 manufacturer or spec version, so those two stay None on Linux.
        tpm_version=_tpm_version(tpm.get("tpm_version_major")),
    )


def summarize_linux(body: JsonObject) -> Summary:
    """Return the summary of a Linux reading's sections; a section not read leaves its fields None.

    Example:
        >>> s = summarize_linux({"network": {"adapters": [
        ...     {"name": "lo", "device_path": "../../devices/virtual/net/lo"},
        ...     {"name": "ens192", "device_path": "../../devices/pci0000:00/0000:0b:00.0/net/ens192",
        ...      "permanent_address": "00:50:56:00:00:01"}]}})
        >>> [(n.name, n.mac) for n in s.nics], s.windows.edition
        ([('ens192', '00:50:56:00:00:01')], None)
    """
    slots, host_drivers, channels = _slots(body), _host_drivers(body), vmbus_channels(body)
    nics = (_nic(r, slots, channels) for r in _hardware(rows(body, "network", "adapters")))
    controllers = [_controller(r, host_drivers) for r in rows(body, "disks", "controllers")]
    controllers.extend(_vmbus_controllers(body, channels))
    disks = (r for r in _hardware(rows(body, "disks", "block_devices")) if not _is_optical(r))
    return Summary(
        system=_system(body),
        cpu=_cpu(body),
        memory=_memory(body),
        nics=tuple(sorted(nics, key=lambda n: device_order(n.pci_address, vmbus_instance=n.vmbus_instance))),
        scsi_controllers=tuple(
            sorted(controllers, key=lambda c: device_order(c.pci_address, vmbus_instance=c.vmbus_instance))
        ),
        disks=tuple(_disk(r, channels) for r in disks),
        graphics_cards=tuple(sorted(_graphics_cards(body), key=card_order)),
        monitors=tuple(sorted(_monitors(body), key=monitor_order)),
        os=_os(body),
        security=_security(body),
    )


__all__ = ["summarize_linux"]
