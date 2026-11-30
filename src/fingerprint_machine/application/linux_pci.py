"""The ``pci`` section of a Linux reading: every PCI device, where it sits, and its interrupts.

Every device in ``/sys/bus/pci/devices`` is read one at a time: its address and its parent chain
(so the reading is a topology), ids, class, driver, IOMMU group, NUMA node, ACPI node, slot, bus
numbers, resource ranges, link speed and width, power state, the configuration space header and
capability walk, and its interrupts - legacy IRQ and pin, MSI/MSI-X vectors, their
``/proc/interrupts`` rows and their CPU affinity. Then what the system has besides devices: the
interrupt descriptors in ``/sys/kernel/irq``, the named counters of ``/proc/interrupts``, the
I/O port and memory maps and the DMA channels.

Unprivileged, the configuration space is its first 64 bytes, so the capability walk is recorded
as needing root; so are the addresses of ``/proc/iomem`` and ``/proc/ioports``, which the kernel
prints as zero for anyone else.

Contents:
    * :func:`read_pci` - read the section.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

from ..domain.interrupts import parse_interrupts
from ..domain.kernel_tables import addresses_hidden, parse_dma, parse_resource_tree
from ..domain.machine_errors import MissingPathError, NeedsRootError, SourceError
from ..domain.pci_config import HEADER_BYTES, decode_capabilities, parse_header, walk_capabilities
from ..domain.pci_sysfs import parse_pci_resources, pci_placement, slot_address
from .guard import Answer, ask, guarded
from .linux_files import ATTRIBUTE_MAX_BYTES, optional_dir, text
from .linux_values import int_value, link_name, numeric_names, optional

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ..domain.interrupts import InterruptTable
    from ..domain.json_types import JsonObject, JsonValue
    from .guard import Refusal
    from .machine_ports import LinuxSource, LinuxSources

_DEVICES = "/sys/bus/pci/devices"
_SLOTS = "/sys/bus/pci/slots"
_KERNEL_IRQ = "/sys/kernel/irq"
_PROC_INTERRUPTS = "/proc/interrupts"
#: The full configuration space of a PCI Express device; nothing larger exists.
_CONFIG_BYTES = 4096
#: /proc/interrupts grows with CPUs times interrupts; a few MiB covers hundreds of CPUs.
_TABLE_BYTES = 8 * 1024 * 1024

#: Device files holding one id each, under the names the configuration header uses.
_ID_FILES = (
    ("vendor_id", "vendor"),
    ("device_id", "device"),
    ("subsystem_vendor_id", "subsystem_vendor"),
    ("subsystem_id", "subsystem_device"),
    ("class_code", "class"),
    ("revision", "revision"),
)
_OPTIONAL_TEXT = (
    ("label", "label"),
    ("acpi_index", "acpi_index"),
    ("power_state", "power_state"),
    ("secondary_bus", "secondary_bus_number"),
    ("subordinate_bus", "subordinate_bus_number"),
)
_LINK_FILES = (
    ("current_speed", "current_link_speed"),
    ("current_width", "current_link_width"),
    ("max_speed", "max_link_speed"),
    ("max_width", "max_link_width"),
)
_SLOT_FILES = ("max_bus_speed", "cur_bus_speed")
_IRQ_FILES = ("chip_name", "hwirq", "type", "name", "actions", "wakeup")


class _Interrupts:
    """``/proc/interrupts``, read and parsed once for every device, or the refusal in its place.

    Every record that needs the table (each device's ``rows``, the system's counters) gets the
    same answer, so a refused read is recorded in the same words wherever it lands, whichever
    record asked first.
    """

    def __init__(self, system: LinuxSource) -> None:
        self._system = system
        self._found: Answer[InterruptTable] | Refusal | None = None

    def table(self) -> Answer[InterruptTable] | Refusal:
        """The parsed table, or why it could not be read; asked of the source once."""
        if self._found is None:
            self._found = ask(
                lambda: parse_interrupts(self._system.read_text(_PROC_INTERRUPTS, max_bytes=_TABLE_BYTES))
            )
        return self._found


def _text(system: LinuxSource, path: str) -> JsonValue:
    return text(system, path)


def _ids(system: LinuxSource, base: str) -> JsonObject:
    return {key: guarded(lambda f=f: _text(system, f"{base}/{f}")) for key, f in _ID_FILES}


def _optional_texts(system: LinuxSource, base: str, files: tuple[tuple[str, str], ...]) -> JsonObject:
    return {key: optional(lambda f=f: _text(system, f"{base}/{f}")) for key, f in files}


def _placement(system: LinuxSource, address: str) -> JsonValue:
    return pci_placement(system.readlink(f"{_DEVICES}/{address}")).as_json()


def _resources(system: LinuxSource, base: str) -> JsonValue:
    ranges = parse_pci_resources(system.read_text(f"{base}/resource", max_bytes=ATTRIBUTE_MAX_BYTES))
    return [r.as_json() for r in ranges]


def _capabilities(cfg: bytes, path: str) -> JsonValue:
    walk = walk_capabilities(cfg)
    if walk.unread_at is None:
        return decode_capabilities(cfg, walk)
    where = f"{path}: the capability list starts at 0x{walk.unread_at:02x}, past the {len(cfg)} bytes read"
    if len(cfg) <= HEADER_BYTES:
        raise NeedsRootError(f"{where}; only root reads past the header")
    raise SourceError(where)


class _Config(NamedTuple):
    """A device's configuration space as the reading records it, and the interrupt pin it names."""

    recorded: JsonValue
    pin: str | None


def _decoded_config(system: LinuxSource, path: str) -> _Config:
    """Read and decode the configuration space; the capability walk is guarded on its own."""
    cfg = system.read_bytes(path, max_bytes=_CONFIG_BYTES)
    header = parse_header(cfg)
    recorded: JsonObject = {
        "bytes_read": len(cfg),
        "header": header.as_json(),
        "capabilities": guarded(lambda: _capabilities(cfg, path)),
    }
    return _Config(recorded=recorded, pin=header.interrupt_pin)


def _config(system: LinuxSource, base: str) -> _Config:
    """Read and decode the configuration space guarded; the pin is None when it was not read."""
    found = ask(lambda: _decoded_config(system, f"{base}/config"))
    return found.value if isinstance(found, Answer) else _Config(recorded=found.as_json(), pin=None)


class _Msi(NamedTuple):
    """A device's MSI/MSI-X vectors as the reading records them, and their IRQ numbers."""

    recorded: JsonValue
    numbers: tuple[int, ...]


def _listed_msi_irqs(system: LinuxSource, base: str) -> _Msi:
    """Each vector's IRQ and mode; None recorded (and no numbers) when the device has none."""
    try:
        numbers = numeric_names(system, f"{base}/msi_irqs")
    except MissingPathError:
        return _Msi(recorded=None, numbers=())
    recorded: list[JsonValue] = [
        {"irq": irq, "mode": optional(lambda irq=irq: _text(system, f"{base}/msi_irqs/{irq}"))} for irq in numbers
    ]
    return _Msi(recorded=recorded, numbers=tuple(numbers))


def _msi_irqs(system: LinuxSource, base: str) -> _Msi:
    """Each vector's IRQ and mode, guarded; a refused listing records why and names no IRQ."""
    found = ask(lambda: _listed_msi_irqs(system, base))
    return found.value if isinstance(found, Answer) else _Msi(recorded=found.as_json(), numbers=())


def _irq_numbers(irq: JsonValue, msi: Sequence[int]) -> list[int]:
    numbers = set(msi)
    if isinstance(irq, int) and irq > 0:
        numbers.add(irq)
    return sorted(numbers)


def _table_rows(table: InterruptTable, irqs: list[int]) -> JsonValue:
    by_irq = table.by_irq()
    return [by_irq[irq].as_json() for irq in irqs if irq in by_irq]


def _rows(interrupts: _Interrupts, irqs: list[int]) -> JsonValue:
    """The device's ``/proc/interrupts`` rows, or the table's refusal in their place."""
    found = interrupts.table()
    if not isinstance(found, Answer):
        return found.as_json()
    return guarded(lambda: _table_rows(found.value, irqs))


def _affinity(system: LinuxSource, irq: int) -> JsonObject:
    base = f"/proc/irq/{irq}"
    return {
        "irq": irq,
        "smp_affinity_list": optional(lambda: _text(system, f"{base}/smp_affinity_list")),
        "effective_affinity_list": optional(lambda: _text(system, f"{base}/effective_affinity_list")),
        "node": optional(lambda: int_value(system, f"{base}/node")),
    }


def _device_interrupts(system: LinuxSource, interrupts: _Interrupts, base: str, pin: str | None) -> JsonObject:
    irq = optional(lambda: int_value(system, f"{base}/irq"))
    msi = _msi_irqs(system, base)
    irqs = _irq_numbers(irq, msi.numbers)
    return {
        "irq": irq,
        "pin": pin,
        "msi_irqs": msi.recorded,
        "rows": _rows(interrupts, irqs),
        "affinity": [_affinity(system, n) for n in irqs],
    }


def _device(system: LinuxSource, interrupts: _Interrupts, slots: dict[str, str], address: str) -> JsonObject:
    base = f"{_DEVICES}/{address}"
    config = _config(system, base)
    return {
        "address": address,
        "placement": guarded(lambda: _placement(system, address)),
        **_ids(system, base),
        "driver": optional(lambda: link_name(system, f"{base}/driver")),
        "iommu_group": optional(lambda: link_name(system, f"{base}/iommu_group")),
        "numa_node": optional(lambda: int_value(system, f"{base}/numa_node")),
        "firmware_node": optional(lambda: link_name(system, f"{base}/firmware_node")),
        "acpi_path": optional(lambda: _text(system, f"{base}/firmware_node/path")),
        "slot": slots.get(slot_address(address)),
        **_optional_texts(system, base, _OPTIONAL_TEXT),
        "link": _optional_texts(system, base, _LINK_FILES),
        "resources": guarded(lambda: _resources(system, base)),
        "config": config.recorded,
        "interrupts": _device_interrupts(system, interrupts, base, config.pin),
    }


@dataclass(frozen=True, slots=True)
class _Slot:
    """One physical slot: its name, its address (or the refusal in its place), its bus speeds."""

    name: str
    address: Answer[str] | Refusal
    speeds: JsonObject

    def as_json(self) -> JsonObject:
        address: JsonValue = self.address.value if isinstance(self.address, Answer) else self.address.as_json()
        return {"name": self.name, "address": address, **self.speeds}


def _slot(system: LinuxSource, name: str) -> _Slot:
    base = f"{_SLOTS}/{name}"
    return _Slot(
        name=name,
        address=ask(lambda: text(system, f"{base}/address")),
        speeds={f: optional(lambda f=f: _text(system, f"{base}/{f}")) for f in _SLOT_FILES},
    )


class _Slots(NamedTuple):
    """The slots as the reading records them, and each slot's name by its address."""

    recorded: JsonValue
    names: dict[str, str]


def _slots(system: LinuxSource) -> _Slots:
    """Read every slot guarded; a slot whose address could not be read names no device."""
    found = ask(lambda: [_slot(system, name) for name in optional_dir(system, _SLOTS)])
    if not isinstance(found, Answer):
        return _Slots(recorded=found.as_json(), names={})
    recorded: list[JsonValue] = [s.as_json() for s in found.value]
    names = {s.address.value: s.name for s in found.value if isinstance(s.address, Answer)}
    return _Slots(recorded=recorded, names=names)


def _irq_descriptor(system: LinuxSource, irq: int) -> JsonObject:
    base = f"{_KERNEL_IRQ}/{irq}"
    return {"irq": irq, **{f: optional(lambda f=f: _text(system, f"{base}/{f}")) for f in _IRQ_FILES}}


def _irq_descriptors(system: LinuxSource) -> JsonValue:
    return [_irq_descriptor(system, irq) for irq in numeric_names(system, _KERNEL_IRQ)]


def _table_counters(table: InterruptTable) -> JsonValue:
    cpus: list[JsonValue] = list(table.cpus)
    return {"cpus": cpus, "named": [row.as_json() for row in table.named()]}


def _counters(interrupts: _Interrupts) -> JsonValue:
    """The system's named interrupt counters, or the table's refusal in their place."""
    found = interrupts.table()
    if not isinstance(found, Answer):
        return found.as_json()
    return guarded(lambda: _table_counters(found.value))


def _hidden(path: str) -> JsonValue:
    raise NeedsRootError(f"{path}: the kernel shows the addresses only to root")


def _resource_tree(system: LinuxSource, path: str) -> JsonValue:
    entries = parse_resource_tree(system.read_text(path, max_bytes=_TABLE_BYTES))
    hidden = addresses_hidden(entries)
    return {
        "entries": [e.as_json(with_addresses=not hidden) for e in entries],
        "addresses": guarded(lambda: _hidden(path)) if hidden else "shown",
    }


def _dma(system: LinuxSource) -> JsonValue:
    return [c.as_json() for c in parse_dma(system.read_text("/proc/dma", max_bytes=_TABLE_BYTES))]


def read_pci(src: LinuxSources) -> JsonValue:
    """Read every PCI device one at a time, then the system's interrupts, I/O and memory maps."""
    system = src.system
    interrupts = _Interrupts(system)
    slots = _slots(system)
    return {
        "devices": [
            guarded(lambda a=address: _device(system, interrupts, slots.names, a))
            for address in optional_dir(system, _DEVICES)
        ],
        "slots": slots.recorded,
        "interrupts": _counters(interrupts),
        "irq_descriptors": optional(lambda: _irq_descriptors(system)),
        "ioports": guarded(lambda: _resource_tree(system, "/proc/ioports")),
        "iomem": guarded(lambda: _resource_tree(system, "/proc/iomem")),
        "dma": optional(lambda: _dma(system)),
    }


__all__ = ["read_pci"]
