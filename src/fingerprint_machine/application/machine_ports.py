"""The ports a machine reading is collected through.

A Windows reading asks two sources: :class:`PlatformSource` answers through CIM (WMI), the
configuration manager (device properties no WMI class carries), a few kernel queries and, as a
:class:`FirmwareSource`, the firmware interfaces; :class:`RegistrySource` reads the registry. A
Linux reading asks one, :class:`LinuxSource`: files under ``/sys``, ``/proc``, ``/etc`` and
``/run``, plus the few kernel interfaces that are not files (ethtool and netlink sockets, the TPM
device). Both OSes also ask :class:`CpuidSource`, the CPU itself. Production wires the real
machine behind them; tests wire a recorded one.

A source raises :class:`~fingerprint_machine.domain.machine_errors.SourceError` when it cannot
answer one question (a class that does not exist on this build, a key it may not open, a file only
root may read). Collection records that in place of the answer and goes on, so one refused
question never costs the whole reading.

Contents:
    * :data:`RegistryData` - one registry value's data.
    * :class:`FirmwareSource` - SMBIOS and ACPI tables, firmware type, UEFI variables, the VM
      Generation ID (Windows).
    * :class:`PlatformSource` - a firmware source that also answers CIM classes and methods, TPM
      device info, device properties, NUMA and DMA guard (Windows).
    * :class:`RegistrySource` - the registry (Windows).
    * :class:`LinuxSource` - files and kernel interfaces (Linux).
    * :class:`CpuidSource` - the CPUID instruction (both).
    * :class:`WindowsSources`, :class:`LinuxSources` - the sources one collection takes.
    * :data:`MachineSources` - either bundle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from ..domain.cim_method import CimArgument, CimMethodAnswer
    from ..domain.cpuid import CpuidRegs
    from ..domain.devprops import DeviceProperty
    from ..domain.firmware_tables import AcpiTable
    from ..domain.json_types import JsonObject, JsonValue
    from ..domain.netlink import DumpKind
    from ..domain.numa import NumaNode
    from ..domain.smbios import RawSmbios
    from ..domain.uefi_variables import FirmwareVariable, VariableId

#: One registry value's data, as winreg returns it.
type RegistryData = bytes | int | str | list[str] | None


class FirmwareSource(Protocol):
    """What the firmware handed Windows: its tables, its type, its variables, its generation counter."""

    def smbios_table(self) -> RawSmbios:
        """Return the raw SMBIOS structure table and the SMBIOS version, e.g. ``"3.1"``.

        Raises:
            SourceError: the firmware table cannot be read.
        """
        ...

    def acpi_tables(self) -> list[AcpiTable]:
        """Return the ACPI tables the firmware exposes, one per signature, the DSDT included.

        Several tables can share a signature (SSDT); only the first of them is answered here, and
        the registry holds the others. A table that cannot be read is a :class:`RefusedTable` in
        its place.

        Raises:
            SourceError: the firmware tables cannot be listed.
        """
        ...

    def firmware_type(self) -> str:
        """Return ``"UEFI"``, ``"BIOS"`` or ``"unknown(<n>)"``.

        Raises:
            SourceError: the firmware type cannot be asked.
        """
        ...

    def firmware_variable(self, variable: VariableId) -> FirmwareVariable | None:
        """Return one UEFI variable, or None when the firmware does not define it.

        Windows has no documented call that lists the variables, so each is asked by name.

        Raises:
            SourceError: the variable cannot be asked here (not elevated, BIOS firmware, not
                Windows).
        """
        ...

    def vm_generation_id(self) -> bytes | None:
        """Return the 16 bytes of the VM Generation ID, or None when there is no generation counter.

        Raises:
            SourceError: the device refused (the read needs an elevated token), or not Windows.
        """
        ...


class PlatformSource(FirmwareSource, Protocol):
    """The firmware, the CIM classes and the kernel of the machine being read."""

    def cim(self, class_name: str, *, namespace: str = "root/cimv2", where: str | None = None) -> list[JsonObject]:
        """Return every instance of a CIM class, each as its properties in JSON.

        Raises:
            SourceError: the class cannot be read here.
        """
        ...

    def cim_method(
        self,
        class_name: str,
        method_name: str,
        *,
        namespace: str = "root/cimv2",
        where: str | None = None,
        arguments: Mapping[str, CimArgument] | None = None,
    ) -> list[CimMethodAnswer]:
        """Run a read-only method on every instance of a CIM class ``where`` selects.

        Raises:
            SourceError: the method cannot be run here (not allowed, not found, refused).
        """
        ...

    def tbs_device_info(self) -> bytes:
        """Return the TPM_DEVICE_INFO structure the TPM Base Services fill.

        Raises:
            SourceError: there is no TPM, or TBS refused.
        """
        ...

    def device_property(self, instance_id: str, prop: DeviceProperty) -> JsonValue:
        """Return one property the configuration manager keeps for a device instance.

        A device that is not present now (seen before, unplugged since) still answers the
        properties Windows stored for it.

        Raises:
            MissingKeyError: the device has no such property, or there is no such device.
            SourceError: the configuration manager refused.
        """
        ...

    def numa_nodes(self) -> list[NumaNode]:
        """Return every NUMA node with its processors, node 0 first.

        Raises:
            SourceError: the NUMA topology cannot be asked.
        """
        ...

    def kernel_dma_protection(self) -> bool:
        """Return whether Kernel DMA Protection is in force (the DMA guard policy is enabled).

        Raises:
            SourceError: the kernel refused the question.
        """
        ...


class RegistrySource(Protocol):
    """Read access to the registry of the machine being read."""

    def values(self, key: str) -> Mapping[str, RegistryData]:
        """Return every value of ``key`` by name (``""`` for the default value).

        Raises:
            SourceError: the key does not exist or cannot be opened.
        """
        ...

    def subkeys(self, key: str) -> list[str]:
        """Return the names of the subkeys of ``key``, sorted.

        Raises:
            SourceError: the key does not exist or cannot be opened.
        """
        ...


class CpuidSource(Protocol):
    """The CPUID instruction of the CPU the reading runs on."""

    def cpuid(self, leaf: int, *, subleaf: int = 0) -> CpuidRegs:
        """Return the four registers CPUID gives for ``leaf`` and ``subleaf``.

        Raises:
            SourceError: CPUID cannot be executed here (not x86-64, or executable memory refused).
        """
        ...


#: Files read whole are capped at this size, so no file (``/proc/kcore``) can exhaust memory.
DEFAULT_MAX_BYTES = 16 * 1024 * 1024


class LinuxSource(Protocol):
    """Files and kernel interfaces of the Linux machine being read.

    Paths are absolute POSIX paths as they are on the machine (``/sys/class/net``).
    """

    def read_bytes(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
        """Return the content of a file.

        Raises:
            NeedsRootError: only root may read it.
            MissingPathError: it does not exist.
            SourceError: it cannot be read otherwise, or is larger than ``max_bytes``.
        """
        ...

    def read_text(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
        """Return the content of a text file, decoded as UTF-8 (undecodable bytes replaced).

        Raises:
            NeedsRootError, MissingPathError, SourceError: as :meth:`read_bytes`.
        """
        ...

    def read_prefix(self, path: str, *, size: int) -> bytes:
        """Return at most the first ``size`` bytes of a file or a block device (a disk's LUKS header).

        Raises:
            NeedsRootError, MissingPathError, SourceError: as :meth:`read_bytes`.
        """
        ...

    def list_dir(self, path: str) -> list[str]:
        """Return the names in a directory, sorted.

        Raises:
            NeedsRootError, MissingPathError, SourceError: as :meth:`read_bytes`.
        """
        ...

    def readlink(self, path: str) -> str:
        """Return the target a symbolic link points at, as written in the link.

        Raises:
            NeedsRootError, MissingPathError, SourceError: as :meth:`read_bytes`; SourceError also
                when ``path`` is not a link.
        """
        ...

    def ethtool(self, ifname: str, *, request: bytes) -> bytes:
        """Run one ``SIOCETHTOOL`` request on an interface and return the buffer it filled.

        ``request`` is the whole ethtool structure, command first; the answer has its size.

        Raises:
            SourceError: the interface or the command is refused.
        """
        ...

    def netlink_dump(self, table: DumpKind) -> Iterator[bytes]:
        """Yield every message of an rtnetlink dump of ``table``, one at a time, header included.

        Raises:
            SourceError: the dump is refused (raised when the iteration reaches the refusal).
        """
        ...

    def tpm_nv_read(self, index: int) -> bytes:
        """Return the content of a TPM non-volatile index (e.g. ``0x01C00002``, the RSA EK certificate).

        Raises:
            NeedsRootError: the TPM device may not be opened.
            SourceError: there is no TPM, or the index is not defined.
        """
        ...


@dataclass(frozen=True)
class WindowsSources:
    """The sources one Windows collection reads from."""

    platform: PlatformSource
    registry: RegistrySource
    cpuid: CpuidSource

    @property
    def firmware(self) -> FirmwareSource:
        """The platform source, seen as the firmware questions alone."""
        return self.platform


@dataclass(frozen=True)
class LinuxSources:
    """The sources one Linux collection reads from."""

    system: LinuxSource
    cpuid: CpuidSource


#: The sources of one collection, on either OS.
type MachineSources = WindowsSources | LinuxSources


__all__ = [
    "DEFAULT_MAX_BYTES",
    "CpuidSource",
    "FirmwareSource",
    "LinuxSource",
    "LinuxSources",
    "MachineSources",
    "PlatformSource",
    "RegistryData",
    "RegistrySource",
    "WindowsSources",
]
