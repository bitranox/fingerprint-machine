"""The platform source of a real Windows machine: CIM through pwshpy, the rest through ctypes.

pwshpy queries WMI natively (no ``powershell.exe`` child, no text parsing), returns each
instance as an open property bag and runs the read-only CIM methods its allowlist names; this
adapter turns the bag into JSON and maps pwshpy's errors to :class:`SourceError`, so one class
missing on this Windows build costs one answer, not the reading.

Contents:
    * :func:`to_json` - any value pwshpy or ctypes hands back, as JSON.
    * :class:`PwshpyPlatformSource` - the production :class:`PlatformSource`.
"""

from __future__ import annotations

import importlib
from contextlib import suppress
from typing import TYPE_CHECKING, cast

from pwshpy import PwshPyError, ps

from ...domain.cim_method import CimMethodAnswer
from ...domain.machine_errors import SourceError
from ...domain.smbios import RawSmbios, split_raw_smbios
from . import devnode, firmware, kernel, uefi_vars, vmgenid

if TYPE_CHECKING:
    from collections.abc import Mapping

    from ...domain.cim_method import CimArgument
    from ...domain.devprops import DeviceProperty
    from ...domain.json_types import JsonObject, JsonValue
    from ...domain.numa import NumaNode
    from ...domain.uefi_variables import FirmwareVariable, VariableId

#: An ACPI signature as the table id GetSystemFirmwareTable takes: its bytes read little-endian.
_DSDT = int.from_bytes(b"DSDT", "little")


def to_json(value: object) -> JsonValue:
    """Return ``value`` as JSON: bytes as hex, containers walked, anything else as its text.

    Examples:
        >>> to_json({"a": (1, b"\\x0f"), "b": None, "c": 1.5})
        {'a': [1, '0f'], 'b': None, 'c': 1.5}
        >>> to_json(object.__new__(type("Odd", (), {"__str__": lambda self: "odd"})))
        'odd'
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        bag = cast("dict[object, object]", value)
        return {str(k): to_json(v) for k, v in bag.items()}
    if isinstance(value, (list, tuple)):
        items = cast("list[object] | tuple[object, ...]", value)
        return [to_json(v) for v in items]
    return str(value)


def _load_com_client(question: str) -> None:
    """Load the COM client pwshpy asks WMI through, so a client that does not load is a refusal.

    pywin32 unpickles its cache (``dicts.dat``) while ``win32com.client`` is imported, and a damaged
    pickle can raise nearly any exception, so every one is caught, around this import only: an
    exception from the query itself that pwshpy did not map is still a defect and surfaces.

    pwshpy should raise its own error here; its loader maps an ImportError and nothing else. Once
    it maps the rest, this function can go, and ``except PwshPyError`` below is enough.

    Raises:
        SourceError: the client is there and does not load.
    """
    try:
        # A machine without pywin32 is pwshpy's to report: it says what to install.
        with suppress(ImportError):
            importlib.import_module("win32com.client")
    except Exception as exc:
        raise SourceError(f"{question}: the Windows COM client does not load ({type(exc).__name__}: {exc})") from exc


class PwshpyPlatformSource:
    """Answer CIM questions through pwshpy and firmware questions through ctypes."""

    def cim(self, class_name: str, *, namespace: str = "root/cimv2", where: str | None = None) -> list[JsonObject]:
        """Return every instance of ``class_name`` in ``namespace``.

        Raises:
            SourceError: the class, namespace or query failed, or the COM client does not load.
        """
        question = f"{namespace}:{class_name}"
        _load_com_client(question)
        try:
            rows = list(ps.get_cim_instance(class_name, where=where, namespace=namespace))
        except PwshPyError as exc:
            raise SourceError(f"{question}: {exc}") from exc
        out: list[JsonObject] = []
        for row in rows:
            bag = to_json(row.properties)
            if isinstance(bag, dict):
                out.append(bag)
        return out

    def cim_method(
        self,
        class_name: str,
        method_name: str,
        *,
        namespace: str = "root/cimv2",
        where: str | None = None,
        arguments: Mapping[str, CimArgument] | None = None,
    ) -> list[CimMethodAnswer]:
        """Run a read-only CIM method on every instance ``where`` selects.

        The error message names the class and method but never an argument: an argument can be a
        BitLocker protector id, which a reading must not carry.

        Raises:
            SourceError: pwshpy refused the method, WMI failed it, or the COM client does not load.
        """
        question = f"{namespace}:{class_name}.{method_name}"
        _load_com_client(question)
        try:
            results = list(
                ps.invoke_cim_method(class_name, method_name, where=where, namespace=namespace, arguments=arguments)
            )
        except PwshPyError as exc:
            raise SourceError(f"{question}: {exc}") from exc
        out: list[CimMethodAnswer] = []
        for result in results:
            bag = to_json(result.out_parameters)
            out.append(
                CimMethodAnswer(
                    instance_path=result.instance_path,
                    return_value=result.return_value,
                    out=bag if isinstance(bag, dict) else {},
                )
            )
        return out

    def smbios_table(self) -> RawSmbios:
        """Return the SMBIOS structure table and version from the firmware's RSMB block."""
        try:
            return split_raw_smbios(firmware.firmware_table(firmware.RSMB, 0))
        except ValueError as exc:
            raise SourceError(f"RSMB: {exc}") from exc

    def acpi_tables(self) -> list[bytes]:
        """Return the DSDT and every ACPI table the firmware lists, one per signature.

        Windows leaves the DSDT out of the list but answers a request for it.
        """
        ids = [_DSDT, *(tid for tid in firmware.firmware_table_ids(firmware.ACPI) if tid != _DSDT)]
        return [firmware.firmware_table(firmware.ACPI, tid) for tid in ids]

    def tbs_device_info(self) -> bytes:
        """Return TBS's TPM_DEVICE_INFO."""
        return firmware.tbs_device_info()

    def firmware_type(self) -> str:
        """Return the firmware type."""
        return firmware.firmware_type()

    def device_property(self, instance_id: str, prop: DeviceProperty) -> JsonValue:
        """Return one configuration-manager property of a device instance."""
        return devnode.device_property(instance_id, prop)

    def numa_nodes(self) -> list[NumaNode]:
        """Return every NUMA node."""
        return kernel.numa_nodes()

    def kernel_dma_protection(self) -> bool:
        """Return whether Kernel DMA Protection is in force."""
        return kernel.kernel_dma_protection()

    def firmware_variable(self, variable: VariableId) -> FirmwareVariable | None:
        """Return one UEFI variable, or None when the firmware does not define it."""
        return uefi_vars.firmware_variable(variable.name, variable.guid)

    def vm_generation_id(self) -> bytes | None:
        """Return the 16-byte VM Generation ID, or None when there is no generation counter."""
        return vmgenid.vm_generation_id()


__all__ = ["PwshpyPlatformSource", "to_json"]
