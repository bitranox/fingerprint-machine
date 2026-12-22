"""The ``smbios`` and ``acpi`` sections of a Linux reading: the firmware's own tables.

SMBIOS: Linux exposes the raw structure table (``/sys/firmware/dmi/tables/DMI``) and its entry
point; both are root-only. Decoded by the same :func:`decode_smbios` as on Windows, so
``smbios.system`` has the same shape on both OSes. Next to it, always, the kernel's decoded
copy under ``/sys/class/dmi/id``: most files there are world-readable, the serials and the UUID
are root-only, so an unprivileged reading still names vendor, product and BIOS. The computer
hardware ids (``chids``) come from the table; without it, from those ``dmi_id`` values.

ACPI: every table file under ``/sys/firmware/acpi/tables`` (the runtime-loaded ``dynamic/`` ones
too; ``data/`` holds error-record payloads, not tables) is listed by anyone and read by root; its
header is decoded as on Windows. MSDM is reported only as present with the product key masked to
its last five characters. ``names`` holds what the DSDT and each SSDT declare, ``waet`` the
hypervisor's word on its emulated timers.

Contents:
    * :data:`DMI_ID_FILES` - the files the kernel offers under ``/sys/class/dmi/id``.
    * :func:`dmi_id_values` - those files, each guarded.
    * :func:`read_linux_smbios` - the ``smbios`` section.
    * :func:`read_linux_acpi` - the ``acpi`` section.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.acpi_tables import decode_waet, definition_block_names
from ..domain.chid import chid_inputs_from_dmi_id, computer_hardware_ids
from ..domain.identity import decode_acpi_header, msdm_product_key
from ..domain.smbios import decode_smbios
from ..domain.smbios_entry import decode_smbios_entry_point
from .guard import Answer, ask
from .linux_files import file_values, item_section, optional_dir

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ..domain.json_types import JsonObject, JsonValue
    from ..domain.smbios_entry import SmbiosEntryPoint
    from .guard import Refusal
    from .machine_ports import LinuxSource, LinuxSources

_DMI_TABLES = "/sys/firmware/dmi/tables"
_DMI_ID = "/sys/class/dmi/id"
_ACPI = "/sys/firmware/acpi/tables"
_ENTRY_POINT_MAX = 64  # an entry point is 24 (_SM3_) or 31 (_SM_) bytes
_ACPI_DYNAMIC = "dynamic"
_ACPI_DATA = "data"

#: The attributes drivers/firmware/dmi-id.c defines (product_serial, product_uuid, board_serial,
#: chassis_serial need root), less ``modalias``: it repeats them all in one line, and the
#: ``platform`` section records it as ``dmi_modalias``.
DMI_ID_FILES = (
    "bios_date",
    "bios_release",
    "bios_vendor",
    "bios_version",
    "board_asset_tag",
    "board_name",
    "board_serial",
    "board_vendor",
    "board_version",
    "chassis_asset_tag",
    "chassis_serial",
    "chassis_type",
    "chassis_vendor",
    "chassis_version",
    "ec_firmware_release",
    "product_family",
    "product_name",
    "product_serial",
    "product_sku",
    "product_uuid",
    "product_version",
    "sys_vendor",
)


def dmi_id_values(src: LinuxSource) -> JsonObject:
    """Return every ``/sys/class/dmi/id`` attribute this kernel offers, each guarded."""
    return file_values(src, _DMI_ID, DMI_ID_FILES)


def _entry_point(src: LinuxSource) -> SmbiosEntryPoint:
    raw = src.read_bytes(f"{_DMI_TABLES}/smbios_entry_point", max_bytes=_ENTRY_POINT_MAX)
    return decode_smbios_entry_point(raw)


def _decoded_table(src: LinuxSource, version: str) -> JsonObject:
    table = src.read_bytes(f"{_DMI_TABLES}/DMI")
    return decode_smbios(table, version)


def _entry_json(entry: Answer[SmbiosEntryPoint] | Refusal) -> JsonValue:
    return entry.value.as_json() if isinstance(entry, Answer) else entry.as_json()


def read_linux_smbios(src: LinuxSources) -> JsonValue:
    """Read the ``smbios`` section: the decoded table (as root), its entry point and ``dmi_id``.

    The decoded table's keys sit at the top, as on Windows; when the table cannot be read, its
    error sits under ``table`` instead and ``chids`` is computed from ``dmi_id``.
    """
    system = src.system
    entry = ask(lambda: _entry_point(system))
    # Without an entry point the table still decodes; only its version is not known.
    version = entry.value.version if isinstance(entry, Answer) else "unknown"
    decoded = ask(lambda: _decoded_table(system, version))
    dmi_id = dmi_id_values(system)
    if isinstance(decoded, Answer):
        body: JsonObject = decoded.value
    else:
        body = {"table": decoded.as_json(), "chids": computer_hardware_ids(chid_inputs_from_dmi_id(dmi_id))}
    return {**body, "entry_point": _entry_json(entry), "dmi_id": dmi_id}


def _table_files(src: LinuxSource) -> Iterator[str]:
    for name in src.list_dir(_ACPI):
        if name == _ACPI_DATA:
            continue
        if name == _ACPI_DYNAMIC:
            yield from (f"{_ACPI_DYNAMIC}/{sub}" for sub in optional_dir(src, f"{_ACPI}/{_ACPI_DYNAMIC}"))
        else:
            yield name


def _table_row(src: LinuxSource, name: str, decode: Callable[[bytes], JsonObject]) -> JsonObject:
    # What the decoder says of the table, or the refusal, sits beside the file name.
    # The kernel names the file after the signature, so a table that cannot be read still says which
    # one it is, and compare pairs it with the same table of the other machine.
    signature = name.rpartition("/")[2][:4]
    found = ask(lambda: decode(src.read_bytes(f"{_ACPI}/{name}")))
    return {"file": name, "signature": signature, **(found.value if isinstance(found, Answer) else found.as_json())}


def _acpi_tables(src: LinuxSources) -> JsonValue:
    # One table read at a time: the DSDT alone can be a megabyte.
    headers: list[JsonValue] = [_table_row(src.system, name, decode_acpi_header) for name in _table_files(src.system)]
    return headers


def _msdm(src: LinuxSources) -> JsonValue:
    if "MSDM" not in src.system.list_dir(_ACPI):
        return {"present": False, "product_key": None}
    return msdm_product_key(src.system.read_bytes(f"{_ACPI}/MSDM"))


def _waet(src: LinuxSources) -> JsonValue:
    if "WAET" not in src.system.list_dir(_ACPI):
        return {"present": False}
    return decode_waet(src.system.read_bytes(f"{_ACPI}/WAET"))


def _acpi_names(src: LinuxSources) -> JsonValue:
    # The kernel names a table file after its signature, a repeated one with a number behind it.
    files = (n for n in _table_files(src.system) if n.rpartition("/")[2].startswith(("DSDT", "SSDT")))
    names: list[JsonValue] = [_table_row(src.system, name, definition_block_names) for name in files]
    return names


def read_linux_acpi(src: LinuxSources) -> JsonValue:
    """Read the ``acpi`` section: every table's header, the DSDT/SSDT names, WAET, and MSDM masked."""
    return item_section(src, {"tables": _acpi_tables, "names": _acpi_names, "waet": _waet, "msdm": _msdm})


__all__ = ["DMI_ID_FILES", "dmi_id_values", "read_linux_acpi", "read_linux_smbios"]
