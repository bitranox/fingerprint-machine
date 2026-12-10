"""The ``uefi`` section: the allowlisted UEFI variables on both OSes, and every variable on Linux.

Both OSes read the variables :data:`~fingerprint_machine.domain.uefi_variables.ALLOWLIST` names,
in its order, and then the ``Boot####`` entries ``BootOrder`` names, in that order. Each is
decoded (:func:`~fingerprint_machine.domain.uefi_variables.describe_variable`); one the source
refuses records its error in its row and the rest are still read. One walker,
:func:`read_allowlisted`, does this for both OSes over the fetch each one supplies: Windows asks
the firmware by name (``PlatformSource.firmware_variable``), Linux reads the efivarfs file.

Linux can also list its variables, so its section adds ``variables``: every file under efivarfs
by name, attributes, size and SHA-256, never decoded. The files are read one at a time and their
data dropped once hashed; only the names are held.

A machine that booted BIOS has no variables: both lists are empty. On a UEFI boot with efivarfs
not mounted (a container) the Linux section is refused as a whole, since every row would say so.

Contents:
    * :data:`VariableFetch` - one variable by id, or None when the firmware does not define it.
    * :func:`read_allowlisted` - the allowlisted variables and the boot entries, one record each.
    * :func:`read_efivar` - one variable from its efivarfs file.
    * :func:`iter_efivarfs` - the efivarfs listing, one record at a time.
    * :func:`read_linux_uefi`, :func:`read_windows_uefi` - the section.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.efivars import EFIVARS, FirmwareType, decode_efivar_file, variable_from_file_name
from ..domain.machine_errors import MissingPathError
from ..domain.uefi_variables import (
    ALLOWLIST,
    BOOT_ORDER,
    MAX_VARIABLE_BYTES,
    boot_option_id,
    describe_variable,
)
from .efivarfs import efivar_names, firmware_type
from .guard import Answer, ask

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from ..domain.json_types import JsonObject, JsonValue
    from ..domain.uefi_variables import FirmwareVariable, VariableId
    from .machine_ports import LinuxSource, LinuxSources, WindowsSources

#: One variable by id, or None when the firmware does not define it.
type VariableFetch = Callable[[VariableId], FirmwareVariable | None]

# An efivarfs file is the variable's 4 attribute bytes followed by its data.
_FILE_MAX = MAX_VARIABLE_BYTES + 4


def _record(variable: VariableId, fetch: VariableFetch) -> JsonObject:
    found = ask(lambda: fetch(variable))
    if isinstance(found, Answer):
        return describe_variable(variable, found.value, decode=True)
    return {"name": variable.name, "guid": variable.guid, **found.as_json()}


def _boot_numbers(boot_order: JsonObject) -> list[str]:
    """The option numbers a decoded ``BootOrder`` record names, each once, in its order."""
    value = boot_order.get("value")
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(n for n in value if isinstance(n, str)))


def read_allowlisted(fetch: VariableFetch) -> list[JsonValue]:
    """Return one record per allowlisted variable, then one per ``Boot####`` entry ``BootOrder`` names.

    A refused ``BootOrder`` names no entry, so none is asked.

    Example:
        >>> rows = read_allowlisted(lambda v: None)
        >>> [r["name"] for r in rows if isinstance(r, dict)][-1], len(rows)
        ('BootOrder', 7)
    """
    records: list[JsonValue] = []
    for variable in ALLOWLIST:
        record = _record(variable, fetch)
        records.append(record)
        if variable == BOOT_ORDER:
            records.extend(_record(boot_option_id(n), fetch) for n in _boot_numbers(record))
    return records


def _efivar_file(src: LinuxSource, file_name: str) -> FirmwareVariable | None:
    try:
        raw = src.read_bytes(f"{EFIVARS}/{file_name}", max_bytes=_FILE_MAX)
    except MissingPathError:
        return None
    return decode_efivar_file(raw)


def read_efivar(src: LinuxSource, variable: VariableId) -> FirmwareVariable | None:
    """Return one variable from its efivarfs file, or None when there is none (or it is empty).

    Raises:
        NeedsRootError: only root may read it.
        SourceError: it cannot be read otherwise, or is larger than the cap.
    """
    return _efivar_file(src, f"{variable.name}-{variable.guid}")


def _listed(src: LinuxSource, file_name: str) -> JsonObject:
    named = ask(lambda: variable_from_file_name(file_name))
    if not isinstance(named, Answer):
        return {"file": file_name, **named.as_json()}
    variable = named.value
    found = ask(lambda: _efivar_file(src, file_name))
    if isinstance(found, Answer):
        return describe_variable(variable, found.value, decode=False)
    return {"name": variable.name, "guid": variable.guid, **found.as_json()}


def iter_efivarfs(src: LinuxSource, file_names: Iterable[str]) -> Iterator[JsonObject]:
    """Yield the record of each efivarfs file, in order: name, attributes, size and SHA-256.

    Each file is read, hashed and dropped before the next one, so memory does not grow with the
    data the firmware holds.
    """
    for file_name in file_names:
        yield _listed(src, file_name)


def read_linux_uefi(src: LinuxSources) -> JsonValue:
    """Read the ``uefi`` section of a Linux reading.

    Raises:
        SourceError: the machine booted UEFI but efivarfs is not mounted.
    """
    if firmware_type(src.system) == FirmwareType.BIOS:
        return {"allowlisted": [], "variables": []}
    names = efivar_names(src.system)
    allowlisted = read_allowlisted(lambda variable: read_efivar(src.system, variable))
    variables: list[JsonValue] = list(iter_efivarfs(src.system, names))
    return {"allowlisted": allowlisted, "variables": variables}


def read_windows_uefi(src: WindowsSources) -> JsonValue:
    """Read the ``uefi`` section of a Windows reading: the allowlisted variables only.

    Raises:
        SourceError: the firmware type cannot be asked.
    """
    if src.platform.firmware_type() == FirmwareType.BIOS.value:
        return {"allowlisted": []}
    return {"allowlisted": read_allowlisted(src.platform.firmware_variable)}


__all__ = [
    "VariableFetch",
    "iter_efivarfs",
    "read_allowlisted",
    "read_efivar",
    "read_linux_uefi",
    "read_windows_uefi",
]
