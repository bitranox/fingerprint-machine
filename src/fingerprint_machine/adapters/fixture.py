"""A recorded machine: its sources answered from a JSON document (and, for Linux, a directory).

Tests drive the whole collection through this, on every OS, and it can replay a machine whose
answers were saved. A recorded Windows machine is one document::

    {
      "cim":      {"<namespace>:<Class>": [ {property: value, ...}, ... ]},
      "cim_methods": {"<namespace>:<Class>.<Method>": [
                    {"where": "<WQL or null>", "arguments": {name: value} or null,
                     "instance_path": "...", "return_value": 0, "out": {name: value}}, ...]},
      "registry": {"<KEY PATH>": {"values": {name: data}, "subkeys": [name, ...]}},
      "firmware": {"smbios_hex": "...", "smbios_version": "3.1",
                   "acpi_hex": ["..." or {"signature": "DSDT", "error": "..."}, ...],
                   "tbs_hex": "...", "firmware_type": "UEFI"},
      "cpuid":    {"0x<leaf>:<subleaf>": {"eax": "0x...", "ebx": ..., "ecx": ..., "edx": ...}},
      "device_properties": {"<instance id>": {"<DeviceProperty value>": <decoded value>}},
      "system":   {"numa_nodes": [{"node": 0, "group": 0, "mask": "0xf"}],
                   "kernel_dma_protection": false},
      "uefi_variables": {"<Name>-<vendor guid, lower case>": {"attributes": <int>, "hex": "..."}
                                                         or {"error": "..."}},
      "vm_generation_id": {"hex": "<32 hex digits>"} or {"error": "..."} or null
    }

A registry value written as ``{"hex": "0a0b"}`` is binary data. Key paths and instance ids
compare case-insensitively, as Windows does; a device property the document lacks is one the
device does not have (:class:`MissingKeyError`). A class, key or firmware entry the document lacks answers
:class:`SourceError`, exactly like a class that does not exist on a real machine. A ``where``
filter is not evaluated: a recording holds the rows the query returned. A method call answers the
``cim_methods`` entries recorded with the same ``where`` and ``arguments`` (a missing field means
none), so one recording can hold a different answer per volume and per argument; a method the
document lacks answers :class:`SourceError`.

An ``acpi_hex`` entry written as ``{"signature": "...", "error": "..."}`` is a table the firmware
lists and the read of which was refused: it answers a :class:`RefusedTable` in its place. An object
without those two texts answers :class:`SourceError` when the tables are asked for, because leaving
it out would replay as a machine without that table. An entry of any other kind is left out.

A ``vm_generation_id`` of ``null`` is a machine with no generation counter device; one recorded
as ``{"error": "..."}`` raises :class:`SourceError` with that text, as an unelevated read does; a
document without the key did not record it, and the question answers :class:`SourceError`.

A UEFI variable the ``uefi_variables`` block lacks is one the firmware does not define (None);
one recorded as ``{"error": "..."}`` raises :class:`SourceError` with that text, as an unelevated
reading does; a document with no ``uefi_variables`` block did not record them, and every variable
answers :class:`SourceError`.

The ``cpuid`` block uses the keys and register form of a reading's ``cpuid.raw``, so a reading
replays as a recording. A leaf it lacks answers four zero registers, as a CPU answers a leaf it
does not implement; one recorded as ``{"error": "..."}`` raises :class:`SourceError`.

The ``firmware``, ``system`` and ``cim_methods`` blocks, each ``cpuid`` leaf, each ``registry``
key and each ``uefi_variables`` entry have a fixed shape and are parsed into typed records when
the sources are built. A wrong-typed entry in them is one the document lacks (:class:`SourceError`
when it is asked for), hex is decoded when it is asked for, and a method entry that no call can
match (its ``where`` not text, its ``arguments`` not an object) is dropped. A wrong-typed
``uefi_variables`` entry is not one the block lacks, which would read as a variable the firmware
does not define: it answers :class:`SourceError`.

A recorded Linux machine is a directory that mirrors ``/`` (``sys/``, ``proc/``, ``etc/``,
``run/``) plus a document for what is not a file::

    {
      "cpuid":   {...as above...},
      "ethtool": {"<ifname>": {"<request hex>": "<answer hex>"}},
      "netlink": {"<links|addresses|routes|neighbours>": ["<message hex>", ...]},
      "tpm_nv":  {"0x<index, 8 hex digits>": "<content hex>"},
      "links":   {"<absolute path>": "<link target, as the link writes it>"}
    }

A TPM NV index the ``tpm_nv`` block lacks answers as a TPM answers an index it does not define
(:class:`TpmResponseError` ``0x18b``).

``links`` stands in for the symbolic links sysfs is full of, so a recorded tree can use plain
directories (a Windows test run may not create links); a path it does not name is read as a real
link under the root.

Contents:
    * :class:`FixtureSources` - :class:`PlatformSource`, :class:`RegistrySource` and
      :class:`CpuidSource` from a document.
    * :class:`FixtureLinuxSource` - :class:`LinuxSource` and :class:`CpuidSource` from a
      directory and a document.
    * :func:`load_fixture` - read a Windows document from a file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, cast

from pydantic import BaseModel, Field, PlainValidator, StrictInt, StrictStr, ValidationError

from ..domain.cim_method import CimMethodAnswer
from ..domain.cpuid import CpuidQuery, CpuidRegs
from ..domain.firmware_tables import RefusedTable
from ..domain.json_types import JsonObject, JsonValue
from ..domain.machine_errors import MissingKeyError, NotAReadingError, SourceError
from ..domain.numa import NumaNode
from ..domain.smbios import RawSmbios
from ..domain.tpm2 import TpmResponseError
from ..domain.uefi_variables import FirmwareVariable
from .linux.sysfs import FilesystemReader

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from pathlib import Path

    from ..application.machine_ports import RegistryData
    from ..domain.cim_method import CimArgument
    from ..domain.devprops import DeviceProperty
    from ..domain.firmware_tables import AcpiTable
    from ..domain.netlink import DumpKind
    from ..domain.uefi_variables import VariableId

# What a TPM answers NV_ReadPublic of an index it does not define: TPM_RC_HANDLE on handle 1.
_TPM_RC_UNDEFINED_INDEX = 0x18B


def _obj(value: JsonValue, where: str) -> JsonObject:
    if not isinstance(value, dict):
        raise SourceError(f"{where}: not recorded")
    return value


def _registry_data(value: JsonValue) -> RegistryData:
    if isinstance(value, dict) and isinstance(hex_text := value.get("hex"), str):
        return bytes.fromhex(hex_text)
    if isinstance(value, list):
        return [str(v) for v in value]
    if value is None or isinstance(value, (int, str)):
        return value
    return str(value)


@dataclass(frozen=True, slots=True)
class _Refusal:
    """A recorded entry that answers ``SourceError(message)`` when it is asked for.

    The block is parsed when the sources are built, but a malformed entry fails only when a
    caller asks for it, as it did before: one bad entry must not stop the rest of the reading.
    """

    message: str


def _text_or_none(value: JsonValue) -> str | None:
    return value if isinstance(value, str) else None


def _recorded_table(item: JsonValue) -> str | RefusedTable | _Refusal | None:
    # Table hex stays text until the tables are asked for; None is an entry of neither form.
    if isinstance(item, dict):
        signature, error = item.get("signature"), item.get("error")
        if isinstance(signature, str) and isinstance(error, str):
            return RefusedTable(signature.encode("ascii", "replace"), error)
        return _Refusal(f"firmware.acpi_hex: {item} is not a recorded table")
    return item if isinstance(item, str) else None


def _tables_or_none(value: JsonValue) -> tuple[str | RefusedTable | _Refusal, ...] | None:
    if not isinstance(value, list):
        return None
    return tuple(table for table in map(_recorded_table, value) if table is not None)


def _flag_or_none(value: JsonValue) -> bool | None:
    return value if isinstance(value, bool) else None


def _as_text(value: JsonValue) -> str:
    return str(value)


def _exact_int(value: JsonValue) -> int:
    # isinstance, not Pydantic's int: a JSON bool stays the bool it always was, and "1" or 1.0 is
    # refused rather than coerced.
    if isinstance(value, int):
        return value
    msg = "not an integer"
    raise ValueError(msg)


def _optional_int(value: JsonValue) -> int | None:
    return None if value is None else _exact_int(value)


def _json_object(value: JsonValue) -> JsonObject:
    if isinstance(value, dict):
        return value
    msg = "not an object"
    raise ValueError(msg)


def _call_arguments(value: JsonValue) -> JsonObject:
    # A falsy recorded value (null, [], "", 0) means "no arguments", as it always has.
    return _json_object(value) if value else {}


def _register_or_none(value: JsonValue) -> str | int | None:
    # Hex text stays text until the register is asked for, so bad hex fails that question only.
    # A JSON bool is an int here and stays the bool it was.
    return value if isinstance(value, (str, int)) else None


def _object_or_none(value: JsonValue) -> JsonObject | None:
    return value if isinstance(value, dict) else None


def _subkey_names(value: JsonValue) -> tuple[str, ...]:
    return tuple(str(name) for name in value) if isinstance(value, list) else ()


type _RecordedText = Annotated[str | None, PlainValidator(_text_or_none)]
type _RecordedRegister = Annotated[str | int | None, PlainValidator(_register_or_none)]


class _RecordedNode(BaseModel, frozen=True, extra="ignore"):
    """One ``system.numa_nodes`` entry as written: the mask stays hex text until it is asked for."""

    node: Annotated[int, PlainValidator(_exact_int)]
    group: Annotated[int, PlainValidator(_exact_int)]
    mask: StrictStr


def _numa_outcome(item: JsonValue) -> _RecordedNode | _Refusal:
    if not isinstance(item, dict):
        return _Refusal("system.numa_nodes: not recorded")
    try:
        return _RecordedNode.model_validate(item)
    except ValidationError:
        return _Refusal(f"system.numa_nodes: {item} is not a recorded node")


def _numa_outcomes(value: JsonValue) -> tuple[_RecordedNode | _Refusal, ...] | None:
    if not isinstance(value, list):
        return None
    return tuple(_numa_outcome(item) for item in value)


class _RecordedFirmware(BaseModel, frozen=True, extra="ignore"):
    """The ``firmware`` block; None stands for an entry the document lacks or holds wrong-typed."""

    smbios_hex: _RecordedText = None
    smbios_version: Annotated[str, PlainValidator(_as_text)] = "0.0"
    acpi_hex: Annotated[tuple[str | RefusedTable | _Refusal, ...] | None, PlainValidator(_tables_or_none)] = None
    tbs_hex: _RecordedText = None
    firmware_type: _RecordedText = None


class _RecordedSystem(BaseModel, frozen=True, extra="ignore"):
    """The ``system`` block; None stands for an entry the document lacks or holds wrong-typed."""

    numa_nodes: Annotated[tuple[_RecordedNode | _Refusal, ...] | None, PlainValidator(_numa_outcomes)] = None
    kernel_dma_protection: Annotated[bool | None, PlainValidator(_flag_or_none)] = None


class _RecordedRegs(BaseModel, frozen=True, extra="ignore"):
    """One ``cpuid`` leaf entry; None stands for a register the entry lacks or holds wrong-typed."""

    error: _RecordedText = None
    eax: _RecordedRegister = None
    ebx: _RecordedRegister = None
    ecx: _RecordedRegister = None
    edx: _RecordedRegister = None

    def registers(self) -> CpuidRegs:
        """Return the four registers, hex text parsed.

        Raises:
            SourceError: the entry records an error, or lacks a register (the first one named).
            ValueError: a register's text is not hex.
        """
        if self.error is not None:
            raise SourceError(self.error)
        return CpuidRegs(
            eax=_register("eax", self.eax),
            ebx=_register("ebx", self.ebx),
            ecx=_register("ecx", self.ecx),
            edx=_register("edx", self.edx),
        )


def _register(name: str, value: str | int | None) -> int:
    if value is None:
        raise SourceError(f"cpuid register {name}: not recorded")
    return int(value, 16) if isinstance(value, str) else value


def _cpuid_leaf(key: str, entry: JsonValue) -> _RecordedRegs | _Refusal | None:
    """One ``cpuid`` entry as a record; None (zeros) for a null one, a refusal for a non-object."""
    if entry is None:
        return None
    if not isinstance(entry, dict):
        return _Refusal(f"cpuid {key}: not recorded")
    return _RecordedRegs.model_validate(entry)


def _cpuid_leaves(block: JsonValue) -> dict[str, _RecordedRegs | _Refusal | None]:
    return {key: _cpuid_leaf(key, entry) for key, entry in _obj(block, "cpuid").items()}


class _RecordedKey(BaseModel, frozen=True, extra="ignore"):
    """One ``registry`` key; ``values`` None stands for values recorded as anything but an object."""

    values: Annotated[JsonObject | None, PlainValidator(_object_or_none)] = Field(default_factory=dict[str, JsonValue])
    subkeys: Annotated[tuple[str, ...], PlainValidator(_subkey_names)] = ()


class _CallKey(BaseModel, frozen=True, extra="ignore"):
    """Which call one ``cim_methods`` entry answers."""

    where: StrictStr | None = None
    arguments: Annotated[JsonObject, PlainValidator(_call_arguments)] = Field(default_factory=dict[str, JsonValue])


class _CallAnswer(BaseModel, frozen=True, extra="ignore"):
    """What one ``cim_methods`` entry answers."""

    instance_path: StrictStr
    return_value: Annotated[int | None, PlainValidator(_optional_int)] = None
    out: Annotated[JsonObject, PlainValidator(_json_object)] = Field(default_factory=dict[str, JsonValue])


@dataclass(frozen=True, slots=True)
class _RecordedCall:
    """One ``cim_methods`` entry a call can match, with its answer or the refusal it raises."""

    where: str | None
    arguments: JsonObject
    outcome: CimMethodAnswer | _Refusal


def _call_outcome(key: str, entry: JsonObject) -> CimMethodAnswer | _Refusal:
    try:
        answer = _CallAnswer.model_validate(entry)
    except ValidationError as exc:
        failed = {error["loc"][0] for error in exc.errors() if error["loc"]}
        # The path and return value were always checked before the out-parameters.
        if failed & {"instance_path", "return_value"}:
            return _Refusal(f"{key}: {entry} is not a recorded method answer")
        return _Refusal(f"{key}: not recorded")
    return CimMethodAnswer(instance_path=answer.instance_path, return_value=answer.return_value, out=answer.out)


def _recorded_call(key: str, entry: JsonValue) -> _RecordedCall | None:
    """One entry as a record, or None for one no call can match (it never answered nor failed)."""
    if not isinstance(entry, dict):
        return None
    try:
        call = _CallKey.model_validate(entry)
    except ValidationError:
        return None
    return _RecordedCall(where=call.where, arguments=call.arguments, outcome=_call_outcome(key, entry))


def _recorded_calls(key: str, entries: JsonValue) -> tuple[_RecordedCall, ...] | None:
    if not isinstance(entries, list):
        return None
    return tuple(call for entry in entries if (call := _recorded_call(key, entry)) is not None)


class _RecordedVariable(BaseModel, frozen=True, extra="ignore"):
    """One ``uefi_variables`` entry that answers: its attribute bits, its data as hex."""

    attributes: StrictInt
    hex: StrictStr


class _RecordedError(BaseModel, frozen=True, extra="ignore"):
    """A UEFI variable or generation id entry that refuses, with the text it raises."""

    error: StrictStr


def _variable_outcome(key: str, entry: JsonValue) -> _RecordedVariable | _Refusal:
    refuses = isinstance(entry, dict) and "error" in entry
    model = _RecordedError if refuses else _RecordedVariable
    try:
        parsed = model.model_validate(entry)
    except ValidationError:
        return _Refusal(f"uefi_variables.{key}: not a recorded variable")
    return _Refusal(parsed.error) if isinstance(parsed, _RecordedError) else parsed


def _variable_outcomes(document: JsonObject) -> dict[str, _RecordedVariable | _Refusal] | None:
    """The ``uefi_variables`` block by entry, or None when the document did not record one."""
    if "uefi_variables" not in document:
        return None
    block = _obj(document["uefi_variables"], "uefi_variables")
    return {key: _variable_outcome(key, entry) for key, entry in block.items()}


class _RecordedGenerationId(BaseModel, frozen=True, extra="ignore"):
    """A ``vm_generation_id`` that answers: the 16 bytes as hex."""

    hex: StrictStr


def _generation_outcome(document: JsonObject) -> _RecordedGenerationId | _Refusal | None:
    """The recorded ``vm_generation_id``: an answer, a refusal, or None for "no device".

    A document without the key, or with a value of the wrong shape, answers a refusal: neither may
    read as a machine that has no generation counter.
    """
    if "vm_generation_id" not in document:
        return _Refusal("vm_generation_id: not recorded")
    entry = document["vm_generation_id"]
    if entry is None:
        return None
    refuses = isinstance(entry, dict) and "error" in entry
    model = _RecordedError if refuses else _RecordedGenerationId
    try:
        parsed = model.model_validate(entry)
    except ValidationError:
        return _Refusal("vm_generation_id: not a recorded id")
    return _Refusal(parsed.error) if isinstance(parsed, _RecordedError) else parsed


def _answered[T](outcome: T | _Refusal) -> T:
    if isinstance(outcome, _Refusal):
        raise SourceError(outcome.message)
    return outcome


def _numa_node(outcome: _RecordedNode | _Refusal) -> NumaNode:
    node = _answered(outcome)
    return NumaNode(node=node.node, group=node.group, mask=int(node.mask, 16))


def _acpi_table(outcome: str | RefusedTable | _Refusal) -> AcpiTable:
    if isinstance(outcome, _Refusal):
        raise SourceError(outcome.message)
    return bytes.fromhex(outcome) if isinstance(outcome, str) else outcome


def _firmware_hex(name: str, text: str | None) -> bytes:
    if text is None:
        raise SourceError(f"firmware.{name}: not recorded")
    return bytes.fromhex(text)


def _recorded_cpuid(recorded: Mapping[str, _RecordedRegs | _Refusal | None], leaf: int, subleaf: int) -> CpuidRegs:
    """The recorded answer to one CPUID question: zeros when unrecorded, an error when recorded so."""
    answer = recorded.get(CpuidQuery(leaf, subleaf).key)
    if answer is None:
        return CpuidRegs(eax=0, ebx=0, ecx=0, edx=0)
    return _answered(answer).registers()


class FixtureSources:
    """Both sources of one recorded machine."""

    def __init__(self, document: JsonObject) -> None:
        """Hold ``document`` (see the module docstring for its shape)."""
        self._cim = _obj(document.get("cim", {}), "cim")
        methods = _obj(document.get("cim_methods", {}), "cim_methods")
        self._methods = {key: _recorded_calls(key, entries) for key, entries in methods.items()}
        self._firmware = _RecordedFirmware.model_validate(_obj(document.get("firmware", {}), "firmware"))
        self._cpuid = _cpuid_leaves(document.get("cpuid", {}))
        self._system = _RecordedSystem.model_validate(_obj(document.get("system", {}), "system"))
        registry = _obj(document.get("registry", {}), "registry")
        self._keys = {
            path.casefold(): _RecordedKey.model_validate(_obj(entry, path)) for path, entry in registry.items()
        }
        properties = _obj(document.get("device_properties", {}), "device_properties")
        self._properties = {i.casefold(): _obj(p, i) for i, p in properties.items()}
        self._variables = _variable_outcomes(document)
        self._generation_id = _generation_outcome(document)

    # PlatformSource -------------------------------------------------------------------------

    def cim(self, class_name: str, *, namespace: str = "root/cimv2", where: str | None = None) -> list[JsonObject]:
        """Return the recorded rows of ``namespace:class_name``."""
        del where
        rows = self._cim.get(f"{namespace}:{class_name}")
        if not isinstance(rows, list):
            raise SourceError(f"{namespace}:{class_name}: not recorded")
        return [r for r in rows if isinstance(r, dict)]

    def cim_method(
        self,
        class_name: str,
        method_name: str,
        *,
        namespace: str = "root/cimv2",
        where: str | None = None,
        arguments: Mapping[str, CimArgument] | None = None,
    ) -> list[CimMethodAnswer]:
        """Return the recorded answers of ``namespace:class_name.method_name`` for this call."""
        key = f"{namespace}:{class_name}.{method_name}"
        calls = self._methods.get(key)
        if calls is None:
            raise SourceError(f"{key}: not recorded")
        asked = dict(arguments or {})
        return [_answered(c.outcome) for c in calls if c.where == where and c.arguments == asked]

    def smbios_table(self) -> RawSmbios:
        """Return the recorded SMBIOS table and version."""
        table = _firmware_hex("smbios_hex", self._firmware.smbios_hex)
        return RawSmbios(table=table, version=self._firmware.smbios_version)

    def acpi_tables(self) -> list[AcpiTable]:
        """Return the recorded ACPI tables, a recorded refusal in its place."""
        tables = self._firmware.acpi_hex
        if tables is None:
            raise SourceError("firmware.acpi_hex: not recorded")
        return [_acpi_table(t) for t in tables]

    def tbs_device_info(self) -> bytes:
        """Return the recorded TPM_DEVICE_INFO."""
        return _firmware_hex("tbs_hex", self._firmware.tbs_hex)

    def firmware_type(self) -> str:
        """Return the recorded firmware type."""
        value = self._firmware.firmware_type
        if value is None:
            raise SourceError("firmware.firmware_type: not recorded")
        return value

    def device_property(self, instance_id: str, prop: DeviceProperty) -> JsonValue:
        """Return the recorded property of a device; an unrecorded device or property is not set."""
        recorded = self._properties.get(instance_id.casefold())
        if recorded is None or prop.value not in recorded:
            raise MissingKeyError(f"{instance_id}: no {prop.value} property")
        return recorded[prop.value]

    def numa_nodes(self) -> list[NumaNode]:
        """Return the recorded NUMA nodes."""
        nodes = self._system.numa_nodes
        if nodes is None:
            raise SourceError("system.numa_nodes: not recorded")
        return [_numa_node(n) for n in nodes]

    def kernel_dma_protection(self) -> bool:
        """Return the recorded Kernel DMA Protection state."""
        value = self._system.kernel_dma_protection
        if value is None:
            raise SourceError("system.kernel_dma_protection: not recorded")
        return value

    def firmware_variable(self, variable: VariableId) -> FirmwareVariable | None:
        """Return the recorded UEFI variable; one the block lacks is not defined."""
        if self._variables is None:
            raise SourceError("uefi_variables: not recorded")
        outcome = self._variables.get(f"{variable.name}-{variable.guid}")
        if outcome is None:
            return None
        recorded = _answered(outcome)
        return FirmwareVariable(recorded.attributes, bytes.fromhex(recorded.hex))

    def vm_generation_id(self) -> bytes | None:
        """Return the recorded VM Generation ID; ``null`` is a machine without the device."""
        if self._generation_id is None:
            return None
        return bytes.fromhex(_answered(self._generation_id).hex)

    # CpuidSource ----------------------------------------------------------------------------

    def cpuid(self, leaf: int, *, subleaf: int = 0) -> CpuidRegs:
        """Return the recorded registers of one leaf (zeros when unrecorded)."""
        return _recorded_cpuid(self._cpuid, leaf, subleaf)

    # RegistrySource -------------------------------------------------------------------------

    def _key(self, key: str) -> _RecordedKey:
        entry = self._keys.get(key.casefold())
        if entry is None:
            raise MissingKeyError(f"{key}: key not found")
        return entry

    def values(self, key: str) -> dict[str, RegistryData]:
        """Return the recorded values of ``key``."""
        values = self._key(key).values
        if values is None:
            raise SourceError(f"{key}: not recorded")
        return {name: _registry_data(data) for name, data in values.items()}

    def subkeys(self, key: str) -> list[str]:
        """Return the recorded subkeys of ``key``, sorted case-insensitively."""
        return sorted(self._key(key).subkeys, key=str.casefold)


class FixtureLinuxSource(FilesystemReader):
    """A recorded Linux machine: files under ``root``, everything else from ``answers``."""

    def __init__(self, root: Path, answers: Mapping[str, JsonValue]) -> None:
        """Read the machine's ``/`` at ``root`` and its kernel interfaces from ``answers``."""
        super().__init__(root)
        self._cpuid = _cpuid_leaves(answers.get("cpuid", {}))
        self._ethtool = _obj(answers.get("ethtool", {}), "ethtool")
        self._netlink = _obj(answers.get("netlink", {}), "netlink")
        self._tpm_nv = _obj(answers.get("tpm_nv", {}), "tpm_nv")
        self._links = _obj(answers.get("links", {}), "links")

    def cpuid(self, leaf: int, *, subleaf: int = 0) -> CpuidRegs:
        """Return the recorded registers of one leaf (zeros when unrecorded)."""
        return _recorded_cpuid(self._cpuid, leaf, subleaf)

    def ethtool(self, ifname: str, *, request: bytes) -> bytes:
        """Return the recorded answer to one ethtool request on ``ifname``."""
        answers = _obj(self._ethtool.get(ifname), f"ethtool {ifname}")
        answer = answers.get(request.hex())
        if not isinstance(answer, str):
            raise SourceError(f"ethtool {ifname} {request.hex()}: not recorded")
        return bytes.fromhex(answer)

    def netlink_dump(self, table: DumpKind) -> Iterator[bytes]:
        """Return the recorded messages of one rtnetlink dump."""
        messages = self._netlink.get(table.table_name)
        if not isinstance(messages, list):
            raise SourceError(f"netlink {table.table_name}: not recorded")
        return iter([bytes.fromhex(m) for m in messages if isinstance(m, str)])

    def readlink(self, path: str) -> str:
        """Return the recorded target of a link, else the target of a real link under the root."""
        target = self._links.get(path)
        return target if isinstance(target, str) else super().readlink(path)

    def tpm_nv_read(self, index: int) -> bytes:
        """Return the recorded content of one TPM NV index; an unrecorded one is not defined."""
        content = self._tpm_nv.get(f"0x{index:08x}")
        if content is None:
            raise TpmResponseError(_TPM_RC_UNDEFINED_INDEX)
        if not isinstance(content, str):
            raise SourceError(f"tpm nv index 0x{index:08x}: not recorded as hex")
        return bytes.fromhex(content)


def load_fixture(path: Path) -> FixtureSources:
    """Read a recorded machine from ``path``.

    Raises:
        NotAReadingError: the file cannot be read or is not a JSON object.
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise NotAReadingError(f"{path}: {exc}") from exc
    if not isinstance(document, dict):
        raise NotAReadingError(f"{path}: not a JSON object")
    return FixtureSources(cast("JsonObject", document))


__all__ = ["FixtureLinuxSource", "FixtureSources", "load_fixture"]
