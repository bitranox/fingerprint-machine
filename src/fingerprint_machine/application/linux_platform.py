"""The ``platform`` section of a Linux reading: the kernel, the OS and the machine's own ids.

What Windows keeps in its registry and WMI (OS version, computer name, machine GUID) Linux keeps
in files: the kernel's release and command line under ``/proc``, the distribution in
``/etc/os-release``, the machine id systemd and D-Bus share, the boot id the kernel draws at each
boot. Plus what the machine runs on: the clock source the kernel chose, ``/sys/hypervisor`` (Xen),
the DMI modalias, and a verdict like ``systemd-detect-virt``'s, decided from CPUID and DMI without
running anything.

This is the second section that asks the CPU (after ``cpuid``): the verdict reads CPUID leaf 1 and,
when its hypervisor bit is set, leaf ``0x40000000``. ``collect --no-cpuid`` hands it a CPU that
refuses, so the verdict then rests on DMI alone and records why.

Contents:
    * :func:`read_linux_platform` - the section.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..domain.cpuid import CpuidDecoded, CpuidQuery, decode_cpuid
from ..domain.linux_identity import hostid_text
from ..domain.machine_errors import MissingPathError
from ..domain.procfs import parse_os_release
from ..domain.virt import DMI_FIELDS, detect_virt
from ..domain.vm_generation import is_generation_counter
from .guard import Answer, Refusal, ask, guarded
from .linux_files import file_values, item_section, optional_dir, optional_text, text
from .linux_firmware_tables import dmi_id_values
from .linux_values import optional

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..domain.json_types import JsonObject, JsonValue
    from .machine_ports import CpuidSource, LinuxSource, LinuxSources

_HYPERVISOR_LEAF = 0x40000000
_CLOCKSOURCE = "/sys/devices/system/clocksource/clocksource0"
_HYPERVISOR_DIR = "/sys/hypervisor"
_ACPI_DEVICES = "/sys/bus/acpi/devices"
# /sys/hypervisor nests one level (Xen: properties/, version/, compilation/).
_HYPERVISOR_DEPTH = 2


def _kernel(src: LinuxSources) -> JsonValue:
    return {
        "release": guarded(lambda: text(src.system, "/proc/sys/kernel/osrelease")),
        "version": guarded(lambda: text(src.system, "/proc/sys/kernel/version")),
        "cmdline": guarded(lambda: text(src.system, "/proc/cmdline")),
    }


def _os_release(src: LinuxSources) -> JsonValue:
    # os-release(5): /etc/os-release, else the vendor copy in /usr/lib.
    try:
        return parse_os_release(src.system.read_text("/etc/os-release"))
    except MissingPathError:
        return parse_os_release(src.system.read_text("/usr/lib/os-release"))


#: ``/etc/hostid`` is 4 bytes; a larger file is refused by size before it is decoded.
_HOSTID_MAX_BYTES = 64


def _hostid(src: LinuxSources) -> JsonValue:
    # Absent is normal: only machines that set one (ZFS, some installers) have the file.
    return optional(lambda: hostid_text(src.system.read_bytes("/etc/hostid", max_bytes=_HOSTID_MAX_BYTES)))


def _file(path: str) -> Callable[[LinuxSources], JsonValue]:
    def read(src: LinuxSources) -> JsonValue:
        return text(src.system, path)

    return read


def _optional_file(path: str) -> Callable[[LinuxSources], JsonValue]:
    def read(src: LinuxSources) -> JsonValue:
        return optional_text(src.system, path)

    return read


def _tree(src: LinuxSource, path: str, depth: int) -> JsonValue:
    # An entry is a directory when it lists; one that came from a listing yet does not list is a file.
    try:
        names = src.list_dir(path)
    except MissingPathError:
        return guarded(lambda: text(src, path))
    if depth == 0:
        listed: list[JsonValue] = list(names)
        return listed
    return {name: _tree(src, f"{path}/{name}", depth - 1) for name in names}


def _hypervisor(src: LinuxSources) -> JsonValue:
    if not optional_dir(src.system, _HYPERVISOR_DIR):
        return {}
    return _tree(src.system, _HYPERVISOR_DIR, _HYPERVISOR_DEPTH)


def _vm_generation_id(src: LinuxSources) -> JsonValue:
    """The generation counter devices ACPI lists, by name.

    The kernel's vmgenid driver binds the device but offers no file holding the id (and
    ``/dev/mem`` is closed to it under STRICT_DEVMEM), so a Linux reading names the device only.
    A device whose ids cannot be read is listed under ``unread`` with the reason; it may be the
    counter, so with none found beside it ``present`` is None, not false.
    """
    devices: list[JsonValue] = []
    unread: JsonObject = {}
    for name in optional_dir(src.system, _ACPI_DEVICES):
        modalias = ask(lambda name=name: optional_text(src.system, f"{_ACPI_DEVICES}/{name}/modalias"))
        if isinstance(modalias, Refusal):
            unread[name] = modalias.as_json()
        elif is_generation_counter(modalias.value or ""):
            devices.append(name)
    if not unread:
        return {"present": bool(devices), "devices": devices}
    return {"present": True if devices else None, "devices": devices, "unread": unread}


def _clocksource(src: LinuxSources) -> JsonValue:
    return file_values(src.system, _CLOCKSOURCE, ("current_clocksource", "available_clocksource"))


def _decode_cpuid_signals(cpu: CpuidSource) -> CpuidDecoded:
    leaf1 = cpu.cpuid(1)
    answers = {CpuidQuery(1): leaf1}
    decoded = decode_cpuid(answers)
    if decoded.hypervisor_present_bit:
        answers[CpuidQuery(_HYPERVISOR_LEAF)] = cpu.cpuid(_HYPERVISOR_LEAF)
        decoded = decode_cpuid(answers)
    return decoded


def _signals_json(signals: Answer[CpuidDecoded] | Refusal) -> JsonValue:
    """The CPU's hypervisor signals as the reading records them, or the refusal in their place."""
    if not isinstance(signals, Answer):
        return signals.as_json()
    return {
        "hypervisor_present_bit": signals.value.hypervisor_present_bit,
        "hypervisor_vendor": signals.value.hypervisor_vendor,
    }


def _virtualization(src: LinuxSources) -> JsonValue:
    # Asked once: the verdict uses the typed answer, the reading records the same answer.
    signals = ask(lambda: _decode_cpuid_signals(src.cpuid))
    decoded = signals.value if isinstance(signals, Answer) else None
    dmi_values = dmi_id_values(src.system)
    dmi = {k: v for k in DMI_FIELDS if isinstance(v := dmi_values.get(k), str)}
    verdict = detect_virt(
        cpuid_vendor=None if decoded is None else decoded.hypervisor_vendor,
        hypervisor_bit=None if decoded is None else decoded.hypervisor_present_bit,
        dmi=dmi,
    )
    dmi_json: JsonObject = dict(dmi)
    return {**verdict.as_json(), "cpuid": _signals_json(signals), "dmi": dmi_json}


def read_linux_platform(src: LinuxSources) -> JsonValue:
    """Read the ``platform`` section, each item guarded."""
    return item_section(
        src,
        {
            "kernel": _kernel,
            "os_release": _os_release,
            "hostname": _file("/proc/sys/kernel/hostname"),
            "machine_id": _file("/etc/machine-id"),
            "dbus_machine_id": _optional_file("/var/lib/dbus/machine-id"),
            "hostid": _hostid,
            "boot_id": _file("/proc/sys/kernel/random/boot_id"),
            "dmi_modalias": _file("/sys/class/dmi/id/modalias"),
            "container": _optional_file("/run/systemd/container"),
            "hypervisor": _hypervisor,
            "clocksource": _clocksource,
            "virtualization": _virtualization,
            "vm_generation_id": _vm_generation_id,
        },
    )


__all__ = ["read_linux_platform"]
