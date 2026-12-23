"""The VM Generation ID: its value on Windows, its device on Linux, through the real collection.

Windows reads the 16-byte id from ``\\\\.\\VmGenerationCounter``; a Linux reading can only say a
generation counter device exists (the kernel's vmgenid driver exposes no value). The Windows
adapter's rules (which error means "no device") are tested on every OS through
:func:`generation_id_from`.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner
from json_shapes import json_object
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree
from machine_builder import machine_document
from posix_tree_guard import require_posix_test

from fingerprint_machine.adapters.cli.root import cli
from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.adapters.windows.vmgenid import CounterRead, generation_id_from
from fingerprint_machine.application.linux_platform import read_linux_platform
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.composition import build_testing
from fingerprint_machine.domain.machine_errors import SourceError
from fingerprint_machine.domain.vm_generation import generation_id_text

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

# A QEMU guest's id as the IOCTL returns it, and the same id as PVE's vmgenid shows it.
_RAW = "d10058736802f5468d35cb557c6a3623"
_TEXT = "735800D1-0268-46F5-8D35-CB557C6A3623"


def _windows_reading(block: JsonValue | None, *, record: bool = True) -> JsonObject:
    document = machine_document()
    if record:
        document["vm_generation_id"] = block
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "platform"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return json_object(json_object(json.loads(result.stdout))["data"])


def _windows_row(block: JsonValue | None, *, record: bool = True) -> JsonValue:
    return json_object(_windows_reading(block, record=record)["platform"])["vm_generation_id"]


@pytest.mark.os_agnostic
def test_windows_records_the_id_as_the_uuid_pve_shows() -> None:
    assert _windows_row({"hex": _RAW}) == {"present": True, "value": _TEXT}


@pytest.mark.os_agnostic
def test_windows_without_a_counter_device_records_it_absent() -> None:
    assert _windows_row(None) == {"present": False}


@pytest.mark.os_agnostic
def test_windows_records_a_refused_read_as_an_error_not_as_absent() -> None:
    row = json_object(_windows_row({"error": "DeviceIoControl failed, Windows error 5"}))
    assert row == {"error": "SourceError: DeviceIoControl failed, Windows error 5"}


@pytest.mark.os_agnostic
def test_a_recording_without_the_block_did_not_ask() -> None:
    row = json_object(_windows_row(None, record=False))
    assert row == {"error": "SourceError: vm_generation_id: not recorded"}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "block", [_RAW, 5, [], {}, {"hex": 5}, {"hex": None}, {"error": None}, {"error": 5}, {"error": {"code": 5}}]
)
def test_a_recorded_id_of_the_wrong_shape_is_an_error_not_an_absent_device(block: JsonValue) -> None:
    assert _windows_row(block) == {"error": "SourceError: vm_generation_id: not a recorded id"}


@pytest.mark.os_agnostic
def test_a_reading_with_the_new_row_carries_the_current_schema_version() -> None:
    meta = json_object(_windows_reading({"hex": _RAW})["meta"])
    assert meta["schema_version"] == 6


@pytest.mark.os_agnostic
def test_the_text_form_is_the_bytes_le_uuid_upper_case() -> None:
    assert generation_id_text(bytes.fromhex(_RAW)) == _TEXT


@pytest.mark.os_agnostic
@pytest.mark.parametrize("size", [0, 15, 17])
def test_an_id_that_is_not_16_bytes_is_refused(size: int) -> None:
    with pytest.raises(ValueError, match="16 bytes"):
        generation_id_text(bytes(size))


# ---- the Windows adapter's rules ---------------------------------------------------------


@pytest.mark.os_agnostic
@pytest.mark.parametrize("missing", [2, 3])
def test_a_counter_that_cannot_be_found_is_no_device(missing: int) -> None:
    assert generation_id_from(CounterRead(open_error=missing, ioctl_error=0, data=b"")) is None


@pytest.mark.os_agnostic
def test_a_counter_that_answers_gives_its_16_bytes() -> None:
    raw = bytes.fromhex(_RAW)
    assert generation_id_from(CounterRead(open_error=0, ioctl_error=0, data=raw)) == raw


@pytest.mark.os_agnostic
def test_an_open_refused_for_another_reason_is_a_refusal() -> None:
    with pytest.raises(SourceError, match=r"open .*VmGenerationCounter.*Windows error 5"):
        generation_id_from(CounterRead(open_error=5, ioctl_error=0, data=b""))


@pytest.mark.os_agnostic
def test_a_refused_ioctl_is_a_refusal_not_no_device() -> None:
    with pytest.raises(SourceError, match=r"DeviceIoControl.*Windows error 5"):
        generation_id_from(CounterRead(open_error=0, ioctl_error=5, data=b""))


@pytest.mark.os_agnostic
def test_a_short_answer_is_a_refusal() -> None:
    with pytest.raises(SourceError, match="8 bytes"):
        generation_id_from(CounterRead(open_error=0, ioctl_error=0, data=bytes(8)))


# ---- Linux: presence only ------------------------------------------------------------------


def _plant_acpi(root: Path, devices: dict[str, str | None]) -> None:
    # ACPI device names hold a colon (PNP0A08:00), which Windows refuses in a file name.
    require_posix_test("_plant_acpi")
    for name, modalias in devices.items():
        directory = root / "sys/bus/acpi/devices" / name
        directory.mkdir(parents=True, exist_ok=True)
        if modalias is not None:
            (directory / "modalias").write_bytes(f"{modalias}\n".encode())


def _linux_row(tmp_path: Path, devices: dict[str, str | None]) -> JsonValue:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.KVM)
    _plant_acpi(root, devices)
    source = FixtureLinuxSource(root, system_answers(Guest.KVM))
    return json_object(read_linux_platform(LinuxSources(system=source, cpuid=source)))["vm_generation_id"]


# Modaliases as the two VMMs present them (measured on a QEMU and an OpenVMM guest).
_QEMU = "acpi:QEMUVGID:VM_GEN_COUNTER:"
_OPENVMM = "acpi:MSFT1002:VM_GEN_COUNTER:VMGENCTR:HYPER_V_GEN_COUNTER_V1:"


@pytest.mark.os_posix
@pytest.mark.parametrize(("name", "modalias"), [("QEMUVGID:00", _QEMU), ("MSFT1002:00", _OPENVMM)])
def test_linux_names_the_generation_counter_device(tmp_path: Path, name: str, modalias: str) -> None:
    devices: dict[str, str | None] = {"PNP0A08:00": "acpi:PNP0A08:PNP0A03:", name: modalias}
    assert _linux_row(tmp_path, devices) == {"present": True, "devices": [name]}


@pytest.mark.os_posix
def test_linux_without_a_counter_records_it_absent(tmp_path: Path) -> None:
    devices: dict[str, str | None] = {"PNP0A08:00": "acpi:PNP0A08:PNP0A03:", "LNXSYSTM:00": None}
    assert _linux_row(tmp_path, devices) == {"present": False, "devices": []}


@pytest.mark.os_posix
def test_a_refused_modalias_costs_only_its_own_device(tmp_path: Path) -> None:
    """A device whose ids cannot be read may be the counter: "absent" needs every answer."""
    require_posix_test("a refused modalias")
    refused = "sys/bus/acpi/devices/PNP0C02:00/modalias"
    # A directory in the file's place: opening it is refused for every user, root included.
    (tmp_path / refused).mkdir(parents=True)
    other: dict[str, str | None] = {"PNP0A08:00": "acpi:PNP0A08:PNP0A03:"}

    alone = json_object(_linux_row(tmp_path, other))
    unread = json_object(alone["unread"])
    assert (alone["present"], alone["devices"], list(unread)) == (None, [], ["PNP0C02:00"])
    assert "Error: " in str(json_object(unread["PNP0C02:00"])["error"])

    beside = _linux_row(tmp_path, {**other, "QEMUVGID:00": _QEMU})
    assert beside == {"present": True, "devices": ["QEMUVGID:00"], "unread": unread}


@pytest.mark.os_posix
def test_linux_matches_the_compatible_id_whole_not_as_a_substring(tmp_path: Path) -> None:
    devices: dict[str, str | None] = {"ABCD0001:00": "acpi:ABCD0001:NOT_VM_GEN_COUNTERX:"}
    assert _linux_row(tmp_path, devices) == {"present": False, "devices": []}
