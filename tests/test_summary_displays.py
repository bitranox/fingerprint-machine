"""Graphics cards and monitors in the summary, from both per-OS builders and the Windows collector."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

import pytest
from edid_bytes import edid_block
from machine_builder import machine_document
from windows_builder import MONITOR

from fingerprint_machine import GraphicsCardSummary, MonitorSummary
from fingerprint_machine.adapters.fixture import FixtureSources
from fingerprint_machine.application.machine_ports import WindowsSources
from fingerprint_machine.application.windows_hardware import read_displays
from fingerprint_machine.domain.edid import decode_edid
from fingerprint_machine.domain.sources import source_of
from fingerprint_machine.domain.summary_linux import summarize_linux
from fingerprint_machine.domain.summary_windows import summarize_windows

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_IDS: JsonObject = {
    "vendor_id": "0x1234",
    "device_id": "0x1111",
    "subsystem_vendor_id": "0x1af4",
    "subsystem_id": "0x1100",
}
_CARD_PNP = r"PCI\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02\3&1"
_CHANNEL = "0A1B2C3D-0000-4000-8000-000000000001"
_SYNTHETIC_VIDEO = "{da0a7802-e377-4aac-8e77-0558eb1073f8}"
_EDID = decode_edid(edid_block(vendor="AAA", product=0x0102, serial=77, week=12, year=2020, texts={0xFC: "Panel"}))


def _pci(address: str, *, class_code: JsonValue = "0x030000", **extra: JsonValue) -> JsonObject:
    return {**_IDS, "address": address, "class_code": class_code, **extra}


def _windows_card(address: str = "0000:00:02.0", **extra: JsonValue) -> JsonObject:
    return _pci(address, instance_id=_CARD_PNP, present=True, name="Example Display", **extra)


@pytest.mark.os_agnostic
def test_linux_lists_each_display_class_function_in_pci_order() -> None:
    devices: list[JsonValue] = [
        _pci("0000:01:00.0", driver="amdgpu"),
        _pci("0000:00:03.0", class_code="0x020000", driver="e1000"),
        _pci("0000:00:02.0", class_code="0x038000", driver="i915"),
    ]
    cards = summarize_linux({"pci": {"devices": devices}}).graphics_cards
    assert [(c.pci_address, c.driver) for c in cards] == [("0000:00:02.0", "i915"), ("0000:01:00.0", "amdgpu")]
    assert (cards[0].name, cards[0].vendor_id, cards[0].subsystem_id) == (None, "0x1234", "0x1100")


@pytest.mark.os_agnostic
def test_one_card_reads_alike_under_both_oses() -> None:
    linux = summarize_linux({"pci": {"devices": [_pci("0000:00:02.0", driver="bochs-drm")]}}).graphics_cards
    body: JsonObject = {
        "pci": {"devices": [_windows_card()]},
        "hardware": {"video": [{"Name": "Example Display", "PNPDeviceID": _CARD_PNP.lower()}]},
        "devices": {"instances": [{"instance_id": _CARD_PNP, "registry": {"Service": "BasicDisplay"}}]},
    }
    windows = summarize_windows(body).graphics_cards
    shared = {"vendor_id": "0x1234", "device_id": "0x1111", "subsystem_vendor_id": "0x1af4", "subsystem_id": "0x1100"}
    assert linux == (GraphicsCardSummary(**shared, pci_address="0000:00:02.0", driver="bochs-drm"),)
    assert windows == (
        GraphicsCardSummary(**shared, name="Example Display", pci_address="0000:00:02.0", driver="BasicDisplay"),
    )


@pytest.mark.os_agnostic
def test_a_synthetic_video_device_is_named_by_its_channel_on_both_oses() -> None:
    channel: JsonObject = {
        "bus": "vmbus",
        "name": _CHANNEL.lower(),
        "driver": "hyperv_drm",
        "ids": {"class_id": _SYNTHETIC_VIDEO},
    }
    other: JsonObject = {"bus": "vmbus", "name": _CHANNEL.lower(), "ids": {"class_id": "{0}"}}
    (linux,) = summarize_linux({"devices": {"instances": [channel, other]}}).graphics_cards
    pnp = rf"VMBUS\{_SYNTHETIC_VIDEO}\{{{_CHANNEL}}}"
    video: JsonObject = {"Name": "Microsoft Hyper-V Video", "PNPDeviceID": pnp}
    (windows,) = summarize_windows({"hardware": {"video": [video]}}).graphics_cards
    assert (linux.vmbus_instance, linux.driver, linux.pci_address) == (_CHANNEL, "hyperv_drm", None)
    assert (windows.vmbus_instance, windows.name, windows.pci_address) == (_CHANNEL, "Microsoft Hyper-V Video", None)


@pytest.mark.os_agnostic
def test_windows_leaves_out_a_software_display_adapter_and_a_removed_card() -> None:
    body: JsonObject = {
        "pci": {"devices": [{**_windows_card(), "present": False}]},
        "hardware": {"video": [{"Name": "Remote Display Adapter", "PNPDeviceID": r"SWD\REMOTEDISPLAYENUM\X"}]},
    }
    assert summarize_windows(body).graphics_cards == ()


@pytest.mark.os_agnostic
def test_windows_lists_two_cards_in_pci_order_not_by_instance_id() -> None:
    first_by_id = _pci("0000:01:00.0", instance_id=r"PCI\VEN_1002&DEV_0001\1", present=True, name="Second slot")
    last_by_id = _pci("0000:00:02.0", instance_id=r"PCI\VEN_8086&DEV_0001\1", present=True, name="First slot")
    cards = summarize_windows({"pci": {"devices": [first_by_id, last_by_id]}}).graphics_cards
    assert [card.name for card in cards] == ["First slot", "Second slot"]


@pytest.mark.os_agnostic
def test_windows_keeps_a_card_wmi_does_not_list() -> None:
    (card,) = summarize_windows({"pci": {"devices": [_windows_card()]}}).graphics_cards
    assert (card.name, card.pci_address) == ("Example Display", "0000:00:02.0")


@pytest.mark.os_agnostic
def test_a_connected_monitor_reads_alike_under_both_oses() -> None:
    linux_displays: list[JsonValue] = [
        {"connector": "card0-DP-1", "status": "connected", "edid": _EDID},
        {"connector": "card0-DP-2", "status": "disconnected", "edid": None},
    ]
    windows_displays: list[JsonValue] = [
        {"present": True, "name": "Generic PnP Monitor", "edid": _EDID},
        {"present": False, "name": "Old Monitor", "edid": _EDID},
    ]
    said = MonitorSummary(manufacturer="AAA", product_code="0x0102", name="Panel", serial="77", year=2020, week=12)
    linux = summarize_linux({"devices": {"displays": linux_displays}}).monitors
    windows = summarize_windows({"devices": {"displays": windows_displays}}).monitors
    assert linux == (dataclasses.replace(said, connector="card0-DP-1"),)
    assert windows == (said,)


@pytest.mark.os_agnostic
def test_a_monitor_without_an_edid_is_listed_with_the_name_windows_gives_it() -> None:
    localized = "@monitor.inf,%pnp.devicedesc%;Generic PnP Monitor"
    displays: list[JsonValue] = [{"present": True, "name": name, "edid": None} for name in (localized, "Plain")]
    windows = summarize_windows({"devices": {"displays": displays}}).monitors
    linux = summarize_linux({"devices": {"displays": [{"connector": "c", "status": "connected", "edid": None}]}})
    assert windows == (MonitorSummary(name="Generic PnP Monitor"), MonitorSummary(name="Plain"))
    assert linux.monitors == (MonitorSummary(connector="c"),)


@pytest.mark.os_agnostic
def test_monitors_are_listed_by_what_they_say_not_by_port() -> None:
    def shown(vendor: str, connector: str) -> JsonObject:
        return {"connector": connector, "status": "connected", "edid": decode_edid(edid_block(vendor=vendor))}

    displays: list[JsonValue] = [shown("BBB", "card0-DP-1"), shown("AAA", "card0-DP-2")]
    monitors = summarize_linux({"devices": {"displays": displays}}).monitors
    assert [m.manufacturer for m in monitors] == ["AAA", "BBB"]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("present", [True, False])
def test_the_windows_reading_says_whether_a_monitor_is_present(present: bool) -> None:
    recorded = FixtureSources(machine_document())
    src = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    connected = frozenset({MONITOR.upper()} if present else ())
    displays = read_displays(src, present=connected)
    assert isinstance(displays, list)
    (display,) = displays
    assert isinstance(display, dict)
    assert display["present"] is present


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("summary.graphics_cards[0].device_id", "pci device"),
        ("summary.graphics_cards[0].pci_address", "pci address"),
        ("summary.graphics_cards[0].vmbus_instance", "vmbus channel instance id"),
        ("summary.monitors[0].serial", "monitor edid"),
        ("devices.displays[0].edid.serial", "monitor edid"),
    ],
)
def test_a_difference_names_the_card_or_the_monitor_it_comes_from(path: str, source: str) -> None:
    assert source_of(path) == source
