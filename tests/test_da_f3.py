"""Answers and refusals kept apart by type, and the section tables pinned to the Section enum.

A guarded question's refusal is told apart from its answer by type (:class:`Answer` versus
:class:`Refusal`) inside the collector, and rendered as ``{"error": ...}`` only where the reading
records it. The tests below drive the refusal paths through the CLI and check the reading still
records them exactly where and how it did.
"""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree
from machine_builder import machine_document

from fingerprint_machine.adapters.cli.root import cli
from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.collect import ITEM_SECTIONS, WHOLE_SECTIONS
from fingerprint_machine.application.collect_linux import LINUX_SECTIONS
from fingerprint_machine.application.guard import Answer, Refusal, ask, guarded
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.application.sections import Section
from fingerprint_machine.composition import build_testing
from fingerprint_machine.domain.machine_errors import SourceError

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from fingerprint_machine.composition import AppServices
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_NET_CLASS = r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


def _list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


def _run(args: list[str], factory: Callable[[], AppServices]) -> JsonObject:
    result = CliRunner().invoke(cli, ["collect", "--json", *args], obj=factory)
    assert result.exit_code == 0, result.stdout
    return _obj(_obj(json.loads(result.stdout))["data"])


def _windows_section(name: str, document: JsonObject) -> JsonObject:
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    return _obj(_run(["--section", name], lambda: build_testing(sources=sources))[name])


def _linux_factory(root: Path) -> Callable[[], AppServices]:
    source = FixtureLinuxSource(write_system_tree(write_linux_tree(root), Guest.VMWARE), system_answers(Guest.VMWARE))
    return lambda: build_testing(sources=LinuxSources(system=source, cpuid=source))


def _linux_section(name: str, factory: Callable[[], AppServices]) -> JsonObject:
    return _obj(_run(["--section", name], factory)[name])


def _is_refusal(value: JsonValue) -> bool:
    found = _obj(value)
    return set(found) == {"error"} and isinstance(found["error"], str) and ": " in found["error"]


def _refuse() -> JsonValue:
    raise SourceError("denied")


# --------------------------------------------------------------------------------------------
# The guard.
# --------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_an_answered_question_is_an_answer_holding_its_value() -> None:
    assert ask(lambda: [1, 2]) == Answer([1, 2])


@pytest.mark.os_agnostic
def test_a_refused_question_is_a_refusal_naming_the_exception() -> None:
    assert ask(_refuse) == Refusal("SourceError: denied")


@pytest.mark.os_agnostic
def test_a_refusal_is_recorded_as_an_error_object() -> None:
    assert Refusal("SourceError: denied").as_json() == {"error": "SourceError: denied"}


@pytest.mark.os_agnostic
def test_guarded_records_the_answer_or_the_refusal_in_its_place() -> None:
    assert (guarded(lambda: {"a": 1}), guarded(_refuse)) == ({"a": 1}, {"error": "SourceError: denied"})


@pytest.mark.os_agnostic
def test_an_answer_whose_value_has_an_error_key_is_still_an_answer() -> None:
    assert isinstance(ask(lambda: {"error": "a value, not a refusal"}), Answer)


@pytest.mark.os_agnostic
def test_a_defect_is_not_turned_into_a_refusal() -> None:
    def broken() -> JsonValue:
        raise RuntimeError("a defect")

    with pytest.raises(RuntimeError, match="a defect"):
        ask(broken)


# --------------------------------------------------------------------------------------------
# The section tables.
# --------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_the_windows_section_tables_cover_every_section_once() -> None:
    assert set(ITEM_SECTIONS) | set(WHOLE_SECTIONS) == set(Section)
    assert not set(ITEM_SECTIONS) & set(WHOLE_SECTIONS)


@pytest.mark.os_agnostic
def test_the_linux_section_table_holds_every_section_but_the_windows_only_ones() -> None:
    assert set(LINUX_SECTIONS) == set(Section) - {Section.HARDWARE, Section.WINDOWS}


@pytest.mark.os_agnostic
@pytest.mark.parametrize("table", [ITEM_SECTIONS, WHOLE_SECTIONS, LINUX_SECTIONS], ids=["item", "whole", "linux"])
def test_a_section_table_is_read_only(table: object) -> None:
    assert isinstance(table, MappingProxyType)


# --------------------------------------------------------------------------------------------
# Refusals recorded where the reading records them.
# --------------------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_a_refused_network_category_is_listed_under_errors_and_left_out_of_each_adapter() -> None:
    read = _windows_section("network", machine_document())
    assert "hardware" not in _obj(read["errors"])
    assert all("hardware" in _obj(a) for a in _list(read["adapters"]))
    document = machine_document()
    del _obj(document["cim"])["root/StandardCimv2:MSFT_NetAdapterHardwareInfoSettingData"]
    network = _windows_section("network", document)
    errors = _obj(network["errors"])
    assert errors["hardware"] == {
        "error": "SourceError: root/StandardCimv2:MSFT_NetAdapterHardwareInfoSettingData: not recorded"
    }
    assert list(errors) == ["hardware", *_obj(read["errors"])]
    assert all("hardware" not in _obj(a) for a in _list(network["adapters"]))
    assert "class_keys_error" not in network


@pytest.mark.os_agnostic
def test_refused_class_keys_are_recorded_and_every_adapter_gets_none() -> None:
    document = machine_document()
    registry = _obj(document["registry"])
    (key,) = [k for k in registry if k.casefold() == _NET_CLASS.casefold()]
    del registry[key]
    network = _windows_section("network", document)
    assert _is_refusal(network["class_keys_error"])
    assert _list(network["adapters"])
    assert all(_obj(a)["class_key"] is None for a in _list(network["adapters"]))


@pytest.mark.os_agnostic
def test_read_class_keys_leave_no_class_keys_error() -> None:
    network = _windows_section("network", machine_document())
    assert "class_keys_error" not in network
    assert any(_obj(a)["class_key"] is not None for a in _list(network["adapters"]))


@pytest.mark.os_agnostic
def test_a_refused_present_list_is_recorded_and_every_device_reads_absent() -> None:
    document = machine_document()
    del _obj(document["cim"])["root/cimv2:Win32_PnPEntity"]
    pci = _windows_section("pci", document)
    assert _is_refusal(pci["present_error"])
    devices = _list(pci["devices"])
    assert devices
    assert all(_obj(d)["present"] is False for d in devices)


@pytest.mark.os_agnostic
def test_a_read_present_list_leaves_no_present_error() -> None:
    pci = _windows_section("pci", machine_document())
    assert pci["present_error"] is None
    assert any(_obj(d)["present"] is True for d in _list(pci["devices"]))


@pytest.mark.os_agnostic
def test_the_pci_bus_and_address_properties_place_a_device() -> None:
    pci = _windows_section("pci", machine_document())
    placed = [_obj(d) for d in _list(pci["devices"]) if _obj(d)["address"] is not None]
    assert placed
    assert all(d["location"] is not None for d in placed)


@pytest.mark.os_agnostic
def test_without_an_entry_point_the_smbios_table_decodes_with_an_unknown_version(tmp_path: Path) -> None:
    factory = _linux_factory(tmp_path)
    smbios = _linux_section("smbios", factory)
    assert smbios["version"] != "unknown"
    (tmp_path / "sys/firmware/dmi/tables/smbios_entry_point").unlink()
    missing = _linux_section("smbios", factory)
    assert _is_refusal(missing["entry_point"])
    assert missing["version"] == "unknown"
    assert "table" not in missing
    assert missing["type_counts"] == smbios["type_counts"]


@pytest.mark.os_agnostic
def test_the_smbios_version_comes_from_the_entry_point(tmp_path: Path) -> None:
    smbios = _linux_section("smbios", _linux_factory(tmp_path))
    assert smbios["version"] == _obj(smbios["entry_point"])["version"]
    assert "table" not in smbios


@pytest.mark.os_agnostic
def test_a_missing_smbios_table_is_recorded_under_table_beside_the_entry_point(tmp_path: Path) -> None:
    factory = _linux_factory(tmp_path)
    (tmp_path / "sys/firmware/dmi/tables/DMI").unlink()
    smbios = _linux_section("smbios", factory)
    assert _is_refusal(smbios["table"])
    assert set(smbios) == {"table", "chids", "entry_point", "dmi_id"}
