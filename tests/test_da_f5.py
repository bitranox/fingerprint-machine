"""A recorded machine's fixed-shape blocks answer every malformed shape as before, and the Windows
firmware type decodes from the domain's spelling.

The fixture document's ``firmware``, ``system`` and ``cim_methods`` blocks are parsed into typed
records when :class:`FixtureSources` is built. A malformed entry still answers when it is asked
for, with the exception type and message it always had: a wrong-typed entry is one the document
lacks, bad hex fails where it is decoded, and a method entry that cannot match a call never fails.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.adapters.fixture import FixtureSources, load_fixture
from fingerprint_machine.adapters.windows.firmware import decode_firmware_type
from fingerprint_machine.domain.efivars import FirmwareType
from fingerprint_machine.domain.machine_errors import NotAReadingError, SourceError

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from fingerprint_machine.domain.cim_method import CimMethodAnswer
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

pytestmark = pytest.mark.os_agnostic

_KEY = "root/cimv2:Win32_Thing.Do"


def _raises(call: Callable[[], object], kind: type[Exception], message: str) -> None:
    """Assert ``call`` raises exactly ``kind`` (not a subclass) with exactly ``message``."""
    with pytest.raises(Exception) as caught:
        call()
    assert type(caught.value) is kind
    assert str(caught.value) == message


def _firmware(block: JsonValue) -> FixtureSources:
    return FixtureSources({"firmware": block})


def _system(block: JsonValue) -> FixtureSources:
    return FixtureSources({"system": block})


def _methods(entries: JsonValue) -> FixtureSources:
    return FixtureSources({"cim_methods": {_KEY: entries}})


def _call(
    sources: FixtureSources, *, where: str | None = None, arguments: dict[str, str | int | bool] | None = None
) -> list[CimMethodAnswer]:
    return sources.cim_method("Win32_Thing", "Do", where=where, arguments=arguments)


# Block-level shapes: refused when the sources are built ---------------------------------------


@pytest.mark.parametrize("block", ["firmware", "system", "cim_methods"])
@pytest.mark.parametrize("value", [None, [], "x", 5])
def test_a_block_that_is_not_an_object_is_refused_at_construction(block: str, value: JsonValue) -> None:
    _raises(lambda: FixtureSources({block: value}), SourceError, f"{block}: not recorded")


# firmware --------------------------------------------------------------------------------------


def _ask_smbios(sources: FixtureSources) -> object:
    return sources.smbios_table()


def _ask_tbs(sources: FixtureSources) -> object:
    return sources.tbs_device_info()


def _ask_acpi(sources: FixtureSources) -> object:
    return sources.acpi_tables()


def _ask_type(sources: FixtureSources) -> object:
    return sources.firmware_type()


_ASK: dict[str, Callable[[FixtureSources], object]] = {
    "smbios_hex": _ask_smbios,
    "tbs_hex": _ask_tbs,
    "acpi_hex": _ask_acpi,
    "firmware_type": _ask_type,
}


@pytest.mark.parametrize("name", list(_ASK))
@pytest.mark.parametrize("value", ["<missing>", None, 5, True, {"a": 1}])
def test_a_missing_or_wrong_typed_firmware_entry_is_not_recorded(name: str, value: JsonValue) -> None:
    block: JsonObject = {} if value == "<missing>" else {name: value}
    _raises(lambda: _ASK[name](_firmware(block)), SourceError, f"firmware.{name}: not recorded")


@pytest.mark.parametrize("name", ["smbios_hex", "tbs_hex", "firmware_type"])
def test_a_list_where_text_belongs_is_not_recorded(name: str) -> None:
    _raises(lambda: _ASK[name](_firmware({name: ["00"]})), SourceError, f"firmware.{name}: not recorded")


def test_acpi_hex_given_as_text_is_not_recorded() -> None:
    _raises(_firmware({"acpi_hex": "00"}).acpi_tables, SourceError, "firmware.acpi_hex: not recorded")


def test_bad_hex_fails_where_it_is_decoded_not_at_construction() -> None:
    sources = _firmware({"smbios_hex": "zz", "tbs_hex": "0g", "acpi_hex": ["00", "zz"]})
    _raises(sources.smbios_table, ValueError, "non-hexadecimal number found in fromhex() arg at position 0")
    _raises(sources.tbs_device_info, ValueError, "non-hexadecimal number found in fromhex() arg at position 1")
    _raises(sources.acpi_tables, ValueError, "non-hexadecimal number found in fromhex() arg at position 0")


def test_acpi_hex_skips_items_that_are_not_text() -> None:
    assert _firmware({"acpi_hex": ["0a", 5, None, ["0b"], "0c0d"]}).acpi_tables() == [b"\x0a", b"\x0c\x0d"]


def test_a_malformed_refused_table_is_not_read_as_an_absent_one() -> None:
    sources = _firmware({"acpi_hex": ["0a", {"signature": "WAET", "error": 5}]})
    message = "firmware.acpi_hex: {'signature': 'WAET', 'error': 5} is not a recorded table"
    _raises(sources.acpi_tables, SourceError, message)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("<missing>", "0.0"), ("3.4", "3.4"), (3.1, "3.1"), (3, "3"), (None, "None"), (True, "True"), ([3, 1], "[3, 1]")],
)
def test_smbios_version_is_any_recorded_value_as_text(value: JsonValue, expected: str) -> None:
    block: JsonObject = (
        {"smbios_hex": "0001"} if value == "<missing>" else {"smbios_hex": "0001", "smbios_version": value}
    )
    raw = _firmware(block).smbios_table()
    assert (raw.table, raw.version) == (b"\x00\x01", expected)


def test_smbios_hex_is_checked_before_the_version() -> None:
    _raises(_firmware({"smbios_version": "3.1"}).smbios_table, SourceError, "firmware.smbios_hex: not recorded")


@pytest.mark.parametrize("value", ["UEFI", "BIOS", "unknown(3)", ""])
def test_firmware_type_answers_the_recorded_text_unchanged(value: str) -> None:
    answer = _firmware({"firmware_type": value}).firmware_type()
    assert answer == value
    assert type(answer) is str


# system ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["<missing>", None, "x", 5, {"node": 0}])
def test_numa_nodes_that_are_not_a_list_are_not_recorded(value: JsonValue) -> None:
    block: JsonObject = {} if value == "<missing>" else {"numa_nodes": value}
    _raises(_system(block).numa_nodes, SourceError, "system.numa_nodes: not recorded")


@pytest.mark.parametrize("item", [5, None, "node", [0, 0, "0x1"]])
def test_a_numa_item_that_is_not_an_object_is_not_recorded(item: JsonValue) -> None:
    _raises(_system({"numa_nodes": [item]}).numa_nodes, SourceError, "system.numa_nodes: not recorded")


@pytest.mark.parametrize(
    "node",
    [
        {"group": 0, "mask": "0x1"},
        {"node": 0, "mask": "0x1"},
        {"node": 0, "group": 0},
        {"node": "0", "group": 0, "mask": "0x1"},
        {"node": 0, "group": None, "mask": "0x1"},
        {"node": 0, "group": 0, "mask": 1},
        {"node": 0.0, "group": 0, "mask": "0x1"},
        {"node": 0, "group": 0, "mask": None},
    ],
)
def test_a_malformed_numa_node_names_itself(node: JsonObject) -> None:
    _raises(
        _system({"numa_nodes": [node]}).numa_nodes, SourceError, f"system.numa_nodes: {node} is not a recorded node"
    )


def test_a_bad_numa_mask_fails_as_int_does() -> None:
    sources = _system({"numa_nodes": [{"node": 0, "group": 0, "mask": "zz"}]})
    _raises(sources.numa_nodes, ValueError, "invalid literal for int() with base 16: 'zz'")


def test_the_first_bad_numa_item_decides_the_error() -> None:
    bad_mask: JsonObject = {"node": 0, "group": 0, "mask": "zz"}
    bad_node: JsonObject = {"node": "0", "group": 0, "mask": "0x1"}
    _raises(
        _system({"numa_nodes": [bad_mask, 5]}).numa_nodes, ValueError, "invalid literal for int() with base 16: 'zz'"
    )
    _raises(_system({"numa_nodes": [5, bad_mask]}).numa_nodes, SourceError, "system.numa_nodes: not recorded")
    _raises(
        _system({"numa_nodes": [bad_node, bad_mask]}).numa_nodes,
        SourceError,
        f"system.numa_nodes: {bad_node} is not a recorded node",
    )


def test_numa_nodes_decode_in_order_with_extra_keys_ignored() -> None:
    nodes = _system(
        {"numa_nodes": [{"node": 1, "group": 0, "mask": "0xf0", "x": 1}, {"node": 0, "group": 1, "mask": "3"}]}
    ).numa_nodes()
    assert [(n.node, n.group, n.mask) for n in nodes] == [(1, 0, 0xF0), (0, 1, 3)]


def test_a_numa_node_recorded_as_a_json_bool_is_kept_as_the_bool() -> None:
    (node,) = _system({"numa_nodes": [{"node": True, "group": False, "mask": "1"}]}).numa_nodes()
    assert (type(node.node), type(node.group)) == (bool, bool)


@pytest.mark.parametrize("value", ["<missing>", None, 1, 0, "true", [True]])
def test_kernel_dma_protection_that_is_not_a_bool_is_not_recorded(value: JsonValue) -> None:
    block: JsonObject = {} if value == "<missing>" else {"kernel_dma_protection": value}
    _raises(_system(block).kernel_dma_protection, SourceError, "system.kernel_dma_protection: not recorded")


@pytest.mark.parametrize("value", [True, False])
def test_kernel_dma_protection_answers_the_recorded_bool(value: bool) -> None:
    assert _system({"kernel_dma_protection": value}).kernel_dma_protection() is value


# cim_methods -----------------------------------------------------------------------------------


@pytest.mark.parametrize("entries", ["<missing>", None, {"where": None}, "x", 5])
def test_method_entries_that_are_not_a_list_are_not_recorded(entries: JsonValue) -> None:
    sources = FixtureSources({"cim_methods": {}}) if entries == "<missing>" else _methods(entries)
    _raises(lambda: _call(sources), SourceError, f"{_KEY}: not recorded")


def test_method_entries_that_are_not_objects_are_skipped() -> None:
    assert _call(_methods([5, None, "x", [1]])) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"return_value": 0},
        {"instance_path": None, "return_value": 0},
        {"instance_path": 5, "return_value": 0},
        {"instance_path": "p", "return_value": "0"},
        {"instance_path": "p", "return_value": 0.0},
        {"instance_path": "p", "return_value": [0]},
        {"instance_path": 5, "return_value": 0, "out": None},
    ],
)
def test_a_matching_malformed_answer_names_itself(entry: JsonObject) -> None:
    _raises(lambda: _call(_methods([entry])), SourceError, f"{_KEY}: {entry} is not a recorded method answer")


@pytest.mark.parametrize("out", [None, [], "x", 0])
def test_a_matching_answer_with_out_not_an_object_is_not_recorded(out: JsonValue) -> None:
    entry: JsonObject = {"instance_path": "p", "return_value": 0, "out": out}
    _raises(lambda: _call(_methods([entry])), SourceError, f"{_KEY}: not recorded")


def test_a_malformed_entry_that_cannot_match_never_fails() -> None:
    entries: list[JsonValue] = [
        {"where": "other", "return_value": "bad"},
        {"where": 5, "instance_path": "p"},
        {"arguments": ["x"], "out": None},
        {"arguments": "x"},
        {"arguments": {"A": 1}},
        {"instance_path": "good", "return_value": 0},
    ]
    (answer,) = _call(_methods(entries))
    assert (answer.instance_path, answer.return_value, answer.out) == ("good", 0, {})


def test_one_bad_matching_entry_fails_the_whole_call_in_any_position() -> None:
    good: JsonObject = {"instance_path": "good", "return_value": 0}
    bad: JsonObject = {"instance_path": 5}
    message = f"{_KEY}: {bad} is not a recorded method answer"
    _raises(lambda: _call(_methods([good, bad])), SourceError, message)
    _raises(lambda: _call(_methods([bad, good])), SourceError, message)


@pytest.mark.parametrize("recorded", ["<missing>", None, False, 0, "", [], {}])
@pytest.mark.parametrize("asked", [None, {}])
def test_absent_or_empty_arguments_match_a_call_without_arguments(
    recorded: JsonValue, asked: dict[str, str | int | bool] | None
) -> None:
    entry: JsonObject = {"instance_path": "p"}
    if recorded != "<missing>":
        entry["arguments"] = recorded
    (answer,) = _call(_methods([entry]), arguments=asked)
    assert (answer.instance_path, answer.return_value) == ("p", None)


def test_arguments_and_where_select_the_recorded_answers_in_order() -> None:
    entries: list[JsonValue] = [
        {"where": "A", "arguments": {"Type": 1}, "instance_path": "a1", "return_value": 0, "out": {"x": [1]}},
        {"where": "B", "arguments": {"Type": 1}, "instance_path": "b1", "return_value": 1},
        {"where": "A", "arguments": {"Type": 2}, "instance_path": "a2", "return_value": None},
        {"where": "A", "arguments": {"Type": 1}, "instance_path": "a1b", "return_value": True},
    ]
    answers = _call(_methods(entries), where="A", arguments={"Type": 1})
    assert [(a.instance_path, a.return_value, a.out) for a in answers] == [("a1", 0, {"x": [1]}), ("a1b", True, {})]
    assert type(answers[1].return_value) is bool
    # A recorded 1 equals an asked True, as Python compares them.
    assert [a.instance_path for a in _call(_methods(entries), where="B", arguments={"Type": True})] == ["b1"]
    assert _call(_methods(entries), where=None, arguments={"Type": 1}) == []


# load_fixture ----------------------------------------------------------------------------------


def test_load_fixture_refuses_a_document_that_is_not_an_object(tmp_path: Path) -> None:
    path = tmp_path / "machine.json"
    path.write_text("[1]", encoding="utf-8")
    _raises(lambda: load_fixture(path), NotAReadingError, f"{path}: not a JSON object")


def test_load_fixture_refuses_text_that_is_not_json(tmp_path: Path) -> None:
    path = tmp_path / "machine.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(NotAReadingError) as caught:
        load_fixture(path)
    assert str(caught.value).startswith(f"{path}: ")


def test_load_fixture_parses_the_blocks_of_a_written_document(tmp_path: Path) -> None:
    path = tmp_path / "machine.json"
    document: JsonObject = {
        "firmware": {"smbios_hex": "00", "firmware_type": "BIOS", "acpi_hex": ["01"], "tbs_hex": "02"},
        "system": {"numa_nodes": [{"node": 0, "group": 0, "mask": "0x3"}], "kernel_dma_protection": False},
        "cim_methods": {_KEY: [{"instance_path": "p", "return_value": 0}]},
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    sources = load_fixture(path)
    assert (sources.firmware_type(), sources.acpi_tables(), sources.tbs_device_info()) == ("BIOS", [b"\x01"], b"\x02")
    assert [n.mask for n in sources.numa_nodes()] == [3]
    assert sources.kernel_dma_protection() is False
    assert [a.instance_path for a in _call(sources)] == ["p"]


# The Windows firmware type ---------------------------------------------------------------------


def test_the_firmware_type_table_decodes_every_firmware_type_member() -> None:
    # GetFirmwareType answers FirmwareTypeUnknown (0), Bios (1), Uefi (2) or FirmwareTypeMax (3).
    words = {decode_firmware_type(n) for n in range(4)}
    assert words - {"unknown(0)", "unknown(3)"} == {member.value for member in FirmwareType}


@pytest.mark.parametrize(("value", "word"), [(1, "BIOS"), (2, "UEFI"), (0, "unknown(0)"), (7, "unknown(7)")])
def test_decode_firmware_type_answers_the_windows_word(value: int, word: str) -> None:
    answer = decode_firmware_type(value)
    assert answer == word
    assert type(answer) is str
