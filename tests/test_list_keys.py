"""Labelling the entries of a list by what each one describes instead of by its position."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.list_keys import KEY_MARK, LIST_KEYS, entry_labels

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_PCI = LIST_KEYS["pci.devices"]


def _pci(vendor: str, device: str, address: str) -> JsonObject:
    return {
        "vendor_id": vendor,
        "device_id": device,
        "subsystem_vendor_id": vendor,
        "subsystem_id": device,
        "class_code": "0x020000",
        "address": address,
    }


@pytest.mark.os_agnostic
def test_an_entry_is_labelled_by_its_ids_not_its_address() -> None:
    items: list[JsonValue] = [_pci("0x15ad", "0x07b0", "0000:0b:00.0")]
    assert entry_labels(items, _PCI) == ["=0x15ad/0x07b0/0x15ad/0x07b0/0x020000"]


@pytest.mark.os_agnostic
def test_entries_sharing_a_key_are_numbered_in_list_order() -> None:
    items: list[JsonValue] = [
        _pci("0x8086", "0x7110", "0000:00:07.0"),
        _pci("0x15ad", "0x07b0", "0000:0b:00.0"),
        _pci("0x8086", "0x7110", "0000:00:08.0"),
    ]
    labels = entry_labels(items, _PCI)
    assert labels[2] == labels[0] + "#2"
    assert len(set(labels)) == len(labels)


@pytest.mark.os_agnostic
def test_a_list_without_a_key_is_labelled_by_index() -> None:
    assert entry_labels([{"a": 1}, {"a": 1}], None) == ["0", "1"]


@pytest.mark.os_agnostic
def test_the_first_field_present_gives_the_component() -> None:
    parts = LIST_KEYS["devices.instances"]
    items: list[JsonValue] = [{"modalias": "pci:v00008086d00007110", "name": "0000:00:07.0"}, {"name": "Volume"}]
    assert entry_labels(items, parts) == ["=pci:v00008086d00007110", "=Volume"]


@pytest.mark.os_agnostic
def test_a_component_no_field_holds_is_a_question_mark() -> None:
    assert entry_labels([{"other": 1}, {"type": [1]}], (("type",),)) == ["=?", "=?#2"]


@pytest.mark.os_agnostic
def test_scalars_render_as_text_and_brackets_as_parentheses() -> None:
    items: list[JsonValue] = [{"k": True}, {"k": 17}, {"k": "a[1]"}]
    assert entry_labels(items, (("k",),)) == ["=true", "=17", "=a(1)"]


@pytest.mark.os_agnostic
def test_a_dotted_field_reads_inside_the_entry() -> None:
    assert entry_labels([{"adapter": {"Name": "Ethernet0"}}], (("adapter.Name",),)) == ["=Ethernet0"]


@pytest.mark.os_agnostic
def test_labels_that_still_collide_fall_back_to_indexes() -> None:
    items: list[JsonValue] = [{"k": "a"}, {"k": "a"}, {"k": "a#2"}]
    assert entry_labels(items, (("k",),)) == ["0", "1", "2"]


@pytest.mark.os_agnostic
def test_every_keyed_label_starts_with_the_mark() -> None:
    assert all(label.startswith(KEY_MARK) for label in entry_labels([{"type": 0}], (("type",),)))
