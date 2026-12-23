"""Typed comparison score and labels, the immutable network join tables, and the Linux partition-table type."""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.adapters.cli.machine_output import render_comparison
from fingerprint_machine.application.readings import check
from fingerprint_machine.domain import network
from fingerprint_machine.domain.compare import (
    Comparison,
    FieldRow,
    FieldStatus,
    ReadingLabels,
    Score,
    compare_readings,
    comparison_document,
    score,
)
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.summary_linux import summarize_linux

if TYPE_CHECKING:
    from collections.abc import Mapping

    from fingerprint_machine.domain.json_types import JsonObject

_DISK_PATH = "../devices/pci0000:00/0000:00:04.0/virtio1/block/vda"


def _reading(label: str, uuid: str, load: int) -> JsonObject:
    return {
        "meta": {"schema_version": SCHEMA_VERSION, "label": label},
        "smbios": {"system": {"uuid": uuid, "serial": "S"}},
        "cpu": {"wmi": [{"LoadPercentage": load}]},
    }


@pytest.mark.os_agnostic
def test_the_score_counts_by_status_member_in_first_occurrence_order() -> None:
    result = score(compare_readings(_reading("a", "1", 3), _reading("b", "2", 9)))
    assert list(result.counts) == [FieldStatus.VOLATILE, FieldStatus.SAME, FieldStatus.DIFF]
    assert (result.scored, result.identical, result.identical_pct) == (2, 1, 50.0)
    assert result.as_json() == {
        "counts": {"volatile": 3, "same": 1, "diff": 1},
        "scored": 2,
        "identical": 1,
        "identical_pct": 50.0,
    }


@pytest.mark.os_agnostic
def test_nothing_scored_gives_a_zero_share_not_a_division_error() -> None:
    assert score(Comparison()) == Score(counts={}, scored=0, identical=0, identical_pct=0.0)


@pytest.mark.os_agnostic
def test_the_comparison_document_keeps_its_key_order_and_label_fields() -> None:
    cmp = Comparison([FieldRow("x", 1, 2, FieldStatus.DIFF)])
    doc = comparison_document(cmp, ReadingLabels(original="vmware", actual="kvm"), summary=score(cmp))
    assert list(doc) == ["original", "actual", "counts", "scored", "identical", "identical_pct", "differences", "rows"]
    assert json.dumps(doc) == (
        '{"original": "vmware", "actual": "kvm", "counts": {"diff": 1}, "scored": 1, "identical": 0, '
        '"identical_pct": 0.0, "differences": ["x"], '
        '"rows": [{"field": "x", "original": 1, "actual": 2, "status": "diff", "source": null}]}'
    )


@pytest.mark.os_agnostic
def test_a_check_result_carries_the_labels_and_score_its_document_reports() -> None:
    result = check(_reading("base", "1", 3), _reading("fresh", "2", 9))
    assert result.labels == ReadingLabels(original="base", actual="fresh")
    doc = result.document
    assert (doc["original"], doc["actual"]) == (result.labels.original, result.labels.actual)
    assert (doc["scored"], doc["identical"], doc["identical_pct"]) == (
        result.score.scored,
        result.score.identical,
        result.score.identical_pct,
    )


@pytest.mark.os_agnostic
def test_the_human_comparison_reads_its_title_and_score_from_the_result() -> None:
    text = render_comparison(check(_reading("base", "1", 3), _reading("fresh", "2", 9)), diff_only=True)
    assert "base -> fresh" in text
    assert text.endswith("identical: 1 of 2 scored fields (50.0 %)\n")


@pytest.mark.os_agnostic
@pytest.mark.parametrize("table", [network.BY_NAME, network.BY_INDEX])
def test_the_network_join_tables_are_read_only(table: Mapping[str, str]) -> None:
    assert isinstance(table, MappingProxyType)
    assert not hasattr(table, "__setitem__")


@pytest.mark.os_agnostic
def test_the_network_join_tables_name_disjoint_categories() -> None:
    assert not set(network.BY_NAME) & set(network.BY_INDEX)


def _partition(kind: str, uid: str) -> tuple[int | None, str | None]:
    disk: JsonObject = {
        "name": "vda",
        "device_path": _DISK_PATH,
        "udev": {"properties": {"ID_PART_TABLE_TYPE": kind, "ID_PART_TABLE_UUID": uid}},
    }
    (summary_disk,) = summarize_linux({"disks": {"block_devices": [disk]}}).disks
    return summary_disk.mbr_signature, summary_disk.gpt_guid


@pytest.mark.os_agnostic
def test_a_dos_table_gives_its_signature_and_an_unknown_table_type_gives_nothing() -> None:
    assert _partition("dos", "0000bbbb") == (0xBBBB, None)
    assert _partition("atari", "0000bbbb") == (None, None)
    assert _partition("DOS", "0000bbbb") == (None, None)
