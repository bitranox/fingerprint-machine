"""Recorded CPUID leaves and registry keys as boundary records, typed feature words and netlink dumps."""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import TYPE_CHECKING

import pytest
from netlink_messages import message

from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.readings import check
from fingerprint_machine.domain.compare import (
    Comparison,
    FieldRow,
    FieldStatus,
    ReadingLabels,
    comparison_document,
    score,
)
from fingerprint_machine.domain.cpuid import FEATURE_WORDS, CpuidQuery, CpuidRegs, FeatureWord, decode_cpuid
from fingerprint_machine.domain.machine_errors import MissingKeyError, SourceError
from fingerprint_machine.domain.netlink import DumpKind, address_row, link_row, neighbour_row, route_row
from fingerprint_machine.domain.schema import SCHEMA_VERSION

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_LEAF1 = "0x00000001:0"


def _cpuid(entry: JsonValue) -> FixtureSources:
    return FixtureSources({"cpuid": {_LEAF1: entry}})


def _key(path: str, entry: JsonValue) -> FixtureSources:
    return FixtureSources({"registry": {path: entry}})


# Recorded CPUID leaves ------------------------------------------------------------------------


@pytest.mark.os_agnostic
@pytest.mark.parametrize("document", [{}, {"cpuid": {}}, {"cpuid": {_LEAF1: None}}])
def test_an_unrecorded_or_null_cpuid_leaf_answers_four_zero_registers(document: JsonObject) -> None:
    regs = FixtureSources(document).cpuid(1)
    assert (regs.eax, regs.ebx, regs.ecx, regs.edx) == (0, 0, 0, 0)


@pytest.mark.os_agnostic
def test_a_recorded_cpuid_leaf_reads_hex_text_and_integers() -> None:
    regs = _cpuid({"eax": "0x000306e4", "ebx": 7, "ecx": "ff", "edx": "0"}).cpuid(1)
    assert (regs.eax, regs.ebx, regs.ecx, regs.edx) == (0x306E4, 7, 0xFF, 0)


@pytest.mark.os_agnostic
def test_a_json_bool_register_is_kept_as_the_bool_it_was() -> None:
    regs = _cpuid({"eax": True, "ebx": 0, "ecx": 0, "edx": 0}).cpuid(1)
    assert regs.eax is True


@pytest.mark.os_agnostic
@pytest.mark.parametrize("entry", ["text", 5, ["eax"], True])
def test_a_cpuid_leaf_that_is_not_an_object_refuses_when_asked(entry: JsonValue) -> None:
    sources = _cpuid(entry)  # built without complaint: only the asking fails
    with pytest.raises(SourceError, match=r"^cpuid 0x00000001:0: not recorded$"):
        sources.cpuid(1)


@pytest.mark.os_agnostic
def test_a_recorded_cpuid_error_wins_over_its_registers() -> None:
    with pytest.raises(SourceError, match=r"^executable memory refused$"):
        _cpuid({"error": "executable memory refused", "eax": "1", "ebx": "2", "ecx": "3", "edx": "4"}).cpuid(1)


@pytest.mark.os_agnostic
def test_a_non_text_cpuid_error_is_ignored() -> None:
    regs = _cpuid({"error": 5, "eax": "1", "ebx": "2", "ecx": "3", "edx": "4"}).cpuid(1)
    assert (regs.eax, regs.ebx, regs.ecx, regs.edx) == (1, 2, 3, 4)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("entry", "missing"),
    [
        ({"eax": "1", "ecx": "3"}, "ebx"),
        ({"eax": "1", "ebx": 1.5, "ecx": "3", "edx": "4"}, "ebx"),
        ({"eax": "1", "ebx": "2", "ecx": None, "edx": "4"}, "ecx"),
        ({"eax": "1", "ebx": "2", "ecx": "3", "edx": ["4"]}, "edx"),
        ({}, "eax"),
    ],
)
def test_the_first_unrecorded_register_names_itself(entry: JsonObject, missing: str) -> None:
    with pytest.raises(SourceError, match=rf"^cpuid register {missing}: not recorded$"):
        _cpuid(entry).cpuid(1)


@pytest.mark.os_agnostic
def test_a_register_that_is_not_hex_raises_the_parse_error_when_asked() -> None:
    sources = _cpuid({"eax": "zz", "ebx": "2", "ecx": "3", "edx": "4"})
    with pytest.raises(ValueError, match=r"^invalid literal for int\(\) with base 16: 'zz'$"):
        sources.cpuid(1)


@pytest.mark.os_agnostic
def test_a_cpuid_block_that_is_not_an_object_refuses_the_whole_document() -> None:
    with pytest.raises(SourceError, match=r"^cpuid: not recorded$"):
        FixtureSources({"cpuid": ["0x00000001:0"]})


@pytest.mark.os_agnostic
def test_a_recorded_linux_machine_reads_its_cpuid_leaves_the_same_way(tmp_path: Path) -> None:
    source = FixtureLinuxSource(tmp_path, {"cpuid": {_LEAF1: {"eax": "a", "ebx": 1, "ecx": "c", "edx": "d"}}})
    regs = source.cpuid(1)
    assert (regs.eax, regs.ebx, regs.ecx, regs.edx) == (10, 1, 12, 13)
    assert source.cpuid(2) == source.cpuid(3)
    broken = FixtureLinuxSource(tmp_path, {"cpuid": {_LEAF1: {"eax": "a"}}})
    with pytest.raises(SourceError, match=r"^cpuid register ebx: not recorded$"):
        broken.cpuid(1)


# Recorded registry keys -----------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_a_registry_key_that_is_not_an_object_refuses_the_whole_document() -> None:
    with pytest.raises(SourceError, match=r"^HKLM\\Soft: not recorded$"):
        _key("HKLM\\Soft", ["values"])


@pytest.mark.os_agnostic
def test_a_registry_key_without_values_or_subkeys_has_none() -> None:
    sources = _key("HKLM\\Soft", {})
    assert sources.values("HKLM\\Soft") == {}
    assert sources.subkeys("HKLM\\Soft") == []


@pytest.mark.os_agnostic
@pytest.mark.parametrize("values", [None, "text", [1], 3])
def test_registry_values_that_are_not_an_object_refuse_under_the_asked_spelling(values: JsonValue) -> None:
    sources = _key("HKLM\\Soft", {"values": values, "subkeys": ["b"]})
    assert sources.subkeys("hklm\\SOFT") == ["b"]
    with pytest.raises(SourceError, match=r"^hklm\\SOFT: not recorded$"):
        sources.values("hklm\\SOFT")


@pytest.mark.os_agnostic
def test_registry_values_decode_each_data_form() -> None:
    values: JsonObject = {"bin": {"hex": "0a0b"}, "multi": ["a", 1], "dword": 7, "sz": "x", "none": None, "f": 1.5}
    got = _key("HKLM\\Soft", {"values": values}).values("HKLM\\Soft")
    assert got == {"bin": b"\x0a\x0b", "multi": ["a", "1"], "dword": 7, "sz": "x", "none": None, "f": "1.5"}


@pytest.mark.os_agnostic
def test_registry_values_with_bad_hex_raise_the_parse_error_only_when_asked() -> None:
    sources = _key("HKLM\\Soft", {"values": {"bin": {"hex": "zz"}}})
    with pytest.raises(ValueError, match=r"non-hexadecimal number found in fromhex\(\) arg at position 0"):
        sources.values("HKLM\\Soft")


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("subkeys", "expected"), [("text", []), (None, []), (["b", "A", 3], ["3", "A", "b"])])
def test_registry_subkeys_are_text_sorted_case_insensitively(subkeys: JsonValue, expected: list[str]) -> None:
    assert _key("HKLM\\Soft", {"subkeys": subkeys}).subkeys("HKLM\\Soft") == expected


@pytest.mark.os_agnostic
def test_two_recorded_spellings_of_one_key_keep_the_later() -> None:
    sources = FixtureSources(
        {"registry": {"HKLM\\Soft": {"subkeys": ["first"]}, "hklm\\soft": {"subkeys": ["second"]}}}
    )
    assert sources.subkeys("HKLM\\SOFT") == ["second"]


@pytest.mark.os_agnostic
def test_an_unrecorded_registry_key_is_missing() -> None:
    with pytest.raises(MissingKeyError, match=r"^HKLM\\Other: key not found$"):
        _key("HKLM\\Soft", {}).values("HKLM\\Other")


# The comparison score is computed once ------------------------------------------------------


@pytest.mark.os_agnostic
def test_the_document_reports_the_score_it_is_handed() -> None:
    cmp = Comparison([FieldRow("x", 1, 1, FieldStatus.SAME), FieldRow("y", 2, 3, FieldStatus.DIFF)])
    doc = comparison_document(cmp, ReadingLabels("a", "b"), summary=score(cmp))
    assert json.dumps(doc) == (
        '{"original": "a", "actual": "b", "counts": {"same": 1, "diff": 1}, "scored": 2, "identical": 1, '
        '"identical_pct": 50.0, "differences": ["y"], "rows": ['
        '{"field": "x", "original": 1, "actual": 1, "status": "same", "source": null}, '
        '{"field": "y", "original": 2, "actual": 3, "status": "diff", "source": null}]}'
    )


@pytest.mark.os_agnostic
def test_a_check_result_document_and_score_agree() -> None:
    baseline: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION, "label": "base"}, "x": 1}
    fresh: JsonObject = {"meta": {"schema_version": SCHEMA_VERSION, "label": "fresh"}, "x": 2}
    result = check(baseline, fresh)
    assert result.document == comparison_document(result.comparison, result.labels, summary=result.score)
    assert result.score == score(result.comparison)


# CPUID feature words ---------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_every_feature_word_has_its_layout_in_a_read_only_table() -> None:
    assert isinstance(FEATURE_WORDS, MappingProxyType)
    assert set(FEATURE_WORDS) == set(FeatureWord)
    assert list(FEATURE_WORDS) == list(FeatureWord)
    assert all(len(layout.names) == 32 for layout in FEATURE_WORDS.values())


@pytest.mark.os_agnostic
def test_decoded_features_are_keyed_by_word_and_written_under_its_reading_name() -> None:
    leaf1 = CpuidRegs(eax=0, ebx=0, ecx=1 | 1 << 31, edx=1)
    decoded = decode_cpuid({CpuidQuery(1): leaf1})
    assert list(decoded.features) == list(FeatureWord)
    assert decoded.features[FeatureWord.LEAF_1_ECX] == ("pni", "hypervisor")
    assert decoded.features[FeatureWord.LEAF_7_EBX] is None
    assert json.dumps(decoded.as_json()["features"]) == (
        '{"leaf_1_ecx": ["pni", "hypervisor"], "leaf_1_edx": ["fpu"], "leaf_7_ebx": null, "leaf_7_ecx": null, '
        '"leaf_7_edx": null, "leaf_80000001_ecx": null, "leaf_80000001_edx": null}'
    )


@pytest.mark.os_agnostic
def test_decoded_features_cannot_be_changed() -> None:
    features = decode_cpuid({}).features
    assert isinstance(features, MappingProxyType)


# Netlink dumps ---------------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_each_dump_kind_names_its_table_and_its_entries() -> None:
    assert {kind: (kind.table_name, kind.entry_name) for kind in DumpKind} == {
        DumpKind.LINKS: ("links", "link"),
        DumpKind.ADDRESSES: ("addresses", "address"),
        DumpKind.ROUTES: ("routes", "route"),
        DumpKind.NEIGHBOURS: ("neighbours", "neighbour"),
    }


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("decode", "noun"),
    [(link_row, "link"), (address_row, "address"), (route_row, "route"), (neighbour_row, "neighbour")],
)
def test_a_cut_message_names_its_dump_entry(decode: Callable[[bytes], object], noun: str) -> None:
    with pytest.raises(ValueError, match=rf"^netlink {noun} message shorter than its header$"):
        decode(message(16, b"\x00\x00"))


@pytest.mark.os_agnostic
def test_a_recorded_linux_machine_names_an_unrecorded_dump_by_its_table(tmp_path: Path) -> None:
    source = FixtureLinuxSource(tmp_path, {"netlink": {"links": ["0102"]}})
    assert list(source.netlink_dump(DumpKind.LINKS)) == [b"\x01\x02"]
    with pytest.raises(SourceError, match=r"^netlink neighbours: not recorded$"):
        source.netlink_dump(DumpKind.NEIGHBOURS)
