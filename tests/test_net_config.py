"""udev rules that bind a NIC by MAC address or give it a name."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_net_config import read_naming_rules

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonValue

_PERSISTENT = (
    'SUBSYSTEM=="net", ACTION=="add", DRIVERS=="?*", ATTR{address}=="02:00:00:00:00:01", '
    'ATTR{type}=="1", KERNEL=="eth*", NAME="eth0"\n'
)


def _rules(tmp_path: Path, files: dict[str, str]) -> list[JsonValue]:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.KVM)
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))
    value = read_naming_rules(FixtureLinuxSource(root, system_answers(Guest.KVM)))
    assert isinstance(value, list)
    return value


@pytest.mark.os_agnostic
def test_a_persistent_net_rule_records_its_mac_and_name(tmp_path: Path) -> None:
    rows = _rules(tmp_path, {"etc/udev/rules.d/70-persistent-net.rules": "# generated\n" + _PERSISTENT})
    assert rows == [
        {
            "file": "/etc/udev/rules.d/70-persistent-net.rules",
            "line": 2,
            "matches": [
                "SUBSYSTEM==net",
                "ACTION==add",
                "DRIVERS==?*",
                "ATTR{address}==02:00:00:00:00:01",
                "ATTR{type}==1",
                "KERNEL==eth*",
            ],
            "macs": ["02:00:00:00:00:01"],
            "name": "eth0",
        }
    ]


@pytest.mark.os_agnostic
def test_a_continued_rule_is_read_as_one(tmp_path: Path) -> None:
    text = 'SUBSYSTEM=="net", \\\n  ATTR{address}=="02:00:00:00:00:02", \\\n  NAME="lan0"\n'
    rows = _rules(tmp_path, {"run/udev/rules.d/10-lan.rules": text})
    assert [(r["line"], r["macs"], r["name"]) for r in rows if isinstance(r, dict)] == [
        (1, ["02:00:00:00:00:02"], "lan0")
    ]


@pytest.mark.os_agnostic
def test_rules_that_bind_no_name_or_mac_are_left_out(tmp_path: Path) -> None:
    files = {
        "etc/udev/rules.d/50-run.rules": 'ACTION=="add", SUBSYSTEM=="net", RUN+="/usr/bin/true"\n',
        "etc/udev/rules.d/60-masked.rules": "",
        "etc/udev/rules.d/README": _PERSISTENT,
        "etc/udev/rules.d/71-match.rules": 'NAME=="eth0", RUN+="/usr/bin/true"\n',
    }
    assert _rules(tmp_path, files) == []


@pytest.mark.os_agnostic
def test_a_rule_that_does_not_parse_is_recorded_with_its_error(tmp_path: Path) -> None:
    rows = _rules(tmp_path, {"etc/udev/rules.d/80-bad.rules": 'ACTION=="add", NAME=Zq9xpw\n'})
    assert rows == [
        {"file": "/etc/udev/rules.d/80-bad.rules", "line": 1, "error": "rule does not tokenize at column 16"}
    ]
    assert "Zq9xpw" not in json.dumps(rows)


@pytest.mark.os_agnostic
def test_a_command_a_naming_rule_runs_never_reaches_the_reading(tmp_path: Path) -> None:
    text = 'ATTR{address}=="02:00:00:00:00:03", NAME="wan0", RUN+="/usr/bin/vpn --password Kp7wpw"\n'
    rows = _rules(tmp_path, {"etc/udev/rules.d/75-wan.rules": text})
    assert [(r["macs"], r["name"]) for r in rows if isinstance(r, dict)] == [(["02:00:00:00:00:03"], "wan0")]
    assert "Kp7wpw" not in json.dumps(rows)


@pytest.mark.os_agnostic
def test_a_rule_missing_a_comma_between_tokens_is_still_read(tmp_path: Path) -> None:
    # udevadm verify calls a missing comma a style issue and still applies the rule.
    text = 'ACTION=="add" ATTR{address}=="02:00:00:00:00:0a", NAME="lan10"\n'
    rows = _rules(tmp_path, {"etc/udev/rules.d/72-nocomma.rules": text})
    assert [(r["macs"], r["name"]) for r in rows if isinstance(r, dict)] == [(["02:00:00:00:00:0a"], "lan10")]


@pytest.mark.os_agnostic
def test_a_program_a_match_condition_runs_never_reaches_the_reading(tmp_path: Path) -> None:
    text = (
        'ACTION=="add", PROGRAM=="/usr/bin/probe --password Zq9xpw", '
        'IMPORT{program}=="/usr/bin/id --token Mv3rpw", ATTRS{address}=="02:00:00:00:00:04", NAME="lan4"\n'
    )
    rows = _rules(tmp_path, {"etc/udev/rules.d/76-probe.rules": text})
    assert [r["matches"] for r in rows if isinstance(r, dict)] == [
        ["ACTION==add", "PROGRAM==<redacted>", "IMPORT{program}==<redacted>", "ATTRS{address}==02:00:00:00:00:04"]
    ]
    assert not [secret for secret in ("Zq9xpw", "Mv3rpw") if secret in json.dumps(rows)]
