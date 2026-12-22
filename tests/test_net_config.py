"""udev rules and network configuration files that bind a NIC by MAC address or give it a name."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from threading import Thread
from typing import TYPE_CHECKING

import pytest
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.guard import guarded
from fingerprint_machine.application.linux_net_config import read_config_files, read_naming_rules
from fingerprint_machine.application.machine_ports import DEFAULT_MAX_BYTES
from fingerprint_machine.domain.machine_errors import NeedsRootError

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
def test_a_comment_ending_in_a_backslash_does_not_take_the_next_rule_with_it(tmp_path: Path) -> None:
    # udev ignores a comment line whatever it ends in, so the rule after it is applied.
    text = '# old rule \\\nSUBSYSTEM=="net", ATTR{address}=="02:00:00:00:00:02", NAME="lan0"\n'
    rows = _rules(tmp_path, {"etc/udev/rules.d/10-lan.rules": text})
    assert [(r["line"], r["macs"], r["name"]) for r in rows if isinstance(r, dict)] == [
        (2, ["02:00:00:00:00:02"], "lan0")
    ]


@pytest.mark.os_agnostic
def test_a_comment_inside_a_continued_rule_is_skipped(tmp_path: Path) -> None:
    text = 'SUBSYSTEM=="net", \\\n  # the old card\n  ATTR{address}=="02:00:00:00:00:02", NAME="lan0"\n'
    rows = _rules(tmp_path, {"etc/udev/rules.d/10-lan.rules": text})
    assert [(r["line"], r["matches"], r["name"]) for r in rows if isinstance(r, dict)] == [
        (1, ["SUBSYSTEM==net", "ATTR{address}==02:00:00:00:00:02"], "lan0")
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


# --- network configuration files (network.config_files) -------------------------------------

_NM_PROFILE = """[connection]
id=Wired 1
uuid=6c0ad5a2-0000-4000-8000-000000000001
type=ethernet
interface-name=eth0

[802-3-ethernet]
mac-address=02:00:00:00:00:05

[wifi-security]
psk=Bn4kpw

[vpn-secrets]
password=Fg6tpw
"""


class _RootOnly(FixtureLinuxSource):
    """The fixture, except that one file or directory refuses as one only root may read."""

    def __init__(self, root: Path, refused: str) -> None:
        super().__init__(root, system_answers(Guest.KVM))
        self._refused = refused

    def _check(self, path: str) -> None:
        if path == self._refused:
            raise NeedsRootError(f"{path}: needs root")

    def read_text(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
        self._check(path)
        return super().read_text(path, max_bytes=max_bytes)

    def read_bytes(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
        self._check(path)
        return super().read_bytes(path, max_bytes=max_bytes)

    def list_dir(self, path: str) -> list[str]:
        self._check(path)
        return super().list_dir(path)


def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.KVM)
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))
    return root


def _config(tmp_path: Path, files: dict[str, str]) -> list[JsonValue]:
    value = read_config_files(FixtureLinuxSource(_tree(tmp_path, files), system_answers(Guest.KVM)))
    assert isinstance(value, list)
    return value


@pytest.mark.os_agnostic
def test_a_networkd_file_records_the_macs_it_matches_and_the_name_it_sets(tmp_path: Path) -> None:
    text = "[Match]\nMACAddress = 02:00:00:00:00:01 02:00:00:00:00:02\n[Link]\nName=lan0\n"
    rows = _config(tmp_path, {"etc/systemd/network/10-lan.link": text})
    assert rows == [
        {
            "path": "/etc/systemd/network/10-lan.link",
            "kind": "networkd",
            "keys": {"Match.MACAddress": ["02:00:00:00:00:01", "02:00:00:00:00:02"], "Link.Name": ["lan0"]},
        }
    ]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("directory", ["etc/systemd/network", "run/systemd/network"])
def test_each_networkd_drop_in_is_a_row_with_its_own_path(tmp_path: Path, directory: str) -> None:
    mac = "[Match]\nPermanentMACAddress=02:00:00:00:00:0{}\n"
    files = {
        f"{directory}/10-lan.network": "[Match]\nName=lan0\n",
        f"{directory}/10-lan.network.d/20-mac.conf": mac.format(1),
        f"{directory}/10-lan.network.d/10-mac.conf": mac.format(2),
        f"{directory}/10-lan.network.d/notes.txt": mac.format(3),
        f"{directory}/10-lan.network.d/dhcp.conf": "[Network]\nDHCP=yes\n",
        # The main file of a drop-in may be a vendor file in another directory.
        f"{directory}/80-vendor.link.d/name.conf": "[Link]\nName=wan0\n",
        f"{directory}/br0.netdev.d/mac.conf": "[NetDev]\nMACAddress=02:00:00:00:00:04\n",
        f"{directory}/other.d/mac.conf": mac.format(5),
    }
    rows = [(r["path"], r["kind"], r["keys"]) for r in _config(tmp_path, files) if isinstance(r, dict)]
    assert rows == [
        (f"/{directory}/10-lan.network", "networkd", {"Match.Name": ["lan0"]}),
        (
            f"/{directory}/10-lan.network.d/10-mac.conf",
            "networkd",
            {"Match.PermanentMACAddress": ["02:00:00:00:00:02"]},
        ),
        (
            f"/{directory}/10-lan.network.d/20-mac.conf",
            "networkd",
            {"Match.PermanentMACAddress": ["02:00:00:00:00:01"]},
        ),
        (f"/{directory}/80-vendor.link.d/name.conf", "networkd", {"Link.Name": ["wan0"]}),
        (f"/{directory}/br0.netdev.d/mac.conf", "networkd", {"NetDev.MACAddress": ["02:00:00:00:00:04"]}),
    ]


@pytest.mark.os_agnostic
def test_repeated_keys_accumulate(tmp_path: Path) -> None:
    text = "[Match]\nMACAddress=02:00:00:00:00:01\nMACAddress=02:00:00:00:00:03\nName=en*\n"
    rows = _config(tmp_path, {"run/systemd/network/10-netplan-eth0.network": text})
    assert rows == [
        {
            "path": "/run/systemd/network/10-netplan-eth0.network",
            "kind": "networkd",
            "keys": {"Match.MACAddress": ["02:00:00:00:00:01", "02:00:00:00:00:03"], "Match.Name": ["en*"]},
        }
    ]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "lines",
    [
        # systemd.syntax(7): the backslash becomes a space, so the two addresses stay two.
        ["MACAddress=02:00:00:00:00:01\\", "02:00:00:00:00:02"],
        # and a comment block inside a continued line is ignored.
        ["MACAddress=02:00:00:00:00:01\\", "# the old card", " ; and why\\", "02:00:00:00:00:02"],
        # A comment of its own takes no line with it, whatever it ends in.
        ["# was: 02:00:00:00:00:09 \\", "MACAddress=02:00:00:00:00:01 02:00:00:00:00:02"],
        ["; was: 02:00:00:00:00:09 \\", "MACAddress=02:00:00:00:00:01 02:00:00:00:00:02"],
    ],
)
def test_a_networkd_value_is_joined_as_systemd_joins_it(tmp_path: Path, lines: list[str]) -> None:
    text = "\n".join(["[Match]", *lines, "[Link]", "Name=lan0", ""])
    rows = _config(tmp_path, {"etc/systemd/network/10-lan.link": text})
    assert [r["keys"] for r in rows if isinstance(r, dict)] == [
        {"Match.MACAddress": ["02:00:00:00:00:01", "02:00:00:00:00:02"], "Link.Name": ["lan0"]}
    ]


@pytest.mark.os_agnostic
def test_a_networkmanager_profile_records_its_mac_and_interface(tmp_path: Path) -> None:
    rows = _config(tmp_path, {"etc/NetworkManager/system-connections/wired.nmconnection": _NM_PROFILE})
    assert rows == [
        {
            "path": "/etc/NetworkManager/system-connections/wired.nmconnection",
            "kind": "networkmanager",
            "keys": {
                "connection.id": ["Wired 1"],
                "connection.uuid": ["6c0ad5a2-0000-4000-8000-000000000001"],
                "connection.interface-name": ["eth0"],
                "ethernet.mac-address": ["02:00:00:00:00:05"],
            },
        }
    ]


_RUN_PROFILES = "run/NetworkManager/system-connections"


def _bridge_profile(uuid: str, *, marker: str = "") -> str:
    return f"[connection]\nid=docker0\nuuid={uuid}\ntype=bridge\ninterface-name=docker0\n{marker}"


@pytest.mark.os_agnostic
def test_a_profile_networkmanager_generated_makes_no_difference_after_a_restart(tmp_path: Path) -> None:
    marker = "\n[.nmmeta]\nnm-generated=true\n"
    lan = {"etc/NetworkManager/system-connections/wired.nmconnection": _NM_PROFILE}
    generated = f"{_RUN_PROFILES}/docker0.nmconnection"
    # NetworkManager gives the profile it makes for a device it found a new random UUID every time.
    before = _bridge_profile("6c0ad5a2-0000-4000-8000-0000000000a1", marker=marker)
    after = _bridge_profile("6c0ad5a2-0000-4000-8000-0000000000a2", marker=marker)
    first = _config(tmp_path / "a", {**lan, generated: before})
    second = _config(tmp_path / "b", {**lan, generated: after})
    assert first == second
    assert [r["path"] for r in first if isinstance(r, dict)] == [
        "/etc/NetworkManager/system-connections/wired.nmconnection"
    ]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("directory", "marker"),
    [
        (_RUN_PROFILES, ""),
        (_RUN_PROFILES, "\n[.nmmeta]\nnm-generated=false\n"),
        (_RUN_PROFILES, "\n[.nmmeta]\nvolatile=true\n"),
        (_RUN_PROFILES, "\n[user]\nnm-generated=true\n"),
        # NetworkManager ignores the marker outside /run, so there the profile is the admin's.
        ("etc/NetworkManager/system-connections", "\n[.nmmeta]\nnm-generated=true\n"),
    ],
)
def test_every_other_networkmanager_profile_stays(tmp_path: Path, directory: str, marker: str) -> None:
    uuid = "6c0ad5a2-0000-4000-8000-0000000000a3"
    path = f"{directory}/netplan-docker0.nmconnection"
    rows = _config(tmp_path, {path: _bridge_profile(uuid, marker=marker)})
    assert [(r["path"], r["keys"]) for r in rows if isinstance(r, dict)] == [
        (
            f"/{path}",
            {"connection.id": ["docker0"], "connection.uuid": [uuid], "connection.interface-name": ["docker0"]},
        )
    ]


def _wifi_profile(section: str) -> str:
    return (
        "[connection]\nid=Office\ntype=wifi\n\n"
        f"[{section}]\nssid=Qx7ssid\nmac-address=02:00:00:00:00:0A\ncloned-mac-address=02:00:00:00:00:0B\n"
        "mac-address-blacklist=02:00:00:00:00:0C;\nmac-address-denylist=02:00:00:00:00:0D;02:00:00:00:00:0E;\n\n"
        f"[{section}-security]\nkey-mgmt=wpa-psk\npsk=Hj5kpw\nwep-key0=Mv2wpw\n"
    )


@pytest.mark.os_agnostic
@pytest.mark.parametrize("section", ["wifi", "802-11-wireless"])
def test_a_wifi_profile_records_every_mac_it_names_and_no_secret(tmp_path: Path, section: str) -> None:
    rows = _config(tmp_path, {"etc/NetworkManager/system-connections/office.nmconnection": _wifi_profile(section)})
    assert rows == [
        {
            "path": "/etc/NetworkManager/system-connections/office.nmconnection",
            "kind": "networkmanager",
            "keys": {
                "connection.id": ["Office"],
                "wifi.mac-address": ["02:00:00:00:00:0A"],
                "wifi.cloned-mac-address": ["02:00:00:00:00:0B"],
                "wifi.mac-address-blacklist": ["02:00:00:00:00:0C;"],
                "wifi.mac-address-denylist": ["02:00:00:00:00:0D;02:00:00:00:00:0E;"],
            },
        }
    ]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("section", ["ethernet", "802-3-ethernet"])
def test_an_ethernet_denylist_is_recorded_like_the_blacklist_it_replaces(tmp_path: Path, section: str) -> None:
    text = f"[{section}]\nmac-address-blacklist=02:00:00:00:00:0C\nmac-address-denylist=02:00:00:00:00:0D\n"
    rows = _config(tmp_path, {"etc/NetworkManager/system-connections/wired.nmconnection": text})
    assert [r["keys"] for r in rows if isinstance(r, dict)] == [
        {
            "ethernet.mac-address-blacklist": ["02:00:00:00:00:0C"],
            "ethernet.mac-address-denylist": ["02:00:00:00:00:0D"],
        }
    ]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("section", ["ethernet", "802-3-ethernet"])
def test_an_ethernet_profile_records_the_mac_it_gives_the_card(tmp_path: Path, section: str) -> None:
    text = f"[{section}]\ncloned-mac-address=02:00:00:00:00:0B\n"
    rows = _config(tmp_path, {"etc/NetworkManager/system-connections/wired.nmconnection": text})
    assert [r["keys"] for r in rows if isinstance(r, dict)] == [{"ethernet.cloned-mac-address": ["02:00:00:00:00:0B"]}]


@pytest.mark.os_agnostic
def test_networkmanager_secrets_never_reach_the_reading(tmp_path: Path) -> None:
    files = {
        "etc/NetworkManager/system-connections/wired.nmconnection": _NM_PROFILE,
        "etc/network/interfaces": "iface wlan0 inet dhcp\n  wpa-psk Lc8upw\n  hwaddress 02:00:00:00:00:06\n",
    }
    text = json.dumps(_config(tmp_path, files))
    assert not [secret for secret in ("Bn4kpw", "Fg6tpw", "Lc8upw") if secret in text]


@pytest.mark.os_agnostic
def test_a_file_only_root_may_read_is_recorded_with_its_error(tmp_path: Path) -> None:
    refused = "/etc/NetworkManager/system-connections/wired.nmconnection"
    root = _tree(tmp_path, {refused.lstrip("/"): _NM_PROFILE, "etc/netplan/50-cloud-init.yaml": "network: {}\n"})
    rows = read_config_files(_RootOnly(root, refused))
    assert isinstance(rows, list)
    assert rows[0] == {"path": refused, "kind": "networkmanager", "error": f"NeedsRootError: {refused}: needs root"}


@pytest.mark.os_agnostic
def test_a_netplan_file_only_root_may_read_is_recorded_with_its_error(tmp_path: Path) -> None:
    refused = "/etc/netplan/50-cloud-init.yaml"
    rows = read_config_files(_RootOnly(_tree(tmp_path, {refused.lstrip("/"): "network: {}\n"}), refused))
    assert rows == [{"path": refused, "kind": "netplan", "error": f"NeedsRootError: {refused}: needs root"}]


@pytest.mark.os_agnostic
def test_a_rules_file_only_root_may_read_is_recorded_with_its_error(tmp_path: Path) -> None:
    refused = "/etc/udev/rules.d/70-a.rules"
    root = _tree(tmp_path, {refused.lstrip("/"): _PERSISTENT, "etc/udev/rules.d/71-b.rules": _PERSISTENT})
    rows = read_naming_rules(_RootOnly(root, refused))
    assert isinstance(rows, list)
    assert rows[0] == {"file": refused, "error": f"NeedsRootError: {refused}: needs root"}
    assert [r["file"] for r in rows[1:] if isinstance(r, dict)] == ["/etc/udev/rules.d/71-b.rules"]


@pytest.mark.os_posix
def test_a_named_pipe_among_the_files_costs_only_its_own_row(tmp_path: Path) -> None:
    root = _tree(tmp_path, {"etc/network/interfaces.d/wan": "iface wan0 inet dhcp\n"})
    if sys.platform != "win32":  # narrows the POSIX-only mkfifo for the type checker
        os.mkfifo(root / "etc/network/interfaces.d/pipe")
    read: list[JsonValue] = []
    source = FixtureLinuxSource(root, system_answers(Guest.KVM))
    # In a thread of its own: a reader that opens the pipe waits for a writer that never comes.
    reader = Thread(target=lambda: read.append(read_config_files(source)), daemon=True)
    reader.start()
    reader.join(timeout=10)
    pipe = "/etc/network/interfaces.d/pipe"
    assert read == [
        [
            {"path": pipe, "kind": "ifupdown", "error": f"SourceError: {pipe}: a pipe, socket or device, not a file"},
            {"path": "/etc/network/interfaces.d/wan", "kind": "ifupdown", "keys": {"iface": ["wan0"]}},
        ]
    ]


@pytest.mark.os_posix
def test_a_file_masked_with_dev_null_binds_nothing_and_is_no_error(tmp_path: Path) -> None:
    root = _tree(tmp_path, {})
    for masked in ("etc/udev/rules.d/80-net.rules", "etc/systemd/network/99-default.link"):
        target = root / masked
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to("/dev/null")
    source = FixtureLinuxSource(root, system_answers(Guest.KVM))
    assert read_naming_rules(source) == []
    assert read_config_files(source) == []


#: One binding file per place that is listed, so each refused listing has rows beside it to keep.
_BINDING_FILES = {
    "etc/systemd/network/lan.network": "[Match]\nName=lan0\n",
    "etc/systemd/network/lan.network.d/mac.conf": "[Match]\nMACAddress=02:00:00:00:00:01\n",
    "run/systemd/network/10-netplan-wan.link": "[Match]\nMACAddress=02:00:00:00:00:02\n[Link]\nName=wan0\n",
    "etc/NetworkManager/system-connections/wired.nmconnection": "[connection]\nid=wired\n",
    "run/NetworkManager/system-connections/netplan-eth3.nmconnection": "[connection]\nid=netplan-eth3\n",
    "etc/netplan/50-cloud-init.yaml": "network: {}\n",
    "etc/network/interfaces": "iface lan0 inet dhcp\n",
    "etc/network/interfaces.d/wan": "iface wan0 inet dhcp\n",
}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("refused", "kind", "lost"),
    [
        ("/etc/systemd/network", "networkd", ["lan.network", "mac.conf"]),
        ("/etc/systemd/network/lan.network.d", "networkd", ["mac.conf"]),
        ("/run/systemd/network", "networkd", ["10-netplan-wan.link"]),
        ("/etc/NetworkManager/system-connections", "networkmanager", ["wired.nmconnection"]),
        ("/run/NetworkManager/system-connections", "networkmanager", ["netplan-eth3.nmconnection"]),
        ("/etc/netplan", "netplan", ["50-cloud-init.yaml"]),
        ("/etc/network", "ifupdown", ["interfaces"]),
        ("/etc/network/interfaces.d", "ifupdown", ["wan"]),
    ],
)
def test_a_directory_that_may_not_be_listed_costs_only_its_own_files(
    tmp_path: Path, refused: str, kind: str, lost: list[str]
) -> None:
    root = _tree(tmp_path, _BINDING_FILES)
    every = read_config_files(FixtureLinuxSource(root, system_answers(Guest.KVM)))
    assert isinstance(every, list)
    assert len(every) == len(_BINDING_FILES)
    read = guarded(lambda: read_config_files(_RootOnly(root, refused)))
    assert isinstance(read, list)
    error = {"path": refused, "kind": kind, "error": f"NeedsRootError: {refused}: needs root"}
    assert error in read
    kept = [row for row in every if isinstance(row, dict) and str(row["path"]).rsplit("/", 1)[1] not in lost]
    assert [row for row in read if row != error] == kept


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("refused", "kept"),
    [("/etc/udev/rules.d", "/run/udev/rules.d/70-b.rules"), ("/run/udev/rules.d", "/etc/udev/rules.d/70-a.rules")],
)
def test_a_rules_directory_that_may_not_be_listed_costs_only_its_own_rules(
    tmp_path: Path, refused: str, kept: str
) -> None:
    rule = 'SUBSYSTEM=="net", ATTR{address}=="02:00:00:00:00:01", NAME="lan0"\n'
    root = _tree(tmp_path, {"etc/udev/rules.d/70-a.rules": rule, "run/udev/rules.d/70-b.rules": rule})
    read = guarded(lambda: read_naming_rules(_RootOnly(root, refused)))
    assert isinstance(read, list)
    assert {"file": refused, "error": f"NeedsRootError: {refused}: needs root"} in read
    assert [row["file"] for row in read if isinstance(row, dict) and "error" not in row] == [kept]


@pytest.mark.os_agnostic
def test_files_that_bind_nothing_are_left_out(tmp_path: Path) -> None:
    files = {
        "etc/systemd/network/eth0.network": "[Match]\nName = eth0\n\n[Network]\nDHCP=yes\n",
        "etc/systemd/network/dhcp.network": "[Network]\nDHCP=yes\n",
        "etc/systemd/network/README": "[Match]\nName=eth9\n",
    }
    rows = _config(tmp_path, files)
    assert [r["path"] for r in rows if isinstance(r, dict)] == ["/etc/systemd/network/eth0.network"]


@pytest.mark.os_agnostic
def test_netplan_files_are_recorded_by_hash_only(tmp_path: Path) -> None:
    text = "network:\n  ethernets:\n    eth0:\n      match: {macaddress: '02:00:00:00:00:07'}\n"
    rows = _config(tmp_path, {"etc/netplan/50-cloud-init.yaml": text, "etc/netplan/notes.txt": "x\n"})
    assert rows == [
        {
            "path": "/etc/netplan/50-cloud-init.yaml",
            "kind": "netplan",
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        }
    ]


@pytest.mark.os_agnostic
def test_ifupdown_records_iface_names_and_hwaddress_including_sourced_files(tmp_path: Path) -> None:
    files = {
        "etc/network/interfaces": "auto lo\niface lo inet loopback\n\nsource /etc/network/interfaces.d/*\n",
        "etc/network/interfaces.d/vmbr0": "auto vmbr0\niface vmbr0 inet dhcp\n\thwaddress ether 02:00:00:00:00:08\n",
    }
    rows = _config(tmp_path, files)
    assert rows == [
        {"path": "/etc/network/interfaces", "kind": "ifupdown", "keys": {"iface": ["lo"]}},
        {
            "path": "/etc/network/interfaces.d/vmbr0",
            "kind": "ifupdown",
            "keys": {"iface": ["vmbr0"], "iface vmbr0.hwaddress": ["02:00:00:00:00:08"]},
        },
    ]


@pytest.mark.os_agnostic
def test_a_continued_ifupdown_line_is_read_as_one(tmp_path: Path) -> None:
    text = "# a comment \\\niface \\\n  eth0 inet static\n  hwaddress ether \\\n  02:00:00:00:00:01\n"
    rows = _config(tmp_path, {"etc/network/interfaces": text})
    keys = {"iface": ["eth0"], "iface eth0.hwaddress": ["02:00:00:00:00:01"]}
    assert rows == [{"path": "/etc/network/interfaces", "kind": "ifupdown", "keys": keys}]


@pytest.mark.os_agnostic
def test_an_ifupdown_option_after_another_stanza_is_not_the_iface_s(tmp_path: Path) -> None:
    text = "iface eth0 inet dhcp\nauto eth1\nhwaddress 02:00:00:00:00:0b\n"
    rows = _config(tmp_path, {"etc/network/interfaces": text})
    assert rows == [{"path": "/etc/network/interfaces", "kind": "ifupdown", "keys": {"iface": ["eth0"]}}]
