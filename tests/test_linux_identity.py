"""Identity values of a Linux machine: the PVSCSI sasWWID, the ZFS hostid and the ssh host keys."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_platform import read_linux_platform
from fingerprint_machine.application.linux_security import read_linux_security
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.identity import vmware_pvscsi_sas_wwid, vmware_pvscsi_sas_wwid_from_dsn

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject


@pytest.mark.os_agnostic
def test_the_dsn_of_a_pvscsi_controller_gives_the_same_wwid_windows_derives() -> None:
    windows = vmware_pvscsi_sas_wwid("PCI\\VEN_15AD&DEV_07C0&SUBSYS_07C015AD&REV_02\\0123ABCD5005056000")
    linux = vmware_pvscsi_sas_wwid_from_dsn(vendor=0x15AD, device=0x07C0, dsn=0x0123ABCD50050560)
    assert linux == windows == "500505600123abcd"


@pytest.mark.os_agnostic
def test_another_device_has_no_pvscsi_wwid() -> None:
    assert vmware_pvscsi_sas_wwid_from_dsn(vendor=0x1AF4, device=0x1004, dsn=0x0123ABCD50050560) is None


# --- hostid and ssh host keys -----------------------------------------------------------------


def _ed25519_line(comment: str = "root@example") -> tuple[str, str]:
    """Return a generated host key's ``.pub`` line and its fingerprint, derived independently.

    The fingerprint is built from the raw key and the OpenSSH wire encoding (RFC 8709), not from
    the base64 in the line, so the test does not repeat the code it checks.
    """
    public = ed25519.Ed25519PrivateKey.generate().public_key()
    line = public.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
    name = b"ssh-ed25519"
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", len(raw)) + raw
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return f"{line} {comment}\n", f"SHA256:{digest}"


def _sources(tmp_path: Path, files: dict[str, bytes]) -> LinuxSources:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.KVM)
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    source = FixtureLinuxSource(root, system_answers(Guest.KVM))
    return LinuxSources(system=source, cpuid=source)


def _platform(tmp_path: Path, files: dict[str, bytes]) -> JsonObject:
    value = read_linux_platform(_sources(tmp_path, files))
    assert isinstance(value, dict)
    return value


def _security(tmp_path: Path, files: dict[str, bytes]) -> JsonObject:
    value = read_linux_security(_sources(tmp_path, files))
    assert isinstance(value, dict)
    return value


@pytest.mark.os_agnostic
def test_hostid_is_recorded_as_hostid_prints_it(tmp_path: Path) -> None:
    assert _platform(tmp_path, {"etc/hostid": bytes.fromhex("3d2c1b0a")})["hostid"] == "0a1b2c3d"


@pytest.mark.os_agnostic
def test_a_machine_without_hostid_records_none(tmp_path: Path) -> None:
    assert _platform(tmp_path, {})["hostid"] is None


@pytest.mark.os_agnostic
def test_a_hostid_of_the_wrong_size_is_an_error(tmp_path: Path) -> None:
    row = _platform(tmp_path, {"etc/hostid": b"abc"})["hostid"]
    assert row == {"error": "ValueError: /etc/hostid holds 3 bytes, not 4"}


@pytest.mark.os_agnostic
def test_ssh_host_keys_are_recorded_as_fingerprints_only(tmp_path: Path) -> None:
    line, fingerprint = _ed25519_line()
    files = {
        "etc/ssh/ssh_host_ed25519_key.pub": line.encode("ascii"),
        "etc/ssh/ssh_host_ed25519_key": b"PRIVATE KEY - MUST NOT BE READ",
        "etc/ssh/ssh_host_ed25519_key-cert.pub": b"not a host key\n",
        "etc/ssh/sshd_config": b"Port 22\n",
    }
    security = _security(tmp_path, files)
    assert security["ssh_host_keys"] == [{"type": "ssh-ed25519", "sha256": fingerprint}]
    assert "root@example" not in json.dumps(security)


@pytest.mark.os_agnostic
def test_host_keys_are_listed_in_file_name_order(tmp_path: Path) -> None:
    ed_line, ed_fp = _ed25519_line()
    files = {
        "etc/ssh/ssh_host_rsa_key.pub": b"ssh-rsa AAAA\n",
        "etc/ssh/ssh_host_ed25519_key.pub": ed_line.encode("ascii"),
    }
    keys = _security(tmp_path, files)["ssh_host_keys"]
    assert keys == [
        {"type": "ssh-ed25519", "sha256": ed_fp},
        {"type": "ssh-rsa", "sha256": "SHA256:cJ6AyISHokEeHuTfufIqhhSS0gxHZRUMDHlKvXD4FHw"},
    ]


@pytest.mark.os_agnostic
def test_a_malformed_host_key_file_is_its_own_error(tmp_path: Path) -> None:
    line, fingerprint = _ed25519_line()
    files = {
        "etc/ssh/ssh_host_ecdsa_key.pub": b"ecdsa-sha2-nistp256 not*base64\n",
        "etc/ssh/ssh_host_ed25519_key.pub": line.encode("ascii"),
    }
    keys = _security(tmp_path, files)["ssh_host_keys"]
    assert keys == [
        {"type": None, "error": "ValueError: ecdsa-sha2-nistp256 key is not base64"},
        {"type": "ssh-ed25519", "sha256": fingerprint},
    ]


@pytest.mark.os_agnostic
def test_a_machine_without_etc_ssh_records_no_host_keys(tmp_path: Path) -> None:
    assert _security(tmp_path, {})["ssh_host_keys"] == []
