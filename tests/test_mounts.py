"""fstab and crypttab: what each line refers to, recorded so a moved machine shows what changed."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_disks import read_linux_disks
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.compare import compare_readings

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_FSTAB = (
    "# /etc/fstab: static file system information.\n"
    "\n"
    "UUID=0a1b2c3d-0000-4000-8000-000000000001 /               ext4  errors=remount-ro 0 1\n"
    "LABEL=data\\040disk                        /mnt/data       xfs   defaults          0 2\n"
    "/dev/sdb1                                 /mnt/scratch    ext4  noatime\n"
    "tmpfs                                     /tmp            tmpfs size=1G\n"
)
_CRYPTTAB = "# <name> <device> <key file> <options>\ncryptdata PARTUUID=0a1b2c3d-02 none luks,discard\nswap /dev/sdc2\n"


def _disks(tmp_path: Path, files: dict[str, str]) -> JsonObject:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.KVM)
    for relative, content in files.items():
        (root / relative).write_bytes(content.encode("utf-8"))
    source = FixtureLinuxSource(root, system_answers(Guest.KVM))
    value = read_linux_disks(LinuxSources(system=source, cpuid=source))
    assert isinstance(value, dict)
    return value


@pytest.mark.os_agnostic
def test_fstab_records_each_mount_with_its_reference(tmp_path: Path) -> None:
    fstab = _disks(tmp_path, {"etc/fstab": _FSTAB})["fstab"]
    assert fstab == [
        {
            "spec": "UUID=0a1b2c3d-0000-4000-8000-000000000001",
            "reference": {"kind": "uuid", "value": "0a1b2c3d-0000-4000-8000-000000000001"},
            "target": "/",
            "type": "ext4",
            "options": "errors=remount-ro",
        },
        {
            "spec": "LABEL=data disk",
            "reference": {"kind": "label", "value": "data disk"},
            "target": "/mnt/data",
            "type": "xfs",
            "options": "defaults",
        },
        {
            "spec": "/dev/sdb1",
            "reference": {"kind": "path", "value": "/dev/sdb1"},
            "target": "/mnt/scratch",
            "type": "ext4",
            "options": "noatime",
        },
        {
            "spec": "tmpfs",
            "reference": {"kind": "other", "value": "tmpfs"},
            "target": "/tmp",
            "type": "tmpfs",
            "options": "size=1G",
        },
    ]


@pytest.mark.os_agnostic
def test_crypttab_records_its_device_reference(tmp_path: Path) -> None:
    crypttab = _disks(tmp_path, {"etc/crypttab": _CRYPTTAB})["crypttab"]
    assert crypttab == [
        {
            "name": "cryptdata",
            "device": "PARTUUID=0a1b2c3d-02",
            "reference": {"kind": "partuuid", "value": "0a1b2c3d-02"},
            "key_file": "none",
            "options": "luks,discard",
        },
        {
            "name": "swap",
            "device": "/dev/sdc2",
            "reference": {"kind": "path", "value": "/dev/sdc2"},
            "key_file": None,
            "options": None,
        },
    ]


@pytest.mark.os_agnostic
def test_no_crypttab_records_none_and_a_comment_only_crypttab_records_an_empty_list(tmp_path: Path) -> None:
    assert _disks(tmp_path / "a", {})["crypttab"] is None
    assert _disks(tmp_path / "b", {"etc/crypttab": "# nothing here\n\n"})["crypttab"] == []


@pytest.mark.os_agnostic
def test_a_line_with_one_field_is_recorded_as_an_error(tmp_path: Path) -> None:
    fstab = _disks(tmp_path, {"etc/fstab": "# c\n/dev/sdb1\n"})["fstab"]
    assert fstab == [{"error": "line 2: 1 field(s), an entry needs at least 2"}]


@pytest.mark.os_agnostic
def test_a_lower_case_tag_is_not_a_tag(tmp_path: Path) -> None:
    fstab = _disks(tmp_path, {"etc/fstab": "uuid=0a1b /mnt/x ext4\n"})["fstab"]
    assert fstab == [
        {
            "spec": "uuid=0a1b",
            "reference": {"kind": "other", "value": "uuid=0a1b"},
            "target": "/mnt/x",
            "type": "ext4",
            "options": None,
        }
    ]


def _with_fstab(*lines: str) -> JsonObject:
    entries: list[JsonValue] = [
        {"spec": spec, "reference": {"kind": "path", "value": spec}, "target": target, "type": "ext4", "options": None}
        for spec, target in (line.split() for line in lines)
    ]
    return {"meta": {"schema_version": 5}, "disks": {"fstab": entries}}


@pytest.mark.os_agnostic
def test_a_new_fstab_line_differs_in_its_own_rows_only() -> None:
    old = _with_fstab("/dev/sda1 /", "/dev/sdb1 /mnt/data")
    new = _with_fstab("/dev/sdc1 /boot", "/dev/sda1 /", "/dev/sdb1 /mnt/data")
    differing = compare_readings(old, new).differences()
    assert differing
    assert all(path.startswith("disks.fstab[=/boot]") for path in differing)


@pytest.mark.os_agnostic
def test_a_quoted_tag_value_is_recorded_without_its_quotes(tmp_path: Path) -> None:
    """fstab(5) writes a label with a space as LABEL="foo\\040bar"; the label is foo bar."""
    fstab = _disks(tmp_path, {"etc/fstab": 'LABEL="foo\\040bar" /mnt/x ext4\n'})["fstab"]
    assert isinstance(fstab, list)
    entry = fstab[0]
    assert isinstance(entry, dict)
    assert entry["spec"] == 'LABEL="foo bar"'
    assert entry["reference"] == {"kind": "label", "value": "foo bar"}


# --- credentials a network mount names inline -------------------------------------------------

#: Every password a fixture plants, spelled as planted (a URL password may hold ``@``).
_SECRETS = (
    "Zq9xpw",
    "Zq9x@pw",
    "Kp7wpw",
    "Mv3rpw",
    "Ht5ypw",
    "Wd2epw",
    "Bn4kpw",
    "Fg6tpw",
    "Lc8upw",
    "Wd5hpw",
    "Ty2spw",
)


def _never_leaks(rows: JsonValue) -> None:
    text = json.dumps(rows)
    assert not [secret for secret in _SECRETS if secret in text]


@pytest.mark.os_agnostic
def test_a_cifs_password_never_appears_in_the_reading(tmp_path: Path) -> None:
    line = "//server/share /mnt/s cifs username=alice,password=Zq9xpw,,Kp7wpw,uid=1000 0 0\n"
    fstab = _disks(tmp_path, {"etc/fstab": line})["fstab"]
    assert fstab == [
        {
            "spec": "//server/share",
            "reference": {"kind": "other", "value": "//server/share"},
            "target": "/mnt/s",
            "type": "cifs",
            "options": "username=alice,password=<redacted>,uid=1000",
        }
    ]
    _never_leaks(fstab)


@pytest.mark.os_agnostic
def test_a_password_inside_a_user_option_or_a_url_is_redacted(tmp_path: Path) -> None:
    fstab_text = (
        "//server/a /mnt/a cifs username=alice%Zq9xpw,Pass=Kp7wpw 0 0\n"
        "ftp://bob:Mv3rpw@ftp.example.test/ /mnt/ftp fuse.curlftpfs user=bob:Ht5ypw,noauto 0 0\n"
    )
    fstab = _disks(tmp_path, {"etc/fstab": fstab_text})["fstab"]
    assert isinstance(fstab, list)
    rows = [row for row in fstab if isinstance(row, dict)]
    assert [row["options"] for row in rows] == [
        "username=alice%<redacted>,Pass=<redacted>",
        "user=bob:<redacted>,noauto",
    ]
    assert rows[1]["spec"] == "ftp://bob:<redacted>@ftp.example.test/"
    assert rows[1]["reference"] == {"kind": "other", "value": "ftp://bob:<redacted>@ftp.example.test/"}
    _never_leaks(fstab)


@pytest.mark.os_agnostic
def test_crypttab_options_and_a_short_line_never_carry_a_password(tmp_path: Path) -> None:
    files = {
        "etc/fstab": "password=Wd2epw\n",
        "etc/crypttab": "cryptdata /dev/sdc1 none luks,password=Zq9xpw\n",
    }
    disks = _disks(tmp_path, files)
    assert disks["fstab"] == [{"error": "line 1: 1 field(s), an entry needs at least 2"}]
    crypttab = disks["crypttab"]
    assert isinstance(crypttab, list)
    assert crypttab[0] == {
        "name": "cryptdata",
        "device": "/dev/sdc1",
        "reference": {"kind": "path", "value": "/dev/sdc1"},
        "key_file": "none",
        "options": "luks,password=<redacted>",
    }
    _never_leaks([disks["fstab"], crypttab])


@pytest.mark.os_agnostic
def test_prefixed_urls_mixed_separators_and_proxy_credentials_are_redacted(tmp_path: Path) -> None:
    fstab_text = (
        "curlftpfs#ftp://bob:Zq9x@pw/x@ftp.example.test/ /mnt/a fuse proxy_user=carol:Kp7wpw,proxy_pass=Mv3rpw 0 0\n"
        "ftp.example.test /mnt/b fuse.curlftpfs user=bob:Bn4kpw%Fg6tpw,ProxyPassword=Lc8upw 0 0\n"
    )
    fstab = _disks(tmp_path, {"etc/fstab": fstab_text})["fstab"]
    assert isinstance(fstab, list)
    rows = [row for row in fstab if isinstance(row, dict)]
    assert rows[0]["spec"] == "curlftpfs#ftp://bob:<redacted>@ftp.example.test/"
    assert [row["options"] for row in rows] == [
        "proxy_user=carol:<redacted>,proxy_pass=<redacted>",
        "user=bob:<redacted>,ProxyPassword=<redacted>",
    ]
    _never_leaks(fstab)


@pytest.mark.os_agnostic
def test_a_url_whose_user_name_holds_an_at_sign_still_has_its_password_redacted(tmp_path: Path) -> None:
    fstab_text = (
        "ftp://bob@example.test:Wd5hpw@ftp.example.test/ /mnt/a fuse.curlftpfs defaults 0 0\n"
        "curlftpfs#ftp://bob@example.test:Ty2spw@x@ftp.example.test/ /mnt/b fuse defaults 0 0\n"
    )
    fstab = _disks(tmp_path, {"etc/fstab": fstab_text})["fstab"]
    assert isinstance(fstab, list)
    rows = [row for row in fstab if isinstance(row, dict)]
    assert [row["spec"] for row in rows] == [
        "ftp://bob@example.test:<redacted>@ftp.example.test/",
        "curlftpfs#ftp://bob@example.test:<redacted>@ftp.example.test/",
    ]
    _never_leaks(fstab)
