"""fstab and crypttab: what each line refers to, recorded so a moved machine shows what changed."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

import pytest
from hypothesis import given
from hypothesis import strategies as st
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_disks import read_linux_disks
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.compare import compare_readings
from fingerprint_machine.domain.mount_credentials import redact_options, redact_spec
from fingerprint_machine.domain.schema import SCHEMA_VERSION

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_META: JsonObject = {"schema_version": SCHEMA_VERSION}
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
    assert fstab == [{"line": 2, "error": "1 field(s), an entry needs at least 2"}]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("name", ["fstab", "crypttab"])
def test_a_comment_above_a_line_with_one_field_is_no_difference(tmp_path: Path, name: str) -> None:
    old: JsonObject = {"meta": _META, "disks": _disks(tmp_path / "a", {f"etc/{name}": "bad\n"})}
    new: JsonObject = {"meta": _META, "disks": _disks(tmp_path / "b", {f"etc/{name}": "# c\nbad\n"})}
    assert [path for path in compare_readings(old, new).differences() if name in path] == []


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
    return {"meta": _META, "disks": {"fstab": entries}}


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
    assert disks["fstab"] == [{"line": 1, "error": "1 field(s), an entry needs at least 2"}]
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


def _redacted_fstab_row(tmp_path: Path, spec: str, options: str = "defaults") -> JsonObject:
    fstab = _disks(tmp_path, {"etc/fstab": f"{spec} /mnt/a fuse {options} 0 0\n"})["fstab"]
    assert isinstance(fstab, list)
    row = fstab[0]
    assert isinstance(row, dict)
    return row


#: A source that carries a login, and what a reading keeps of it.
_SOURCES_WITH_A_LOGIN = (
    ("curlftpfs#bob:Zq9xpw@ftp.example.test", "curlftpfs#bob:<redacted>@ftp.example.test"),
    ("bob:Zq9xpw@ftp.example.test", "bob:<redacted>@ftp.example.test"),
    ("bob:Zq9x@pw/Kp7wpw@ftp.example.test/pub", "bob:<redacted>@ftp.example.test/pub"),
    ("bob:/Zq9xpw@ftp.example.test", "bob:<redacted>@ftp.example.test"),
    ("bob:Zq9xpw#x:Kp7wpw@ftp.example.test", "bob:<redacted>@ftp.example.test"),
    ("bob@example.test:Zq9xpw@ftp.example.test", "bob@example.test:<redacted>@ftp.example.test"),
    ("curlftpfs#bob@example.test:/Zq9xpw@ftp.example.test", "curlftpfs#bob@example.test:<redacted>@ftp.example.test"),
    ("//bob:Zq9xpw@srv/share", "//bob:<redacted>@srv/share"),
    ("//bob:Zq9x@pw/Kp7wpw@srv/share", "//bob:<redacted>@srv/share"),
    ("bob:a://b:Zq9xpw@ftp.example.test", "bob:<redacted>@ftp.example.test"),
    ("//bob:a://b:Zq9xpw@srv/share", "//bob:<redacted>@srv/share"),
    ("curlftpfs#bob:a://b:Zq9xpw@ftp.example.test", "curlftpfs#bob:<redacted>@ftp.example.test"),
    ("curlftpfs#ftp://bob:a://b:Zq9xpw@ftp.example.test", "curlftpfs#ftp://bob:<redacted>@ftp.example.test"),
    ("pub/x?next=ftp://bob:Zq9xpw@ftp.example.test", "pub/x?next=ftp://bob:<redacted>@ftp.example.test"),
    ("https://dav.example.test/pub?access_token=Zq9xpw", "https://dav.example.test/pub?access_token=<redacted>"),
)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("spec", "kept"), _SOURCES_WITH_A_LOGIN)
def test_a_login_in_a_source_is_redacted_with_and_without_a_scheme(tmp_path: Path, spec: str, kept: str) -> None:
    row = _redacted_fstab_row(tmp_path, spec)
    assert row["spec"] == kept
    assert row["reference"] == {"kind": "other", "value": kept}
    _never_leaks(row)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "spec",
    [
        "bob@files.example.test:/srv/data",
        "bob@files.example.test:/srv/a@b:c",
        "bob@files.example.test:/srv/a:b@c",
        "sshfs#bob@files.example.test:/srv/a@b",
        "nas.example.test:/export",
        "[fe80::1]:/export",
        "[fe80::1%eth0]:/export/a@b",
        "bob@[2001:db8::1]:/srv/a@b",
        "UUID=0a1b2c3d-0000-4000-8000-000000000001",
        "LABEL=data",
        "LABEL=data:a@b",
        "/dev/disk/by-path/pci-0000:00:1f.2-ata-1@x",
        "//server/share",
        "tank/data@snap",
    ],
)
def test_a_source_without_a_login_stays_readable(tmp_path: Path, spec: str) -> None:
    assert _redacted_fstab_row(tmp_path, spec)["spec"] == spec


#: An options field that carries a password, and what a reading keeps of it.
_OPTIONS_WITH_A_PASSWORD = (
    ("key=passphrase:passphrase_passwd=Zq9xpw,noauto", "key=passphrase:passphrase_passwd=<redacted>,noauto"),
    ("proxy=http://bob:Zq9xpw@p.example.test:3128,ro", "proxy=http://bob:<redacted>@p.example.test:3128,ro"),
    ("proxy=http://bob:Zq9x@pw/Kp7wpw@p.example.test:3128", "proxy=http://bob:<redacted>@p.example.test:3128"),
    ("proxy=http://bob:Zq9xpw,,Kp7wpw@p.example.test,ro", "proxy=http://bob:<redacted>@p.example.test,ro"),
    ("proxy=bob:Zq9xpw@p.example.test:3128", "proxy=bob:<redacted>@p.example.test:3128"),
    ("token=Zq9xpw,ro", "token=<redacted>,ro"),
    ("username=al%Zq9xpw,,Kp7wpw,uid=0", "username=al%<redacted>,uid=0"),
    ("user=al:Zq9xpw,,Kp7wpw,uid=0", "user=al:<redacted>,uid=0"),
    ("user=bob:Zq9xpwpass=xyz,ro", "user=bob:<redacted>,ro"),
    ("user=bob%Zq9xpwsecret=xyz,ro", "user=bob%<redacted>,ro"),
    ("user=x,,password=Zq9xpw:Kp7wpw,ro", "user=x,,password=<redacted>,ro"),
    ("proxy=bob:a://b:Zq9xpw@p.example.test,ro", "proxy=bob:<redacted>@p.example.test,ro"),
    ("/a:b=bob:Zq9xpw@p.example.test,ro", "/a:b=bob:<redacted>@p.example.test,ro"),
    ("ftp://bob:Zq9xpw=x@p.example.test,ro", "ftp://bob:<redacted>@p.example.test,ro"),
    ("noauto,,password=Zq9xpw,uid=0", "noauto,,password=<redacted>,uid=0"),
    ("smbpwd=Zq9xpw,ro", "smbpwd=<redacted>,ro"),
    ("name=admin,secret=Zq9xpw,_netdev", "name=admin,secret=<redacted>,_netdev"),
    (
        "luks,pkcs11-uri=pkcs11:token=card;object=disk?pin-value=Zq9xpw,discard",
        "luks,pkcs11-uri=pkcs11:token=card;object=disk?pin-value=<redacted>,discard",
    ),
)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("options", "kept"), _OPTIONS_WITH_A_PASSWORD)
def test_a_password_in_an_option_is_redacted_in_both_files(tmp_path: Path, options: str, kept: str) -> None:
    files = {
        "etc/fstab": f"//server/share /mnt/a cifs {options} 0 0\n",
        "etc/crypttab": f"cryptdata /dev/sdc1 none {options}\n",
    }
    disks = _disks(tmp_path, files)
    for table in (disks["fstab"], disks["crypttab"]):
        assert isinstance(table, list)
        row = table[0]
        assert isinstance(row, dict)
        assert row["options"] == kept
    _never_leaks([disks["fstab"], disks["crypttab"]])


#: Password text, weighted towards the pieces that could be read as the start of something else.
_PASSWORD_PIECES = ("a://b:", "://", "//", ":", "@", "%", "=", "pass=", "user=", "#", ";", ",")
_PASSWORD = st.lists(st.sampled_from(_PASSWORD_PIECES) | st.text(max_size=3)).map("".join)
_LOGIN_PREFIX = st.sampled_from(["", "//", "curlftpfs#", "ftp://", "curlftpfs#ftp://"])
_USER_NAME = st.text("abcdefghijklmnopqrstuvwxyz", min_size=1)


@pytest.mark.os_agnostic
@given(prefix=_LOGIN_PREFIX, user=_USER_NAME, password=_PASSWORD)
def test_no_part_of_a_login_password_is_shown_whatever_it_holds(prefix: str, user: str, password: str) -> None:
    if password.startswith("//") and not prefix.endswith("//"):
        password = f"x{password}"  # "bob://..." reads as an address with the scheme "bob", which stays readable
    kept = f"{prefix}{user}:<redacted>@ftp.example.test"
    assert redact_spec(f"{prefix}{user}:{password}@ftp.example.test") == kept
    doubled = password.replace(",", ",,")
    assert redact_options(f"proxy={prefix}{user}:{doubled}@ftp.example.test,ro") == f"proxy={kept},ro"


@pytest.mark.os_agnostic
@given(separator=st.sampled_from([":", "%"]), user=_USER_NAME, password=_PASSWORD)
def test_no_part_of_a_password_behind_a_user_name_is_shown_whatever_it_holds(
    separator: str, user: str, password: str
) -> None:
    doubled = password.replace(",", ",,")
    assert redact_options(f"user={user}{separator}{doubled},ro") == f"user={user}{separator}<redacted>,ro"


@pytest.mark.os_agnostic
def test_a_machine_without_an_fstab_records_none_and_an_empty_one_no_mounts(tmp_path: Path) -> None:
    """No file and a file that mounts nothing are two different machines."""
    assert _disks(tmp_path / "without", {})["fstab"] is None
    assert _disks(tmp_path / "empty", {"etc/fstab": "# nothing mounted here\n"})["fstab"] == []


@pytest.mark.os_agnostic
def test_a_login_in_a_crypttab_device_is_redacted(tmp_path: Path) -> None:
    crypttab = _disks(tmp_path, {"etc/crypttab": "cryptdata bob:Zq9xpw@disk.example.test none luks\n"})["crypttab"]
    assert isinstance(crypttab, list)
    row = crypttab[0]
    assert isinstance(row, dict)
    assert row["device"] == "bob:<redacted>@disk.example.test"
    _never_leaks(crypttab)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "options",
    [
        "uid=0,gid=0,x-systemd.device-timeout=10",
        "luks,keyscript=/lib/cryptsetup/scripts/decrypt_keyctl,token-timeout=10",
        "subvol=@home,compress=zstd:3",
        "user,noauto,username=alice",
        "lowerdir=/a:/b@c,upperdir=/u",
        "luks,pkcs11-uri=pkcs11:token=card;object=disk",
        "a,,b,,,c",
    ],
)
def test_ordinary_options_stay_readable(tmp_path: Path, options: str) -> None:
    assert _redacted_fstab_row(tmp_path, "/dev/sdb1", options)["options"] == options


@pytest.mark.os_agnostic
@pytest.mark.parametrize("unit", ["a", "a:", "://a:", "a@", "user=", ",,user=", "x=", ":x", "a,,"])
def test_a_long_field_is_redacted_in_linear_time(unit: str) -> None:
    text = unit * (400_000 // len(unit))
    started = time.perf_counter()
    redact_options(text)
    redact_spec(text)
    # A quadratic scan of this length runs for minutes; the linear one takes well under a second.
    assert time.perf_counter() - started < 10
