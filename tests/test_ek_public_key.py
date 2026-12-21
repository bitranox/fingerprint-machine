"""The TPM endorsement key's public key hash: one value both operating systems agree on."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from linux_builder import write_linux_tree
from linux_system_tree import EK_INDEX, Guest, system_answers, write_system_tree
from machine_builder import (
    ek_bcrypt_blob,
    ek_certificate_der,
    ek_rsa_certificate_der,
    ek_rsa_public_key,
    machine_document,
)

from fingerprint_machine.adapters.cli.root import cli
from fingerprint_machine.adapters.fixture import FixtureLinuxSource, FixtureSources
from fingerprint_machine.application.linux_security import read_linux_security
from fingerprint_machine.application.machine_ports import LinuxSources, WindowsSources
from fingerprint_machine.composition import build_testing
from fingerprint_machine.domain.ek_public_key import ek_public_key_from_certificate

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_ENDORSEMENT = r"HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement"


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


def _expected_sha256() -> str:
    """Computed here from the planted key, not by the code under test."""
    der = ek_rsa_public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
    return hashlib.sha256(der).hexdigest().upper()


def _windows_reading(endorsement: JsonValue | None) -> JsonObject:
    document = machine_document()
    if endorsement is not None:
        _obj(document["registry"])[_ENDORSEMENT] = endorsement
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "security"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return _obj(json.loads(result.stdout))


def _windows_row(endorsement: JsonValue | None) -> JsonValue:
    return _obj(_obj(_windows_reading(endorsement)["data"])["security"])["ek_public_key"]


def _linux_row(tmp_path: Path, guest: Guest, tpm_nv: dict[str, JsonValue]) -> JsonValue:
    root = write_system_tree(write_linux_tree(tmp_path), guest)
    source = FixtureLinuxSource(root, {**system_answers(guest), "tpm_nv": tpm_nv})
    return _obj(read_linux_security(LinuxSources(system=source, cpuid=source)))["ek_public_key"]


def _endorsement(**extra: JsonValue) -> JsonValue:
    return {"values": {"EkPub": {"hex": ek_bcrypt_blob().hex()}, **extra}, "subkeys": []}


@pytest.mark.os_agnostic
def test_windows_ek_hash_is_sha256_of_the_pkcs1_public_key() -> None:
    row = _windows_row(_endorsement())
    assert row == {
        "present": True,
        "algorithm": "rsa",
        "bits": 2048,
        "sha256": _expected_sha256(),
        "from": "registry EkPub",
    }


@pytest.mark.os_agnostic
def test_linux_ek_hash_from_the_certificate_equals_the_windows_one(tmp_path: Path) -> None:
    linux = _obj(_linux_row(tmp_path, Guest.VMWARE, {EK_INDEX: ek_rsa_certificate_der().hex()}))
    assert linux["from"] == "ek certificate 0x01c00002"
    assert linux["sha256"] == _obj(_windows_row(_endorsement()))["sha256"] == _expected_sha256()


@pytest.mark.os_agnostic
def test_the_endorsement_authorization_never_reaches_the_reading() -> None:
    reading = _windows_reading(_endorsement(EndorsementAuth="SECRET-AUTH"))
    assert "SECRET-AUTH" not in json.dumps(reading)


@pytest.mark.os_agnostic
def test_no_endorsement_key_records_absent() -> None:
    assert _windows_row(None) == {"present": False}


@pytest.mark.os_agnostic
def test_no_tpm_records_absent(tmp_path: Path) -> None:
    assert _linux_row(tmp_path, Guest.KVM, {}) == {"present": False}


@pytest.mark.os_agnostic
def test_a_tpm_without_an_rsa_ek_certificate_records_absent(tmp_path: Path) -> None:
    assert _linux_row(tmp_path, Guest.VMWARE, {}) == {"present": False}


@pytest.mark.os_agnostic
def test_an_ecc_certificate_is_refused_not_hashed() -> None:
    with pytest.raises(ValueError, match="not RSA"):
        ek_public_key_from_certificate(ek_certificate_der())


@pytest.mark.os_agnostic
def test_without_a_tpm_in_sysfs_no_nv_index_is_read(tmp_path: Path) -> None:
    """No TPM device: the reader must not ask one, even if an answer were there to be had."""
    assert _linux_row(tmp_path, Guest.KVM, {EK_INDEX: ek_rsa_certificate_der().hex()}) == {"present": False}
