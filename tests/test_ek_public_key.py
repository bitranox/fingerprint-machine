"""The TPM endorsement key's public key hash: one value both operating systems agree on."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from json_shapes import json_object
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


def _expected_sha256() -> str:
    """Computed here from the planted key, not by the code under test."""
    der = ek_rsa_public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
    return hashlib.sha256(der).hexdigest().upper()


def _windows_reading(endorsement: JsonValue | None) -> JsonObject:
    document = machine_document()
    if endorsement is not None:
        json_object(document["registry"])[_ENDORSEMENT] = endorsement
    recorded = FixtureSources(document)
    sources = WindowsSources(platform=recorded, registry=recorded, cpuid=recorded)
    result = CliRunner().invoke(
        cli, ["collect", "--json", "--section", "security"], obj=lambda: build_testing(sources=sources)
    )
    assert result.exit_code == 0, result.stdout
    return json_object(json.loads(result.stdout))


def _windows_row(endorsement: JsonValue | None) -> JsonValue:
    return json_object(json_object(_windows_reading(endorsement)["data"])["security"])["ek_public_key"]


def _linux_row(tmp_path: Path, guest: Guest, tpm_nv: dict[str, JsonValue]) -> JsonValue:
    root = write_system_tree(write_linux_tree(tmp_path), guest)
    source = FixtureLinuxSource(root, {**system_answers(guest), "tpm_nv": tpm_nv})
    return json_object(read_linux_security(LinuxSources(system=source, cpuid=source)))["ek_public_key"]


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
    linux = json_object(_linux_row(tmp_path, Guest.VMWARE, {EK_INDEX: ek_rsa_certificate_der().hex()}))
    assert linux["from"] == "ek certificate 0x01c00002"
    assert linux["sha256"] == json_object(_windows_row(_endorsement()))["sha256"] == _expected_sha256()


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


#: The SubjectPublicKeyInfo algorithm of an RSA key, and RSAES-OAEP in its place: the algorithm the TCG
#: allows for an EK certificate and the one the cryptography library does not know.
_RSA_ENCRYPTION = bytes.fromhex("300d06092a864886f70d0101010500")
_RSAES_OAEP = bytes.fromhex("300d06092a864886f70d0101070500")


def _oaep_ek_certificate_der() -> bytes:
    der = ek_rsa_certificate_der()
    assert der.count(_RSA_ENCRYPTION) == 1
    return der.replace(_RSA_ENCRYPTION, _RSAES_OAEP)


@pytest.mark.os_agnostic
def test_an_ek_key_the_library_does_not_know_costs_only_its_own_row(tmp_path: Path) -> None:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.VMWARE)
    answers: JsonObject = {**system_answers(Guest.VMWARE), "tpm_nv": {EK_INDEX: _oaep_ek_certificate_der().hex()}}
    source = FixtureLinuxSource(root, answers)
    sources = LinuxSources(system=source, cpuid=source)
    result = CliRunner().invoke(cli, ["collect", "--json"], obj=lambda: build_testing(sources=sources))
    assert result.exit_code == 0, repr(result.exception)
    data = json_object(json_object(json.loads(result.stdout))["data"])
    security = json_object(data["security"])
    row = json_object(security["ek_public_key"])
    assert "1.2.840.113549.1.1.7" in str(row["error"])
    # The certificate is recorded in its own row, and the rest of the section and the reading stays.
    certificates = security["ek_certificates"]
    assert isinstance(certificates, list)
    assert "sha256" in json_object(certificates[0])
    assert "error" not in security
    assert "error" not in json_object(data["disks"])


@pytest.mark.os_agnostic
def test_a_certificate_with_an_unknown_key_is_refused_as_a_value_error() -> None:
    with pytest.raises(ValueError, match="key cannot be read"):
        ek_public_key_from_certificate(_oaep_ek_certificate_der())
