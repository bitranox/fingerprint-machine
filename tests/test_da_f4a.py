"""Typed records and enums behind SMBIOS, CPUID and the UEFI variables keep the reading unchanged.

Each closed set of strings the decoders used to pass around (an entry point anchor, a CPUID
register name, a UEFI variable name and its vendor GUID) is now an enum, and the decoded CPUID
view is a record. These tests pin that every enum covers its table, and that the JSON each
record writes is the same, key for key and in the same order, as the dicts it replaces.
"""

from __future__ import annotations

import json
import struct
from typing import TYPE_CHECKING

import pytest
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.guard import guarded
from fingerprint_machine.application.linux_platform import read_linux_platform
from fingerprint_machine.application.linux_security import read_linux_security
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.cpuid import (
    CpuidDecoded,
    CpuidQuery,
    CpuidRegister,
    CpuidRegs,
    HypervisorLeaf,
    decode_cpuid,
)
from fingerprint_machine.domain.efivars import EFI_GLOBAL, SHIM_LOCK, VARIABLE_GUIDS, EfiVariable, efivar_path
from fingerprint_machine.domain.machine_errors import SourceError
from fingerprint_machine.domain.smbios import SmbiosStructure
from fingerprint_machine.domain.smbios_entry import EntryPointAnchor, decode_smbios_entry_point

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue


def _obj(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict), value
    return value


# --- SMBIOS field readers -------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_smbios_word_dword_qword_read_little_endian_and_stop_at_the_formatted_end() -> None:
    formatted = bytes(range(1, 13))
    s = SmbiosStructure(type=1, handle=0, formatted=formatted, strings=())
    assert s.word(10) == struct.unpack_from("<H", formatted, 10)[0]
    assert s.dword(8) == struct.unpack_from("<I", formatted, 8)[0]
    assert s.qword(4) == struct.unpack_from("<Q", formatted, 4)[0]
    # One byte short of each width: absent, not an error.
    assert (s.word(11), s.dword(9), s.qword(5)) == (None, None, None)


# --- SMBIOS entry point anchor --------------------------------------------------------------


def _sm3() -> bytes:
    return b"_SM3_" + bytes([0, 24, 3, 6, 0, 1, 0]) + struct.pack("<IQ", 100, 0x1000)


def _sm2() -> bytes:
    return struct.pack("<4sBBBBHB5s5sBHIHB", b"_SM_", 0, 31, 2, 8, 0, 0, b"\0" * 5, b"_DMI_", 0, 200, 0xF0000, 9, 0x28)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("raw", "anchor", "expected"),
    [
        (
            _sm3(),
            EntryPointAnchor.SM3,
            '{"anchor": "_SM3_", "version": "3.6", "docrev": 0, "table_length": 100, '
            '"table_address": "0x00001000", "structure_count": null}',
        ),
        (
            _sm2(),
            EntryPointAnchor.SM2,
            '{"anchor": "_SM_", "version": "2.8", "docrev": 0, "table_length": 200, '
            '"table_address": "0x000f0000", "structure_count": 9}',
        ),
    ],
)
def test_entry_point_anchor_is_an_enum_and_its_json_is_unchanged(
    raw: bytes, anchor: EntryPointAnchor, expected: str
) -> None:
    entry = decode_smbios_entry_point(raw)
    assert entry.anchor == anchor
    written = entry.as_json()["anchor"]
    assert type(written) is str
    assert json.dumps(entry.as_json()) == expected


@pytest.mark.os_agnostic
def test_a_truncated_entry_point_names_its_anchor_as_text() -> None:
    with pytest.raises(ValueError, match=r"^_SM3_ entry point is 10 bytes, shorter than its 24$"):
        decode_smbios_entry_point(_sm3()[:10])
    with pytest.raises(ValueError, match=r"^_SM_ entry point is 4 bytes, shorter than its 31$"):
        decode_smbios_entry_point(b"_SM_")


# --- CPUID ----------------------------------------------------------------------------------


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("register", "value"),
    [(CpuidRegister.EAX, 1), (CpuidRegister.EBX, 2), (CpuidRegister.ECX, 3), (CpuidRegister.EDX, 4)],
)
def test_cpuid_regs_read_returns_the_named_register(register: CpuidRegister, value: int) -> None:
    assert CpuidRegs(eax=1, ebx=2, ecx=3, edx=4).read(register) == value


@pytest.mark.os_agnostic
def test_every_feature_word_reads_the_register_its_name_ends_in() -> None:
    # One distinct bit per register, so a word reading the wrong register names the wrong flag.
    answers = {
        CpuidQuery(1): CpuidRegs(eax=0xFFFFFFFF, ebx=0xFFFFFFFF, ecx=1 << 1, edx=1 << 3),
        CpuidQuery(7): CpuidRegs(eax=0xFFFFFFFF, ebx=1 << 3, ecx=1 << 2, edx=1 << 4),
        CpuidQuery(0x80000001): CpuidRegs(eax=0xFFFFFFFF, ebx=0xFFFFFFFF, ecx=1 << 2, edx=1 << 11),
    }
    assert decode_cpuid(answers).as_json()["features"] == {
        "leaf_1_ecx": ["pclmulqdq"],
        "leaf_1_edx": ["pse"],
        "leaf_7_ebx": ["bmi1"],
        "leaf_7_ecx": ["umip"],
        "leaf_7_edx": ["fsrm"],
        "leaf_80000001_ecx": ["svm"],
        "leaf_80000001_edx": ["syscall"],
    }


@pytest.mark.os_agnostic
def test_hypervisor_leaf_json_matches_the_former_dict() -> None:
    leaf = HypervisorLeaf(base=0x40000100, vendor="KVMKVMKVM", max_leaf=0x40000101)
    assert json.dumps(leaf.as_json()) == '{"base": "0x40000100", "vendor": "KVMKVMKVM", "max_leaf": "0x40000101"}'


def _vendor_leaf(vendor: bytes) -> CpuidRegs:
    ebx, edx, ecx = struct.unpack("<III", vendor)
    return CpuidRegs(eax=0x16, ebx=ebx, ecx=ecx, edx=edx)


def _hv_leaf(max_leaf: int, signature: bytes) -> CpuidRegs:
    ebx, ecx, edx = struct.unpack("<III", signature.ljust(12, b"\0"))
    return CpuidRegs(eax=max_leaf, ebx=ebx, ecx=ecx, edx=edx)


_KEYS = (
    "vendor",
    "max_basic_leaf",
    "max_extended_leaf",
    "signature",
    "family",
    "model",
    "stepping",
    "logical_processor_count",
    "brand",
    "features",
    "hypervisor_present_bit",
    "hypervisor_vendor",
    "hypervisors",
)


@pytest.mark.os_agnostic
def test_decoded_cpuid_json_keeps_every_key_in_order_and_value_form() -> None:
    answers = {
        CpuidQuery(0): _vendor_leaf(b"GenuineIntel"),
        CpuidQuery(1): CpuidRegs(eax=0x000306E4, ebx=0x00200800, ecx=1 << 31 | 1, edx=1),
        CpuidQuery(0x80000000): CpuidRegs(eax=0x80000008, ebx=0, ecx=0, edx=0),
        CpuidQuery(0x40000000): _hv_leaf(0x4000000B, b"Microsoft Hv"),
        CpuidQuery(0x40000100): _hv_leaf(0x40000101, b"KVMKVMKVM"),
    }
    decoded = decode_cpuid(answers)
    assert isinstance(decoded, CpuidDecoded)
    assert decoded.hypervisor_vendor == "Microsoft Hv"
    out = decoded.as_json()
    assert tuple(out) == _KEYS
    expected_head = {
        "vendor": "GenuineIntel",
        "max_basic_leaf": "0x00000016",
        "max_extended_leaf": "0x80000008",
        "signature": "0x000306e4",
        "family": 6,
        "model": 62,
        "stepping": 4,
        "logical_processor_count": 32,
        "brand": None,
    }
    assert {k: out[k] for k in expected_head} == expected_head
    features = _obj(out["features"])
    assert features["leaf_1_ecx"] == ["pni", "hypervisor"]
    assert features["leaf_1_edx"] == ["fpu"]
    assert features["leaf_7_ebx"] is None
    assert (out["hypervisor_present_bit"], out["hypervisor_vendor"]) == (True, "Microsoft Hv")
    assert out["hypervisors"] == [
        {"base": "0x40000000", "vendor": "Microsoft Hv", "max_leaf": "0x4000000b"},
        {"base": "0x40000100", "vendor": "KVMKVMKVM", "max_leaf": "0x40000101"},
    ]


@pytest.mark.os_agnostic
def test_decoding_no_answers_leaves_every_field_none() -> None:
    out = decode_cpuid({}).as_json()
    assert tuple(out) == _KEYS
    assert out["features"] == dict.fromkeys(_obj(out["features"]))
    assert all(out[k] is None for k in _KEYS if k not in {"features", "hypervisors"})
    assert out["hypervisors"] == []


class _RefusingCpu:
    """A CPU that cannot be asked at all."""

    def cpuid(self, leaf: int, *, subleaf: int = 0) -> CpuidRegs:
        del leaf, subleaf
        msg = "cpu refused"
        raise SourceError(msg)


def _refuse() -> JsonValue:
    msg = "cpu refused"
    raise SourceError(msg)


@pytest.mark.os_agnostic
def test_a_refusing_cpu_records_the_error_as_guarded_does_and_the_verdict_uses_dmi(tmp_path: Path) -> None:
    source = FixtureLinuxSource(
        write_system_tree(write_linux_tree(tmp_path), Guest.VMWARE), system_answers(Guest.VMWARE)
    )
    platform = _obj(read_linux_platform(LinuxSources(system=source, cpuid=_RefusingCpu())))
    virt = _obj(platform["virtualization"])
    assert virt["cpuid"] == guarded(_refuse)
    assert (virt["kind"], virt["source"]) == ("vmware", "dmi product_name")


# --- UEFI variables -------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_every_efi_variable_has_a_vendor_guid() -> None:
    assert set(VARIABLE_GUIDS) == set(EfiVariable)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("variable", "file_name"),
    [
        (EfiVariable.SECURE_BOOT, f"SecureBoot-{EFI_GLOBAL}"),
        (EfiVariable.SETUP_MODE, f"SetupMode-{EFI_GLOBAL}"),
        (EfiVariable.MOK_SB_STATE_RT, f"MokSBStateRT-{SHIM_LOCK}"),
        (EfiVariable.MOK_LIST_RT, f"MokListRT-{SHIM_LOCK}"),
    ],
)
def test_efi_variable_file_name_and_path(variable: EfiVariable, file_name: str) -> None:
    assert variable.file_name == file_name
    assert efivar_path(variable) == f"/sys/firmware/efi/efivars/{file_name}"


@pytest.mark.os_agnostic
def test_mok_state_is_read_from_the_shim_variable_when_present(tmp_path: Path) -> None:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.VMWARE)
    state = root / f"sys/firmware/efi/efivars/MokSBStateRT-{SHIM_LOCK}"
    state.write_bytes(struct.pack("<I", 0x06) + bytes([1]))
    source = FixtureLinuxSource(root, system_answers(Guest.VMWARE))
    security = _obj(read_linux_security(LinuxSources(system=source, cpuid=source)))
    assert security["mok"] == {"validation_disabled": 1, "mok_list_present": True}
    assert security["secure_boot"] == {"UEFISecureBootEnabled": 1, "SetupMode": 0}
