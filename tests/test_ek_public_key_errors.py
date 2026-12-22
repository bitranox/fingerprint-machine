"""What the reading says when the endorsement key is there and cannot be read or decoded."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from linux_builder import write_linux_tree
from linux_system_tree import Guest, system_answers, write_system_tree
from machine_builder import ek_bcrypt_blob

from fingerprint_machine.adapters.fixture import FixtureLinuxSource
from fingerprint_machine.application.linux_security import read_linux_security
from fingerprint_machine.application.machine_ports import LinuxSources
from fingerprint_machine.domain.ek_public_key import ek_public_key_from_bcrypt_blob
from fingerprint_machine.domain.tpm2 import TpmResponseError

if TYPE_CHECKING:
    from pathlib import Path

#: The byte counts of the header and of the synthetic key's exponent and modulus.
_HEADER_SIZE = 24
_WHOLE_SIZE = _HEADER_SIZE + 3 + 256


class _RefusingTpm(FixtureLinuxSource):
    """A recorded machine whose TPM answers every read with TPM_RC_FAILURE."""

    def tpm_nv_read(self, index: int) -> bytes:
        raise TpmResponseError(0x101)


@pytest.mark.os_agnostic
def test_a_tpm_that_refuses_the_read_is_an_error_not_a_missing_key(tmp_path: Path) -> None:
    root = write_system_tree(write_linux_tree(tmp_path), Guest.VMWARE)
    source = _RefusingTpm(root, system_answers(Guest.VMWARE))
    security = read_linux_security(LinuxSources(system=source, cpuid=source))
    assert isinstance(security, dict)
    row = security["ek_public_key"]
    assert isinstance(row, dict)
    assert "present" not in row
    assert "TPM response code 0x00000101" in str(row["error"])


@pytest.mark.os_agnostic
@pytest.mark.parametrize("size", [0, _HEADER_SIZE - 1])
def test_a_blob_shorter_than_its_header_is_refused_by_size(size: int) -> None:
    with pytest.raises(ValueError, match=f"of {size} bytes is shorter than its header"):
        ek_public_key_from_bcrypt_blob(ek_bcrypt_blob()[:size])


@pytest.mark.os_agnostic
@pytest.mark.parametrize("size", [_HEADER_SIZE, _WHOLE_SIZE - 1])
def test_a_blob_cut_inside_the_key_is_refused_not_hashed(size: int) -> None:
    """A cut modulus is still a number, so its hash would name a key no TPM holds."""
    with pytest.raises(ValueError, match=f"of {size} bytes, its header names {_WHOLE_SIZE}"):
        ek_public_key_from_bcrypt_blob(ek_bcrypt_blob()[:size])
