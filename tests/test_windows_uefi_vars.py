"""Reading one UEFI variable on Windows: the buffer and error rules, the recorded form, the real call.

The rules that turn ``GetFirmwareEnvironmentVariableExW``'s answers into a variable, "not defined"
or a refusal run on every OS, through :func:`firmware_variable_from` and a call standing in for
the API. The real call runs only on an elevated Windows host that boots UEFI (the Windows test
stage's host).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.adapters.fixture import FixtureSources
from fingerprint_machine.adapters.windows.firmware import firmware_type
from fingerprint_machine.adapters.windows.platform import PwshpyPlatformSource
from fingerprint_machine.adapters.windows.uefi_vars import (
    CallResult,
    firmware_variable,
    firmware_variable_from,
    system_environment_privilege,
)
from fingerprint_machine.domain.machine_errors import SourceError
from fingerprint_machine.domain.uefi_variables import (
    EFI_GLOBAL_VARIABLE,
    SECURE_BOOT,
    SETUP_MODE,
    FirmwareVariable,
    VariableId,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from fingerprint_machine.domain.json_types import JsonValue

_ABSENT = VariableId("FingerprintMachineAbsent", EFI_GLOBAL_VARIABLE)
_SECURE_BOOT_KEY = f"SecureBoot-{EFI_GLOBAL_VARIABLE}"

# The Windows errors the API answers, measured on an elevated UEFI Windows 11 guest.
_INVALID_FUNCTION = 1
_INSUFFICIENT_BUFFER = 122
_ENVVAR_NOT_FOUND = 203
_PRIVILEGE_NOT_HELD = 1314


class _Firmware:
    """A stand-in for the API: holds one variable (or an error) and records each buffer size asked."""

    def __init__(self, *, data: bytes = b"", attributes: int = 0x06, error: int = 0) -> None:
        self.data, self.attributes, self.error = data, attributes, error
        self.sizes: list[int] = []

    def __call__(self, size: int) -> CallResult:
        self.sizes.append(size)
        if self.error:
            return CallResult(written=0, error=self.error, attributes=0, data=b"")
        if len(self.data) > size:
            return CallResult(written=0, error=_INSUFFICIENT_BUFFER, attributes=0, data=b"")
        return CallResult(written=len(self.data), error=0, attributes=self.attributes, data=self.data)


def _refused(call: Callable[[], object], text: str) -> None:
    with pytest.raises(SourceError, match=text):
        call()


# The rules, on every OS --------------------------------------------------------------------------


@pytest.mark.os_agnostic
def test_a_variable_that_fits_the_first_buffer_comes_back_with_its_attributes() -> None:
    firmware = _Firmware(data=b"\x01", attributes=0x06)
    assert firmware_variable_from("SecureBoot", firmware) == FirmwareVariable(0x06, b"\x01")
    assert firmware.sizes == [4096]


@pytest.mark.os_agnostic
def test_a_variable_the_firmware_does_not_define_is_none() -> None:
    assert firmware_variable_from("Absent", _Firmware(error=_ENVVAR_NOT_FOUND)) is None


@pytest.mark.os_agnostic
def test_a_short_buffer_is_doubled_until_the_variable_fits() -> None:
    firmware = _Firmware(data=bytes(6133), attributes=0x27)
    assert firmware_variable_from("db", firmware) == FirmwareVariable(0x27, bytes(6133))
    assert firmware.sizes == [4096, 8192]


@pytest.mark.os_agnostic
def test_a_variable_larger_than_one_mib_is_refused_not_truncated() -> None:
    firmware = _Firmware(data=bytes((1 << 20) + 1))
    _refused(lambda: firmware_variable_from("dbx", firmware), r"dbx is larger than 1048576 bytes")
    assert firmware.sizes[-1] == 1 << 20


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("error", "text"),
    [
        (_PRIVILEGE_NOT_HELD, r"SecureBoot: SeSystemEnvironmentPrivilege is not held \(run elevated\)"),
        (_INVALID_FUNCTION, r"SecureBoot: the firmware is not UEFI"),
        (87, r"GetFirmwareEnvironmentVariableExW\(SecureBoot\) failed, Windows error 87"),
        (0, r"GetFirmwareEnvironmentVariableExW\(SecureBoot\) failed, Windows error 0"),
    ],
)
def test_any_other_failure_is_a_refusal_naming_the_variable(error: int, text: str) -> None:
    _refused(lambda: firmware_variable_from("SecureBoot", _Firmware(error=error)), text)


@pytest.mark.os_posix
def test_a_variable_cannot_be_asked_off_windows() -> None:
    _refused(lambda: firmware_variable("SecureBoot", EFI_GLOBAL_VARIABLE), "UEFI variables need Windows")


@pytest.mark.os_posix
def test_the_privilege_cannot_be_enabled_off_windows() -> None:
    def enter() -> None:
        with system_environment_privilege():
            pass

    _refused(enter, "UEFI variables need Windows")


@pytest.mark.os_posix
def test_the_production_platform_source_asks_the_uefi_adapter() -> None:
    _refused(lambda: PwshpyPlatformSource().firmware_variable(SECURE_BOOT), "UEFI variables need Windows")


# The recorded form ------------------------------------------------------------------------------


def _recorded(block: JsonValue) -> FixtureSources:
    return FixtureSources({"uefi_variables": block})


@pytest.mark.os_agnostic
def test_a_recorded_variable_comes_back_as_recorded() -> None:
    recorded = _recorded({_SECURE_BOOT_KEY: {"attributes": 6, "hex": "01"}})
    assert recorded.firmware_variable(SECURE_BOOT) == FirmwareVariable(6, b"\x01")


@pytest.mark.os_agnostic
def test_a_recorded_error_is_raised_with_its_text() -> None:
    recorded = _recorded({_SECURE_BOOT_KEY: {"error": "run elevated"}})
    _refused(lambda: recorded.firmware_variable(SECURE_BOOT), "^run elevated$")


@pytest.mark.os_agnostic
def test_a_variable_the_block_lacks_is_one_the_firmware_does_not_define() -> None:
    assert _recorded({_SECURE_BOOT_KEY: {"attributes": 6, "hex": "01"}}).firmware_variable(SETUP_MODE) is None


@pytest.mark.os_agnostic
def test_a_document_without_the_block_did_not_record_uefi_variables() -> None:
    _refused(lambda: FixtureSources({}).firmware_variable(SECURE_BOOT), "^uefi_variables: not recorded$")


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "entry",
    [{"attributes": "6", "hex": "01"}, {"attributes": 6}, {"hex": "01"}, {"attributes": True, "hex": "01"}, "01", None],
)
def test_a_malformed_entry_refuses_that_variable_only(entry: JsonValue) -> None:
    recorded = _recorded({_SECURE_BOOT_KEY: entry, f"SetupMode-{EFI_GLOBAL_VARIABLE}": {"attributes": 6, "hex": "00"}})
    _refused(lambda: recorded.firmware_variable(SECURE_BOOT), f"^uefi_variables.{_SECURE_BOOT_KEY}: not a recorded")
    assert recorded.firmware_variable(SETUP_MODE) == FirmwareVariable(6, b"\x00")


@pytest.mark.os_agnostic
@pytest.mark.parametrize("block", [None, [], "x", 5])
def test_a_block_that_is_not_an_object_is_refused_at_construction(block: JsonValue) -> None:
    _refused(lambda: _recorded(block), "^uefi_variables: not recorded$")


# The real call, on an elevated UEFI Windows host -------------------------------------------------


@pytest.fixture
def uefi_windows() -> Iterator[None]:
    """Skip unless this Windows host boots UEFI (a BIOS host has no variables to ask)."""
    if firmware_type() != "UEFI":
        pytest.skip("this Windows host does not boot UEFI")
    yield


@pytest.mark.os_windows
@pytest.mark.usefixtures("uefi_windows")
def test_secure_boot_reads_as_one_runtime_byte_on_this_windows_host() -> None:
    found = firmware_variable("SecureBoot", EFI_GLOBAL_VARIABLE)
    assert found is not None
    assert len(found.data) == 1
    assert found.attributes & 0x06 == 0x06


@pytest.mark.os_windows
@pytest.mark.usefixtures("uefi_windows")
def test_a_variable_the_firmware_lacks_is_none_on_this_windows_host() -> None:
    assert firmware_variable(_ABSENT.name, _ABSENT.guid) is None
