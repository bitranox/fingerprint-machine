"""One UEFI variable, asked through ``GetFirmwareEnvironmentVariableExW`` with the privilege it needs.

Windows answers a UEFI variable by name and vendor GUID only: there is no documented call that
lists them, so a Windows reading asks the variables it knows by name. The call needs
``SeSystemEnvironmentPrivilege`` held AND enabled. An elevated token holds it, but whether it is
enabled depends on how the process was started (an OpenSSH session's token has it enabled, an
elevated console's has it disabled), so :func:`system_environment_privilege` enables it for the
one call and puts the token back as it found it.

What each answer means was measured on an elevated UEFI Windows 11 guest; the API documentation
names only ``ERROR_INVALID_FUNCTION`` (legacy BIOS firmware):

* ``ERROR_ENVVAR_NOT_FOUND`` (203): the firmware does not define the variable.
* ``ERROR_INSUFFICIENT_BUFFER`` (122): the buffer is too small; the call does not say how large
  the variable is, so the buffer is doubled and the call repeated.
* ``ERROR_PRIVILEGE_NOT_HELD`` (1314): the privilege is disabled (or not held at all).
* ``ERROR_INVALID_PARAMETER`` (87): the GUID text lacks its braces.

The rules that turn an answer into a variable, "not defined" or a refusal are
:func:`firmware_variable_from`, which takes the call as an argument so they run on every OS.

Off Windows :func:`firmware_variable` and :func:`system_environment_privilege` raise
:class:`SourceError`; the module still imports.

Contents:
    * :class:`CallResult` - what one call of the API answered.
    * :data:`VariableCall` - one call of the API with a buffer of a given size.
    * :func:`firmware_variable_from` - one variable from a call: the buffer and error rules.
    * :func:`system_environment_privilege` - ``SeSystemEnvironmentPrivilege`` enabled, then restored.
    * :func:`firmware_variable` - one variable of this machine.
"""

from __future__ import annotations

import contextlib
import ctypes
import sys
from typing import TYPE_CHECKING, Final, NamedTuple

from ...domain.machine_errors import SourceError
from ...domain.uefi_variables import FirmwareVariable

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

_START_BUFFER: Final = 4096
# The largest variable read whole; a key database runs to tens of KiB. A variable past this is
# refused rather than truncated, so a reading never records half of one.
MAX_VARIABLE_BYTES: Final = 1 << 20

_ERROR_INVALID_FUNCTION: Final = 1
_ERROR_INSUFFICIENT_BUFFER: Final = 122
_ERROR_ENVVAR_NOT_FOUND: Final = 203
_ERROR_NOT_ALL_ASSIGNED: Final = 1300
_ERROR_PRIVILEGE_NOT_HELD: Final = 1314

_TOKEN_ADJUST_PRIVILEGES: Final = 0x20
_TOKEN_QUERY: Final = 0x08
_SE_PRIVILEGE_ENABLED: Final = 0x02
# AdjustTokenPrivileges' DisableAllPrivileges, a Win32 BOOL: FALSE changes only the privileges named.
_ADJUST_ONLY_THESE: Final = 0
_SE_SYSTEM_ENVIRONMENT_NAME: Final = "SeSystemEnvironmentPrivilege"


class CallResult(NamedTuple):
    """What one ``GetFirmwareEnvironmentVariableExW`` call answered.

    Attributes:
        written: the bytes stored, 0 when the call failed.
        error: ``GetLastError`` after a failed call, 0 after a successful one.
        attributes: the variable's attribute bits.
        data: the bytes stored.
    """

    written: int
    error: int
    attributes: int
    data: bytes


#: One call of the API with a buffer of the given size.
type VariableCall = Callable[[int], CallResult]


# Fixed-width fields as winnt.h declares them (DWORD = 32 bits, LONG = 32 bits): ctypes.wintypes'
# DWORD and LONG are c_ulong and c_long, 8 bytes off Windows, so a structure declared with them
# would have another layout wherever this module is imported for a test.
class _Luid(ctypes.Structure):
    _fields_ = (("low_part", ctypes.c_uint32), ("high_part", ctypes.c_int32))


class _LuidAndAttributes(ctypes.Structure):
    _fields_ = (("luid", _Luid), ("attributes", ctypes.c_uint32))


class _TokenPrivileges(ctypes.Structure):
    """TOKEN_PRIVILEGES with room for the one privilege adjusted here."""

    _fields_ = (("privilege_count", ctypes.c_uint32), ("privileges", _LuidAndAttributes * 1))


def _not_windows() -> SourceError:
    return SourceError(f"UEFI variables need Windows, this is {sys.platform}")


def _failure(name: str, error: int) -> FirmwareVariable | None:
    """Return None for a variable the firmware does not define; raise for every other failure."""
    if error == _ERROR_ENVVAR_NOT_FOUND:
        return None
    if error == _ERROR_PRIVILEGE_NOT_HELD:
        msg = f"{name}: {_SE_SYSTEM_ENVIRONMENT_NAME} is not held (run elevated)"
    elif error == _ERROR_INVALID_FUNCTION:
        msg = f"{name}: the firmware is not UEFI (ERROR_INVALID_FUNCTION)"
    else:
        msg = f"GetFirmwareEnvironmentVariableExW({name}) failed, Windows error {error}"
    raise SourceError(msg)


def firmware_variable_from(name: str, call: VariableCall) -> FirmwareVariable | None:
    """Return one variable from ``call``, growing the buffer until it fits.

    Args:
        name: the variable's name, for the refusal text.
        call: one API call with a buffer of the size it is given.

    Returns:
        The variable, or None when the firmware does not define it.

    Raises:
        SourceError: the call failed otherwise, or the variable is larger than
            :data:`MAX_VARIABLE_BYTES`.

    Example:
        >>> firmware_variable_from("SecureBoot", lambda size: CallResult(1, 0, 6, b"\\x01"))
        FirmwareVariable(attributes=6, data=b'\\x01')
    """
    size = _START_BUFFER
    while True:
        result = call(size)
        if result.written:
            return FirmwareVariable(result.attributes, result.data[: result.written])
        if result.error != _ERROR_INSUFFICIENT_BUFFER:
            return _failure(name, result.error)
        if size >= MAX_VARIABLE_BYTES:
            msg = f"{name} is larger than {MAX_VARIABLE_BYTES} bytes"
            raise SourceError(msg)
        size = min(size * 2, MAX_VARIABLE_BYTES)


def _enable(advapi32: ctypes.CDLL, token: ctypes.c_void_p) -> _TokenPrivileges:
    """Enable the privilege on ``token``; return the state that puts it back."""
    if sys.platform != "win32":
        raise _not_windows()
    luid = _Luid()
    if not advapi32.LookupPrivilegeValueW(None, _SE_SYSTEM_ENVIRONMENT_NAME, ctypes.byref(luid)):
        raise SourceError(f"LookupPrivilegeValueW failed, Windows error {ctypes.get_last_error()}")
    wanted = _TokenPrivileges(1, (_LuidAndAttributes * 1)(_LuidAndAttributes(luid, _SE_PRIVILEGE_ENABLED)))
    previous = _TokenPrivileges()
    length = ctypes.c_uint32(0)
    changed = advapi32.AdjustTokenPrivileges(
        token,
        _ADJUST_ONLY_THESE,
        ctypes.byref(wanted),
        ctypes.sizeof(previous),
        ctypes.byref(previous),
        ctypes.byref(length),
    )
    if not changed:
        raise SourceError(f"AdjustTokenPrivileges failed, Windows error {ctypes.get_last_error()}")
    # The call succeeds without the privilege and says so only through the last error.
    if ctypes.get_last_error() == _ERROR_NOT_ALL_ASSIGNED:
        raise SourceError(f"{_SE_SYSTEM_ENVIRONMENT_NAME} is not held (run elevated)")
    return previous


def _declare(kernel32: ctypes.CDLL, advapi32: ctypes.CDLL) -> None:
    """Give the token calls their prototypes: a HANDLE is pointer-sized, not a C int."""
    pointer = ctypes.POINTER
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    advapi32.OpenProcessToken.argtypes = (ctypes.c_void_p, ctypes.c_uint32, pointer(ctypes.c_void_p))
    advapi32.LookupPrivilegeValueW.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, pointer(_Luid))
    advapi32.AdjustTokenPrivileges.argtypes = (
        ctypes.c_void_p,
        ctypes.c_int,
        pointer(_TokenPrivileges),
        ctypes.c_uint32,
        pointer(_TokenPrivileges),
        pointer(ctypes.c_uint32),
    )


@contextlib.contextmanager
def system_environment_privilege() -> Generator[None]:
    """Enable ``SeSystemEnvironmentPrivilege`` on this process's token, and restore it afterwards.

    The token is the process's own, so two threads using this at once could restore it under each
    other; a reading asks one variable at a time.

    Raises:
        SourceError: not on Windows, the token cannot be opened, or the privilege is not held
            (the process is not elevated).
    """
    if sys.platform != "win32":
        raise _not_windows()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _declare(kernel32, advapi32)
    token = ctypes.c_void_p()
    access = _TOKEN_ADJUST_PRIVILEGES | _TOKEN_QUERY
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), access, ctypes.byref(token)):
        raise SourceError(f"OpenProcessToken failed, Windows error {ctypes.get_last_error()}")
    try:
        previous = _enable(advapi32, token)
        try:
            yield
        finally:
            # The previous state lists the privilege only when the call changed it, so an
            # already-enabled privilege stays enabled.
            advapi32.AdjustTokenPrivileges(token, _ADJUST_ONLY_THESE, ctypes.byref(previous), 0, None, None)
    finally:
        kernel32.CloseHandle(token)


def _windows_call(name: str, guid: str) -> VariableCall:
    """The API call for one variable; the GUID is passed in braces, as the API requires."""
    if sys.platform != "win32":
        raise _not_windows()
    get = ctypes.WinDLL("kernel32", use_last_error=True).GetFirmwareEnvironmentVariableExW
    get.argtypes = (
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    )
    get.restype = ctypes.c_uint32
    braced = "{" + guid + "}"

    def call(size: int) -> CallResult:
        buffer = ctypes.create_string_buffer(size)
        attributes = ctypes.c_uint32(0)
        ctypes.set_last_error(0)
        written = int(get(name, braced, buffer, size, ctypes.byref(attributes)))
        error = 0 if written else ctypes.get_last_error()
        return CallResult(written=written, error=error, attributes=int(attributes.value), data=buffer.raw[:written])

    return call


def firmware_variable(name: str, guid: str) -> FirmwareVariable | None:
    """Return one UEFI variable of this machine, or None when the firmware does not define it.

    Args:
        name: the variable's name (``"SecureBoot"``).
        guid: its vendor GUID, lower case without braces.

    Raises:
        SourceError: not on Windows, not elevated, BIOS firmware, or the call failed.
    """
    if sys.platform != "win32":
        raise _not_windows()
    with system_environment_privilege():
        return firmware_variable_from(name, _windows_call(name, guid))


__all__ = [
    "MAX_VARIABLE_BYTES",
    "CallResult",
    "VariableCall",
    "firmware_variable",
    "firmware_variable_from",
    "system_environment_privilege",
]
