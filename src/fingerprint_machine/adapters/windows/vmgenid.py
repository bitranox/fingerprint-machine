"""The VM Generation ID, read from ``\\\\.\\VmGenerationCounter`` with ``IOCTL_VMGENCOUNTER_READ``.

The generation counter driver (service ``gencounter``) exposes the id through a device and one
control code, ``IOCTL_VMGENCOUNTER_READ`` = ``CTL_CODE(0x32, 1, METHOD_BUFFERED,
FILE_READ_ACCESS | FILE_WRITE_ACCESS)`` = ``0x32C004``, which fills 16 bytes. Because the code
asks for read AND write access, the handle must be opened with both: a read-only handle opens but
the control code then fails with ``ERROR_ACCESS_DENIED`` (measured on QEMU and OpenVMM guests,
elevated). An elevated token and SYSTEM read the id; what an unelevated token gets is not measured,
so any failure other than "no such device" is reported as a refusal with its Windows error rather
than guessed at.

Each answer and what a reading makes of it:

* the open fails with ``ERROR_FILE_NOT_FOUND`` (2) or ``ERROR_PATH_NOT_FOUND`` (3): no generation
  counter on this machine (bare metal, or a hypervisor that offers none) - None.
* any other failed open, a failed control code, or an answer that is not 16 bytes: a refusal
  (:class:`SourceError` naming the step and the Windows error).

The rules are :func:`generation_id_from`, which takes what the calls answered, so they run on every
OS. Off Windows :func:`vm_generation_id` raises :class:`SourceError`; the module still imports.

Contents:
    * :class:`CounterRead` - what opening the device and the control code answered.
    * :func:`generation_id_from` - the id, None, or a refusal, from one :class:`CounterRead`.
    * :func:`vm_generation_id` - the id of this machine.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Final, NamedTuple

from ...domain.machine_errors import SourceError
from ...domain.vm_generation import GENERATION_ID_BYTES

_DEVICE: Final = r"\\.\VmGenerationCounter"
_IOCTL_VMGENCOUNTER_READ: Final = 0x32C004
_GENERIC_READ_WRITE: Final = 0xC0000000
_FILE_SHARE_READ_WRITE: Final = 0x3
_OPEN_EXISTING: Final = 3
_INVALID_HANDLE: Final = ctypes.c_void_p(-1).value

_ERROR_FILE_NOT_FOUND: Final = 2
_ERROR_PATH_NOT_FOUND: Final = 3
_NO_DEVICE: Final = frozenset({_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND})


class CounterRead(NamedTuple):
    """What reading the generation counter answered.

    Attributes:
        open_error: ``GetLastError`` after a failed ``CreateFileW``, 0 when the device opened.
        ioctl_error: ``GetLastError`` after a failed ``DeviceIoControl``, 0 when it answered or
            was never sent.
        data: the bytes the control code returned.
    """

    open_error: int
    ioctl_error: int
    data: bytes


def generation_id_from(read: CounterRead) -> bytes | None:
    """Return the 16-byte id, or None when the machine has no generation counter.

    Raises:
        SourceError: the device refused, or answered with the wrong size.

    Examples:
        >>> generation_id_from(CounterRead(open_error=2, ioctl_error=0, data=b"")) is None
        True
        >>> generation_id_from(CounterRead(open_error=0, ioctl_error=0, data=b"0123456789abcdef"))
        b'0123456789abcdef'
    """
    if read.open_error in _NO_DEVICE:
        return None
    if read.open_error:
        msg = f"open {_DEVICE} failed, Windows error {read.open_error}"
        raise SourceError(msg)
    if read.ioctl_error:
        msg = f"DeviceIoControl(IOCTL_VMGENCOUNTER_READ) failed, Windows error {read.ioctl_error}"
        raise SourceError(msg)
    if len(read.data) != GENERATION_ID_BYTES:
        msg = f"IOCTL_VMGENCOUNTER_READ returned {len(read.data)} bytes, expected {GENERATION_ID_BYTES}"
        raise SourceError(msg)
    return read.data


def _windows_read() -> CounterRead:
    # The guard also narrows the platform for the type checker: ctypes.WinDLL and the last-error
    # helpers exist only in the Windows build of ctypes.
    if sys.platform != "win32":
        msg = f"the VM generation id needs Windows, this is {sys.platform}"
        raise SourceError(msg)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.argtypes = (
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    )
    create.restype = ctypes.c_void_p
    control = kernel32.DeviceIoControl
    control.argtypes = (
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    )
    control.restype = ctypes.c_int32
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    ctypes.set_last_error(0)
    handle = create(_DEVICE, _GENERIC_READ_WRITE, _FILE_SHARE_READ_WRITE, None, _OPEN_EXISTING, 0, None)
    if handle is None or handle == _INVALID_HANDLE:
        return CounterRead(open_error=ctypes.get_last_error(), ioctl_error=0, data=b"")
    try:
        buffer = ctypes.create_string_buffer(GENERATION_ID_BYTES)
        returned = ctypes.c_uint32(0)
        ok = control(
            handle, _IOCTL_VMGENCOUNTER_READ, None, 0, buffer, GENERATION_ID_BYTES, ctypes.byref(returned), None
        )
        if not ok:
            return CounterRead(open_error=0, ioctl_error=ctypes.get_last_error(), data=b"")
        return CounterRead(open_error=0, ioctl_error=0, data=buffer.raw[: returned.value])
    finally:
        kernel32.CloseHandle(handle)


def vm_generation_id() -> bytes | None:
    """Return this machine's VM Generation ID, or None when it has no generation counter.

    Raises:
        SourceError: not on Windows, or the device refused.
    """
    return generation_id_from(_windows_read())


__all__ = ["CounterRead", "generation_id_from", "vm_generation_id"]
