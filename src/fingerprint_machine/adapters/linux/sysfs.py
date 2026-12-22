"""The Linux machine's files, read directly (never through a tool's printed output).

:class:`FilesystemReader` reads absolute machine paths under a root directory: ``/`` for the real
machine, a directory that mirrors ``/`` for a recorded one. Every failure is typed: a permission
refusal is :class:`NeedsRootError` (the value exists, an unprivileged run cannot see it), a path
that does not exist is :class:`MissingPathError`, anything else is :class:`SourceError` with the
errno name. A named pipe, a socket or a character device other than the null device is refused
as a :class:`SourceError` too, never opened.

Contents:
    * :class:`FilesystemReader` - files, directories and links under a root.
    * :class:`SysfsLinuxSource` - the real machine's :class:`LinuxSource`.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

from ...application.machine_ports import DEFAULT_MAX_BYTES
from ...domain.machine_errors import SourceError
from .ethtool import ethtool_ioctl
from .netlink import netlink_dump
from .oserror import typed_os_error
from .tpm import TPM_DEVICE, device_transport, read_nv_index

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ...domain.netlink import DumpKind

_T = TypeVar("_T")

# One read asks for at most this much. Asking for the whole cap (16 MiB) made Python allocate that
# much for every small sysfs file: 3.4x slower on a sysfs attribute, 2.9x on /proc/interrupts
# (measured, Python 3.15). A sysfs attribute fits one page, so it still takes a single read.
_CHUNK = 64 * 1024


def _read_up_to(local: Path, limit: int) -> bytes:
    """Return up to ``limit`` bytes from the start of a file, read one chunk at a time."""
    chunks: list[bytes] = []
    total = 0
    # Unbuffered: each read is one system call, so a short read (procfs hands out a page at a
    # time) is followed by the next one rather than hidden inside a buffer refill.
    with local.open("rb", buffering=0) as handle:
        while total < limit:
            chunk = handle.read(min(_CHUNK, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    return b"".join(chunks)


def _is_null_device(status: os.stat_result) -> bool:
    if sys.platform == "win32":  # narrows the POSIX-only st_rdev for the type checker
        return False
    return stat.S_ISCHR(status.st_mode) and status.st_rdev == Path(os.devnull).stat().st_rdev


def _refuse_unbounded(path: str, local: Path) -> None:
    """Refuse a pipe, a socket or a character device before it is opened.

    Opening a named pipe waits for a writer and reading a terminal waits for input, so one of
    them among the files would stop the whole reading. The null device is a file here: a udev
    rule or a systemd unit is masked by linking it there, and reads as empty. A disk is read
    (its LUKS header), and a directory is left for the open to name its errno.
    """
    status = local.stat()
    kind = stat.S_IFMT(status.st_mode)
    if kind not in (stat.S_IFREG, stat.S_IFBLK, stat.S_IFDIR) and not _is_null_device(status):
        raise SourceError(f"{path}: a pipe, socket or device, not a file")


class FilesystemReader:
    """Files, directories and links of a machine, read under ``root``."""

    def __init__(self, root: Path) -> None:
        """Read the machine's ``/`` at ``root``."""
        self._root = root

    def _local(self, path: str) -> Path:
        if not path.startswith("/"):
            raise SourceError(f"{path}: not an absolute path")
        return self._root.joinpath(*path.strip("/").split("/"))

    def _call(self, path: str, action: Callable[[Path], _T]) -> _T:
        try:
            return action(self._local(path))
        except OSError as exc:
            raise typed_os_error(path, exc) from exc

    def _prefix(self, path: str, *, limit: int) -> bytes:
        def read(local: Path) -> bytes:
            _refuse_unbounded(path, local)
            return _read_up_to(local, limit)

        return self._call(path, read)

    def read_bytes(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
        """Return a file's content; refuse one larger than ``max_bytes`` without reading it whole."""

        data = self._prefix(path, limit=max_bytes + 1)
        if len(data) > max_bytes:
            raise SourceError(f"{path}: more than {max_bytes} bytes")
        return data

    def read_text(self, path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
        """Return a text file's content, UTF-8 decoded with undecodable bytes replaced."""
        return self.read_bytes(path, max_bytes=max_bytes).decode("utf-8", errors="replace")

    def read_prefix(self, path: str, *, size: int) -> bytes:
        """Return at most the first ``size`` bytes of a file or device (a LUKS header on a disk)."""

        return self._prefix(path, limit=size)

    def list_dir(self, path: str) -> list[str]:
        """Return the names in a directory, sorted."""
        return self._call(path, lambda local: sorted(entry.name for entry in local.iterdir()))

    def readlink(self, path: str) -> str:
        """Return a symbolic link's target as written in the link."""
        local = self._local(path)
        try:
            return str(local.readlink())
        except OSError as exc:
            if exc.errno == errno.EINVAL:  # the path exists and is not a link
                raise SourceError(f"{path}: not a link") from exc
            raise typed_os_error(path, exc) from exc


class SysfsLinuxSource(FilesystemReader):
    """The real machine: files under ``/``, the ethtool ioctl, rtnetlink and the TPM."""

    def __init__(self, root: Path | None = None) -> None:
        """Read the machine this runs on (``root`` exists for tests)."""
        super().__init__(root if root is not None else Path("/"))

    def ethtool(self, ifname: str, *, request: bytes) -> bytes:
        """Run one ethtool request on ``ifname`` (see :func:`ethtool_ioctl`)."""
        return ethtool_ioctl(ifname, request)

    def netlink_dump(self, table: DumpKind) -> Iterator[bytes]:
        """Yield every message of one rtnetlink dump (see :func:`netlink_dump`)."""
        return netlink_dump(table)

    def tpm_nv_read(self, index: int) -> bytes:
        """Return the content of a TPM NV index, read through the resource manager device."""
        with device_transport(self._local(TPM_DEVICE)) as transmit:
            return read_nv_index(transmit, index)


__all__ = ["FilesystemReader", "SysfsLinuxSource"]
