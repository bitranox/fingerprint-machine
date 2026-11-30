"""What ``netlink_dump`` yields and raises for the batches a kernel sends, pinned over a fake socket.

The real dump (``test_linux_source``) reaches only the ``NLMSG_DONE`` path of a live kernel. These
hand the adapter the batches a kernel could send, so the error message and a dump ending mid-batch
are pinned too. The socket is the kernel edge: the adapter's ``socket`` module is replaced, nothing
of the adapter itself.
"""

from __future__ import annotations

import errno
import os
from typing import Self

import netlink_messages as nl
import pytest

from fingerprint_machine.adapters.linux import netlink as netlink_adapter
from fingerprint_machine.adapters.linux.netlink import netlink_dump
from fingerprint_machine.application.machine_ports import NetlinkDump
from fingerprint_machine.domain.machine_errors import NeedsRootError, SourceError
from fingerprint_machine.domain.netlink import DumpKind, dump_request

_LINK_1 = nl.link(index=1, name="lo", mac="00:00:00:00:00:00")
_LINK_2 = nl.link(index=2, name="eth0", mac="02:00:00:00:00:02")
_LINK_3 = nl.link(index=3, name="eth1", mac="02:00:00:00:00:03")
_LINK_4 = nl.link(index=4, name="eth2", mac="02:00:00:00:00:04")
_LINK_5 = nl.link(index=5, name="eth3", mac="02:00:00:00:00:05")


class _KernelSocket:
    """Hands out queued batches one per receive and records what the adapter did with it."""

    def __init__(self, batches: list[bytes]) -> None:
        self.batches = list(batches)
        self.sent: list[bytes] = []
        self.receives = 0
        self.closed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.closed = True

    def settimeout(self, _value: float) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, _size: int) -> bytes:
        self.receives += 1
        return self.batches.pop(0) if self.batches else b""


class _SocketModule:
    """The names the adapter takes from the ``socket`` module, opening one prepared socket."""

    AF_NETLINK = 16
    SOCK_RAW = 3
    NETLINK_ROUTE = 0

    def __init__(self, kernel: _KernelSocket) -> None:
        self.kernel = kernel

    def socket(self, _family: int, _kind: int, _proto: int) -> _KernelSocket:
        return self.kernel


def _kernel(monkeypatch: pytest.MonkeyPatch, batches: list[bytes]) -> _KernelSocket:
    kernel = _KernelSocket(batches)
    monkeypatch.setattr(netlink_adapter, "socket", _SocketModule(kernel))
    return kernel


@pytest.mark.os_posix
def test_rf_a_dump_yields_each_message_across_batches_and_stops_at_done(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = _kernel(monkeypatch, [_LINK_1 + _LINK_2, _LINK_3 + nl.done() + _LINK_4, _LINK_5])
    assert list(netlink_dump(NetlinkDump.LINKS)) == [_LINK_1, _LINK_2, _LINK_3]
    assert kernel.sent == [dump_request(DumpKind.LINKS, sequence=1)]
    assert kernel.receives == 2
    assert kernel.closed


@pytest.mark.os_posix
def test_rf_a_refused_dump_raises_needs_root_after_the_messages_before_it(monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = _kernel(monkeypatch, [_LINK_1, nl.error(1) + _LINK_2])
    messages = netlink_dump(NetlinkDump.LINKS)
    assert next(messages) == _LINK_1
    with pytest.raises(NeedsRootError, match=r"^netlink links: needs root \(EPERM\)$"):
        next(messages)
    assert kernel.closed


@pytest.mark.os_posix
def test_rf_another_kernel_error_raises_a_source_error_named_by_errno(monkeypatch: pytest.MonkeyPatch) -> None:
    _kernel(monkeypatch, [nl.error(22)])
    with pytest.raises(SourceError) as caught:
        list(netlink_dump(NetlinkDump.ROUTES))
    assert type(caught.value) is SourceError
    assert str(caught.value) == f"netlink routes: EINVAL {os.strerror(errno.EINVAL)}"


@pytest.mark.os_posix
def test_rf_an_unknown_errno_is_named_by_its_number(monkeypatch: pytest.MonkeyPatch) -> None:
    _kernel(monkeypatch, [nl.error(9999)])
    with pytest.raises(SourceError) as caught:
        list(netlink_dump(NetlinkDump.ADDRESSES))
    assert str(caught.value) == f"netlink addresses: 9999 {os.strerror(9999)}"
