"""Refuse to write a sysfs-shaped tree from a test that may run on Windows.

The PCI and storage builders name files with colons (``0000:03:00.0``, ``b8:1``) and use symbolic
links, as sysfs does. Windows refuses a colon in a file name (WinError 123), so a test that writes
such a tree can only run on POSIX. A test that forgets the ``os_posix`` or ``os_linux`` marker
passes the local Linux gate and fails only on the Windows CI cell; this guard makes the builder
refuse it on every platform instead, at the first write.

``conftest.pytest_runtest_setup`` records the running test here, and each builder calls
:func:`require_posix_test` before it writes anything. Checking the running test rather than
scanning test bodies also catches a builder reached through a module helper.

Contents:
    * :data:`POSIX_MARKERS` - the markers that keep a test off Windows.
    * :func:`set_running_test` - record the test that is about to run.
    * :func:`require_posix_test` - refuse unless the running test carries one of those markers.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    import pytest

__all__ = ["POSIX_MARKERS", "require_posix_test", "set_running_test"]

#: The ``os_*`` markers whose conftest rule keeps a test off Windows.
POSIX_MARKERS: Final[frozenset[str]] = frozenset({"os_posix", "os_linux"})

_running: list[pytest.Item] = []


def set_running_test(item: pytest.Item) -> None:
    """Record ``item`` as the test that is about to run (called from ``pytest_runtest_setup``)."""
    _running[:] = [item]


def require_posix_test(builder: str) -> None:
    """Raise unless the running test is marked to stay off Windows.

    Args:
        builder: The builder's name, put into the message.

    Raises:
        AssertionError: The running test carries none of :data:`POSIX_MARKERS`. Outside a test
            (no test recorded) nothing is checked.
    """
    if not _running:
        return
    item = _running[0]
    if any(item.get_closest_marker(name) is not None for name in POSIX_MARKERS):
        return
    message = (
        f"{item.nodeid} calls {builder}, which writes colon-named sysfs files Windows cannot hold "
        "(WinError 123); mark the test os_posix (or os_linux)"
    )
    raise AssertionError(message)
