"""Refuse to write a sysfs-shaped tree from a test that may run on Windows.

The PCI and storage builders name files with colons (``0000:03:00.0``, ``b8:1``) and use symbolic
links, as sysfs does. Windows refuses a colon in a file name (WinError 123), so a test that writes
such a tree can only run on POSIX. A test that forgets the ``os_posix`` or ``os_linux`` marker
passes the local Linux gate and fails only on the Windows CI cell; this guard makes the builder
refuse it on every platform instead, at the first write.

``conftest.pytest_runtest_setup`` records the running test here, and each builder calls
:func:`require_posix_test` before it writes anything. Checking the running test rather than
scanning test bodies also catches a builder reached through a module helper.

A builder that forgets to call :func:`require_posix_test` is caught afterwards:
``conftest.pytest_runtest_call`` calls :func:`require_windows_safe_tmp_path` once the test body has
run, which walks the test's ``tmp_path`` and fails a test that may run on Windows if any name there
holds a character Windows refuses. That catches every writer, however it was reached, at the cost
of naming the offending file instead of the builder.

Contents:
    * :data:`POSIX_MARKERS` - the markers that keep a test off Windows.
    * :func:`set_running_test` - record the test that is about to run.
    * :func:`require_posix_test` - refuse unless the running test carries one of those markers.
    * :func:`windows_unsafe_names` - the names under a directory that Windows cannot hold.
    * :func:`runs_on_windows` - whether a test's markers let it run on Windows.
    * :func:`require_windows_safe_tmp_path` - fail a Windows-capable test that wrote such a name.
"""

from __future__ import annotations

import os
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterator

__all__ = [
    "POSIX_MARKERS",
    "WINDOWS_RESERVED_CHARACTERS",
    "require_posix_test",
    "require_windows_safe_tmp_path",
    "runs_on_windows",
    "set_running_test",
    "windows_unsafe_names",
]

#: The ``os_*`` markers whose conftest rule keeps a test off Windows.
POSIX_MARKERS: Final[frozenset[str]] = frozenset({"os_posix", "os_linux"})

#: Markers whose conftest rule keeps a test off Windows (``os_macos`` too, unlike POSIX_MARKERS,
#: which names only what a sysfs tree may legitimately be marked with).
_NOT_ON_WINDOWS_MARKERS: Final[frozenset[str]] = POSIX_MARKERS | {"os_macos"}

#: Printable characters Windows refuses in a file or directory name (Win32 naming rules); the
#: colon is the one sysfs and udev names carry.
WINDOWS_RESERVED_CHARACTERS: Final[frozenset[str]] = frozenset('<>:"|?*')

#: How many offending names the failure message lists.
_SHOWN_OFFENDERS: Final[int] = 3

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


def windows_unsafe_names(root: Path) -> Iterator[Path]:
    """Yield each path below ``root`` whose own name holds a character Windows refuses.

    Walks lazily and does not follow symbolic links, so a sysfs-shaped tree with link cycles is
    walked once.

    Args:
        root: The directory to walk.

    Yields:
        Each offending path, relative to ``root``.
    """
    for directory, dirnames, filenames in os.walk(root):
        for name in (*dirnames, *filenames):
            if WINDOWS_RESERVED_CHARACTERS.intersection(name):
                yield Path(directory, name).relative_to(root)


def runs_on_windows(item: pytest.Item) -> bool:
    """Return whether ``item``'s markers let it run on Windows."""
    return all(item.get_closest_marker(name) is None for name in _NOT_ON_WINDOWS_MARKERS)


def require_windows_safe_tmp_path(item: pytest.Item) -> None:
    """Fail ``item`` if it may run on Windows and left a name Windows refuses in its ``tmp_path``.

    A test that did not request ``tmp_path`` (directly or through a fixture) is not checked.

    Args:
        item: The test whose body has just run.

    Raises:
        AssertionError: The test is not marked to stay off Windows and its ``tmp_path`` holds at
            least one name with a character from :data:`WINDOWS_RESERVED_CHARACTERS`.
    """
    if not isinstance(item, pytest.Function) or not runs_on_windows(item):
        return
    tmp_path = item.funcargs.get("tmp_path")
    if not isinstance(tmp_path, Path):
        return
    offenders = [str(path) for path in islice(windows_unsafe_names(tmp_path), _SHOWN_OFFENDERS)]
    if not offenders:
        return
    message = (
        f"{item.nodeid} wrote {', '.join(offenders)} under tmp_path; Windows refuses these names "
        "(WinError 123), so mark the test os_posix (or os_linux)"
    )
    raise AssertionError(message)
