"""Tests for the guard that keeps Windows-refused names out of Windows-capable tests.

The end-to-end case runs an inner pytest session through ``pytester``: a test that may run on
Windows writes a colon-named file into its ``tmp_path`` and must fail, while the same test marked
``os_posix`` must pass. The inner session's conftest wires the hook exactly as this suite's
``conftest.pytest_runtest_call`` does.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from posix_tree_guard import runs_on_windows, windows_unsafe_names

pytest_plugins = ("pytester",)

_INNER_CONFTEST = """
from collections.abc import Iterator

import pytest
from posix_tree_guard import require_windows_safe_tmp_path


def pytest_configure(config):
    config.addinivalue_line("markers", "os_posix: stays off Windows")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Iterator[None]:
    yield
    require_windows_safe_tmp_path(item)
"""

_INNER_TESTS = """
import pytest


def test_writes_a_sysfs_name(tmp_path):
    (tmp_path / "0000:03:00.0").mkdir()


@pytest.mark.os_posix
def test_writes_a_sysfs_name_marked_posix(tmp_path):
    (tmp_path / "0000:03:00.0").mkdir()


def test_writes_only_safe_names(tmp_path):
    (tmp_path / "vendor").write_text("0x8086")
"""


@pytest.mark.os_posix
def test_windows_unsafe_names_lists_each_offending_name_once(tmp_path: Path) -> None:
    """A colon in a directory or a file name is reported; names below it are not repeated."""
    pci = tmp_path / "sys" / "bus" / "pci" / "devices" / "0000:03:00.0"
    pci.mkdir(parents=True)
    (pci / "vendor").write_text("0x8086")
    udev = tmp_path / "run" / "udev" / "data"
    udev.mkdir(parents=True)
    (udev / "b8:1").write_text("E:ID_SERIAL=x")

    found = set(windows_unsafe_names(tmp_path))

    assert found == {Path("sys/bus/pci/devices/0000:03:00.0"), Path("run/udev/data/b8:1")}


@pytest.mark.os_agnostic
def test_windows_unsafe_names_finds_nothing_in_a_safe_tree(tmp_path: Path) -> None:
    """A tree of ordinary names yields nothing."""
    (tmp_path / "sys" / "class").mkdir(parents=True)
    (tmp_path / "sys" / "class" / "vendor").write_text("0x8086")

    assert list(windows_unsafe_names(tmp_path)) == []


@pytest.mark.os_agnostic
def test_an_os_agnostic_test_runs_on_windows(request: pytest.FixtureRequest) -> None:
    """This test's own item carries no off-Windows marker."""
    assert runs_on_windows(request.node) is True


@pytest.mark.os_posix
def test_an_os_posix_test_does_not_run_on_windows(request: pytest.FixtureRequest) -> None:
    """This test's own item carries os_posix."""
    assert runs_on_windows(request.node) is False


@pytest.mark.os_posix
def test_the_hook_fails_only_the_windows_capable_writer(pytester: pytest.Pytester) -> None:
    """In a real inner session, only the unmarked test that wrote a colon name fails."""
    pytester.makeconftest(_INNER_CONFTEST)
    pytester.makepyfile(test_inner=_INNER_TESTS)

    result = pytester.runpytest_inprocess("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, failed=1)
    result.stdout.fnmatch_lines(["*test_writes_a_sysfs_name wrote 0000:03:00.0 under tmp_path*"])
