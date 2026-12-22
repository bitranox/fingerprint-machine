"""Tests for the guard that keeps Windows-refused names out of Windows-capable tests.

The end-to-end cases run an inner pytest session through ``pytester``, under a copy of this suite's
own ``conftest.py``, so they fail when its hooks stop calling the guard. In it, a test that may run
on Windows fails when it writes a colon-named file into its ``tmp_path`` or asks a sysfs builder
for a tree, while the same test marked ``os_posix`` passes.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from posix_tree_guard import runs_on_windows, windows_unsafe_names

pytest_plugins = ("pytester",)

_INNER_INI = """
[pytest]
markers =
    os_posix: stays off Windows
"""

_INNER_WRITERS = """
import pytest


def test_writes_a_sysfs_name(tmp_path):
    (tmp_path / "0000:03:00.0").mkdir()


@pytest.mark.os_posix
def test_writes_a_sysfs_name_marked_posix(tmp_path):
    (tmp_path / "0000:03:00.0").mkdir()


def test_writes_only_safe_names(tmp_path):
    (tmp_path / "vendor").write_text("0x8086")
"""

_INNER_BUILDER_CALLERS = """
import pytest
from posix_tree_guard import require_posix_test


def test_asks_for_a_tree():
    require_posix_test("write_tree")


@pytest.mark.os_posix
def test_asks_for_a_tree_marked_posix():
    require_posix_test("write_tree")
"""


def _run_under_this_suite_s_conftest(pytester: pytest.Pytester, tests: str) -> pytest.RunResult:
    """Run ``tests`` in an inner session that loads a copy of this directory's ``conftest.py``."""
    pytester.makeini(_INNER_INI)
    pytester.makeconftest(Path(__file__).with_name("conftest.py").read_text(encoding="utf-8"))
    pytester.makepyfile(test_inner=tests)
    return pytester.runpytest_inprocess("-p", "no:cacheprovider")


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
    result = _run_under_this_suite_s_conftest(pytester, _INNER_WRITERS)

    result.assert_outcomes(passed=2, failed=1)
    result.stdout.fnmatch_lines(["*test_writes_a_sysfs_name wrote 0000:03:00.0 under tmp_path*"])


@pytest.mark.os_posix
def test_a_builder_refuses_only_the_windows_capable_test(pytester: pytest.Pytester) -> None:
    """The builder's refusal names the unmarked test and itself; the marked test gets its tree."""
    result = _run_under_this_suite_s_conftest(pytester, _INNER_BUILDER_CALLERS)

    result.assert_outcomes(passed=1, failed=1)
    result.stdout.fnmatch_lines(["*AssertionError: *test_asks_for_a_tree calls write_tree*"])
