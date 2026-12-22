"""What the configuration commands print from elsewhere has its unseen characters spelled out.

A file path, a section name, a profile or a library's message can hold an ESC that sets the
terminal's window title or a bidi control that hides part of a name. The command prints the
character's escape instead, and keeps the line breaks of a message that lists several problems.
The readings' side of the same rule is covered in ``test_machine_cli.py``.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from lib_layered_config import Config, ConfigError, DeployPermissionsError, PermissionProblem

from fingerprint_machine.adapters import cli as cli_mod
from fingerprint_machine.composition import AppServices, build_production, build_testing

if TYPE_CHECKING:
    from collections.abc import Callable

    from click.testing import CliRunner, Result

_ESC, _BEL, _BIDI = chr(0x1B), chr(0x07), chr(0x202E)
_NAME = f"EV{_ESC}]0;x{_BEL}{_BIDI}IL"
_SPELLED = "EV\\x1b]0;x\\x07\\u202eIL"


def _assert_spelled(result: Result, text: str, *, code: int) -> None:
    assert result.exit_code == code, ascii(result.output)
    assert text in result.output, ascii(result.output)
    assert [ascii(char) for char in (_ESC, _BEL, _BIDI) if char in result.output] == []


def _failing_config(error: Exception) -> Callable[[], AppServices]:
    def get_config(**_kwargs: Any) -> Config:
        raise error

    return lambda: dataclasses.replace(build_testing(), get_config=get_config)


def _deploying(outcome: list[Path] | Exception) -> Callable[[], AppServices]:
    def deploy(**_kwargs: Any) -> list[Path]:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return lambda: dataclasses.replace(build_testing(), deploy_configuration=deploy)


@pytest.mark.os_posix
def test_the_generated_example_paths_are_spelled_out(cli_runner: CliRunner, tmp_path: Path) -> None:
    args = ["config-generate-examples", "--destination", str(tmp_path / _NAME)]
    result = cli_runner.invoke(cli_mod.cli, args, obj=build_testing)
    _assert_spelled(result, _SPELLED, code=0)


@pytest.mark.os_posix
def test_a_destination_that_cannot_be_written_is_spelled_out(cli_runner: CliRunner, tmp_path: Path) -> None:
    (tmp_path / _NAME).write_text("a file, not a directory", encoding="utf-8")
    args = ["config-generate-examples", "--destination", str(tmp_path / _NAME / "below")]
    result = cli_runner.invoke(cli_mod.cli, args, obj=build_testing)
    _assert_spelled(result, _SPELLED, code=1)


@pytest.mark.os_agnostic
def test_an_unknown_section_is_spelled_out(cli_runner: CliRunner) -> None:
    result = cli_runner.invoke(cli_mod.cli, ["config", "--section", _NAME], obj=build_production)
    _assert_spelled(result, _SPELLED, code=22)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("outcome", "code"),
    [
        ([Path("base") / _NAME], 0),
        (PermissionError(f"cannot write {_NAME}"), 13),
        (RuntimeError(f"cannot write {_NAME}"), 1),
        (DeployPermissionsError([PermissionProblem("a.b", f"got {_NAME}", "env")]), 78),
    ],
    ids=["written-paths", "permission-denied", "failed", "refused-permission-setting"],
)
def test_what_a_deploy_reports_is_spelled_out(
    cli_runner: CliRunner, outcome: list[Path] | Exception, code: int
) -> None:
    result = cli_runner.invoke(cli_mod.cli, ["config-deploy", "--target", "user"], obj=_deploying(outcome))
    assert "EV" in result.output
    assert [ascii(char) for char in (_ESC, _BEL, _BIDI) if char in result.output] == []
    assert result.exit_code == code, ascii(result.output)


@pytest.mark.os_agnostic
@pytest.mark.parametrize("options", [[], ["--traceback"]], ids=["line", "traceback"])
def test_a_load_failure_is_spelled_out(cli_runner: CliRunner, options: list[str]) -> None:
    factory = _failing_config(ConfigError(f"Invalid TOML in {_NAME}"))
    result = cli_runner.invoke(cli_mod.cli, [*options, "config"], obj=factory)
    _assert_spelled(result, f"Error: Invalid TOML in {_SPELLED}", code=78)


@pytest.mark.os_agnostic
def test_a_message_of_several_lines_keeps_them(cli_runner: CliRunner) -> None:
    factory = _deploying(RuntimeError(f"first {_NAME}\nsecond"))
    result = cli_runner.invoke(cli_mod.cli, ["config-deploy", "--target", "user"], obj=factory)
    assert f"first {_SPELLED}\nsecond\n" in result.stderr, ascii(result.output)
