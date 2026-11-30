"""Named records the CLI and config adapters return instead of bare tuples, and the dotenv layer."""

from __future__ import annotations

import dataclasses
import os
from typing import TYPE_CHECKING, Any

import lib_cli_exit_tools
import pytest
from lib_layered_config import Config, ConfigError, Layer

from fingerprint_machine.adapters.cli.config_load import LoadOutcome, load_config, start_logging
from fingerprint_machine.adapters.cli.context import (
    TracebackState,
    apply_traceback_preferences,
    restore_traceback_state,
    snapshot_traceback_state,
)
from fingerprint_machine.adapters.config.overrides import NestedOverrides, nest_overrides
from fingerprint_machine.adapters.logging.setup import InvalidLoggingConfigError, init_logging
from fingerprint_machine.composition import build_testing

if TYPE_CHECKING:
    from pathlib import Path

    from lib_layered_config.domain.config import SourceInfo

    from fingerprint_machine.composition import AppServices

#: A LOG_* name lib_log_rich does not read, so copying it into the environment changes no setting.
_PROBE = "LOG_DA_F1_DOTENV_PROBE"


def _failing_get_config(error: Exception) -> AppServices:
    def get_config(**_kwargs: Any) -> Config:
        raise error

    return dataclasses.replace(build_testing(), get_config=get_config)


def _refusing_init_logging(problem: str) -> AppServices:
    def init_logging(_config: Config, **_kwargs: Any) -> None:
        raise InvalidLoggingConfigError([problem])

    return dataclasses.replace(build_testing(), init_logging=init_logging)


@pytest.mark.os_agnostic
def test_load_config_returns_the_overridden_config_and_no_error() -> None:
    outcome = load_config(build_testing(), profile=None, env_file=None, set_overrides=("a.b=1",))

    assert isinstance(outcome, LoadOutcome)
    assert outcome.config.get("a") == {"b": 1}
    assert outcome.error is None


@pytest.mark.os_agnostic
def test_load_config_records_a_load_failure_with_an_empty_config() -> None:
    error = ConfigError("broken file")

    outcome = load_config(_failing_get_config(error), profile=None, env_file=None, set_overrides=())

    assert outcome.error is error
    assert dict(outcome.config) == {}


@pytest.mark.os_agnostic
def test_start_logging_passes_a_clean_outcome_through_unchanged() -> None:
    loaded = LoadOutcome(Config({"s": {"k": 1}}, {}))

    assert start_logging(build_testing(), loaded, env_file=None) is loaded


@pytest.mark.os_agnostic
def test_start_logging_records_a_refused_logging_section() -> None:
    outcome = start_logging(
        _refusing_init_logging("lib_log_rich.x: bad"), LoadOutcome(Config({"s": {}}, {})), env_file=None
    )

    assert isinstance(outcome.error, InvalidLoggingConfigError)
    assert dict(outcome.config) == {}


@pytest.mark.os_agnostic
def test_start_logging_keeps_the_earlier_load_failure() -> None:
    earlier = ConfigError("broken file")

    outcome = start_logging(
        _refusing_init_logging("lib_log_rich.x: bad"), LoadOutcome(Config({}, {}), earlier), env_file=None
    )

    assert outcome.error is earlier


@pytest.mark.os_agnostic
def test_traceback_snapshot_names_its_flags(managed_traceback_state: None) -> None:
    apply_traceback_preferences(True)

    state = snapshot_traceback_state()

    assert state == TracebackState(traceback=True, force_color=True)
    assert state == (True, True)


@pytest.mark.os_agnostic
def test_restore_reads_each_flag_by_name(managed_traceback_state: None) -> None:
    restore_traceback_state(TracebackState(traceback=True, force_color=False))

    assert lib_cli_exit_tools.config.traceback is True
    assert lib_cli_exit_tools.config.traceback_force_color is False


@pytest.mark.os_agnostic
def test_nest_overrides_returns_the_tree_and_its_dotted_keys() -> None:
    nested = nest_overrides(("a.b=1", "a.c.d=x", "a.b=2"))

    assert isinstance(nested, NestedOverrides)
    assert nested.tree == {"a": {"b": 2, "c": {"d": "x"}}}
    assert nested.dotted_keys == frozenset({"a.b", "a.c.d"})


@pytest.mark.os_agnostic
def test_log_lines_come_from_the_env_file_the_dotenv_provenance_names(tmp_path: Path) -> None:
    """The ``.env`` is found by the provenance layer lib_layered_config records for it."""
    env_file = tmp_path / ".env"
    env_file.write_text(f"{_PROBE}=from-dotenv\n", encoding="utf-8")
    source: SourceInfo = {"layer": Layer.DOTENV.value, "path": str(env_file), "key": _PROBE.lower()}
    config = Config({_PROBE.lower(): "from-dotenv"}, {_PROBE.lower(): source})
    os.environ.pop(_PROBE, None)
    try:
        init_logging(config)
        assert os.environ.get(_PROBE) == "from-dotenv"
    finally:
        os.environ.pop(_PROBE, None)
