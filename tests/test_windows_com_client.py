"""CIM questions on a machine whose COM client, ``win32com.client``, does not load.

pywin32 reads its cache (``dicts.dat``) with pickle while that module is imported, so a damaged
cache makes the import itself raise. Every case runs in a process of its own, because a module can
be loaded only once per process.
"""

from __future__ import annotations

import json
import os
import pickle
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

    from fingerprint_machine.domain.json_types import JsonValue

#: Asks one question of each kind and prints both answers, as a reading would record them.
_ASK = """
import json
from fingerprint_machine.adapters.windows.platform import PwshpyPlatformSource
from fingerprint_machine.application.guard import guarded

source = PwshpyPlatformSource()
try:
    answers = [
        guarded(lambda: source.cim("Win32_BIOS")),
        guarded(lambda: len(source.cim_method("StdRegProv", "EnumKey", arguments={"sSubKeyName": "SOFTWARE"}))),
    ]
except KeyboardInterrupt:
    answers = "interrupted"
print(json.dumps(answers))
"""

#: Points the real pywin32 at the cache directory in ``COM_CACHE``, before its client loads.
_USE_CACHE = """
import os
import win32com
win32com.__gen_path__ = os.environ["COM_CACHE"]
"""

#: A stand-in for pywin32's client that reads its cache at import, as the real one does.
_CLIENT = """
import pathlib, pickle
with pathlib.Path(__file__).with_name("dicts.dat").open("rb") as cache:
    pickle.load(cache)
"""

_DAMAGED = [
    pytest.param(b"", "EOFError", id="empty"),
    pytest.param(pickle.dumps({"a": "b" * 40})[:20], "UnpicklingError", id="truncated"),
    pytest.param(b"not a pickle", "UnpicklingError", id="garbage"),
    pytest.param(b"cbuiltins\nno_such_name\n.", "AttributeError", id="unknown-name"),
]


def _answers(program: str, **variables: str) -> JsonValue:
    done = subprocess.run(
        [sys.executable, "-"],
        input=program,
        capture_output=True,
        check=False,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, **variables},
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _client(root: Path, source: str, cache: bytes = b"") -> Path:
    client = root / "win32com" / "client"
    client.mkdir(parents=True)
    (root / "win32com" / "__init__.py").write_bytes(b"")
    (client / "__init__.py").write_bytes(source.encode("ascii"))
    (client / "dicts.dat").write_bytes(cache)
    return root


def _assert_both_refused(answers: JsonValue, cause: str) -> None:
    assert isinstance(answers, list)
    questions = ("root/cimv2:Win32_BIOS", "root/cimv2:StdRegProv.EnumKey")
    for answer, question in zip(answers, questions, strict=True):
        assert isinstance(answer, dict)
        assert str(answer["error"]).startswith(
            f"SourceError: {question}: the Windows COM client does not load ({cause}"
        )


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("cache", "cause"), _DAMAGED)
def test_a_client_that_does_not_load_costs_the_question_not_the_reading(
    tmp_path: Path, cache: bytes, cause: str
) -> None:
    _assert_both_refused(_answers(_ASK, PYTHONPATH=str(_client(tmp_path, _CLIENT, cache))), cause)


@pytest.mark.os_agnostic
def test_an_interrupt_while_the_client_loads_still_ends_the_program(tmp_path: Path) -> None:
    assert _answers(_ASK, PYTHONPATH=str(_client(tmp_path, "raise KeyboardInterrupt"))) == "interrupted"


@pytest.mark.os_windows
def test_an_emptied_cache_of_the_real_client_costs_the_question(tmp_path: Path) -> None:
    (tmp_path / "dicts.dat").write_bytes(b"")
    _assert_both_refused(_answers(_USE_CACHE + _ASK, COM_CACHE=str(tmp_path)), "EOFError")
