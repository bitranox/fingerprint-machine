"""CIM questions on a machine whose COM client, ``win32com.client``, does not load.

pywin32 reads its cache (``dicts.dat``) with pickle while that module is imported, so a damaged
cache makes the import raise whatever unpickling raises. pwshpy removes the cache and tries once
more. Every case runs in a process of its own, because a module can be loaded only once per process.
"""

from __future__ import annotations

import json
import os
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
        guarded(lambda: len(source.cim("Win32_BIOS"))),
        guarded(
            lambda: len(
                source.cim_method(
                    "StdRegProv", "EnumKey", namespace="root/default", arguments={"sSubKeyName": "SOFTWARE"}
                )
            )
        ),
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


def _broken_client(root: Path, raising: str) -> str:
    """Write a pywin32 whose client raises at every import; return the directory to import it from."""
    client = root / "win32com" / "client"
    client.mkdir(parents=True)
    # pwshpy looks for the cache where pywin32 says it is.
    (root / "win32com" / "__init__.py").write_text("__gen_path__ = __path__[0]\n", encoding="ascii")
    (client / "__init__.py").write_text(f"raise {raising}\n", encoding="ascii")
    return str(root)


@pytest.mark.os_agnostic
@pytest.mark.parametrize("raising", ["EOFError", "AttributeError('no_such_name')", "ValueError('damaged')"])
def test_a_client_that_does_not_load_costs_the_question_not_the_reading(tmp_path: Path, raising: str) -> None:
    answers = _answers(_ASK, PYTHONPATH=_broken_client(tmp_path, raising))
    assert isinstance(answers, list)
    questions = ("root/cimv2:Win32_BIOS", "root/default:StdRegProv.EnumKey")
    for answer, question in zip(answers, questions, strict=True):
        assert isinstance(answer, dict)
        error = str(answer["error"])
        assert error.startswith(f"SourceError: {question}: ")
        assert "dicts.dat" in error


@pytest.mark.os_agnostic
def test_an_interrupt_while_the_client_loads_still_ends_the_program(tmp_path: Path) -> None:
    assert _answers(_ASK, PYTHONPATH=_broken_client(tmp_path, "KeyboardInterrupt")) == "interrupted"


@pytest.mark.os_windows
def test_an_emptied_cache_of_the_real_client_costs_no_question(tmp_path: Path) -> None:
    cache = tmp_path / "dicts.dat"
    cache.write_bytes(b"")
    assert _answers(_USE_CACHE + _ASK, COM_CACHE=str(tmp_path)) == [1, 1]
    # A process that never read this cache would answer too, and leave the empty file in place.
    assert not cache.exists() or cache.stat().st_size > 0
