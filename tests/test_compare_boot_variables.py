"""UEFI variables the firmware rewrites on every boot do not count as a changed machine.

Two root readings of one Linux VM, one per boot, differ in exactly two ``uefi.variables`` rows
(measured): ``BootCurrent`` and ``MTC``. Every other variable, ``db`` and ``PK`` included, is
still compared.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.compare import FieldStatus, compare_readings, score
from fingerprint_machine.domain.schema import SCHEMA_VERSION

if TYPE_CHECKING:
    from collections.abc import Sequence

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
_MTC_GUID = "eb704011-1402-11d3-8e77-00a0c969723b"
_IMAGE_SECURITY = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"


def _row(name: str, guid: str, digest: str, *, size: int = 4) -> JsonObject:
    return {"name": name, "guid": guid, "present": True, "attributes": 7, "size": size, "sha256": digest}


def _reading(
    *,
    boot_current: str,
    mtc: str,
    db: str = "D" * 64,
    pk: str = "E" * 64,
    extra: Sequence[JsonValue] = (),
    reverse: bool = False,
) -> JsonObject:
    rows: list[JsonValue] = [
        _row("BootCurrent", _GLOBAL, boot_current, size=2),
        _row("MTC", _MTC_GUID, mtc),
        _row("PK", _GLOBAL, pk),
        _row("db", _IMAGE_SECURITY, db),
        *extra,
    ]
    if reverse:
        rows.reverse()
    return {"meta": {"schema_version": SCHEMA_VERSION}, "uefi": {"variables": rows}}


def _boot1() -> JsonObject:
    return _reading(boot_current="A" * 64, mtc="B" * 64)


def _boot2() -> JsonObject:
    return _reading(boot_current="C" * 64, mtc="F" * 64)


@pytest.mark.os_agnostic
def test_a_reboot_changes_nothing_that_is_scored() -> None:
    cmp = compare_readings(_boot1(), _boot2())
    assert cmp.differences() == []
    assert score(cmp).identical == score(cmp).scored


@pytest.mark.os_agnostic
@pytest.mark.parametrize("name", ["BootCurrent", "MTC"])
def test_the_boot_variables_are_marked_volatile(name: str) -> None:
    statuses = {row.path: row.status for row in compare_readings(_boot1(), _boot2()).rows}
    matching = [status for path, status in statuses.items() if f"[={name}/" in path]
    assert matching, statuses
    assert set(matching) == {FieldStatus.VOLATILE}


@pytest.mark.os_agnostic
def test_a_changed_db_still_differs() -> None:
    after = _reading(boot_current="C" * 64, mtc="F" * 64, db="9" * 64)
    assert compare_readings(_boot1(), after).differences() == [f"uefi.variables[=db/{_IMAGE_SECURITY}].sha256"]


@pytest.mark.os_agnostic
def test_a_changed_pk_still_differs() -> None:
    after = _reading(boot_current="C" * 64, mtc="F" * 64, pk="9" * 64)
    assert compare_readings(_boot1(), after).differences() == [f"uefi.variables[=PK/{_GLOBAL}].sha256"]


@pytest.mark.os_agnostic
def test_a_variable_of_the_same_name_under_another_vendor_is_still_scored() -> None:
    before = _reading(boot_current="A" * 64, mtc="B" * 64, extra=[_row("BootCurrent", _IMAGE_SECURITY, "1" * 64)])
    after = _reading(boot_current="C" * 64, mtc="F" * 64, extra=[_row("BootCurrent", _IMAGE_SECURITY, "2" * 64)])
    differences = compare_readings(before, after).differences()
    assert differences == [f"uefi.variables[=BootCurrent/{_IMAGE_SECURITY}].sha256"]


@pytest.mark.os_agnostic
def test_the_rule_follows_the_entry_not_its_position() -> None:
    after = _reading(boot_current="C" * 64, mtc="F" * 64, reverse=True)
    assert compare_readings(_boot1(), after).differences() == []
