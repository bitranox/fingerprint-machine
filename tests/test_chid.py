"""Computer hardware ids against Windows' own lists and the vectors fwupd and systemd publish.

The nine recorded tables in ``chid_windows_vectors`` carry the ids Windows wrote for each; they
decide the string and missing-field rules. The ThinkPad T440s values and all fifteen GUIDs are
fwupd's own test (``libfwupdplugin/fu-hwids-test.c`` at fwupd ce604913); the Micro-Star values and
GUIDs are the ``fwupdtool hwids`` output systemd checks its implementation against
(``src/test/test-chid.c`` at systemd 6242f1d6). Every field of those two machines is present and
plain ASCII, where fwupd's rules and Windows' agree. Both are rebuilt here as SMBIOS structures and
read through the public functions, so the field offsets and the formatting are under test, not
only the hash.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest
from chid_windows_vectors import WINDOWS_CHID_VECTORS, WindowsChidVector
from machine_builder import b, structure

from fingerprint_machine.domain.chid import (
    CHID_COMBINATIONS,
    ChidField,
    ChidInputs,
    ChidSource,
    chid,
    chid_inputs_from_dmi_id,
    chid_inputs_from_structures,
    computer_hardware_ids,
)
from fingerprint_machine.domain.smbios import SmbiosStructure, decode_smbios, parse_smbios_structures

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject

_T440S_IDS = (
    "147efce9-f201-5fc8-ab0c-c859751c3440",
    "b7cceb67-774c-537e-bf8b-22c6107e9a74",
    "f5ff077f-3eeb-5bae-be1c-e98ffe8ce5f8",
    "3faec92a-3ae3-5744-be88-495e90a7d541",
    "660ccba8-1b78-5a33-80e6-9fb8354ee873",
    "8dc9b7c5-f5d5-5850-9ab3-bd6f0549d814",
    "178cd22d-ad9f-562d-ae0a-34009822cdbe",
    "da1da9b6-62f5-5f22-8aaa-14db7eeda2a4",
    "059eb22d-6dc7-59af-abd3-94bbe017f67c",
    "0cf8618d-9eff-537c-9f35-46861406eb9c",
    "f4275c1f-6130-5191-845c-3426247eb6a1",
    "db73af4c-4612-50f7-b8a7-787cf4871847",
    "e093d715-70f7-51f4-b6c8-b4a7e31def85",
    "f8e1de5f-b68c-5f52-9d1a-f1ba52f1f773",
    "6de5d951-d755-576b-bd09-c5cf66b27234",
)
_MSI_IDS = (
    "f59668ca-22bc-52a0-b6b5-1f6ce81b08e0",
    "f735f7a0-40da-5bfe-8ac2-0090532ee6d0",
    "25880e68-e005-5ca7-88b6-650de596604f",
    "01e09b32-de05-56ca-b9d1-9486ad5f381d",
    "cad87a11-1813-507b-9aab-9a5f457b649c",
    "377c823d-60d1-55b0-9678-76cd2af9d086",
    "28ac9cf2-5bde-59f7-aebe-4b3d008090fe",
    "e821e0e2-e11a-5e94-bf5d-ffe53c5e5048",
    "1c092f1d-dc7b-564f-8a3d-128d7292fab8",
    "c12c1f4a-332d-5d72-aa36-7a3d413b479a",
    "28ac9cf2-5bde-59f7-aebe-4b3d008090fe",
    "e821e0e2-e11a-5e94-bf5d-ffe53c5e5048",
    "bdd76d3e-147f-58a9-a0b2-42136454ed07",
    "b2e58e8b-fb10-5cd0-8fb0-5bd931f1871a",
    "50af5797-a2f2-58b1-9a1a-453bcbb2e025",
)


def _table(*, bios: list[str], major: int, minor: int, system: list[str], board: list[str], chassis: int) -> bytes:
    return b"".join(
        [
            structure(0, 0, 0x18, {4: b(1), 5: b(2), 0x14: b(major), 0x15: b(minor)}, bios),
            structure(1, 1, 0x1B, {4: b(1), 5: b(2), 0x19: b(3), 0x1A: b(4)}, system),
            structure(2, 2, 0x0F, {4: b(1), 5: b(2)}, board),
            structure(3, 3, 0x15, {5: b(chassis)}, []),
            structure(127, 4, 0x04, {}, []),
        ]
    )


def _ids(table: bytes) -> list[object]:
    found = computer_hardware_ids(chid_inputs_from_structures(parse_smbios_structures(table)))
    return [found[f"HardwareID-{i:02d}"] for i in range(15)]


@pytest.mark.os_agnostic
def test_the_t440s_table_gives_fwupds_fifteen_ids() -> None:
    table = _table(
        bios=["LENOVO", "GJET75WW (2.25 )"],
        major=2,
        minor=0x19,
        system=["LENOVO", "20ARS19C0C", "LENOVO_MT_20AR_BU_Think_FM_ThinkPad T440s", "ThinkPad T440s"],
        board=["LENOVO", "20ARS19C0C"],
        chassis=0x0A,
    )
    assert _ids(table) == list(_T440S_IDS)


@pytest.mark.os_agnostic
def test_the_msi_table_gives_the_ids_fwupdtool_printed() -> None:
    maker = "Micro-Star International Co., Ltd."
    table = _table(
        bios=["American Megatrends International, LLC.", "1.E5"],
        major=5,
        minor=0x20,
        system=[maker, "MS-7D70", "To be filled by O.E.M.", "To be filled by O.E.M."],
        board=[maker, "MPG X670E CARBON WIFI (MS-7D70)"],
        chassis=3,
    )
    assert _ids(table) == list(_MSI_IDS)


@pytest.mark.os_agnostic
def test_a_missing_field_leaves_out_only_the_ids_that_need_it() -> None:
    no_sku = structure(1, 1, 0x1B, {4: b(1), 5: b(2), 0x1A: b(3)}, ["LENOVO", "20ARS19C0C", "ThinkPad T440s"])
    ids = computer_hardware_ids(chid_inputs_from_structures(parse_smbios_structures(no_sku)))
    absent = sorted(k for k, v in ids.items() if v is None)
    assert absent == [f"HardwareID-{i:02d}" for i in (0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 13)]
    assert ids["HardwareID-05"] == _T440S_IDS[5]


@pytest.mark.os_agnostic
@pytest.mark.parametrize("vector", WINDOWS_CHID_VECTORS, ids=lambda v: v.name)
def test_a_recorded_table_gives_exactly_the_ids_windows_wrote(vector: WindowsChidVector) -> None:
    chids = decode_smbios(base64.b64decode(vector.table_base64), "2.8")["chids"]
    assert isinstance(chids, dict)
    listed = chids["listed_by_windows"]
    assert isinstance(listed, list)
    ids = [chids[label] for label in listed if isinstance(label, str)]
    assert {value for value in ids if isinstance(value, str)} == set(vector.registry_ids)
    assert len(ids) == len(vector.registry_ids)


@pytest.mark.os_agnostic
@pytest.mark.parametrize("vector", WINDOWS_CHID_VECTORS, ids=lambda v: v.name)
def test_a_recorded_table_gives_the_baseboard_ids_the_microsoft_tool_lists(vector: WindowsChidVector) -> None:
    chids = decode_smbios(base64.b64decode(vector.table_base64), "2.8")["chids"]
    assert isinstance(chids, dict)
    baseboard = [chids[f"HardwareID-{index:02d}"] for index in (3, 6, 8, 10, 13)]
    assert {value for value in baseboard if isinstance(value, str)} == set(vector.tool_baseboard_ids)


@pytest.mark.os_agnostic
def test_windows_lists_every_computed_id_except_the_baseboard_ones() -> None:
    values = dict.fromkeys(ChidField, "x")
    ids = computer_hardware_ids(ChidInputs(ChidSource.TABLE, values))
    assert all(ids[f"HardwareID-{index:02d}"] is not None for index in range(15))
    expected = [f"HardwareID-{index:02d}" for index in range(15) if index not in (3, 6, 8, 10, 13)]
    assert ids["listed_by_windows"] == expected


def _manufacturer(text: str) -> str | None:
    one = SmbiosStructure(1, 1, bytes([1, 0x1B, 1, 0, 1]), (text,))
    return chid_inputs_from_structures([one]).values.get(ChidField.MANUFACTURER)


@pytest.mark.os_agnostic
def test_only_trailing_spaces_are_cut() -> None:
    assert _manufacturer("LENOVO   ") == "LENOVO"
    assert _manufacturer(" 0LENOVO\t") == " 0LENOVO\t"
    assert _manufacturer("LENOVO\x0b ") == "LENOVO\x0b"


@pytest.mark.os_agnostic
def test_a_string_of_spaces_is_a_missing_field() -> None:
    blank = SmbiosStructure(1, 1, bytes([1, 0x1B, 1, 0, 1]), ("   ",))
    inputs = chid_inputs_from_structures([blank])
    assert ChidField.MANUFACTURER not in inputs.values
    assert computer_hardware_ids(inputs)["HardwareID-14"] is None


@pytest.mark.os_agnostic
def test_string_bytes_are_read_as_windows_1252() -> None:
    assert _manufacturer("\x80\x9f\xa0\xe9") == chr(0x20AC) + chr(0x0178) + "\xa0\xe9"
    assert _manufacturer("\x81\x9d") == "\x81\x9d"


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("missing", "hashed_empty"),
    [
        (ChidField.FAMILY, frozenset({0, 1, 3, 4, 5})),
        (ChidField.PRODUCT_NAME, frozenset({0, 1, 2})),
        (ChidField.PRODUCT_SKU, frozenset[int]()),
        (ChidField.BASEBOARD_PRODUCT, frozenset[int]()),
    ],
)
def test_a_missing_field_is_hashed_empty_only_where_windows_does(
    missing: ChidField, hashed_empty: frozenset[int]
) -> None:
    values = {field: "x" for field in ChidField if field is not missing}
    ids = computer_hardware_ids(ChidInputs(ChidSource.TABLE, values))
    for index, fields in enumerate(CHID_COMBINATIONS):
        label = f"HardwareID-{index:02d}"
        if missing not in fields:
            assert ids[label] == chid(["x"] * len(fields)), label
        elif index in hashed_empty:
            assert ids[label] == chid(["" if field is missing else "x" for field in fields]), label
        else:
            assert ids[label] is None, label


@pytest.mark.os_agnostic
def test_the_chassis_lock_bit_is_kept_in_the_enclosure() -> None:
    locked = SmbiosStructure(3, 3, bytes([3, 0x15, 3, 0, 0, 0x8A]), ())
    assert chid_inputs_from_structures([locked]).values[ChidField.ENCLOSURE_KIND] == "8a"


@pytest.mark.os_agnostic
def test_dmi_id_values_give_the_tables_ids_but_cannot_restore_the_lock_bit() -> None:
    dmi: JsonObject = {
        "sys_vendor": "LENOVO",
        "product_name": "20ARS19C0C",
        "product_sku": "LENOVO_MT_20AR_BU_Think_FM_ThinkPad T440s",
        "product_family": "ThinkPad T440s",
        "bios_vendor": "LENOVO",
        "bios_version": "GJET75WW (2.25 )",
        "bios_release": "2.25",
        "board_vendor": "LENOVO",
        "board_name": "20ARS19C0C",
        "chassis_type": "10",
        "product_serial": {"error": "NeedsRootError: needs root"},
    }
    ids = computer_hardware_ids(chid_inputs_from_dmi_id(dmi))
    assert ids["computed_from"] == ChidSource.DMI_ID.value
    assert [ids[f"HardwareID-{i:02d}"] for i in range(15)] == list(_T440S_IDS)


@pytest.mark.os_agnostic
def test_an_unreadable_dmi_value_is_a_missing_field() -> None:
    dmi: JsonObject = {"sys_vendor": {"error": "x"}, "bios_release": "garbage", "chassis_type": "x"}
    inputs = chid_inputs_from_dmi_id(dmi)
    assert dict(inputs.values) == {}


@pytest.mark.os_agnostic
def test_the_first_structure_of_a_type_is_the_one_read() -> None:
    first = SmbiosStructure(1, 1, bytes([1, 0x1B, 1, 0, 1]), ("LENOVO",))
    second = SmbiosStructure(1, 2, bytes([1, 0x1B, 2, 0, 1]), ("Other",))
    assert chid_inputs_from_structures([first, second]).values[ChidField.MANUFACTURER] == "LENOVO"
