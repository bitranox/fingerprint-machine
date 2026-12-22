"""The static name scan of an ACPI DSDT/SSDT: one hand-built AML snippet per construct it must read or count."""

from __future__ import annotations

import tracemalloc
from functools import partial
from typing import TYPE_CHECKING

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from fingerprint_machine.domain.aml_names import scan_aml_names

if TYPE_CHECKING:
    from collections.abc import Callable

    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_PKG_ONE_BYTE_MAX = 0x3F
# Deeper than the scan follows nested blocks or nested operands.
_TOO_DEEP = 70


def _pkg(body: bytes) -> bytes:
    """Prefix ``body`` with the PkgLength that counts itself (ACPI 20.2.4)."""
    if len(body) + 1 <= _PKG_ONE_BYTE_MAX:
        return bytes([len(body) + 1]) + body
    follow = next(n for n in (1, 2, 3) if len(body) + 1 + n < 1 << (4 + 8 * n))
    total = len(body) + 1 + follow
    return bytes([follow << 6 | (total & 0x0F)]) + (total >> 4).to_bytes(follow, "little") + body


def _table(body: bytes, *, signature: bytes = b"SSDT", revision: int = 2) -> bytes:
    return signature + (36 + len(body)).to_bytes(4, "little") + bytes([revision]) + bytes(27) + body


def _device(name: bytes, body: bytes = b"") -> bytes:
    return b"\x5b\x82" + _pkg(name + body)


def _scope(name: bytes, body: bytes) -> bytes:
    return b"\x10" + _pkg(name + body)


def _name(name: bytes, value: bytes) -> bytes:
    return b"\x08" + name + value


def _method(name: bytes, args: int, body: bytes = b"\xa4\x00") -> bytes:
    return b"\x14" + _pkg(name + bytes([args]) + body)


def _if(predicate: bytes, body: bytes) -> bytes:
    return b"\xa0" + _pkg(predicate + body)


def _else(body: bytes) -> bytes:
    return b"\xa1" + _pkg(body)


def _nested(level: Callable[[bytes], bytes], core: bytes) -> bytes:
    for _ in range(_TOO_DEEP):
        core = level(core)
    return core


def _dword(value: int) -> bytes:
    return b"\x0c" + value.to_bytes(4, "little")


def _string(text: str) -> bytes:
    return b"\x0d" + text.encode() + b"\0"


_PNP0A08 = _dword(0x080AD041)
_PNP0A03 = _dword(0x030AD041)
_INTEGER_IDS = [(b"_UID", "uid"), (b"_ADR", "adr")]


def _objects(result: JsonObject, *, key: str = "objects") -> dict[str, JsonObject]:
    objects = result[key]
    assert isinstance(objects, list)
    return {str(o["path"]): o for o in objects if isinstance(o, dict)}


def _scan(body: bytes, *, revision: int = 2) -> JsonObject:
    return scan_aml_names(_table(body, revision=revision))


@pytest.mark.os_agnostic
def test_a_device_with_an_eisa_hid_and_an_integer_uid() -> None:
    result = _scan(_scope(b"_SB_", _device(b"PCI0", _name(b"_HID", _PNP0A08) + _name(b"_UID", b"\x00"))))
    assert _objects(result) == {
        "\\_SB_.PCI0": {
            "path": "\\_SB_.PCI0",
            "scope_kind": "device",
            "hid": "PNP0A08",
            "cids": [],
            "uid": 0,
            "adr": None,
        }
    }
    assert (result["stops"], result["skipped_conditional"]) == (0, 0)


@pytest.mark.os_agnostic
def test_a_string_hid_a_string_uid_and_an_address() -> None:
    body = _name(b"_HID", _string("QEMU0002")) + _name(b"_UID", _string("CPU Hotplug resources"))
    body += _name(b"_ADR", _dword(0x001F0003))
    found = _objects(_scan(_device(b"FWCF", body)))["\\FWCF"]
    assert (found["hid"], found["uid"], found["adr"]) == ("QEMU0002", "CPU Hotplug resources", 0x001F0003)


@pytest.mark.os_agnostic
def test_a_cid_package_lists_every_constant_id() -> None:
    cids = b"\x12" + _pkg(b"\x02" + _PNP0A03 + _string("ACPI0010"))
    found = _objects(_scan(_device(b"CPUS", _name(b"_CID", cids))))["\\CPUS"]
    assert found["cids"] == ["PNP0A03", "ACPI0010"]


@pytest.mark.os_agnostic
def test_an_id_named_in_a_scope_that_is_no_device_is_recorded_for_that_scope() -> None:
    found = _objects(_scan(_scope(b"_GPE", _name(b"_HID", _string("ACPI0006")))))
    assert found["\\_GPE"]["scope_kind"] == "scope"
    assert found["\\_GPE"]["hid"] == "ACPI0006"


@pytest.mark.os_agnostic
def test_a_hid_computed_by_a_method_is_counted_and_never_stored() -> None:
    result = _scan(_device(b"DEV0", _method(b"_HID", 0, b"\xa4" + _string("ABC0001"))))
    assert _objects(result)["\\DEV0"]["hid"] is None
    assert result["computed"] == {"hid": 1, "cid": 0, "uid": 0, "adr": 0}


@pytest.mark.os_agnostic
def test_bytes_inside_a_package_or_buffer_that_look_like_a_name_are_not_a_declaration() -> None:
    declaration = b"\x08" + b"_HID" + _PNP0A08
    package = b"\x12" + _pkg(b"\x01" + b"\x0a\x08" + b"_HID" + b"\x0c\x41\xd0\x0a\x08")
    buffer = b"\x11" + _pkg(b"\x0a" + bytes([len(declaration)]) + declaration)
    found = _objects(_scan(_device(b"DEV0", _name(b"PKG0", package) + _name(b"BUF0", buffer))))["\\DEV0"]
    assert found["hid"] is None


@pytest.mark.os_agnostic
def test_a_device_inside_if_and_else_is_listed_apart_as_conditional() -> None:
    cond_ref = b"\x5b\x12" + b"\\_OSI" + b"\x00"
    body = _if(cond_ref, _device(b"DEVA", _name(b"_HID", _PNP0A08))) + _else(_device(b"DEVB"))
    result = _scan(body)
    found = _objects(result, key="conditional_objects")
    assert (set(found), found["\\DEVA"]["hid"]) == ({"\\DEVA", "\\DEVB"}, "PNP0A08")
    assert result["objects"] == []


@pytest.mark.os_agnostic
def test_a_device_declared_both_inside_and_outside_an_if_is_unconditional() -> None:
    result = _scan(_if(b"\x01", _device(b"DEV0")) + _device(b"DEV0"))
    assert (set(_objects(result)), result["conditional_objects"]) == ({"\\DEV0"}, [])


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("name", "key"), _INTEGER_IDS)
def test_an_id_set_under_a_condition_on_a_device_that_always_exists_counts_as_computed(name: bytes, key: str) -> None:
    body = _device(b"DEV0") + _scope(b"DEV0", _if(b"\x01", _name(name, b"\x0a\x07")))
    result = _scan(body)
    assert _objects(result)["\\DEV0"][key] is None
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 0, key: 1}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("name", "key"), _INTEGER_IDS)
def test_a_conditional_value_leaves_the_unconditional_one_in_place(name: bytes, key: str) -> None:
    body = _device(b"DEV0", _name(name, b"\x01") + _if(b"\x01", _name(name, b"\x0a\x02")))
    result = _scan(body)
    assert _objects(result)["\\DEV0"][key] == 1
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 0, key: 1}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("name", "key"), _INTEGER_IDS)
def test_a_conditional_device_keeps_the_ids_its_own_body_sets(name: bytes, key: str) -> None:
    result = _scan(_if(b"\x01", _device(b"DEV0", _name(name, b"\x0a\x02"))))
    assert _objects(result, key="conditional_objects")["\\DEV0"][key] == 2
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 0}


@pytest.mark.os_agnostic
def test_an_address_a_method_or_an_expression_gives_is_counted() -> None:
    by_method = _device(b"DEV0", _method(b"_ADR", 0))
    by_expression = _device(b"DEV1", _name(b"_ADR", b"\x72\x01\x01\x00"))
    by_store = _device(b"DEV2") + b"\x70\x0a\x03\x5c\x2e" + b"DEV2" + b"_ADR"
    result = _scan(by_method + by_expression + by_store)
    assert [o["adr"] for o in _objects(result).values()] == [None, None, None]
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 3}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("name", "value"),
    [
        pytest.param(b"_HID", b"\x0e" + b"\xff" * 8, id="a 64-bit _HID"),
        pytest.param(b"_CID", b"\x0e" + b"\xff" * 8, id="a 64-bit _CID"),
        pytest.param(b"_ADR", _string("1F"), id="a text _ADR"),
    ],
)
def test_a_constant_that_cannot_be_that_id_is_counted_and_not_dropped_unseen(name: bytes, value: bytes) -> None:
    result = _scan(_device(b"DEV0", _name(name, value)))
    found = _objects(result)["\\DEV0"]
    assert (found["hid"], found["cids"], found["adr"]) == (None, [], None)
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 0, name.decode().strip("_").lower(): 1}


@pytest.mark.os_agnostic
def test_an_if_whose_condition_cannot_be_stepped_over_is_skipped_and_counted() -> None:
    unknown_condition = b"\x99\x0a\x01\x00"  # ToInteger: not a form the scan steps over
    result = _scan(_if(unknown_condition, _device(b"DEVA")) + _device(b"DEVB"))
    assert set(_objects(result)) == {"\\DEVB"}
    assert result["skipped_conditional"] == 1


@pytest.mark.os_agnostic
def test_a_region_whose_offset_is_a_method_call_with_arguments_is_stepped_over() -> None:
    region = b"\x5b\x80" + b"REG0" + b"\x00" + b"\x72" + b"GBAS" + b"\x0a\x05" + b"\x0b\x00\x61" + b"\x00" + b"\x0a\x10"
    result = _scan(_method(b"GBAS", 1) + region + _device(b"DEV0", _name(b"_HID", _PNP0A08)))
    assert _objects(result)["\\DEV0"]["hid"] == "PNP0A08"
    assert result["stops"] == 0


@pytest.mark.os_agnostic
def test_a_method_declared_in_a_later_scope_is_read_with_its_argument_count() -> None:
    region = b"\x5b\x80" + b"REG0" + b"\x00" + b"\\GBAS" + b"\x0a\x05" + b"\x0a\x10"
    body = _device(b"DEV0", region + _name(b"_HID", _PNP0A08)) + _method(b"GBAS", 1)
    result = _scan(body)
    assert _objects(result)["\\DEV0"]["hid"] == "PNP0A08"
    assert result["stops"] == 0


@pytest.mark.os_agnostic
def test_a_store_at_load_time_into_a_uid_counts_that_uid_as_computed() -> None:
    result = _scan(_device(b"DEV0") + b"\x70\x0a\x03\x5c\x2e" + b"DEV0" + b"_UID" + _device(b"DEV1"))
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 1, "adr": 0}
    assert "\\DEV1" in _objects(result)


@pytest.mark.os_agnostic
def test_an_unknown_opcode_ends_only_its_own_scope() -> None:
    body = _device(b"DEVA", b"\x99" + _device(b"LOST")) + _device(b"DEVB")
    result = _scan(body)
    assert set(_objects(result)) == {"\\DEVA", "\\DEVB"}
    assert result["stops"] == 1


@pytest.mark.os_agnostic
def test_long_package_lengths_and_every_name_prefix_resolve() -> None:
    filler = _name(b"PAD0", b"\x12" + _pkg(b"\x01" + b"\x0d" + b"x" * 80 + b"\0"))
    body = _scope(b"_SB_", filler + _device(b"PCI0", _device(b"\x5e" + b"SIB0")))
    body += _scope(b"\x2e" + b"_SB_" + b"PCI0", _device(b"DEV1"))
    body += _scope(b"\x5c\x2f\x03" + b"_SB_" + b"PCI0" + b"DEV1", _device(b"DEV2"))
    assert set(_objects(_scan(body))) == {"\\_SB_.PCI0", "\\_SB_.SIB0", "\\_SB_.PCI0.DEV1", "\\_SB_.PCI0.DEV1.DEV2"}


@pytest.mark.os_agnostic
def test_power_resources_and_thermal_zones_are_recorded() -> None:
    power = b"\x5b\x84" + _pkg(b"PRS0" + b"\x00\x00\x00")
    zone = b"\x5b\x85" + _pkg(b"TZ00")
    kinds = sorted(str(o["scope_kind"]) for o in _objects(_scan(power + zone)).values())
    assert kinds == ["power_resource", "thermal_zone"]


@pytest.mark.os_agnostic
def test_ones_follows_the_table_revision() -> None:
    adr = _device(b"DEV0", _name(b"_ADR", b"\xff"))
    assert _objects(_scan(adr, revision=1))["\\DEV0"]["adr"] == 0xFFFF_FFFF
    assert _objects(_scan(adr, revision=2))["\\DEV0"]["adr"] == 0xFFFF_FFFF_FFFF_FFFF


@pytest.mark.os_agnostic
def test_a_table_cut_short_counts_a_stop_and_keeps_what_it_read() -> None:
    whole = _table(_device(b"DEVA") + _device(b"DEVB", _name(b"_HID", _PNP0A08)))
    result = scan_aml_names(whole[:-3])
    assert set(_objects(result)) == {"\\DEVA"}
    assert result["stops"] == 2


@pytest.mark.os_agnostic
@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=400))
def test_arbitrary_bytes_never_raise_and_name_only_well_formed_paths(body: bytes) -> None:
    result = scan_aml_names(_table(body))
    for path in (*_objects(result), *_objects(result, key="conditional_objects")):
        assert path.startswith("\\")
        assert all(len(segment) == 4 for segment in path[1:].split(".") if segment)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "level",
    [
        # Named from the root, so the nesting grows and the path does not.
        pytest.param(partial(_device, b"\\DEV0"), id="Device"),
        pytest.param(partial(_scope, b"\\\0"), id="Scope"),
        pytest.param(partial(_if, b"\x01"), id="If"),
        pytest.param(_else, id="Else"),
    ],
)
def test_blocks_nested_past_the_limit_cost_one_stop_and_nothing_after_them(level: Callable[[bytes], bytes]) -> None:
    result = _scan(_nested(level, _device(b"\\DEEP")) + _device(b"DEVZ"))
    assert result["stops"] == 1
    assert "\\DEEP" not in {**_objects(result), **_objects(result, key="conditional_objects")}
    assert "\\DEVZ" in _objects(result)


@pytest.mark.os_agnostic
@pytest.mark.parametrize("operator", [pytest.param(b"\x92", id="LNot"), pytest.param(b"MTHD", id="method call")])
def test_operands_nested_past_the_limit_stop_the_scope(operator: bytes) -> None:
    store = b"\x70" + operator * _TOO_DEEP + b"\x01" + b"\x60"  # Store(LNot(LNot(...)), Local0)
    assert _scan(_method(b"MTHD", 1) + store)["stops"] == 1


@pytest.mark.os_agnostic
def test_a_power_resource_s_body_starts_after_its_level_and_order() -> None:
    power = b"\x5b\x84" + _pkg(b"PRS0" + b"\x01\x02\x03" + _name(b"_UID", b"\x0a\x07"))
    result = _scan(power)
    assert (_objects(result)["\\PRS0"]["uid"], result["stops"]) == (7, 0)


@pytest.mark.os_agnostic
def test_a_method_declared_external_is_called_with_its_argument_count() -> None:
    external = b"\x15" + b"GBAS" + b"\x08\x01"  # External(GBAS, MethodObj, 1 argument)
    region = b"\x5b\x80" + b"REG0" + b"\x00" + b"GBAS" + b"\x0a\x05" + b"\x0a\x10"
    result = _scan(external + region + _device(b"DEV0"))
    assert (set(_objects(result)), result["stops"]) == ({"\\DEV0"}, 0)


@pytest.mark.os_agnostic
@pytest.mark.parametrize("counts", [(1, 2), (2, 1)])
def test_a_call_whose_method_name_has_two_argument_counts_stops_the_scope(counts: tuple[int, int]) -> None:
    methods = _device(b"DEVA", _method(b"GBAS", counts[0])) + _device(b"DEVB", _method(b"GBAS", counts[1]))
    region = b"\x5b\x80" + b"REG0" + b"\x00" + b"GBAS" + b"\x0a\x05" * counts[1] + b"\x0a\x10"
    result = _scan(methods + _device(b"DEVC", region))
    assert (set(_objects(result)), result["stops"]) == ({"\\DEVA", "\\DEVB", "\\DEVC"}, 1)


@pytest.mark.os_agnostic
def test_a_create_field_is_stepped_over_with_its_buffer_index_and_size() -> None:
    create = b"\x5b\x13" + b"BUF0" + b"\x0a\x08" + b"\x0a\x10" + b"FLD0"
    result = _scan(create + _device(b"DEV0"))
    assert (set(_objects(result)), result["stops"]) == ({"\\DEV0"}, 0)


@pytest.mark.os_agnostic
def test_a_while_block_is_skipped_and_counted() -> None:
    loop = b"\xa2" + _pkg(b"\x01" + _device(b"DEVA"))
    result = _scan(loop + _device(b"DEVB"))
    assert (set(_objects(result)), result["skipped_conditional"], result["stops"]) == ({"\\DEVB"}, 1, 0)


_CID_PACKAGE = b"\x12" + _pkg(b"\x01" + _PNP0A08)
_OF_DEV1 = b"\x2eDEV1"


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("name", "value", "key", "expected"),
    [
        pytest.param(b"_HID", _PNP0A08, "hid", "PNP0A08", id="_HID"),
        pytest.param(b"_CID", _PNP0A08, "cids", ["PNP0A08"], id="_CID"),
        pytest.param(b"_CID", _CID_PACKAGE, "cids", ["PNP0A08"], id="_CID Package"),
        pytest.param(b"_UID", b"\x0a\x07", "uid", 7, id="_UID"),
        pytest.param(b"_ADR", b"\x0a\x07", "adr", 7, id="_ADR"),
    ],
)
def test_an_id_named_by_a_path_goes_to_the_object_the_path_names(
    name: bytes, value: bytes, key: str, expected: JsonValue
) -> None:
    result = _scan(_device(b"DEV0", _device(b"DEV1") + _name(_OF_DEV1 + name, value)))
    found = _objects(result)
    assert found["\\DEV0.DEV1"][key] == expected
    assert found["\\DEV0"][key] in (None, [])
    assert result == _scan(_device(b"DEV0", _device(b"DEV1") + _scope(b"DEV1", _name(name, value))))


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("name", "key"), [(b"_HID", "hid"), (b"_CID", "cid"), (b"_UID", "uid"), (b"_ADR", "adr")])
def test_an_id_method_named_by_a_path_is_counted(name: bytes, key: str) -> None:
    result = _scan(_device(b"DEV0", _device(b"DEV1") + _method(_OF_DEV1 + name, 0)))
    assert result["computed"] == {"hid": 0, "cid": 0, "uid": 0, "adr": 0, key: 1}


@pytest.mark.os_agnostic
def test_a_conditional_id_named_by_a_path_is_counted_when_its_object_always_exists() -> None:
    result = _scan(_device(b"DEV1") + _if(b"\x01", _name(_OF_DEV1 + b"_CID", _CID_PACKAGE)))
    assert _objects(result)["\\DEV1"]["cids"] == []
    assert result["computed"] == {"hid": 0, "cid": 1, "uid": 0, "adr": 0}


@pytest.mark.os_agnostic
@pytest.mark.parametrize(("name", "key"), _INTEGER_IDS)
def test_an_id_on_an_object_another_table_declares_is_listed_under_its_path(name: bytes, key: str) -> None:
    result = _scan(_name(_OF_DEV1 + name, b"\x0a\x07"))
    found = _objects(result)["\\DEV1"]
    assert (found["scope_kind"], found[key]) == ("scope", 7)


def _multi(segments: int) -> bytes:
    return b"\x2f" + bytes([segments]) + b"SEG0" * segments


def _peak(table: bytes) -> int:
    tracemalloc.start()
    try:
        scan_aml_names(table)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.os_agnostic
def test_a_path_longer_than_any_firmware_writes_stops_its_scope() -> None:
    longest = _scope(_multi(63), _device(b"DEV0"))
    longer = _scope(_multi(64), _device(b"DEV0") + _device(b"DEV1"))
    result = _scan(longest + longer + _device(b"DEV2"))
    assert (len(_objects(result)), result["stops"]) == (2, 1)


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    "prefix",
    [
        # Scopes in scopes, each adding the most segments one name can hold.
        pytest.param([_multi(255)] * 60, id="past the longest path"),
        pytest.param([_multi(63)], id="at the longest path"),
    ],
)
def test_the_memory_a_scan_takes_grows_with_the_table_and_not_with_its_paths(prefix: list[bytes]) -> None:
    def table(devices: int) -> bytes:
        body = _device(b"DEV0", _name(b"_UID", b"\x01")) * devices
        for name in prefix:
            body = _scope(name, body)
        # Distinct names, so that every device is an object of its own.
        return _table(b"".join(_numbered(body, devices)))

    small, large = table(500), table(1000)
    per_byte = [_peak(raw) / len(raw) for raw in (small, large)]
    assert max(per_byte) < 200
    assert _peak(large) < 2.5 * _peak(small)


def _numbered(body: bytes, devices: int) -> list[bytes]:
    parts = body.split(b"DEV0")
    assert len(parts) == devices + 1
    return [parts[0], *(f"D{i:03X}".encode() + part for i, part in enumerate(parts[1:]))]
