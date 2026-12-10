"""SMBIOS tables of one Windows 11 VM and the computer hardware ids Windows wrote for each.

Recorded 2026-12-10 on a QEMU q35 / OVMF virtual machine running Windows 11 (build 26100, ANSI
code page 1252): the type-1 and type-2 strings were set through the hypervisor's SMBIOS options, the
VM booted, and the raw table (``MSSmBios_RawSMBiosTables``, SMBIOS 2.8) was read together with the
value ``ComputerHardwareIds`` under
``HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation``, which Windows writes at boot,
and the output of ``ComputerHardwareIds.exe`` (WDK 10.0.26100). ``registry_ids`` is Windows' own
list; ``tool_baseboard_ids`` the ids the tool listed from the baseboard combinations, which
Windows' list never holds.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class WindowsChidVector:
    """One recorded table and the ids Windows listed for it."""

    name: str
    what: str
    table_base64: str
    registry_ids: tuple[str, ...]
    tool_baseboard_ids: tuple[str, ...]


WINDOWS_CHID_VECTORS: tuple[WindowsChidVector, ...] = (
    WindowsChidVector(
        name="v0-none",
        what="no Family, no SKU",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgAAUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAAAMWAAMBAQIAAAMDAwIAAAAAAAAAAABRRU1VAHBjLXEzNS0xMS4wAAAEKgAEAQP+AqkGAwD/+4sXAwAAANAH"
            "0AdBAf///////wAAAAQEBAIAAQBDUFUgMABRRU1VAHBjLXEzNS0xMS4wAAAQFwAQAQMGAACAAP7/AQAAAAAAAAAAAAAA"
            "ESgAEQAQ/v//////ACAJAAEABwIAAAACAAAAAAAAAAAAAAAAAAAAAERJTU0gMABRRU1VAAATHwATAAAAAP//HwAAEAEA"
            "AAAAAAAAAAAAAAAAAAAAAAATHwETAABAAP//nwAAEAEAAAAAAAAAAAAAAAAAAAAAAAAgCwAgAAAAAAAAAAAAABoAAAEC"
            "AOgDAAgAAAAAAAAAABwAAP//AABQcm94bW94IGRpc3RyaWJ1dGlvbiBvZiBFREsgSUkANC4yMDI2LjA4LTEAMDgvMjYv"
            "MjAyNgAAfwT//gAA"
        ),
        registry_ids=(
            "8db17481-681c-5fa8-9db2-1e204652ee78",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "0005a67e-b5cb-59d5-b9fd-be410637d24e",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v1-family",
        what="Family 'Fam1', no SKU",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgAEUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAARmFtMQAAAxYAAwEBAgAAAwMDAgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcD"
            "AAAA0AfQB0EB////////AAAABAQEAgABAENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAA"
            "AAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8f"
            "AAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAA"
            "GgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAw"
            "OC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "1116225d-a52e-5469-acbc-f969ee9bdeaa",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "72ea2d6e-5b8e-57ff-a304-44bb95eb2b73",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v2-sku",
        what="SKU 'SKU1', no Family",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQAUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQAAAxYAAwEBAgAAAwMDAgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcD"
            "AAAA0AfQB0EB////////AAAABAQEAgABAENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAA"
            "AAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8f"
            "AAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAA"
            "GgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAw"
            "OC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "9c42c0bd-2553-50fa-b51d-888ac2d5d610",
            "8db17481-681c-5fa8-9db2-1e204652ee78",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "a6371e62-4b20-560f-8a4c-a001763f28ff",
            "0005a67e-b5cb-59d5-b9fd-be410637d24e",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v3-family-sku",
        what="Family 'Fam1' and SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQBGYW0xAAADFgADAQECAAADAwMCAAAAAAAAAAAAUUVNVQBwYy1xMzUtMTEuMAAABCoABAED/gKpBgMA"
            "//uLFwMAAADQB9AHQQH///////8AAAAEBAQCAAEAQ1BVIDAAUUVNVQBwYy1xMzUtMTEuMAAAEBcAEAEDBgAAgAD+/wEA"
            "AAAAAAAAAAAAABEoABEAEP7//////wAgCQABAAcCAAAAAgAAAAAAAAAAAAAAAAAAAABESU1NIDAAUUVNVQAAEx8AEwAA"
            "AAD//x8AABABAAAAAAAAAAAAAAAAAAAAAAAAEx8BEwAAQAD//58AABABAAAAAAAAAAAAAAAAAAAAAAAAIAsAIAAAAAAA"
            "AAAAAAAaAAABAgDoAwAIAAAAAAAAAAAcAAD//wAAUHJveG1veCBkaXN0cmlidXRpb24gb2YgRURLIElJADQuMjAyNi4w"
            "OC0xADA4LzI2LzIwMjYAAH8E//4AAA=="
        ),
        registry_ids=(
            "8211f9d3-c47b-5590-813e-7b266695dfa7",
            "1116225d-a52e-5469-acbc-f969ee9bdeaa",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "ebc32305-60ab-5693-8a0f-2c3e519aa366",
            "72ea2d6e-5b8e-57ff-a304-44bb95eb2b73",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v4-ws-family",
        what="Family of three spaces, SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQAgICAAAAMWAAMBAQIAAAMDAwIAAAAAAAAAAABRRU1VAHBjLXEzNS0xMS4wAAAEKgAEAQP+AqkGAwD/"
            "+4sXAwAAANAH0AdBAf///////wAAAAQEBAIAAQBDUFUgMABRRU1VAHBjLXEzNS0xMS4wAAAQFwAQAQMGAACAAP7/AQAA"
            "AAAAAAAAAAAAESgAEQAQ/v//////ACAJAAEABwIAAAACAAAAAAAAAAAAAAAAAAAAAERJTU0gMABRRU1VAAATHwATAAAA"
            "AP//HwAAEAEAAAAAAAAAAAAAAAAAAAAAAAATHwETAABAAP//nwAAEAEAAAAAAAAAAAAAAAAAAAAAAAAgCwAgAAAAAAAA"
            "AAAAABoAAAECAOgDAAgAAAAAAAAAABwAAP//AABQcm94bW94IGRpc3RyaWJ1dGlvbiBvZiBFREsgSUkANC4yMDI2LjA4"
            "LTEAMDgvMjYvMjAyNgAAfwT//gAA"
        ),
        registry_ids=(
            "9c42c0bd-2553-50fa-b51d-888ac2d5d610",
            "8db17481-681c-5fa8-9db2-1e204652ee78",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "a6371e62-4b20-560f-8a4c-a001763f28ff",
            "0005a67e-b5cb-59d5-b9fd-be410637d24e",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v5-edges",
        what="Manufacturer '007 Corp', Family 'Fam1' + vertical tab, product 'Prod\u00fckt' in UTF-8, SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFMDA3IENvcnAAUHJvZMO8a3QAcGMtcTM1LTExLjAAU0tVMQBGYW0xCwAA"
            "AxYAAwEBAgAAAwMDAgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////"
            "////AAAABAQEAgABAENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+"
            "//////8AIAkAAQAHAgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAA"
            "AAAAAAAAAAAAABMfARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAA"
            "AAAAAAAAHAAA//8AAFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/"
            "BP/+AAA="
        ),
        registry_ids=(
            "5bfb587a-14be-5cdd-818d-e06b5c08790a",
            "97f33bf0-0c10-5c45-a512-50f760dcf26b",
            "7a1997a4-a404-53ac-b5d7-6cb8da615649",
            "77f498d1-5b6d-57ba-96cf-a359c33f5e2e",
            "0a5aacae-3792-544e-acdb-f438377b0c5d",
            "643c768a-2583-57ba-9c80-af37a1e628ac",
            "04abe8ac-495f-5b5e-bd0e-387f5213ed16",
            "4223f170-ea8c-5d8b-b407-b33031ddfd96",
            "64f6edfe-b846-5adc-a418-2a4ba3ddcefa",
            "9605378a-704e-5ceb-94a6-1c096018644c",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v6-ws-product",
        what="product of one space, Family 'Fam1', SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQAgAHBjLXEzNS0xMS4wAFNLVTEARmFtMQAAAxYAAwEBAgAAAwMD"
            "AgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAABAQEAgAB"
            "AENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8AIAkAAQAH"
            "AgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAAAAAAABMf"
            "ARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAAHAAA//8A"
            "AFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "fdeb17cb-2bd5-5a93-9b9e-8d6c2e1db201",
            "2e31362b-3672-52c8-a6e6-2b55359a0642",
            "058fcea6-08f6-5117-8616-e7f391303ec9",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v7-trim-bytes",
        what="Family 'Fam1 ', SKU ' SKU1', product bytes 50 80 9f a0 58",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQBQgJ+gWABwYy1xMzUtMTEuMAAgU0tVMQBGYW0xIAAAAxYAAwEB"
            "AgAAAwMDAgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAA"
            "BAQEAgABAENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8A"
            "IAkAAQAHAgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAA"
            "AAAAABMfARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAA"
            "HAAA//8AAFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "891a8072-8cba-5b89-a6db-30fdf24eff50",
            "3b82c251-98ba-5b1a-8990-ae4950afe59e",
            "398009b9-49e2-5a31-b054-a0e05d4eb98d",
            "399fb068-0e8c-5d1c-9feb-2d3ec39bfe1a",
            "a936e2d9-8eca-5985-929b-943c1497a068",
            "daa25beb-d73a-5581-857e-0a5d7c054024",
            "4871c907-f05e-5680-abf5-8125fe106fdd",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="v8-tab-spaces",
        what="Family 'Fam1' plus a tab, SKU 'SKU1  ', product a tab plus 'Prod'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQAJUHJvZABwYy1xMzUtMTEuMABTS1UxICAARmFtMQkAAAMWAAMB"
            "AQIAAAMDAwIAAAAAAAAAAABRRU1VAHBjLXEzNS0xMS4wAAAEKgAEAQP+AqkGAwD/+4sXAwAAANAH0AdBAf///////wAA"
            "AAQEBAIAAQBDUFUgMABRRU1VAHBjLXEzNS0xMS4wAAAQFwAQAQMGAACAAP7/AQAAAAAAAAAAAAAAESgAEQAQ/v//////"
            "ACAJAAEABwIAAAACAAAAAAAAAAAAAAAAAAAAAERJTU0gMABRRU1VAAATHwATAAAAAP//HwAAEAEAAAAAAAAAAAAAAAAA"
            "AAAAAAATHwETAABAAP//nwAAEAEAAAAAAAAAAAAAAAAAAAAAAAAgCwAgAAAAAAAAAAAAABoAAAECAOgDAAgAAAAAAAAA"
            "ABwAAP//AABQcm94bW94IGRpc3RyaWJ1dGlvbiBvZiBFREsgSUkANC4yMDI2LjA4LTEAMDgvMjYvMjAyNgAAfwT//gAA"
        ),
        registry_ids=(
            "9b0ef44a-84da-563b-aafb-a186d39a5f9f",
            "de60e9bb-fd8b-5e39-94ba-6e63cc53ca48",
            "21e241d7-041c-552d-a0ea-56bbc0979886",
            "0654a0ea-ef9c-5142-ba89-d78733b2e58f",
            "ddb79ced-b41f-5f27-8d59-2e7970d7b238",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "2a4af8fd-0fe8-542f-bbb2-86564ad01fcf",
            "e34427c1-fc5e-5bc8-bf87-4d559df16989",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="b0-board-all",
        what="baseboard 'BBM' / 'BBP', Family 'Fam1', SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQBGYW0xAAACDwACAQIDAAABAAADCgBCQk0AQkJQAHBjLXEzNS0xMS4wAAADFgADAQECAAADAwMCAAAA"
            "AAAAAAAAUUVNVQBwYy1xMzUtMTEuMAAABCoABAED/gKpBgMA//uLFwMAAADQB9AHQQH///////8AAAAEBAQCAAEAQ1BV"
            "IDAAUUVNVQBwYy1xMzUtMTEuMAAAEBcAEAEDBgAAgAD+/wEAAAAAAAAAAAAAABEoABEAEP7//////wAgCQABAAcCAAAA"
            "AgAAAAAAAAAAAAAAAAAAAABESU1NIDAAUUVNVQAAEx8AEwAAAAD//x8AABABAAAAAAAAAAAAAAAAAAAAAAAAEx8BEwAA"
            "QAD//58AABABAAAAAAAAAAAAAAAAAAAAAAAAIAsAIAAAAAAAAAAAAAAaAAABAgDoAwAIAAAAAAAAAAAcAAD//wAAUHJv"
            "eG1veCBkaXN0cmlidXRpb24gb2YgRURLIElJADQuMjAyNi4wOC0xADA4LzI2LzIwMjYAAH8E//4AAA=="
        ),
        registry_ids=(
            "8211f9d3-c47b-5590-813e-7b266695dfa7",
            "1116225d-a52e-5469-acbc-f969ee9bdeaa",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "ebc32305-60ab-5693-8a0f-2c3e519aa366",
            "72ea2d6e-5b8e-57ff-a304-44bb95eb2b73",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(
            "111defda-e978-5f9e-b4e3-aa520f8a9261",
            "89c8c251-91d6-551a-8152-f9371a4ae310",
            "fd1c9f17-33f8-5568-adf1-f2bb2574bb2c",
            "2fcc352a-9c35-5836-89a5-c8d887651be5",
            "9d8d36d5-c4b8-5e11-b14e-9f25b9d440a8",
        ),
    ),
    WindowsChidVector(
        name="b1-board-no-family",
        what="baseboard 'BBM' / 'BBP', no Family, SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQAUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQAAAg8AAgECAwAAAQAAAwoAQkJNAEJCUABwYy1xMzUtMTEuMAAAAxYAAwEBAgAAAwMDAgAAAAAAAAAA"
            "AFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAABAQEAgABAENQVSAwAFFF"
            "TVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIAAAAA"
            "AAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA//+f"
            "AAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3htb3gg"
            "ZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "9c42c0bd-2553-50fa-b51d-888ac2d5d610",
            "8db17481-681c-5fa8-9db2-1e204652ee78",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "a6371e62-4b20-560f-8a4c-a001763f28ff",
            "0005a67e-b5cb-59d5-b9fd-be410637d24e",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(
            "6794b522-13e1-50a0-9018-9f2d8ebfb96d",
            "89c8c251-91d6-551a-8152-f9371a4ae310",
            "fd1c9f17-33f8-5568-adf1-f2bb2574bb2c",
            "9d8d36d5-c4b8-5e11-b14e-9f25b9d440a8",
        ),
    ),
    WindowsChidVector(
        name="b2-board-ws-product",
        what="baseboard 'BBM' / 'BBP', product of one space, Family 'Fam1', SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQAgAHBjLXEzNS0xMS4wAFNLVTEARmFtMQAAAg8AAgECAwAAAQAA"
            "AwoAQkJNAEJCUABwYy1xMzUtMTEuMAAAAxYAAwEBAgAAAwMDAgAAAAAAAAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQB"
            "A/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAABAQEAgABAENQVSAwAFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYA"
            "AIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIAAAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUA"
            "ABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACAL"
            "ACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3htb3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0"
            "LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "fdeb17cb-2bd5-5a93-9b9e-8d6c2e1db201",
            "2e31362b-3672-52c8-a6e6-2b55359a0642",
            "058fcea6-08f6-5117-8616-e7f391303ec9",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(
            "89c8c251-91d6-551a-8152-f9371a4ae310",
            "2fcc352a-9c35-5836-89a5-c8d887651be5",
            "9d8d36d5-c4b8-5e11-b14e-9f25b9d440a8",
        ),
    ),
    WindowsChidVector(
        name="b3-ws-board-product",
        what="baseboard 'BBM' with a product of one space, Family 'Fam1', SKU 'SKU1'",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgQFUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAAU0tVMQBGYW0xAAACDwACAQIDAAABAAADCgBCQk0AIABwYy1xMzUtMTEuMAAAAxYAAwEBAgAAAwMDAgAAAAAA"
            "AAAAAFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAABAQEAgABAENQVSAw"
            "AFFFTVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIA"
            "AAAAAAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA"
            "//+fAAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3ht"
            "b3ggZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "8211f9d3-c47b-5590-813e-7b266695dfa7",
            "1116225d-a52e-5469-acbc-f969ee9bdeaa",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "ebc32305-60ab-5693-8a0f-2c3e519aa366",
            "72ea2d6e-5b8e-57ff-a304-44bb95eb2b73",
            "e93c6d52-1fa7-5a85-8dca-4c646fbb1e7f",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(),
    ),
    WindowsChidVector(
        name="b4-board-no-sku",
        what="baseboard 'BBM' / 'BBP', Family 'Fam1', no SKU",
        table_base64=(
            "ARsAAQECAwA8LR5vWkt4SYh3ZlVEMyIRBgAEUUVNVQBTdGFuZGFyZCBQQyAoUTM1ICsgSUNIOSwgMjAwOSkAcGMtcTM1"
            "LTExLjAARmFtMQAAAg8AAgECAwAAAQAAAwoAQkJNAEJCUABwYy1xMzUtMTEuMAAAAxYAAwEBAgAAAwMDAgAAAAAAAAAA"
            "AFFFTVUAcGMtcTM1LTExLjAAAAQqAAQBA/4CqQYDAP/7ixcDAAAA0AfQB0EB////////AAAABAQEAgABAENQVSAwAFFF"
            "TVUAcGMtcTM1LTExLjAAABAXABABAwYAAIAA/v8BAAAAAAAAAAAAAAARKAARABD+//////8AIAkAAQAHAgAAAAIAAAAA"
            "AAAAAAAAAAAAAAAARElNTSAwAFFFTVUAABMfABMAAAAA//8fAAAQAQAAAAAAAAAAAAAAAAAAAAAAABMfARMAAEAA//+f"
            "AAAQAQAAAAAAAAAAAAAAAAAAAAAAACALACAAAAAAAAAAAAAAGgAAAQIA6AMACAAAAAAAAAAAHAAA//8AAFByb3htb3gg"
            "ZGlzdHJpYnV0aW9uIG9mIEVESyBJSQA0LjIwMjYuMDgtMQAwOC8yNi8yMDI2AAB/BP/+AAA="
        ),
        registry_ids=(
            "1116225d-a52e-5469-acbc-f969ee9bdeaa",
            "8047b6ce-a6ef-5226-bc17-29af3df74ec3",
            "72ea2d6e-5b8e-57ff-a304-44bb95eb2b73",
            "817fca52-ae83-52f5-8642-9497f79d49d0",
            "cf288230-ff3f-5fe6-960d-7556beb9b15f",
            "3673e5af-4b17-57f3-b9a4-7de906abf68b",
            "3486fece-d7a3-58e0-a818-dd3796662b51",
        ),
        tool_baseboard_ids=(
            "fd1c9f17-33f8-5568-adf1-f2bb2574bb2c",
            "2fcc352a-9c35-5836-89a5-c8d887651be5",
            "9d8d36d5-c4b8-5e11-b14e-9f25b9d440a8",
        ),
    ),
)

__all__ = ["WINDOWS_CHID_VECTORS", "WindowsChidVector"]
