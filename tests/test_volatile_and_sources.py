"""Counters that change between two readings of one machine, and where each compared value comes from."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from fingerprint_machine.domain.compare import FieldStatus, ReadingLabels, compare_readings, comparison_document, score
from fingerprint_machine.domain.schema import SCHEMA_VERSION
from fingerprint_machine.domain.sources import source_of

if TYPE_CHECKING:
    from fingerprint_machine.domain.json_types import JsonObject, JsonValue

_META: JsonObject = {"schema_version": SCHEMA_VERSION}


def _status(path: str, a: JsonObject, b: JsonObject) -> FieldStatus:
    rows = {r.path: r.status for r in compare_readings({"meta": _META, **a}, {"meta": _META, **b}).rows}
    return rows[path]


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("path", "a", "b"),
    [
        (
            "pci.devices[=?/?/?/?/?].interrupts.rows[1].per_cpu_counts",
            {"pci": {"devices": [{"interrupts": {"rows": [{}, {"per_cpu_counts": [1, 2]}]}}]}},
            {"pci": {"devices": [{"interrupts": {"rows": [{}, {"per_cpu_counts": [3, 9]}]}}]}},
        ),
        (
            "cpu.cpuinfo[2].cpu_mhz",
            {"cpu": {"cpuinfo": [{}, {}, {"cpu_mhz": 800.0}]}},
            {"cpu": {"cpuinfo": [{}, {}, {"cpu_mhz": 5300.1}]}},
        ),
        ("memory.meminfo.MemFree", {"memory": {"meminfo": {"MemFree": 1}}}, {"memory": {"meminfo": {"MemFree": 2}}}),
        (
            "memory.meminfo.Active(anon)",
            {"memory": {"meminfo": {"Active(anon)": 1}}},
            {"memory": {"meminfo": {"Active(anon)": 2}}},
        ),
        (
            "cpuid.raw.0x00000001:0.ebx",
            {"cpuid": {"raw": {"0x00000001:0": {"ebx": "0x04"}}}},
            {"cpuid": {"raw": {"0x00000001:0": {"ebx": "0x1c"}}}},
        ),
        (
            "pci.devices[=?/?/?/?/?#4].power_state",
            {"pci": {"devices": [{}, {}, {}, {"power_state": "D0"}]}},
            {"pci": {"devices": [{}, {}, {}, {"power_state": "D3hot"}]}},
        ),
        ("platform.boot_id", {"platform": {"boot_id": "a"}}, {"platform": {"boot_id": "b"}}),
        (
            "devices.modules[0].refcount",
            {"devices": {"modules": [{"refcount": 1}]}},
            {"devices": {"modules": [{"refcount": 4}]}},
        ),
        (
            "security.defender[0].AntivirusSignatureAge",
            {"security": {"defender": [{"AntivirusSignatureAge": 0}]}},
            {"security": {"defender": [{"AntivirusSignatureAge": 1}]}},
        ),
        (
            "memory.page_file_usage[0].CurrentUsage",
            {"memory": {"page_file_usage": [{"CurrentUsage": 10}]}},
            {"memory": {"page_file_usage": [{"CurrentUsage": 90}]}},
        ),
        # The four below changed between two Windows readings taken minutes apart on an idle VM.
        (
            "services.all[=?#2].ProcessId",
            {"services": {"all": [{}, {"ProcessId": 7232}]}},
            {"services": {"all": [{}, {"ProcessId": 7512}]}},
        ),
        (
            "services.all[=?].State",
            {"services": {"all": [{"State": "Running"}]}},
            {"services": {"all": [{"State": "Stopped"}]}},
        ),
        (
            "windows.licensing_products[0].TrustedTime",
            {"windows": {"licensing_products": [{"TrustedTime": "20261127201319.440000-000"}]}},
            {"windows": {"licensing_products": [{"TrustedTime": "20261127201650.512000-000"}]}},
        ),
        (
            "cpu.cpus[0].registry.Patch Configuration Used",
            {"cpu": {"cpus": [{"registry": {"Patch Configuration Used": 641478656}}]}},
            {"cpu": {"cpus": [{"registry": {"Patch Configuration Used": 2082624000}}]}},
        ),
    ],
)
def test_a_counter_that_moves_between_reads_is_volatile(path: str, a: JsonObject, b: JsonObject) -> None:
    assert _status(path, a, b) is FieldStatus.VOLATILE


@pytest.mark.os_agnostic
def test_the_stable_parts_next_to_a_counter_stay_scored() -> None:
    a: JsonObject = {"memory": {"meminfo": {"MemTotal": 8}}, "cpuid": {"raw": {"0x00000001:0": {"eax": "0x906a3"}}}}
    b: JsonObject = {"memory": {"meminfo": {"MemTotal": 16}}, "cpuid": {"raw": {"0x00000001:0": {"eax": "0x906a4"}}}}
    assert _status("memory.meminfo.MemTotal", a, b) is FieldStatus.DIFF
    assert _status("cpuid.raw.0x00000001:0.eax", a, b) is FieldStatus.DIFF


@pytest.mark.os_agnostic
def test_a_service_s_configuration_and_a_state_elsewhere_stay_scored() -> None:
    """Only a service's run state is volatile: its start mode, and a State field elsewhere, still count."""
    a: JsonObject = {"services": {"all": [{"StartMode": "Auto"}]}, "security": {"tpm": [{"State": "Ready"}]}}
    b: JsonObject = {"services": {"all": [{"StartMode": "Manual"}]}, "security": {"tpm": [{"State": "Off"}]}}
    assert _status("services.all[=?].StartMode", a, b) is FieldStatus.DIFF
    assert _status("security.tpm[0].State", a, b) is FieldStatus.DIFF


@pytest.mark.os_agnostic
@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("smbios.system.uuid", "smbios type 1 system uuid"),
        ("summary.system.uuid", "smbios type 1 system uuid"),
        ("smbios.dmi_id.product_uuid", "smbios type 1 system uuid"),
        ("cpuid.hypervisor_vendor", "cpuid 0x40000000 hypervisor signature"),
        ("acpi.tables[2].oem_id", "acpi table header oem id"),
        ("acpi.names[0].objects[3].hid", "acpi dsdt or ssdt declaration (aml)"),
        ("acpi.waet.flags", "acpi waet table"),
        ("summary.nics[0].mac", "nic permanent mac address"),
        ("summary.nics[1].pci_serial", "pci device serial number"),
        ("summary.nics[0].vmbus_instance", "vmbus channel instance id"),
        ("summary.scsi_controllers[1].vmbus_instance", "vmbus channel instance id"),
        ("smbios.board.serial", "smbios type 2 baseboard"),
        ("summary.system.board_serial", "smbios type 2 baseboard"),
        ("smbios.memory[1].serial", "smbios type 17 memory device"),
        ("summary.memory.module_sizes", "smbios type 17 memory device"),
        ("smbios.system.uuid2", "smbios table"),
        ("smbios.chids.HardwareID-03", "smbios computer hardware ids (chid)"),
        ("uefi.allowlisted[0].attributes", "uefi variable"),
        ("uefi.allowlisted[=db/d719b2cb-3d3a-4596-a3bc-dad00e67656f].value.entries[=AB].hash", "uefi variable"),
        ("uefi.variables[=Foo/3cc24e96-22c7-41d8-8863-8e39dcdcc2cf].sha256", "uefi variable"),
        (
            "disks.mounted_devices.\\DosDevices\\C:.partition_guid",
            "mount manager disk signature or gpt partition guid",
        ),
        (
            "windows.boot_configuration.{0a1b2c3d-0000-4000-8000-0000000000aa}.devices.21000001.disk_guid",
            "bcd boot device (disk and partition ids)",
        ),
        (
            "windows.network_list.signatures[=unmanaged/0A1B].values.DefaultGatewayMac",
            "network location profile (gateway mac, dns suffix)",
        ),
        ("platform.hyperv_kvp.HostName", "hyper-v kvp host parameters"),
        ("security.ek_public_key.sha256", "tpm endorsement key"),
        ("disks.fstab[=/mnt/data].reference.value", "filesystem or partition uuid or label (by reference)"),
        ("disks.crypttab[=cryptdata].reference.kind", "filesystem or partition uuid or label (by reference)"),
        ("network.adapters[1].udev.ID_NET_NAME_SLOT", "udev nic names (pci path, slot, onboard index, mac)"),
        ("network.naming_rules[0].macs[0]", "nic mac address bound in udev rules"),
        ("network.config_files[0].keys.Match.MACAddress[1]", "nic mac address bound in network configuration"),
    ],
)
def test_a_compared_value_names_where_it_comes_from(path: str, source: str) -> None:
    assert source_of(path) == source


@pytest.mark.os_agnostic
def test_a_path_with_no_known_source_names_none() -> None:
    assert source_of("platform.kernel.release") is None


@pytest.mark.os_agnostic
def test_the_comparison_document_carries_the_source_of_each_row() -> None:
    a: JsonObject = {"meta": _META, "smbios": {"system": {"uuid": "1"}}}
    b: JsonObject = {"meta": _META, "smbios": {"system": {"uuid": "2"}}}
    cmp = compare_readings(a, b)
    rows = comparison_document(cmp, ReadingLabels("a", "b"), summary=score(cmp))["rows"]
    assert isinstance(rows, list)
    (row,) = [r for r in rows if isinstance(r, dict) and r["field"] == "smbios.system.uuid"]
    assert (row["status"], row["source"]) == ("diff", "smbios type 1 system uuid")


def _network_profile(name: str, *, created: str, last: str) -> JsonObject:
    profile: JsonObject = {"ProfileName": name, "DateCreated": created, "DateLastConnected": last}
    profiles: list[JsonValue] = [{"guid": "{0A1B2C3D-0000-4000-8000-0000000000C1}", "values": profile}]
    return {"windows": {"network_list": {"profiles": profiles, "signatures": []}}}


@pytest.mark.os_agnostic
def test_a_profile_s_dates_are_volatile_and_its_name_is_scored() -> None:
    """NetworkList is recorded as Windows stores it; only the two dates change on their own."""
    entry = "windows.network_list.profiles[={0A1B2C3D-0000-4000-8000-0000000000C1}].values."
    a = _network_profile("Network 2", created="aa", last="01")
    b = _network_profile("Network 3", created="bb", last="02")
    assert _status(entry + "DateCreated", a, b) is FieldStatus.VOLATILE
    assert _status(entry + "DateLastConnected", a, b) is FieldStatus.VOLATILE
    assert _status(entry + "ProfileName", a, b) is FieldStatus.DIFF


def _naming_rule(line: int, mac: str) -> JsonObject:
    rule: JsonObject = {"file": "/etc/udev/rules.d/70-net.rules", "line": line, "macs": [mac], "name": "lan0"}
    return {"network": {"naming_rules": [rule]}}


@pytest.mark.os_agnostic
def test_a_naming_rule_s_line_number_is_shown_not_scored_and_its_mac_is_scored() -> None:
    """A comment added above a rule moves its line number and leaves the rule itself unchanged."""
    entry = "network.naming_rules[=/etc/udev/rules.d/70-net.rules/lan0]."
    a = _naming_rule(3, "02:00:00:00:00:01")
    b = _naming_rule(9, "02:00:00:00:00:02")
    assert _status(entry + "line", a, b) is FieldStatus.VOLATILE
    assert _status(entry + "macs", a, b) is FieldStatus.DIFF


@pytest.mark.os_agnostic
def test_a_disk_sequence_link_is_volatile_and_the_other_links_stay_scored() -> None:
    """The kernel numbers each attached disk in turn, so a ``by-diskseq`` name changes on reboot."""
    a: JsonObject = {"disks": {"disk_links": {"by-diskseq": {"19": "loop0"}, "by-uuid": {"0000aaaa": "sda1"}}}}
    b: JsonObject = {"disks": {"disk_links": {"by-diskseq": {"13": "loop0"}, "by-uuid": {"0000aaaa": "sdb1"}}}}
    assert _status("disks.disk_links.by-diskseq.19", a, b) is FieldStatus.VOLATILE
    assert _status("disks.disk_links.by-diskseq.13", a, b) is FieldStatus.VOLATILE
    assert _status("disks.disk_links.by-uuid.0000aaaa", a, b) is FieldStatus.DIFF
