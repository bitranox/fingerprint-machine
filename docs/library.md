# Using fingerprint-machine from Python

[Back to the README](../README.md). The sections and their fields are in
[What a reading holds](reading.md).

Import everything from `fingerprint_machine`; the modules below it are internal and may change in any
release.

## Add it to a project

fingerprint-machine supports Python 3.15. [Install or update uv](../INSTALL.md#install-or-update-uv) first,
then start a project with uv's own Python 3.15:

```bash
uv init --managed-python --python 3.15 myproject
```

Add a cooldown to its `pyproject.toml`. It skips packages released in the last seven days; the packages
listed as `false` come from the author of fingerprint-machine and are exempt:

```toml
[tool.uv]
exclude-newer = "7 days"
exclude-newer-package = { fingerprint-machine = false, pwshpy = false, lib-cli-exit-tools = false, lib-layered-config = false, lib-log-rich = false, lib-registry = false, fake-winreg = false }
python-preference = "only-managed"
```

Then, in the project folder:

```bash
uv add fingerprint-machine
```

Update it with `uv lock --upgrade-package fingerprint-machine` and `uv sync`, remove it with
`uv remove fingerprint-machine`.

## Read this machine

```python
from fingerprint_machine import Section, read_machine, typed_summary

reading = read_machine(label="web-01", sections=[Section.SMBIOS, Section.PLATFORM, Section.WINDOWS])
print(reading["summary"])
```

A reading is a plain `dict` that `json.dumps` accepts: `meta` (label, time, tool version, schema
version), `summary` (the identity values under the same names on Windows and Linux) and one key per
section read. Without `sections` every section of the running system is read, which takes longer.
The summary holds only what the chosen sections supply.

## Read the summary with checked field names

`typed_summary()` returns the same summary as an object with fixed fields, so an editor completes the
names and a type checker finds a misspelled one:

```python
from fingerprint_machine import Summary, typed_summary

summary: Summary = typed_summary(reading)
print(summary.system.uuid, summary.os.machine_id)
for disk in summary.disks:
    print(disk.model, disk.serial)
```

The fields have the names of the dictionary's keys, and `reading["summary"]` stays as it is. Lists
become tuples, and the object cannot be changed. A value the reading does not hold is `None`; `nics`,
`scsi_controllers`, `disks`, `graphics_cards`, `monitors`, `memory.module_sizes` and `cpu.hypervisors`
are then empty, and `memory.modules` is 0.

It takes a reading from `load_reading()` too. It reads the current schema version only: a reading of another
version, a missing or unknown field, and a value of the wrong type raise `NotAReadingError` naming
the field, for example `summary.nics[0].mac`. `summary.as_json()` gives the
dictionary back.

## Save a reading and check against it later

```python
from pathlib import Path

from fingerprint_machine import check, load_reading, save_json

baseline = Path("baseline.json")
save_json(baseline, reading)

fresh = read_machine(sections=[Section.SMBIOS, Section.PLATFORM, Section.WINDOWS])
result = check(load_reading(baseline), fresh)
for path in result.comparison.differences():
    print("changed:", path)
```

Read the same sections both times: a section that only one of the readings has counts as a
difference. `check()` and `compare_files()` read the current `schema_version` only: any other reading,
on either side, raises `NotAReadingError`. Take a new baseline after an upgrade that raises it.

## Bind a licence to a machine

Take a few ids that stay the same for the life of a machine, grouped by the part they belong to,
store a keyed hash of each one in the licence, and accept the machine while at least half of the
parts still match. A new mainboard changes the UUID, the serials and often a network card at once,
so ids counted one by one would lock that customer out. The licence file does not hold the serial
numbers themselves.

```python
import hashlib
import hmac

KEY = b"replace with your own key"
SECTIONS = [Section.SMBIOS, Section.PLATFORM, Section.WINDOWS, Section.DISKS, Section.NETWORK]
JUNK = {"", "0", "none", "default string", "not specified", "system serial number"}
JUNK |= {"to be filled by o.e.m.", "00000000-0000-0000-0000-000000000000"}


def machine_hashes() -> dict[str, list[str]]:
    summary = typed_summary(read_machine(sections=SECTIONS, cpuid=False))
    system = summary.system
    parts = {
        "os": [summary.os.machine_id],  # /etc/machine-id or MachineGuid
        "board": [system.uuid, system.serial, system.board_serial],
        "disks": [disk.serial for disk in summary.disks],
        "nics": [nic.mac for nic in summary.nics],
    }
    hashed = {part: _hashes(part, values) for part, values in parts.items()}
    return {part: digests for part, digests in hashed.items() if digests}


def _hashes(part: str, values: list[str | None]) -> list[str]:
    clean = {(value or "").strip().lower() for value in values} - JUNK
    return sorted(hmac.new(KEY, f"{part}={v}".encode(), hashlib.sha256).hexdigest() for v in clean)


def can_issue(ids: dict[str, list[str]]) -> bool:
    return len(ids) >= 3  # with two parts, one copied id would be enough


def matches(issued: dict[str, list[str]], now: dict[str, list[str]]) -> bool:
    same = sum(bool(set(ids) & set(now.get(part, []))) for part, ids in issued.items())
    return same >= max(1, (len(issued) + 1) // 2)


issued = machine_hashes()  # when you issue the licence
if can_issue(issued):
    print(matches(issued, machine_hashes()))  # at every start
else:
    print("too few ids for a licence bound to this machine")
```

`machine_id` is `/etc/machine-id` on Linux and `MachineGuid` on Windows. Before you rely on this:

- Sign the licence file, for example with Ed25519, and verify it with the public key only. A secret
  shipped inside your program can be extracted, so the hash above hides the ids and proves nothing.
- Anyone with administrator rights can change these ids, and every id of a VM can be set by its host.
  The binding stops a casual copy, not a determined user.
- On Linux the UUID and the system and board serials are readable by root only, and are `None` for an
  ordinary user. Disk serials and MAC addresses are readable by everyone.
  Issue and check the licence with the same rights.
- Issue a licence only when `machine_hashes()` has at least three parts. With two, a copy that shares
  one id would pass. An ordinary user on Linux gets no `board` part, so a machine without disk serials
  or without a PCI network card has only two; it needs another check, for example activation on your
  server.
- Cloned VMs often share `machine_id`, and moving a VM to another hypervisor can change every id
  but that one. Plan a way to issue a licence again.
- On Windows `machine_hashes()` takes from several seconds to more than half a minute. Run it in the
  background or keep its result for a while, so that your program does not wait for it at every start.
- These values can count as personal data. Store the hashes, not the reading.

## Reference

| Name | What it does |
|---|---|
| `read_machine(*, label=None, sections=None, cpuid=True)` | Reads the machine the program runs on and returns the reading. `label` defaults to the computer name. `cpuid=False` never runs CPUID, which needs executable memory that endpoint security may flag. Values it may not read are missing or recorded as errors. Raises `UnsupportedPlatformError` |
| `typed_summary(reading)` | Returns the reading's summary as a `Summary`. Raises `NotAReadingError` when the reading has another schema version or no summary, a field is missing or unknown, or a value has the wrong type |
| `Summary` | The typed summary: `system`, `cpu`, `memory`, `nics`, `scsi_controllers`, `disks`, `graphics_cards`, `monitors`, `os`, `windows`, `security`. `as_json()` returns it as a dictionary |
| `SystemSummary`, `CpuSummary`, `MemorySummary` | The records in `system`, `cpu` and `memory` |
| `NicSummary`, `ScsiControllerSummary`, `DiskSummary` | One entry of `nics`, `scsi_controllers` and `disks` |
| `GraphicsCardSummary`, `MonitorSummary` | One entry of `graphics_cards` and `monitors` |
| `OsSummary`, `WindowsSummary`, `SecuritySummary` | The records in `os`, `windows` (every field `None` on Linux) and `security` |
| `Section` | The names of the sections, for `sections`: `Section.SMBIOS`, `Section.DISKS`, `Section.NETWORK` and so on. `list(Section)` gives them all |
| `save_json(path, document)` | Writes a reading or a comparison document to a file, atomically |
| `load_reading(path, *, max_bytes=...)` | Loads a saved reading, also one saved from `collect --json`. Raises `NotAReadingError` |
| `check(baseline, fresh)` | Compares a baseline with a newer reading and returns a `ComparisonResult`. Raises `NotAReadingError` when either has another schema version |
| `compare_files(original, actual)` | Compares two saved readings and returns a `ComparisonResult`. Works on every system, macOS included. Raises `NotAReadingError` like `load_reading()` and `check()` |
| `ComparisonResult` | `comparison.differences()` lists the paths that differ, `comparison.rows` holds every compared field with both values, `score` the counts, `labels` the two names, and `document` the same result as JSON |
| `UnsupportedPlatformError` | Raised by `read_machine` on a system that is neither Windows nor Linux |
| `NotAReadingError` | Raised by `load_reading()` for a file that is not a reading, by `check()` and `compare_files()` for a reading of another schema version, and by `typed_summary()` for a summary it cannot read. A `ValueError` |
| `get_config()` | The merged configuration of the command line tool, see [CONFIG.md](../CONFIG.md) |
| `print_info()` | Prints the installed version and the project links |

[How comparing works](comparing.md) explains which fields count as a difference.
