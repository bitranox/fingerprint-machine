# Using fingerprint-machine from Python

[Back to the README](../README.md). The sections and their fields are in
[What a reading holds](reading.md).

The package needs Python 3.15. Add it to a project with `uv add fingerprint-machine` or
`pip install fingerprint-machine`. Import everything from `fingerprint_machine`; the modules below it
are internal and may change in any release.

## Read this machine

```python
from fingerprint_machine import Section, read_machine

reading = read_machine(label="web-01", sections=[Section.SMBIOS, Section.PLATFORM, Section.WINDOWS])
print(reading["summary"])
```

A reading is a plain `dict` that `json.dumps` accepts: `meta` (label, time, tool version, schema
version), `summary` (the identity values under the same names on Windows and Linux) and one key per
section read. Without `sections` every section of the running system is read, which takes longer.
The summary holds only what the chosen sections supply.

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
difference.

## Bind a licence to a machine

Take a few ids that stay the same for the life of a machine, store a keyed hash of each one in the
licence, and accept the machine while enough of them still match. One replaced part then does not
lock out a customer, and the licence file does not hold the serial numbers themselves.

```python
import hashlib
import hmac
from typing import Any

SECRET = b"replace with your own key"
PLACEHOLDERS = {"", "0", "none", "default string", "not specified", "system serial number", "to be filled by o.e.m."}


def machine_hashes() -> dict[str, str]:
    summary: Any = read_machine(
        sections=[Section.SMBIOS, Section.PLATFORM, Section.WINDOWS], cpuid=False
    )["summary"]
    ids = {
        "machine_id": summary["os"]["machine_id"],
        "uuid": summary["system"]["uuid"],
        "serial": summary["system"]["serial"],
        "board_serial": summary["system"]["board_serial"],
    }
    return {
        name: hmac.new(SECRET, f"{name}={value}".encode(), hashlib.sha256).hexdigest()
        for name, value in ids.items()
        if value and value.strip().lower() not in PLACEHOLDERS
    }


def matches(issued: dict[str, str], now: dict[str, str], *, needed: int) -> bool:
    return sum(now.get(name) == digest for name, digest in issued.items()) >= needed


issued = machine_hashes()  # when you issue the licence
print(matches(issued, machine_hashes(), needed=max(1, len(issued) - 1)))  # at every start
```

`machine_id` is `/etc/machine-id` on Linux and `MachineGuid` on Windows. Before you rely on this:

- Sign the licence file, for example with Ed25519, and verify it with the public key only. A secret
  shipped inside your program can be extracted, so the hash above hides the ids and proves nothing.
- Anyone with administrator rights can change these ids, and every id of a VM can be set by its host.
  The binding stops a casual copy, not a determined user.
- On Linux the UUID and the serials are readable by root only, and are `None` for an ordinary user.
  Issue and check the licence with the same rights.
- Cloned VMs often share `machine_id`, and moving a VM to another hypervisor can change the UUID and
  the serials. Plan a way to issue a licence again.
- These values can count as personal data. Store the hashes, not the reading.

## Reference

| Name | What it does |
|---|---|
| `read_machine(*, label=None, sections=None, cpuid=True)` | Reads the machine the program runs on and returns the reading. `label` defaults to the computer name. `cpuid=False` never runs CPUID, which needs executable memory that endpoint security may flag. Values it may not read are missing or recorded as errors. Raises `UnsupportedPlatformError` |
| `Section` | The names of the sections, for `sections`: `Section.SMBIOS`, `Section.DISKS`, `Section.NETWORK` and so on. `list(Section)` gives them all |
| `save_json(path, document)` | Writes a reading or a comparison document to a file, atomically |
| `load_reading(path, *, max_bytes=...)` | Loads a saved reading, also one saved from `collect --json`. Raises `NotAReadingError` |
| `check(baseline, fresh)` | Compares a baseline with a newer reading and returns a `ComparisonResult` |
| `compare_files(original, actual)` | Compares two saved readings and returns a `ComparisonResult`. Works on every system, macOS included |
| `ComparisonResult` | `comparison.differences()` lists the paths that differ, `comparison.rows` holds every compared field with both values, `score` the counts, `labels` the two names, and `document` the same result as JSON |
| `UnsupportedPlatformError` | Raised by `read_machine` on a system that is neither Windows nor Linux |
| `NotAReadingError` | Raised for a file that is not a reading |
| `get_config()` | The merged configuration of the command line tool, see [CONFIG.md](../CONFIG.md) |
| `print_info()` | Prints the installed version and the project links |

[How comparing works](comparing.md) explains which fields count as a difference.
