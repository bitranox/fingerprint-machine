---
name: fingerprint-machine
description: Use when a script or a person needs a Windows or Linux machine's hardware and firmware identity as JSON (SMBIOS UUID and serials, MAC addresses, disk serials, PCI devices, CPUID, TPM, Secure Boot, machine-id, MachineGuid); when a licence, activation or driver broke after a VM migration, V2V, P2V, clone or hardware swap and somebody must find which id changed; when one VM must look like another; when a baseline and a scheduled check must report hardware drift or unauthorized changes (a swapped disk or network card, new firmware, a new Windows service or driver) on one machine or a fleet; when a Python program binds a licence to a machine; or when about to parse dmidecode, lshw, wmic, Get-CimInstance or /sys/class/dmi/id by hand for any of these.
---

# fingerprint-machine

Do not parse `dmidecode`, `lshw` or `wmic` output yourself. `fingerprint-machine` reads the
identity of a Windows or Linux machine into one JSON file and compares two such files field by
field. It changes nothing on the machine it reads.

## Install and rights

```bash
uvx --exclude-newer "7 days" fingerprint-machine --help      # run it once
uv tool install --compile-bytecode --exclude-newer "7 days" fingerprint-machine
```

`--exclude-newer "7 days"` skips releases younger than a week. uv fetches the Python 3.15 it needs.

- **Linux:** run the installed tool as root: `sudo "$(command -v fingerprint-machine)" collect ...`.
  sudo resets the PATH, so plain `sudo fingerprint-machine` and `sudo uvx` often find nothing.
- **Windows:** run it from an elevated prompt ("Run as administrator").
- It also runs without these rights, but then values are missing: on Linux the system UUID and
  serials, ACPI tables, PCI serial numbers and more; on Windows BitLocker, the VM Generation ID,
  the boot configuration and more. The run still exits 0. `collect --json --out FILE` writes the
  reading to FILE and prints an envelope whose `skipped` lists each unanswered question (also a few
  the machine simply cannot answer); `skipped` is always empty for `check` and `compare`.
- **Use the same rights, sections and options for both readings.** A baseline taken as root and a
  check taken as a user differ in thousands of fields on an unchanged machine.

## Find what changed after a move or a hardware swap

Take the first reading while the old machine still runs; it cannot be taken afterwards. Write the
files into a directory only you can read (`mkdir -m 700`); under sudo they belong to root.

```bash
# On the old machine:
fingerprint-machine collect --label before --out before.json
# On the new machine:
fingerprint-machine check before.json --save after.json --out diff.json --diff-only
jq -r '.rows[] | select(.status == "diff" or .status == "only-original" or .status == "only-actual")
       | [.field, .original, .actual, .source] | map(tostring) | join(" | ")' diff.json
```

Start with the rows whose field begins with `summary.`: `summary.system.uuid`, `.serial` and
`.board_serial`, `summary.nics[0].mac`, `summary.disks[0].serial`, `summary.os.machine_id`. Then
read the rest. `source` says what a value is (`smbios type 1 system uuid`). To repeat the
comparison later, on any Windows or Linux machine:
`fingerprint-machine compare before.json after.json --out diff.json`.

To make the new VM look like the old one, set what the hypervisor lets you set: SMBIOS UUID and
serials, MAC addresses, disk serials, CPU model. The old values are in `before.json`, so set them
before the first boot when licensed software starts with the VM. Power the VM off and on (a reboot
inside the guest does not apply new VM settings) and run `check` again. The tool only shows the
values; it never sets them, and it cannot tell which id a licence is bound to: ask the vendor.

## Watch for unauthorized changes

Take the baseline as the account that runs the check, while you trust the machine, and keep a copy
where the machine's own administrators cannot change it:
`fingerprint-machine collect --out baseline.json`. The nightly job:

```bash
#!/bin/bash
# As root, from cron or a systemd timer. Replace logger with your own alert.
# Needs jq. Install the tool as root (uv puts it in /root/.local/bin), so only root can change it.
FP=/root/.local/bin/fingerprint-machine
DIR=/var/lib/fingerprint             # only root can write here; holds baseline.json
rm -f "$DIR/diff.json"
"$FP" check "$DIR/baseline.json" --out "$DIR/diff.json" >/dev/null 2>"$DIR/error.txt"
rc=$?
if [ "$rc" -eq 0 ]; then
    exit 0
elif [ "$rc" -eq 1 ] && [ -s "$DIR/diff.json" ]; then
    logger -t fingerprint "CHANGED: $(jq -r '.differences[:20] | join(", ")' "$DIR/diff.json")"
else
    logger -t fingerprint "CHECK DID NOT RUN (exit $rc): $(tail -n 3 "$DIR/error.txt")"
fi
exit "$rc"
```

- **Only some sections:** `check` has no `--section` and always reads everything, so a baseline
  taken with `--section` (or `--no-cpuid`) never matches it. Read the same sections again and use
  `compare`, in place of the `check` line above:

  ```bash
  { "$FP" collect --section disks --section network --out "$DIR/now.json" &&
      "$FP" compare "$DIR/baseline.json" "$DIR/now.json" --out "$DIR/diff.json"
  } >/dev/null 2>"$DIR/error.txt"
  ```

  Each side of a comparison needs the same section list. Firmware versions are in `smbios`, Secure
  Boot in `security` and `uefi`, disks in `disks`, network cards in `network` and `pci`, drivers in
  `devices`, Windows services in `services`.

- **Noise:** `network` lists every interface, so containers and VPNs that come and go count as
  changes. On such a host compare `pci` for swapped cards instead of `network`; `pci` has no MACs.

- **Windows:** run the same `check ... --out ...` from a scheduled task as SYSTEM with highest
  privileges, and take the baseline through a task with that same account. The task's last result
  is the exit code: alert on 1 and, differently, on anything else but 0.
- A machine whose job never starts sends no alert, so also watch that every machine reports.
- After a planned change or an update, look at the differences, then take a new baseline. Until
  then every run alerts again.
- **Not covered:** installed applications and packages, and the content of files. Use a package
  audit and a file integrity checker for those. A new Windows service, driver or update shows up,
  and so does a new Linux kernel or loaded module.

## Output and exit codes

| Exit | Meaning                                                                     |
|------|-----------------------------------------------------------------------------|
| 0    | done; for `check` and `compare`: no differences                             |
| 1    | `check` or `compare` found differences                                      |
| 2    | could not run: bad reading, missing or unwritable file, wrong option, macOS |

- `--json` prints `{"ok", "command", "data", "skipped"}`, or `{"ok": false, "command", "error"}`.
  `--json-bare` prints only the data. `--out` and `--save` always write the data without the
  envelope. `collect`, `check` and `compare` take `--json` after the command name.
- A reading has `meta`, `summary` (the same fields on Windows and Linux) and one key per section.
  A comparison has `differences` (the changed paths), `rows` (every field with both values) and
  `counts`.
- Values that change by themselves (uptime, free memory, boot id, a service's run state) have the
  status `volatile` and are not in `differences`.
- `--section NAME` (repeatable) is faster than a full reading: `smbios`, `acpi`, `uefi`, `platform`,
  `cpu`, `cpuid`, `memory`, `disks`, `network`, `pci`, `hardware`, `devices`, `windows`, `security`,
  `services`. `--no-cpuid` is for machines where endpoint security flags executable memory.

**A reading identifies the machine exactly.** Do not paste it into a chat, a ticket or a public
repository, and do not commit it. Send a vendor only the rows they need, not the whole file. A
comparison holds the same values.

## Bind a licence from Python

`uv add "fingerprint-machine>=0.3.0"` (Python 3.15). Store keyed hashes of the ids, grouped by the
part they belong to, and accept the machine while at least half of the parts still match:

```python
import hashlib
import hmac
from typing import Any

from fingerprint_machine import Section, read_machine

KEY = b"replace with your own key"
SECTIONS = [Section.SMBIOS, Section.PLATFORM, Section.WINDOWS, Section.DISKS, Section.NETWORK]
JUNK = {"", "0", "none", "default string", "not specified", "system serial number"}
JUNK |= {"to be filled by o.e.m.", "00000000-0000-0000-0000-000000000000"}


def machine_hashes() -> dict[str, list[str]]:
    summary: Any = read_machine(sections=SECTIONS, cpuid=False)["summary"]
    system = summary["system"]
    parts = {
        "os": [summary["os"]["machine_id"]],  # /etc/machine-id or MachineGuid
        "board": [system["uuid"], system["serial"], system["board_serial"]],
        "disks": [disk["serial"] for disk in summary["disks"]],
        "nics": [nic["mac"] for nic in summary["nics"]],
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
```

A value the reading does not have is `None`, never a missing key; `disks` and `nics` are lists and
can be empty. `nics` holds physical and VM adapters, not bridges or VPNs; `disks` can include a USB
disk. A new mainboard changes the UUID, the serials and often a network card at once, which is why
the ids are counted per part and not one by one.

- **Hash and check with the same rights.** On Linux only root reads the `board` ids. A root
  installer must start the hashing as the user who runs the program (on Linux for example
  `runuser -u USER -- ...`), or leave it to the program's first start. Otherwise a part that can
  never match counts against every Linux customer.
- **Issue only when `can_issue()` is true: at least three parts.** With two, a copy that shares one
  id would pass. An ordinary user on Linux can get only two, for example `os` and `nics`: only root
  reads `board`, and a VM's disks often have no serial. Do not issue a machine-bound licence there:
  use another check, for example activation on your server.
- Sign the licence file (for example with Ed25519) on your own server and ship only the public key.
  `KEY` ships in your program and can be extracted: it only makes the ids harder to guess from the
  file. The signature is what proves a licence is yours.
- An administrator can change these ids and a VM host can set all of them. This stops a casual
  copy, not a determined user.
- Cloned VMs often share `machine_id`, sometimes disk serials too, and then pass the check. A move
  to another hypervisor can change everything but `machine_id`, and then the licence fails it. Plan
  how such a customer gets a new licence.
- The ids can be personal data: store the hashes, never the reading.

The API also has `save_json`, `load_reading`, `check` and `compare_files`:
[library guide](https://github.com/bitranox/fingerprint-machine/blob/main/docs/library.md).
What each section holds and what is never written:
[reading guide](https://github.com/bitranox/fingerprint-machine/blob/main/docs/reading.md).
