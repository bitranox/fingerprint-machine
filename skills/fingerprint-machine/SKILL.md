---
name: fingerprint-machine
description: Use when a script or a person needs a Windows or Linux machine's hardware id, machine fingerprint or firmware identity as JSON (SMBIOS UUID and serials, MAC addresses, disk serials, PCI devices, CPUID, TPM, Secure Boot, machine-id, MachineGuid); when a licence, activation or driver broke after a VM migration, V2V, P2V, clone or hardware swap and somebody must find which id changed; when one VM must look like another; when a baseline and a scheduled check must report hardware drift or unauthorized changes (a swapped disk or network card, new firmware, a new Windows service or driver) on one machine or a fleet; when somebody needs a hardware inventory (CPU, memory, disks, graphics cards, monitors); when a Python program binds a licence to a machine or node-locks it; or when about to parse dmidecode, lshw, wmic, Get-CimInstance or /sys/class/dmi/id by hand for any of these.
---

# fingerprint-machine

Do not parse `dmidecode`, `lshw` or `wmic` output yourself. `fingerprint-machine` reads the
identity of a Windows or Linux machine into one JSON file and compares two such files field by
field. It changes nothing on the machine it reads.

## Install and rights

uv comes first. Where uv is already installed, run `uv self update` every time; when that answers
that self-update is not available, update uv with the package manager that installed it
(`brew upgrade uv`, `winget upgrade astral-sh.uv`). Where it is missing, install it and open a new
shell:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh                                         # Linux
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"      # Windows
```

Then install the tool. The line is the same on both systems. For a scheduled job, only
administrators may be able to change the tool: on Linux run all of these lines as root, on Windows
use the block under "Watch for unauthorized changes".

```bash
uv tool install --managed-python --python 3.15 --compile-bytecode --exclude-newer "7 days" --exclude-newer-package "fingerprint-machine=false" --exclude-newer-package "pwshpy=false" --exclude-newer-package "lib-cli-exit-tools=false" --exclude-newer-package "lib-layered-config=false" --exclude-newer-package "lib-log-rich=false" --exclude-newer-package "lib-registry=false" --exclude-newer-package "fake-winreg=false" fingerprint-machine
```

- `--managed-python --python 3.15`: uv downloads its own Python 3.15 and ignores the system's.
- `--exclude-newer "7 days"` is a cooldown: it skips third-party releases younger than a week.
- `--exclude-newer-package "<name>=false"` exempts a package from it. The seven named ones are the
  tool itself and libraries of the same author, so their new releases install at once. When one of
  them needs a third-party release that is still skipped, uv installs the newest older version that
  fits.
- `uv tool upgrade fingerprint-machine` updates the tool and keeps the cooldown and the exemptions.
- Shell does not find the command: run `uv tool update-shell` and open a new shell.

To run it once without installing, use `uvx` in place of `uv tool install`, leave out
`--compile-bytecode` and add the arguments at the end (`... fingerprint-machine --help`).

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
Use one version of the tool for both readings and the comparison: a release reads only readings with
the `meta.schema_version` it writes itself.

```bash
# On the old machine, as root or administrator:
fingerprint-machine collect --label before --out before.json
# Copy before.json to the new machine. There, with the same rights:
fingerprint-machine check before.json --save after.json --out diff.json --diff-only
jq -r '.rows[] | select(.status == "diff" or .status == "only-original" or .status == "only-actual")
       | [.field, .original, .actual, .source] | map(tostring) | join(" | ")' diff.json
```

On Windows without `jq`, in PowerShell:

```powershell
(Get-Content diff.json -Raw -Encoding UTF8 | ConvertFrom-Json).rows |
    Where-Object { $_.status -in 'diff', 'only-original', 'only-actual' } |
    Select-Object field, original, actual, source
```

That works for a comparison. `ConvertFrom-Json` refuses a whole reading, because a reading holds an
empty key: add `-AsHashtable` in PowerShell 7, or read the summary table that `collect` prints.

Start with the rows whose field begins with `summary.`: `summary.system.uuid`, `.serial` and
`.board_serial`, `summary.nics[0].mac`, `summary.disks[0].serial`, `summary.os.machine_id`. Then
read the rest. `source` says what a value is (`smbios type 1 system uuid`). To repeat the
comparison later, on any machine, macOS included:
`fingerprint-machine compare before.json after.json --out diff.json`. Keep `diff.json` too: a later
release that writes a higher `meta.schema_version` refuses the two readings.

To make the new VM look like the old one, set what the hypervisor lets you set: SMBIOS UUID and
serials, MAC addresses, disk serials, CPU model. The old values are in `before.json`, so set them
before the first boot when licensed software starts with the VM. Power the VM off and on (a reboot
inside the guest does not apply new VM settings) and run `check` again. The tool only shows the
values; it never sets them, and it cannot tell which id a licence is bound to: ask the vendor.

## List the hardware for an inventory

Run `collect` once per machine and gather the files with whatever already runs commands on your
machines (ssh, Ansible, a scheduled task). On Windows leave out the `sudo ...` part and use an
elevated prompt.

```bash
sudo "$(command -v fingerprint-machine)" collect --out pc01.json
sudo jq '.summary | {host: .os.hostname, cpu: .cpu.name, cores: .cpu.cores,
    memory_bytes: .memory.total_bytes, memory_modules: .memory.module_sizes,
    disks: [.disks[] | {model, serial, size}],
    graphics_cards: [.graphics_cards[] | {name, vendor_id, device_id, driver}],
    monitors: [.monitors[] | {manufacturer, product_code, name, serial, year}]}' pc01.json
```

- `disks`, `graphics_cards` and `monitors` are lists and can be empty; a value the machine does not
  give is `null`. Sizes are in bytes.
- `cores` counts physical cores; `.cpu.logical_processors` counts threads.
- **Graphics cards:** both systems give `vendor_id` and `device_id`, so identify a card by them
  (`lspci -nn` shows the same ids with names). Only Windows gives a `name`; on Linux it is `null`.
- **Monitors:** only those the system reports as connected while the reading is taken; one that is
  switched off can be missing. Some send no serial number. Only Linux gives the `connector`
  (`card0-HDMI-A-1`).
- **Memory modules:** without root on Linux `modules` is 0 and `module_sizes` is empty, although
  `total_bytes` is right.
- To find a part that was swapped since the last inventory, run `check` against the old file (see
  above): the rows are `summary.disks[0].serial`, `summary.graphics_cards[0].device_id`,
  `summary.monitors[0].serial` and so on. `check` refuses a file with another `meta.schema_version`,
  so run it once more before you upgrade the tool, and take a new inventory right after.

## Watch for unauthorized changes

Take the baseline as the account that runs the check, while you trust the machine, and keep a copy
where the machine's own administrators cannot change it:
`fingerprint-machine collect --out baseline.json`. The nightly job:

```bash
#!/bin/bash
# As root, from cron or a systemd timer. Replace logger with your own alert.
# Needs jq. Install the tool as root (uv puts it in /root/.local/bin), so only root can change it.
FP=/root/.local/bin/fingerprint-machine
DIR=/var/lib/fingerprint             # install -d -m 700 /var/lib/fingerprint; holds baseline.json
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
  is the exit code: 1 means changed, any other number but 0 means the check did not run.
- **Windows, where to install it for that task:** the default place belongs to one user, who could
  replace the program that SYSTEM runs. In an elevated PowerShell, install it where only
  administrators can change it, and point the task at `bin\fingerprint-machine.exe` there:

  ```powershell
  $env:UV_TOOL_DIR = "$env:ProgramFiles\fingerprint-machine\tools"
  $env:UV_TOOL_BIN_DIR = "$env:ProgramFiles\fingerprint-machine\bin"
  $env:UV_PYTHON_INSTALL_DIR = "$env:ProgramFiles\fingerprint-machine\python"
  uv tool install --managed-python --python 3.15 --compile-bytecode --exclude-newer "7 days" --exclude-newer-package "fingerprint-machine=false" --exclude-newer-package "pwshpy=false" --exclude-newer-package "lib-cli-exit-tools=false" --exclude-newer-package "lib-layered-config=false" --exclude-newer-package "lib-log-rich=false" --exclude-newer-package "lib-registry=false" --exclude-newer-package "fake-winreg=false" fingerprint-machine
  ```

  Set the three variables again before `uv tool upgrade fingerprint-machine`. Keep the baseline and the comparison in a
  folder that only administrators and SYSTEM can open:

  ```powershell
  $dir = "$env:ProgramData\fingerprint"
  mkdir $dir
  icacls $dir /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  ```

- A machine whose job never starts sends no alert, so also watch that every machine reports.
- After a planned change or an update, look at the differences, then take a new baseline. Until
  then every run alerts again.
- **Monitors** count too: a replaced one gives `diff` rows, one that is not connected during the
  reading `only-original` rows. Two monitors of the same model without serial numbers look alike.
- **To upgrade the tool:** run the check once more with the installed version and look at what it
  reports, upgrade, then take a new baseline with the same `collect --out` command as the first one;
  it replaces the old file. If you already upgraded, just take the new baseline. When a release
  writes a higher `meta.schema_version`, its `check` and `compare` exit 2 for every older reading,
  also when both files have the same older version, and ask for a new one. The script above logs
  that as CHECK DID NOT RUN until the new baseline is there.
- **Not covered:** installed applications and packages, and the content of files. Use a package
  audit and a file integrity checker for those. A new Windows service, driver or update shows up,
  and so does a new Linux kernel or loaded module.

## Output and exit codes

| Exit | Meaning                                                                                                                                           |
|------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| 0    | done; for `check` and `compare`: no differences                                                                                                   |
| 1    | `check` or `compare` found differences                                                                                                            |
| 2    | could not run: bad reading, a schema version this release does not write, missing or unwritable file, wrong option, `collect` or `check` on macOS |

- `--json` prints `{"ok", "command", "data", "skipped"}`, or `{"ok": false, "command", "error"}`.
  A wrong option or a missing argument is the exception: plain text on standard error, no JSON.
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

The library needs Python 3.15; `uv init --managed-python --python 3.15 myproject` starts a project
with it. Put the cooldown into the project's `pyproject.toml`, with the same
exemptions as above:

```toml
[tool.uv]
exclude-newer = "7 days"
exclude-newer-package = { fingerprint-machine = false, pwshpy = false, lib-cli-exit-tools = false, lib-layered-config = false, lib-log-rich = false, lib-registry = false, fake-winreg = false }
python-preference = "only-managed"
```

Then run `uv add "fingerprint-machine>=0.5.0"` in the project folder. When uv finds no solution and
its hint names `exclude-newer`, the cooldown hides a third-party package that is still needed: the
hint gives the publishing date, so wait until that is older than a week.

Store keyed hashes of the ids, grouped by the
part they belong to, and accept the machine while at least half of the parts still match:

```python
import hashlib
import hmac

from fingerprint_machine import Section, read_machine, typed_summary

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
```

A value the reading does not have is `None`; `disks` and `nics` are tuples and can be empty.
`nics` holds physical and VM adapters, not bridges or VPNs; `disks` can include a USB disk. A new mainboard changes the UUID, the serials and often a network card at once, which is why
the ids are counted per part and not one by one.

- **Hash and check with the same rights.** On Linux only root reads the `board` ids. A root
  installer must start the hashing as the user who runs the program (on Linux for example
  `runuser -u USER -- ...`), or leave it to the program's first start. Otherwise a part that can
  never match counts against every Linux customer.
- **Issue only when `can_issue()` is true: at least three parts.** With two, a copy that shares one
  id would pass. An ordinary user on Linux can get only two, for example `os` and `nics`: only root
  reads `board`, and a VM's disks often have no serial. Do not issue a machine-bound licence there:
  use another check, for example activation on your server.
- **It takes time on Windows:** from several seconds to more than half a minute, most of it in the
  `windows` section. Do not block the program's start on it: check in a background thread.
- `read_machine()` raises `UnsupportedPlatformError` (same import) on macOS, so a program that also runs there
  needs another check. `load_reading()` raises `NotAReadingError` for a file that is no reading.
- Sign the licence file (for example with Ed25519) on your own server and ship only the public key.
  `KEY` ships in your program and can be extracted: it only makes the ids harder to guess from the
  file. The signature is what proves a licence is yours.
- An administrator can change these ids and a VM host can set all of them. This stops a casual
  copy, not a determined user.
- On Windows, read as administrator, `platform.vm_generation_id` changes when a VM is cloned,
  imported, restored or rolled back to a snapshot. A change is a hint, not proof of a copy.
- Cloned VMs often share `machine_id`, sometimes disk serials too, and then pass the check. A move
  to another hypervisor can change everything but `machine_id`, and then the licence fails it. Plan
  how such a customer gets a new licence.
- The ids can be personal data: store the hashes, never the reading.

To read the summary as an object with fixed, type-checked fields instead of a dictionary, use
`typed_summary(reading)`; it returns a `Summary`:

```python
from fingerprint_machine import Summary, read_machine, typed_summary

summary: Summary = typed_summary(read_machine(cpuid=False))
print(summary.cpu.name, [card.device_id for card in summary.graphics_cards])
```

It has the same field names as the JSON (`summary.disks`, `summary.monitors`, `summary.os`) and
raises `NotAReadingError`, also imported from `fingerprint_machine`, when the reading has no summary
or a value has the wrong type.

The API also has `save_json`, `load_reading`, `check` and `compare_files`:
[library guide](https://github.com/bitranox/fingerprint-machine/blob/main/docs/library.md).
What each section holds and what is never written:
[reading guide](https://github.com/bitranox/fingerprint-machine/blob/main/docs/reading.md).
