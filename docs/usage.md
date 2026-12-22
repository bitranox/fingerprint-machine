# Using fingerprint-machine

[Back to the README](../README.md). To install the tool, see the [install guide](../INSTALL.md).

## Reading a machine

On Windows, from an elevated prompt ("Run as administrator"):

```powershell
fingerprint-machine collect --out machine.json
```

On Linux, as root:

```bash
sudo "$(command -v fingerprint-machine)" collect --out machine.json
```

sudo resets the PATH, so it does not find a tool installed for your user; `$(command -v ...)` hands
it the full path.

Either way it prints a summary table and saves the whole reading to `machine.json`. The file is
created like any file you write (0666 less your umask), so after a run under sudo you can still read
it; it belongs to root, so use `sudo rm` or `sudo chown "$USER" machine.json` if you want to
replace or delete it.

It runs without root or elevation too. What only root or an administrator may read is then
recorded as `{"error": "NeedsRootError: ... needs root (EACCES)"}` (Linux) or an access-denied
error (Windows), and listed under `skipped` in the `--json` output; the rest of the reading is
unaffected. On Linux that is mainly the raw SMBIOS table with the system serial and UUID, the ACPI
tables, the full PCI config space with the Device Serial Numbers, a NIC's wake-on-LAN setting, the
I/O port and memory addresses, the TPM's EK certificate and the EK public key hash taken from it,
the header of a LUKS volume, and the netplan and NetworkManager files that only root may read. On
Windows it is mainly BitLocker and some other security sources, the VM Generation ID, the boot
configuration and the network location profiles.

## Comparing

```bash
# Compare two saved readings, e.g. the same VM on VMware and on Proxmox (reads no machine)
fingerprint-machine compare vmware.json proxmox.json --diff-only

# Read the machine again and compare it with the saved reading in one step
fingerprint-machine check machine.json --save after.json --diff-only                        # Windows, elevated
sudo "$(command -v fingerprint-machine)" check machine.json --save after.json --diff-only   # Linux
```

The comparison lists each differing field with both values and a `source` column naming what the
value is (`smbios type 1 system uuid`, `pci device serial number`, `cpuid 0x40000000 hypervisor
signature`). [How comparing works](comparing.md) says which fields count as a difference and how
device lists are matched.

## Watching a fleet for changes

Take a baseline of each machine while you trust it, and keep it where the machine's own
administrators cannot change it. Then run `check` on a schedule and alert on exit code 1:

```bash
# Linux, as root: the baseline once, then the check from cron or a systemd timer
fingerprint-machine collect --out /var/lib/fingerprint/baseline.json
fingerprint-machine check /var/lib/fingerprint/baseline.json --json --out /var/log/fingerprint-diff.json
```

On Windows run the same two commands from a scheduled task with the highest privileges. Run both
with the same rights: a baseline taken as root differs from a check taken as an ordinary user.

`differences` in the JSON names every changed field. It covers hardware, firmware, disks, network
adapters, Windows services, drivers and updates, the Linux kernel, its modules and the guest agents.
It does not list installed applications or packages, and it does not check the content of files, so
it complements a package audit or a file integrity checker and does not replace one. Planned changes
show up too: take a new baseline after an update.

## Commands

### `collect`

```text
fingerprint-machine collect [--section NAME ...] [--label TEXT] [--out FILE] [--no-cpuid] [--json | --json-bare]
```

Reads the machine. Without options it prints a summary table. `--json` prints the whole reading
inside an envelope, `--json-bare` prints only the reading. `--out` also saves the reading to a
file, `--label` names it (default: the computer name), and `--section` reads only the sections you
name, e.g. `--section network --section smbios`. `--no-cpuid` leaves out the `cpuid` section and
never runs the CPUID instruction: reading it needs a page of executable memory, which some
endpoint security products flag.

### `compare`

```text
fingerprint-machine compare ORIGINAL ACTUAL [--diff-only] [--out FILE] [--json | --json-bare]
```

Compares two saved readings and marks every field as same, different, or present on one side only.
Exits 1 when anything differs. `--out` saves the comparison.

### `check`

```text
fingerprint-machine check BASELINE [--diff-only] [--save FILE] [--out FILE] [--json | --json-bare]
```

Reads this machine and compares it with a saved baseline in one step. `--save` keeps the fresh
reading and `--out` keeps the comparison. Exits 1 when anything differs.

`check` always reads every section, so a baseline taken with `--section` or `--no-cpuid` never
matches it. For such a baseline, run `collect` with the same options again and `compare` the two
files.

### Exit codes and JSON

| Exit code | Meaning                                                                                                                               |
|-----------|---------------------------------------------------------------------------------------------------------------------------------------|
| 0         | done; for `compare` and `check`, no differences                                                                                       |
| 1         | `compare` or `check` found differences                                                                                                |
| 2         | could not run: neither Windows nor Linux (`collect`, `check`), a file that is missing, unwritable or not a reading, or a wrong option |

`--json` wraps the result as `{"ok": true, "command": ..., "data": ..., "skipped": [...]}`.
`skipped` lists each question a source could not answer, with the reason, for example a WMI class
the machine does not provide; it is always empty for `check` and `compare`. A failure prints `{"ok": false, "command": ..., "error": {"type":
..., "message": ...}}`. `--json-bare` prints only the data, and still prints JSON when it fails.
A wrong option or a missing argument is the exception: that message is plain text.
Warnings go to standard error, so standard output can go straight into `jq` or a file.

## Configuration and logging

The tool reads layered configuration (defaults, app, host, user, `.env`, environment) and logs
through [lib_log_rich](https://github.com/bitranox/lib_log_rich). Reading a machine needs neither;
see [CONFIG.md](../CONFIG.md) to change log levels or targets. The `config`, `config-deploy`,
`config-generate-examples`, `info`, `logdemo` and `fail` commands belong to this part:

```bash
fingerprint-machine info                          # version and install details
fingerprint-machine config                        # the merged configuration
fingerprint-machine --set lib_log_rich.console_level=DEBUG collect
```
