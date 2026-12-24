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
# Linux, as root, once: take the baseline
install -d -m 700 /var/lib/fingerprint
/path/to/fingerprint-machine collect --out /var/lib/fingerprint/baseline.json

# from cron or a systemd timer: compare with it
/path/to/fingerprint-machine check /var/lib/fingerprint/baseline.json --json --out /var/log/fingerprint-diff.json >/dev/null
```

Root on the machine can rewrite a baseline kept there. Copy it to another machine and fetch it from
there before each check. Use the full path that `command -v fingerprint-machine` prints: root's cron
does not find a tool installed for your user. `--json` prints the whole comparison, several
megabytes, also when `--out` saves it; `>/dev/null` keeps cron from mailing it.

On Windows run the same two commands from a scheduled task with the highest privileges. Run both
with the same rights: a baseline taken as root differs from a check taken as an ordinary user.

`differences` in the JSON names every changed field. It covers hardware, firmware, disks, network
adapters, Windows services, drivers and updates, the Linux kernel, its modules and the guest agents.
It does not list installed applications or packages, and it does not check the content of files, so
it complements a package audit or a file integrity checker and does not replace one. Planned changes
show up too: take a new baseline after an update.

Take a new baseline after every upgrade of fingerprint-machine as well. When the upgrade raised the
schema version (`meta.schema_version`), a check against the old baseline exits with 2 and asks for a
new one.

On a machine that starts containers or VPNs, their network interfaces, addresses and routes come and
go and count as differences. There, take the baseline with the `--section`s you want and without
`network`, then run `collect` with the same options and `compare` instead of `check`.

## Commands

```text
fingerprint-machine [GLOBAL OPTIONS] COMMAND [OPTIONS]
```

Global options go before the command:

| Option                           | Meaning                                                                    |
|----------------------------------|----------------------------------------------------------------------------|
| `--version`                      | show the version and exit                                                  |
| `--traceback` / `--no-traceback` | show the full Python traceback on errors                                   |
| `--profile NAME`                 | load the configuration of a named profile                                  |
| `--set SECTION.KEY=VALUE`        | override one configuration setting; repeatable                             |
| `--env-file FILE`                | read this `.env` file instead of searching the folders above for one       |
| `-h`, `--help`                   | show the help; also after a command, for example `collect --help`          |

### `collect`

```text
fingerprint-machine collect [--section NAME ...] [--label TEXT] [--out FILE] [--no-cpuid] [--json | --json-bare]
```

Reads the machine. Without options it prints a summary table. `--json` prints the whole reading
inside an envelope, `--json-bare` prints only the reading. `--out` also saves the reading to a
file, `--label` names it (default: the computer name), and `--section` reads only the sections you
name, e.g. `--section network --section smbios`. A section that belongs to the other system, such as
`windows` on Linux, is accepted and then holds only an error. `--no-cpuid` leaves out the `cpuid` section and
never runs the CPUID instruction: reading it needs a page of executable memory, which some
endpoint security products flag.

### `compare`

```text
fingerprint-machine compare ORIGINAL ACTUAL [--diff-only] [--out FILE] [--json | --json-bare]
```

Compares two saved readings and gives every field a [status](comparing.md): same, different, present
on one side only, or not counted. Exits 1 when anything differs. `--out` saves the comparison as JSON.
`--diff-only` shortens the printed table; the JSON always holds every field.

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

| Exit code | Meaning                                                                                                                                                    |
|-----------|------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 0         | done; for `compare` and `check`, no differences                                                                                                            |
| 1         | `compare` or `check` found differences                                                                                                                     |
| 2         | could not run: neither Windows nor Linux (`collect`, `check`), a file that is missing, unwritable or not a reading, a wrong option, or an unexpected error |

These codes are for `collect`, `compare` and `check`. The configuration commands use others, for
example 13 when a file may not be written and 78 for a broken configuration.

`--json` wraps the result as `{"ok": true, "command": ..., "data": ..., "skipped": [...]}`.
`skipped` lists each question a source could not answer, with the reason, for example a WMI class
the machine does not provide; it is always empty for `check` and `compare`. A failure prints `{"ok": false, "command": ..., "error": {"type":
..., "message": ...}}`. `--json-bare` prints only the data, and still prints JSON when it fails.
A wrong option or a missing argument is the exception: that message is plain text.
Warnings go to standard error, so standard output can go straight into `jq` or a file.

A comparison holds `original` and `actual` (the names of the two readings), `counts` (fields per
status), `scored`, `identical`, `identical_pct`, `differences` (the paths that differ) and `rows`. Each
row has `field`, `original`, `actual`, `status` and `source`.

## Troubleshooting

- `command not found` under sudo or cron: use the full path, `sudo "$(command -v fingerprint-machine)"`.
- Many `NeedsRootError` or access-denied entries, no serial numbers, or 0 memory modules: run it as
  root or from an elevated prompt.
- A check reports changes nobody made: compare with the rights the baseline was taken with, and see
  the note on containers and VPNs [above](#watching-a-fleet-for-changes).

## Configuration and logging

The tool reads layered configuration (defaults, app, host, user, `.env`, environment) and logs
through [lib_log_rich](https://github.com/bitranox/lib_log_rich). Reading a machine needs neither;
see [CONFIG.md](../CONFIG.md) to change log levels or targets. The `config`, `config-deploy`,
`config-generate-examples`, `info`, `logdemo` and `fail` commands belong to this part. The options of
the three `config` commands are in [CONFIG.md](../CONFIG.md#cli-commands). `logdemo --theme NAME`
previews the log output in the theme `classic`, `dark`, `neon` or `pastel`, and `fail` raises an error on
purpose, to test error handling. `info` and `fail` have no options.

```bash
fingerprint-machine info                          # version and project details
fingerprint-machine config                        # the merged configuration
fingerprint-machine --set lib_log_rich.console_level=DEBUG collect
```
