# fingerprint-machine

<!-- Badges -->
[![CI](https://github.com/bitranox/fingerprint-machine/actions/workflows/default_cicd_public.yml/badge.svg)](https://github.com/bitranox/fingerprint-machine/actions/workflows/default_cicd_public.yml)
[![CodeQL](https://github.com/bitranox/fingerprint-machine/actions/workflows/codeql.yml/badge.svg)](https://github.com/bitranox/fingerprint-machine/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/bitranox/fingerprint-machine/blob/main/LICENSE)
[![PyPI](https://img.shields.io/pypi/v/fingerprint-machine.svg)](https://pypi.org/project/fingerprint-machine/)
[![PyPI - Downloads](https://img.shields.io/pypi/dm/fingerprint-machine.svg)](https://pypi.org/project/fingerprint-machine/)
[![Code Style: Ruff](https://img.shields.io/badge/Code%20Style-Ruff-46A3FF?logo=ruff&labelColor=000)](https://docs.astral.sh/ruff/)
[![codecov](https://codecov.io/gh/bitranox/fingerprint-machine/graph/badge.svg)](https://codecov.io/gh/bitranox/fingerprint-machine)
[![security: bandit](https://img.shields.io/badge/security-bandit-yellow.svg)](https://github.com/PyCQA/bandit)
[![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-blue.svg)](https://deepwiki.com/bitranox/fingerprint-machine)

Move a machine to other hardware or another hypervisor and its identity changes: system UUID,
serials, MAC addresses, disk ids, the Windows device id. Any of these can break a licence, Windows
activation or a driver binding, and the error message rarely says which one it was.

`fingerprint-machine` reads what a Windows or Linux machine reports about itself and saves it as
one JSON file. It compares two of these files field by field, so you see what changed and where
each value comes from.

## What you can use it for

- Check a migration: read the machine before and after the move, then list what changed.
- Make one VM look like another. For a VM that moved from VMware to Proxmox, each differing row names
  its source (an SMBIOS field, a PCI serial, a CPUID leaf), so the comparison is your list of values
  to adjust.
- Detect unauthorized hardware and software changes across a fleet. Keep one baseline per machine and
  run `check` on a schedule: it exits with 1 when a disk or network card was swapped, a device
  added, firmware changed, or a Windows service, a driver or an update appeared.
  [How to set it up](https://github.com/bitranox/fingerprint-machine/blob/main/docs/usage.md#watching-a-fleet-for-changes)
- Bind a licence to a machine: use it as a Python library, pick the ids you want and accept the
  machine while enough of them match.
  [Library guide with an example](https://github.com/bitranox/fingerprint-machine/blob/main/docs/library.md)
- Feed an inventory script: hardware and identity data as JSON instead of screen text.

## What it reads

- firmware: SMBIOS, ACPI tables, UEFI variables, Secure Boot and TPM state
- hardware: CPU and CPUID, memory, disks and controllers, network adapters, every PCI device
- the system: Windows ids, licensing and security settings, or the Linux kernel, modules, guest
  agents and disk encryption

For a hardware inventory check, the short summary at the top of every reading holds the parts you
would list by hand, under the same names on Windows and Linux:

| Part           | In the summary                                                                                        |
|----------------|-------------------------------------------------------------------------------------------------------|
| CPU            | vendor, name, processor id, sockets, cores, logical processors, hypervisor                            |
| Memory         | total size, number of modules, size of each module                                                    |
| Hard disks     | model, serial number, size, unique id, partition table id (MBR signature or GPT GUID), controller     |
| Graphics cards | name (Windows only), vendor, device and subsystem ids, PCI address, driver                            |
| Monitors       | manufacturer, product code, name, serial number, year and week of manufacture, connector (Linux only) |

`fingerprint-machine check` compares a new reading with a saved one and lists what changed, so a
swapped disk or graphics card or a removed memory module shows up. Run both as root or administrator:
without root, Linux hides the memory modules and the system and board serial numbers.

It works on physical machines and VMs, and a Windows reading can be compared with a Linux one.
Product keys are cut to their last five characters, and BitLocker recovery keys, disk encryption
keys, private keys and the passwords in mount and network settings are never written. A reading
still identifies the machine exactly, so handle it like any other inventory data.
[What a reading holds](https://github.com/bitranox/fingerprint-machine/blob/main/docs/reading.md)
lists every section and what is left out.

## Quick start

[Install or update uv](https://github.com/bitranox/fingerprint-machine/blob/main/INSTALL.md#install-or-update-uv) first. uv brings the Python 3.15 the tool
needs along:

```bash
uv tool install --managed-python --python 3.15 --compile-bytecode --exclude-newer "7 days" --exclude-newer-package "fingerprint-machine=false" --exclude-newer-package "pwshpy=false" --exclude-newer-package "lib-cli-exit-tools=false" --exclude-newer-package "lib-layered-config=false" --exclude-newer-package "lib-log-rich=false" --exclude-newer-package "lib-registry=false" --exclude-newer-package "fake-winreg=false" fingerprint-machine
```

`--exclude-newer "7 days"` is a cooldown: it skips releases younger than a week, so a hijacked
package that is pulled again within that time never reaches you. The packages named after it come from
the author of this tool and are exempt. The [install guide](https://github.com/bitranox/fingerprint-machine/blob/main/INSTALL.md)
explains every option, updating and uninstalling.

Read the machine, then compare it later:

```bash
# Windows, from an elevated prompt
fingerprint-machine collect --out before.json
fingerprint-machine check before.json --diff-only

# Linux
sudo "$(command -v fingerprint-machine)" collect --out before.json
sudo "$(command -v fingerprint-machine)" check before.json --diff-only
```

`check` and `compare` list every field that changed and exit with 1. This is what `compare` prints for
two example readings in which only the system serial number differs:

```text
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ field                         ┃ original                               ┃ actual                                ┃ status ┃ source                             ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ smbios.raw_hex                │ 001a0000010200e8030000000000000000000… │ 001a0000010200e803000000000000000000… │ diff   │ smbios table                       │
│ smbios.structures[=1].strings │ ["Example Systems", "Model X",         │ ["Example Systems", "Model X",        │ diff   │ smbios table                       │
│                               │ "1.0",...                              │ "1.0",...                             │        │                                    │
│ smbios.system.serial          │ SER-0001                               │ SER-0002                              │ diff   │ smbios type 1 system serial number │
│ summary.system.serial         │ SER-0001                               │ SER-0002                              │ diff   │ smbios type 1 system serial number │
└───────────────────────────────┴────────────────────────────────────────┴───────────────────────────────────────┴────────┴────────────────────────────────────┘
identical: 262 of 266 scored fields (98.5 %)
```

It also runs without administrator or root rights. Values it may not read are then recorded as
errors, and the rest of the reading is unaffected.

## Claude Code skill

The repository is also a Claude Code plugin with one skill, [`fingerprint-machine`](https://github.com/bitranox/fingerprint-machine/blob/main/skills/fingerprint-machine/SKILL.md).
It teaches Claude to compare a machine before and after a move, to write a scheduled check, and to
bind a licence through the Python API. Install it from within Claude Code:

```text
/plugin marketplace add bitranox/fingerprint-machine
/plugin install fingerprint-machine@fingerprint-machine
```

## Documentation

- [Install guide](https://github.com/bitranox/fingerprint-machine/blob/main/INSTALL.md): uv, the cooldown, updating, from source
- [Usage](https://github.com/bitranox/fingerprint-machine/blob/main/docs/usage.md): commands, options, exit codes, JSON output
- [Python library](https://github.com/bitranox/fingerprint-machine/blob/main/docs/library.md): the API, with examples
- [What a reading holds](https://github.com/bitranox/fingerprint-machine/blob/main/docs/reading.md): every section, and what is never written
- [How comparing works](https://github.com/bitranox/fingerprint-machine/blob/main/docs/comparing.md): what counts as a difference
- [Configuration and logging](https://github.com/bitranox/fingerprint-machine/blob/main/CONFIG.md)
- [Changelog](https://github.com/bitranox/fingerprint-machine/blob/main/CHANGELOG.md)
- [AI stance](https://github.com/bitranox/fingerprint-machine/blob/main/ai-stance.md): why AI is used as a tool here
- [AI transparency](https://github.com/bitranox/fingerprint-machine/blob/main/ai-transparency.md): what the AI did, what the human did, how it is tested
- For contributors: [contributor guide](https://github.com/bitranox/fingerprint-machine/blob/main/CONTRIBUTING.md), [development handbook](https://github.com/bitranox/fingerprint-machine/blob/main/DEVELOPMENT.md),
  [module reference](https://github.com/bitranox/fingerprint-machine/blob/main/docs/systemdesign/module_reference.md)

Explore the code: [architecture diagram](https://gitdiagram.com/bitranox/fingerprint-machine) (GitDiagram),
[ask questions about it](https://deepwiki.com/bitranox/fingerprint-machine) (DeepWiki). Both are made by AI of
third parties and may contain errors.

## License

[MIT License](https://github.com/bitranox/fingerprint-machine/blob/main/LICENSE).
