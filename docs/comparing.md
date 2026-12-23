# How comparing works

[Back to the README](../README.md). The commands are in [Using fingerprint-machine](usage.md).

Fields are compared by path, for example `smbios.system.serial` or
`network.adapters[0].hardware[0].BusNumber`. Each field gets one status:

| Status             | Meaning                                                          | Counted |
|--------------------|------------------------------------------------------------------|---------|
| `same`             | both readings hold the same value                                | yes     |
| `diff`             | the values differ                                                | yes     |
| `only-original`    | only the first reading has the field                             | yes     |
| `only-actual`      | only the second reading has the field                            | yes     |
| `volatile`         | the value changes on its own, see below                          | no      |
| `newer-probe-only` | only one reading has the field, and their schema versions differ | no      |

`compare` and `check` exit with 1 when a field is `diff`, `only-original` or `only-actual`. The
score, "identical: N of M scored fields", is the share of `same` among the counted ones.

## Readings from different versions

A newer version of the tool can collect fields an older one did not know, and then writes a higher
`meta.schema_version`. When the two schema versions differ, a field that only one reading has is
marked `newer-probe-only`, whichever reading that is. A device added or removed between the two
readings is then not counted either; a changed value still is. Take a new baseline after an upgrade
that raises the schema version.

## What is never counted

These are shown as `volatile`:

- counters and clocks: free memory and the other memory counters, CPU load and current clock speed,
  uptime, last boot time, boot id, interrupt counts, free disk space, DHCP lease times
- run states: whether a Windows service is running and its process id, PCI power state and status,
  how often a kernel module is in use, network neighbours
- the age and date of the last Defender signature update and scan
- the UEFI variables `BootCurrent` and `MTC` and the checksum of the boot logo's ACPI table, which
  the firmware rewrites at every boot
- the line number of an entry in fstab, crypttab or a udev rules file; what the line says is counted
- ACPI devices the firmware declares only under a condition
- the register that holds the id of the CPU the read ran on (CPUID leaf 1, EBX)
- `meta`: the label, the time and the tool version of the reading

## How lists are matched

Lists of devices, firmware tables, drivers and driver properties are matched by what each entry
describes, not by its position: a PCI device by its vendor, device, subsystem and class ids
(`pci.devices[=0x15ad/0x07b0/0x15ad/0x07b0/0x020000].address`), an SMBIOS structure by its type,
an ACPI table by its signature (`acpi.tables[=DSDT].oem_table_id`), and an SSDT, of which a machine
can have many, by its signature and OEM table id (`acpi.tables[=SSDT/CpuSsdt]`). Windows services,
UEFI variables, SSH host keys, network configuration files, Windows network profiles, I/O and memory
ranges, and fstab and crypttab entries are matched the same way. A device that only
one machine has then differs in its own rows, and does not shift every device after it. Entries
with the same key are numbered in their order (`...#2`).

Every other list is matched by position, the `disks` and `network` sections' device lists included:
one more disk or network adapter at the front shifts every entry after it, and each shifted entry
shows up as changed. The summary keeps its lists in the order
of where each device sits (PCI address, then VMBus channel instance id), so a Windows and a Linux
reading of one machine still line up.
