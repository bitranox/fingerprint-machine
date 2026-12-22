# How comparing works

[Back to the README](../README.md). The commands are in [Using fingerprint-machine](usage.md).

Fields are compared by path, for example `smbios.system.serial` or
`network.adapters[0].hardware[0].BusNumber`. Values that change on their own, such as CPU load,
free memory, uptime or the last boot time, are shown but never counted as a difference. When the
two readings come from different schema versions, a field only the newer one collects is marked
`newer-probe-only` and is not counted either, so an old baseline still compares fairly.

Lists of devices, firmware tables, drivers and driver properties are matched by what each entry
describes, not by its position: a PCI device by its vendor, device, subsystem and class ids
(`pci.devices[=0x15ad/0x07b0/0x15ad/0x07b0/0x020000].address`), an SMBIOS structure by its type,
an ACPI table by its signature (`acpi.tables[=DSDT].oem_table_id`), and an SSDT, of which a machine
can have many, by its signature and OEM table id (`acpi.tables[=SSDT/CpuSsdt]`). A device that only
one machine has then differs in its own rows, and does not shift every device after it. Entries
with the same key are numbered in their order (`...#2`). The summary keeps its lists in the order
of where each device sits (PCI address, then VMBus channel instance id), so a Windows and a Linux
reading of one machine still line up.
