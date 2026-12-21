# Captured ACPI tables

DSDT and SSDTs read from three machines, for the tests of the ACPI name scan
(`tests/test_acpi_captured_tables.py`). Each folder also holds the device list the operating system
on that machine built from the same tables, so the scan is checked against an independent reader.

| Folder     | Firmware                         | Tables             | Device list                                     |
|------------|----------------------------------|--------------------|-------------------------------------------------|
| `qemu`     | QEMU q35                         | DSDT and one SSDT  | `windows_devices.txt`: PnP instance ids         |
| `openvmm`  | OpenVMM with its UEFI firmware   | DSDT and two SSDTs | `linux_devices.txt`: path, hid, uid from sysfs  |
| `physical` | A desktop board, AMI-based BIOS  | DSDT and 16 SSDTs  | `linux_devices.txt`: path, hid, uid from sysfs  |

`linux_devices.txt` is one `path|hid|uid` line per entry of `/sys/bus/acpi/devices`; an empty field
is one the kernel does not show. `windows_devices.txt` leaves out the processors, whose ids Windows
builds from the CPU name.

The tables were searched for serial numbers, UUIDs, MAC and IP addresses, e-mail addresses and
product keys, in ASCII and UTF-16, and hold none. The MSDM table, which can carry a Windows product
key, is not among them.

The tables are the work of the firmware vendors named in their headers, not of this project, and
are not covered by its licence. They are test data only: neither the wheel nor the source
distribution contains them. `iasl -d <file>` disassembles one.
