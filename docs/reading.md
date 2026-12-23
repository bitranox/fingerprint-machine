# What a reading holds

[Back to the README](../README.md). How to take a reading is in [Using fingerprint-machine](usage.md).

A reading starts with `meta` (tool version, schema version, OS, time, label) and a `summary` of the
values people look for most. The summary has the same fields on Windows and on Linux, and writes each
hardware value in one form on both, so a Windows and a Linux reading of one machine compare field by
field:

```json
{
  "system": {
    "manufacturer": "Example Systems",
    "product": "Model X",
    "serial": "SER-0001",
    "uuid": "04030201-0605-0807-090A-0B0C0D0E0F10",
    "bios_vendor": "Example BIOS Vendor",
    "bios_version": "V1.2",
    "board_serial": "BOARD-0001",
    "chassis_type": 1
  },
  "cpu": { "vendor": "GenuineIntel", "processor_id": "BFEBFBFF000B0671", "hypervisor": "VMwareVMware" },
  "nics": [
    {
      "name": "Ethernet0",
      "mac": "00:50:56:00:00:01",
      "pci_serial": "00-0c-29-ff-ff-00-00-01",
      "pci_address": "0000:0b:00.0",
      "driver": "vmxnet3",
      "slot": 160
    }
  ],
  "disks": [{ "model": "Virtual disk", "serial": "DISK-0001", "unique_id": "naa.6000c29aaaaaaaaaaaaaaaaaaaaaaa" }],
  "graphics_cards": [{ "name": "VMware SVGA 3D", "vendor_id": "0x15ad", "device_id": "0x0405", "pci_address": "0000:00:0f.0" }],
  "monitors": [{ "manufacturer": "AAA", "product_code": "0x0102", "name": "Example Panel", "serial": "77", "year": 2020 }],
  "os": { "name": "Windows 11 Pro", "hostname": "TESTBOX", "machine_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
  "windows": { "edition": "Professional", "build": "26100.1000", "partial_product_key": "JK7LZ" },
  "security": { "firmware_type": "UEFI", "secure_boot": 1, "tpm_version": "2.0", "vbs_status": 0 }
}
```

The values above are made up, and each group is shortened. The summary also has `memory` and
`scsi_controllers`; for a VMware PVSCSI controller it works out the SAS WWID from the controller's
PCI serial. System, BIOS, board and chassis values come from the SMBIOS table and CPU values from
CPUID on both OSes. A value the reading does not hold is `null`: the `windows` group on Linux, the
TPM manufacturer and VBS status on Linux, a disk's controller when it hangs on no PCI
controller. Memory modules are the exception: when the SMBIOS table could not be read (on Linux without
root), `memory.modules` is 0 and `module_sizes` is empty. The OS facts (names,
interface numbers, `os`) differ between the two OSes by nature.

A NIC or storage controller on VMBus (Hyper-V's netvsc and storvsc) has no PCI address; its
`vmbus_instance` holds the channel instance id instead, the same GUID on Windows and on Linux. A
disk on such a controller names it the same way, in `controller_vmbus_instance`. In
`nics` and `scsi_controllers` the devices on PCI come first in address order, then the devices on
VMBus by instance id, so a Windows and a Linux reading of one machine list them in the same order.
`graphics_cards` follows the same order.

`graphics_cards` holds every PCI function of the display class and the video device of a Hyper-V
guest. The name comes from Windows, so it is `null` in a Linux reading; compare cards by their ids.
`monitors` holds the monitors connected when the reading was taken, read from the EDID block each
one sends. `connector` is the Linux name of the port (`card0-HDMI-A-1`) and `null` on Windows. Some
monitors send no serial number, and then `serial` is `null` too.

The full sections follow the summary. `--section` reads any of them alone:

| Section | What it holds |
|---|---|
| `smbios` | The raw SMBIOS table with every structure; BIOS, system, board, chassis, CPU, slots, memory, caches, port connectors, OEM strings, onboard devices, boot status and TPM device decoded field by field; the computer hardware ids (`chids`). Linux adds the entry point and every `/sys/class/dmi/id` value |
| `acpi` | ACPI table headers (OEM ids), the devices the DSDT and SSDTs declare with their fixed ids, the WAET timer flags, and whether an MSDM table holds a product key; a table that cannot be read is listed with its error |
| `uefi` | UEFI variables: `SecureBoot`, `SetupMode`, `PK`, `KEK`, `db`, `dbx`, `BootOrder` and the boot entries it names, decoded; on Linux every variable by name and hash. Windows needs an elevated reading |
| `platform` | Windows: BIOS, computer system (domain or workgroup included), product, baseboard and enclosure from WMI, the BIOS and system values in the registry, the VM Generation ID (elevated), and the parameters a Hyper-V host gives its guest. Linux: kernel and command line, os-release, hostname, machine id, D-Bus machine id, boot id, DMI modalias, container and hypervisor detection, clock source, whether a VM generation counter device exists, hostid |
| `cpu` | Windows: processors and caches from WMI, and every logical processor's registry description. Linux: `/proc/cpuinfo` per CPU, topology, caches, frequency, SMT, vulnerabilities |
| `cpuid` | The CPU's CPUID leaves (Windows and Linux): vendor, family, model, stepping, brand, feature flags, every hypervisor signature (`0x40000000` and the later bases), and each leaf read as raw registers |
| `memory` | Windows: memory modules and arrays, the totals, page files and their settings, NUMA nodes with their processors. Linux: meminfo, memory blocks, NUMA nodes, huge pages |
| `disks` | Windows: disks, partitions, volumes, initiator ports with serials and GUIDs, and the SCSI device map with each unit's INQUIRY and VPD 0x83 ids, and the partition each drive letter is bound to (MountedDevices). Linux: each block device (VPD ids, queue, partitions, udev ids), NVMe, SCSI, FC and SAS controllers, PCI ids, and what each fstab and crypttab line refers to its disk by (inline mount passwords redacted) |
| `network` | Windows: PCI location, driver settings, offloads, RSS, power, bindings, class key, addresses, routes, DNS. Linux: sysfs, ethtool (features, rings, link modes), netlink addresses, routes, neighbours, the names udev gave each interface, and the udev rules and networkd, NetworkManager, netplan and ifupdown files that bind a NIC by MAC address or name (allowlisted keys only; netplan files by SHA-256) |
| `pci` | Every PCI function with its address, ids, class, driver, Device Serial Number, parent and location paths, link speed and width, allocated ranges and interrupts (line-based and message-signaled); the system's interrupt, I/O port, memory and DMA tables |
| `hardware` | Windows: SCSI, IDE and USB controllers, CD drives, keyboards, mice, sound, monitors, serial ports, video |
| `devices` | Windows: every device instance under the registry's `Enum` key, present or not, with hardware ids, location and driver; the installed kernel drivers; each monitor's EDID. Linux: every device on the PCI, USB, virtio, VMBus, SCSI, platform and ACPI buses and every input device, with modalias and driver; the loaded kernel modules; each display's EDID |
| `windows` | Windows: operating system, the `CurrentVersion` key, device id, MachineGuid, machine SID, TCP/IP names, time zone, licensing, hotfixes, cloud join, the boot configuration's devices (elevated), the network location profiles (elevated) |
| `security` | Windows: TPM (WMI, TBS, the TPM service's values), cached EK certificates (public fields only), Secure Boot state, policy and servicing, Device Guard and VBS, BitLocker per volume (lock state, encryption percentage, key protector types) and its policy, TPM readiness and lockout state, LSA protection, Kernel DMA Protection, Defender, firewall profiles, UAC, SmartScreen, Windows Update policy and results, Windows Hello policy, credential providers, the EK public key hash. Linux: firmware type, Secure Boot and MOK state, TPM, EK certificates (public fields only), kernel lockdown, LSMs, SELinux, AppArmor, IMA, device-mapper volumes with the LUKS header's public fields, firewall, the EK public key hash, ssh host key fingerprints |
| `services` | Windows: every service with its state and start mode. Linux: whether each guest agent (open-vm-tools, qemu-guest-agent, Hyper-V daemons, waagent, cloud-init, spice-vdagent, VirtualBox and Xen guest tools) is installed, enabled and running; the cloud-init instance id |

Not read on Linux: the `ifcfg-*` files of RHEL (`/etc/sysconfig/network-scripts`) and SUSE
(`/etc/sysconfig/network`), and what an ifupdown `source` or `source-directory` line names outside
`/etc/network/interfaces.d`. An empty `network.config_files` therefore does not say that nothing
binds a NIC.

A question that cannot be answered (a missing WMI class, access denied) is recorded as
`{"error": "..."}` in its place and listed under `skipped`, and the reading goes on.

## What it never writes

- Product keys are cut to their last five characters wherever they turn up: the
  `OA3xOriginalProductKey` value, the ACPI MSDM table, licensing data. `DigitalProductId` and
  `DigitalProductId4` are left out.
- BitLocker: status, percentage, method and the TYPES of the key protectors, never a recovery key
  or a protector id.
- TPM authorization values Windows may have cached in the registry are replaced by a placeholder.
- EK certificates: subject, issuer, serial number, validity and thumbprints, not the certificate
  itself.
- LUKS (Linux): version, UUID, label, cipher and data segments from the header, never a key
  slot, the master key digest, the salt or a LUKS2 token.
- Mount passwords (Linux): a password written into an fstab or crypttab line is replaced by
  `<redacted>`; the user name and the rest of the line stay.
- Network passwords (Linux): networkd, NetworkManager and ifupdown files are recorded with the few
  keys that bind a NIC by MAC address or name, so a Wi-Fi, 802.1X or VPN password is left out. A
  netplan file is recorded by the SHA-256 of the whole file, passwords included: the hash does not
  show a password, but someone who knows the rest of the file can test guesses against it.
- ssh host keys (Linux): type and fingerprint of each public key, never the private key or the
  comment.

A reading still identifies the machine exactly (serials, MACs, SIDs, the Windows device id), so
handle it like any other inventory data.
