# Changelog

All notable changes to this project will be documented in this file following
the [Keep a Changelog](https://keepachangelog.com/) format.


## [Unreleased]

## [0.5.1] - 2026-12-25

### Changed

- The install guide describes one way, uv with its own Python 3.15 and a seven-day cooldown for the
  dependencies. It starts with installing or updating uv, and no longer covers pip and pipx.
- The usage page lists the global options and the options of `logdemo`. The library guide shows how to
  add the package to a project and names every function that raises `NotAReadingError`.
- The README links the AI stance and the AI transparency page. The transparency page names the
  end-to-end tests and says when CI runs.
- The shipped Claude Code skill installs the same way: uv first, its own Python 3.15, and a cooldown
  that exempts this package and its author's libraries.
- Raised the floor of `lib-registry` to 3.6.0.

### Fixed

- The Quickstart notebook expects exit code 2 from `fail`, as the program has returned since 0.5.0. It
  expected 1, which made the nightly CI run fail.

## [0.5.0] - 2026-12-24

### Changed

- Breaking: only readings of the current schema version are read. `compare` and `check` exit 2 and ask
  for a new reading when either file has another version or none, also when both have the same older
  one, and `typed_summary()` raises `NotAReadingError` for such a reading or for a summary that lacks a
  field or holds an unknown one. The `newer-probe-only` status is gone.

### Fixed

- An unexpected error (a defect in the program) ends with exit code 2, "could not run", instead of 1. 1 means
  "differences found" here, so a script reading only the exit code took a crash for a result.
- Windows: a damaged pywin32 COM cache (`dicts.dat`) is rebuilt and the WMI questions are answered. They
  were refused for the whole reading until somebody deleted the file.

## [0.4.0] - 2026-12-23

### Added

- `typed_summary(reading)`: the summary of a reading as a `Summary` object with fixed fields, so an
  editor or type checker finds a misspelled name. It works on a reading from `read_machine()` and on a
  saved one from `load_reading()`; a value of the wrong type raises `NotAReadingError` naming the field.
  `Summary` and the eleven record types it holds are exported for annotations. `reading["summary"]`
  stays a dictionary.
- The summary lists the graphics cards (`graphics_cards`) and the connected monitors (`monitors`) on
  Windows and Linux, so `check` and `compare` name a swapped card or monitor in the summary.
- Each entry of `devices.displays` in a Windows reading says whether the monitor is `present`. Windows
  keeps the entry of a monitor that was unplugged.

### Changed

- `meta.schema_version` is 6. A reading saved by 0.3.x has no graphics cards and monitors in its
  summary; take a new baseline to compare them.
- The skill lists a machine's hardware for an inventory, reports a baseline that is too old to compare
  every field, installs the tool on Windows where only administrators can change it, and uses
  `typed_summary()` in the licence example, as the library guide does.

## [0.3.1] - 2026-12-22

### Changed

- The licence example in the library guide and in the skill issues a licence only when at least three
  parts of the machine can be read (`can_issue()`). It allowed two, and then a copy sharing one id passed.

## [0.3.0] - 2026-12-22

### Added

- A Python API: `read_machine()` reads the machine the program runs on, and `Section`, `save_json`,
  `load_reading`, `check`, `compare_files`, `ComparisonResult`, `NotAReadingError` and
  `UnsupportedPlatformError` are exported beside it. `docs/library.md` describes it and shows how to
  bind a licence to a machine.
- A Claude Code skill, installed with `/plugin marketplace add bitranox/fingerprint-machine`: comparing
  a machine before and after a move, scheduled checks, and a licence bound through the Python API.
- `platform.vm_generation_id`: the VM Generation ID, the id a hypervisor changes when a VM is
  cloned, restored, rolled back to a snapshot or imported. On Windows `{"present": true, "value":
  "<id>"}`, read from `\\.\VmGenerationCounter` and written as the hypervisor shows it (the
  `vmgenid` of a Proxmox VE VM, upper case); reading it needs an elevated token, and a refused
  read is recorded as an error, never as absent. `{"present": false}` on a machine without the
  device. On Linux the kernel offers no file holding the id, so the row only names the generation
  counter devices (`{"present": ..., "devices": [...]}`, e.g. `QEMUVGID:00` under QEMU,
  `MSFT1002:00` under OpenVMM). An ACPI device whose ids cannot be read is listed under `unread`
  with its error, and `present` is null when no counter was found beside it.
- `disks.mounted_devices` (Windows): the mount manager's record in `HKLM\SYSTEM\MountedDevices`, one
  entry per drive letter and volume: the partition GUID on a GPT disk, the disk signature and
  partition offset on an MBR disk, the device path of a removable volume. Any other shape is kept as
  hex, and a value that is not binary as Windows stored it. A moved VM whose disks were rebuilt
  keeps the old identities here.
- `windows.boot_configuration` (Windows): each object of the system BCD store with its type,
  description and device elements; a plain partition device on a GPT disk is decoded to the
  partition and disk GUID Windows boots from, and one that carries options or flags, like every
  other shape, is kept as hex. Reading the store needs an elevated token: an unelevated reading
  records the refusal, never an empty store. A single object or element that cannot be read is an
  error in its own place.
- `windows.network_list` (Windows): the network location profiles (name, category) and the
  signatures that select them. Only an elevated reading can list the profiles; an unelevated one
  records the refusal, and a single profile or signature that cannot be read is an error in its own
  place. `DateCreated` and `DateLastConnected` change by themselves and are not scored.
- `platform.hyperv_kvp` (Windows): the parameters a Hyper-V host writes into its guest
  (`HostName`, `VirtualMachineName`, ...); None on any other hypervisor.
- `security.ek_public_key` (both): the SHA-256 of the TPM endorsement key's RSA public key, upper
  case, the value Windows shows as `PublicKeyHash`, so a Windows and a Linux reading of one TPM
  agree. Windows reads the copy it keeps in the registry; Linux takes the key from the RSA EK
  certificate stored in the TPM; a key of a kind that cannot be read there is an error on this row
  alone. `{"present": false}` without a TPM or without that copy; a copy that is not binary is an
  error. The endorsement authorization beside it in the registry is never recorded.
- `platform.hostid` (Linux): `/etc/hostid` as `hostid` prints it; None without the file.
- `security.ssh_host_keys` (Linux): the key type and SHA-256 fingerprint of each ssh host public
  key, as `ssh-keygen -lf` prints them. Never the key's comment and never a private key; `[]`
  without `/etc/ssh`.
- `disks.fstab` and `disks.crypttab` (Linux): each line, the name it refers to its disk by (UUID,
  label, PARTUUID, PARTLABEL, a path, or something else) and its options. A password a mount names
  inline is replaced by `<redacted>`: in a login (`ftp://bob:...@host`, `//bob:...@server/share`,
  `bob:...@host`), in an option named like one (`password`, `pwd`, `secret`, `token`, a pkcs11
  `pin-value`), and in a login inside an option's value (`proxy=http://bob:...@host`). A source that
  could be either, such as `host:/export@snap`, is redacted too; sshfs's `user@host:/path` is not.
  Everything from the first place a password can start is replaced, whatever the password holds.
  A line with too few fields to be an entry is recorded as its number and an error, never its text,
  and `compare` shows the number without scoring it. None without the file.
- `network.adapters[].udev` (Linux): the names udev derived for the interface (`ID_NET_*`,
  `ID_PATH`); None without a udev database (a container).
- `network.naming_rules` (Linux): each rule in `/etc/udev/rules.d` and `/run/udev/rules.d` that
  matches a MAC address or sets `NAME`: its file, line, match conditions, MAC addresses and name.
  `compare` shows the line number without scoring it, so a comment added above a rule is no
  difference.
  A match on `PROGRAM`, `IMPORT{program}` or another command records the key only, and
  assignments such as `RUN` are never recorded. A directory that may not be listed is one entry
  with its error.
- `network.config_files` (Linux): each network configuration file that binds a NIC by MAC address or
  name. networkd `.network`, `.link` and `.netdev` files, the drop-ins beside them
  (`<name>.network.d/*.conf`, each its own entry) and NetworkManager keyfiles (wired and Wi-Fi
  profiles) with their MAC and name keys only, so Wi-Fi, 802.1X and VPN secrets in a keyfile are
  never recorded; a profile NetworkManager generated itself for a device it found (`docker0`, a
  veth) is left out, because it gets a new UUID each time; each netplan YAML file by the SHA-256 of
  the whole file, as `sha256sum` prints it (the hash covers any password the file holds); ifupdown's
  `interfaces` files with their iface names and `hwaddress`. A directory that may not be listed is
  one entry with its error. The `ifcfg-*` files of RHEL and SUSE, and what an ifupdown `source` or
  `source-directory` line names outside `/etc/network/interfaces.d`, are not read.
- `smbios.caches`, `smbios.port_connectors`, `smbios.system_boot` and `smbios.tpm_devices`: SMBIOS
  types 7, 8, 32 and 43 decoded field by field. `smbios.cpu` entries carry `l1_cache_handle`,
  `l2_cache_handle` and `l3_cache_handle`, the handles of their `smbios.caches` entries; null
  where the firmware names no cache.
- `acpi.names` (both): what the DSDT and each SSDT declare. One entry per table with its
  `signature` and `oem_table_id`, holding every device, processor, power resource and thermal zone,
  and any other scope that holds an id, with its path, `_HID`, `_CID`, `_UID` and `_ADR`. The
  tables are read, never run: an id the firmware computes, or sets under a condition on an object
  that exists without it, is counted under `computed` and not guessed. A declaration inside an `If`
  or `Else` is listed under `conditional_objects` because it may not exist on this machine, and
  `stops` and `skipped_conditional` count the parts the scan could not read. A path longer than 64
  segments ends the scan of its scope and counts as a stop. `compare` shows the conditional ones
  without scoring them. Linux needs root.
- `acpi.waet` (both): the flags a hypervisor sets to tell Windows that its emulated RTC and ACPI PM
  timer need no workaround; `{"present": false}` without the table, an error when Windows refuses to
  hand it over.

### Changed

- The README is a short introduction. The command reference, the contents of a reading and the
  comparison rules have pages of their own under `docs/`, and `INSTALL.md` shows an install with a
  seven-day cooldown for uv and for pip.
- `meta.schema_version` is 5. A 0.2.3 reading (version 4) compared with a newer one marks the rows
  only the newer one collects as newer-probe-only instead of counting them as differences.
- Runtime floors raised: `lib_layered_config>=9.2.1` and `pwshpy>=1.25.0`.

### Fixed

- `compare` no longer counts the UEFI variables `BootCurrent` and `MTC` as a changed machine when
  two Linux readings were taken across a reboot: the firmware rewrites both on every boot. The
  rule names each variable by its vendor GUID too, so a variable of the same name under another
  vendor is still compared.
- `compare` no longer counts a Linux disk's udev links as changed when two readings were taken
  across a reboot. `disks.block_devices[].udev.links` (and each partition's) now lists the links
  sorted, since udev writes them in no fixed order, and leaves out the `disk/by-diskseq/` names,
  which number the disks in the order the kernel attached them on that boot.
  `disks.disk_links.by-diskseq` is still recorded and marked volatile. A 0.2.3 reading compared
  with a newer one can still show these link lists as changed.
- Windows `acpi.tables` lists the DSDT and every SSDT. It listed no DSDT and only the first SSDT,
  because that is all Windows' firmware table functions return; the others are read from the copies
  Windows keeps in `HKLM\HARDWARE\ACPI`.
- Windows `acpi.tables` keeps every table it could read when one is refused: the refused one is
  listed with its signature and the error, and the registry copy answers for a refused DSDT or SSDT.
  Until now one refused table turned the whole list into an error.
- Linux `acpi.tables` lists a table it could not read with its signature, next to the file name and
  the error, so `compare` matches it with the same table of the other reading.
- `compare` and `check` match the SSDTs in `acpi.tables` by signature and OEM table id, so the SSDTs
  of two readings, which all share one signature, are compared with their own counterparts. Every
  other table is still matched by its signature alone, so another OEM table id in it is one changed
  field. A Linux SSDT that could not be read has no table id and is matched by its file name. The
  entries of `acpi.names` are matched the same way.
- `compare` no longer counts the checksum of the `BGRT` table (the boot logo) as a changed machine:
  the table holds the memory address of the image, which the firmware can move on every boot.
- `collect --help` says what a Linux reading holds. It said that only CPUID is read on Linux, while
  the reading holds every Linux section, with serial numbers, MAC addresses and machine ids.
- The tables `collect`, `compare` and `check` print for people show text that looks like
  markup as it is. A value in square brackets, such as the address in `[fe80::1]:/export`, was
  missing from the table, and one that looked like a closing tag (`[/b]`) ended the command with an
  error, with `--json` too.
- Text for people no longer passes control characters from a reading, a label or a file name to the
  terminal, where they could set the window title or clear the screen. They are spelled out
  (`\x1b`), and so are characters that reorder or hide text, such as `\u202e` and the zero-width
  ones, in tables and in error messages. `config`, `config-deploy` and `config-generate-examples`
  do the same for paths, section names and library messages, and so do the message for a
  configuration that does not load and the warning about an unclean logging shutdown. `--json`
  output carries every value unchanged.
- `collect`, `compare` and `check` with `--json` or `--json-bare` no longer lay out the table for
  people first, which took seconds for a large comparison.
- Windows: `collect` no longer ends with `Abort:` and no reading when pywin32's cache (`dicts.dat`)
  is damaged, for example empty. Each question that needs WMI then records an error that names the
  cause, and the rest of the reading goes on.
- Linux: a named pipe, a socket or a character device among the files read no longer stops the
  reading: it is recorded as an error in its own place. `/dev/null` still reads as an empty file.

## [0.2.3] - 2026-12-13

### Added

- The summary's `nics` and `scsi_controllers` entries carry `vmbus_instance`, the channel instance
  id of a device on VMBus (Hyper-V's netvsc and storvsc), upper case: from the
  `VMBUS\{class}\{instance}` PnP id on Windows, from the channel's directory in the sysfs device
  path on Linux. Such a device has `pci_address` `null`. On Linux a channel is a device the
  `devices` section records on bus `vmbus`, whatever the VMBus root is named (`VMBUS:00` on
  Hyper-V, `MSFT1000:00` on OpenVMM).
- The summary lists VMBus storage controllers: on Windows the controllers enumerated under
  `VMBUS\` beside those under `PCI\` (one under `ROOT\`, such as Storage Spaces, still is not
  listed); on Linux one controller per VMBus channel carrying SCSI hosts, its driver the hosts'
  `proc_name` (`storvsc_host`).
- The summary's `disks` entries carry `controller_vmbus_instance`, the channel instance id of the
  VMBus controller a disk hangs on, on both OSes; such a disk has `controller` `null`.
- `smbios.chids`: the fifteen computer hardware ids Windows matches drivers and firmware by
  (`HardwareID-00` to `-14`, null where a field they need is missing). They follow the list
  Windows itself writes at boot (`ComputerHardwareIds` in the registry), checked against fourteen
  recorded tables and one physical machine: SMBIOS strings read as Windows-1252, only trailing
  spaces cut, a blank string treated as missing, and a missing Family or product name hashed as an
  empty string in the ids where Windows does. Windows' own list never holds the five ids built on
  the baseboard (`-03`, `-06`, `-08`, `-10`, `-13`); they are computed as Microsoft's
  `ComputerHardwareIds.exe` computes them, and `listed_by_windows` names the ids Windows lists.
  This differs from fwupd's rules wherever a field is missing, blank, padded, starts with `0` or is
  not plain ASCII. They are computed from the SMBIOS table, or on an unprivileged Linux reading
  from `/sys/class/dmi/id` (`computed_from` says which; there the chassis lock bit, leading
  whitespace and non-ASCII bytes are lost).
- The `uefi` section, after `acpi`:
  - `SecureBoot`, `SetupMode`, `PK`, `KEK`, `db`, `dbx`, `BootOrder` and the `Boot####` entries it
    names, read and decoded on both OSes. Key databases are listed entry by entry: certificates by
    subject, issuer, serial and SHA-256, hashes by value.
  - On Linux every variable is also listed by name, attributes, size and SHA-256.
  - Windows needs an elevated reading (`SeSystemEnvironmentPrivilege`). Unelevated, each row
    records the refusal.
  - A machine that booted BIOS has empty lists. A Linux machine that booted UEFI without efivarfs
    mounted (a container) records the section as one error.

### Changed

- `compare` and `check` match the entries of `pci.devices`, `smbios.structures`, `acpi.tables`,
  `devices.instances`, `devices.system_drivers`, `services.all`, each adapter's
  `advanced_properties` and `bindings`, and the PCI resource lists `pci.irq_descriptors` (by IRQ
  number), `pci.ioports` and `pci.iomem` (by start address) by a key read from the entry instead
  of by position. A
  device present on one side only now differs in its own rows; before, every later device read as
  different. Paths of those entries change from `pci.devices[3]` to
  `pci.devices[=<vendor>/<device>/<subsystem vendor>/<subsystem>/<class>]`, with `#2`, `#3` for
  entries sharing a key. `collect`'s `skipped` paths and the summary keep their index paths.
- Readings record schema version 4. Comparing against a schema 3 baseline marks the new summary
  fields, `smbios.chids` and the `uefi` section `newer-probe-only`.
- The summary's `nics` and `scsi_controllers` list devices on PCI first in address order, then
  devices on VMBus by instance id, then devices placed on neither, on both OSes.
- `--set` values are read with pydantic-core instead of orjson. A value holding a byte that is not
  valid UTF-8, `NaN`, `Infinity` or a number too large to be finite stays the text given, as
  before.
- Runtime floors raised: `lib_log_rich>=8.3.1`, `lib_layered_config>=9.1.1` and `pwshpy>=1.17.0`,
  the releases without orjson (`lib_layered_config` 9.1.1 also keeps an environment value holding
  a byte that is not valid UTF-8 as text).

### Fixed

- A Windows disk on a VMBus SCSI controller no longer gets a made-up PCI address as its
  `controller` (`0000:00:8fd7.13bc`): `MSFT_Disk.Location` writes the channel instance id's first
  32 bits where the device and function numbers stand. A location naming a PCI controller the
  summary lists takes that controller's address, segment included.
- On Windows, a PCI function on a segment other than 0 (a Hyper-V virtual PCI function such as
  a MANA VF) gets its real address. Windows reports its bus number as `segment << 8 | bus`;
  `pci.devices[].address` read that as the bus and wrote `0000:c9d000:00.0`, and now writes
  `c9d0:00:00.0`, the address Linux gives the same function. `pci.devices[].location` records the
  `segment` beside `bus`, `device` and `function`.
- A Windows NIC's `summary.nics[].pci_address` takes the segment from the `pci` section entry
  whose instance id is the adapter's PnP id, or, for an adapter that is not itself a listed PCI
  function (a MANA NIC below its `mana_bus` function), from the `SegmentNumber` of its
  `MSFT_NetAdapterHardwareInfo` record; before, every Windows NIC read segment 0, so a MANA VF
  sorted before an emulated NIC on Windows and after it on Linux.

## [0.2.2] - 2026-12-01

### Changed

- The package description and the CLI title name Linux too: "Read a Windows or Linux machine's
  identity (SMBIOS, CPUID, PCI, NICs, serials, TPM) as JSON, compare readings".

### Tests

- A test that writes the synthetic sysfs trees (`write_pci_tree`, `write_storage_net_tree`) now
  fails on every platform unless it is marked `os_posix` or `os_linux`. Those trees use colons in
  file names, which Windows refuses, so a missing marker used to show up only on the Windows CI
  cell.

## [0.2.1] - 2026-11-30

### Fixed

- Linux `pci`: when `/proc/interrupts` cannot be read, every device's `interrupts.rows` and the
  `interrupts` counters now record the same refusal. Before, only the first record kept the
  original error and the rest recorded it wrapped as `SourceError: /proc/interrupts: ...`.
- Linux `network`: a netlink error from the kernel now reports the OS error text (for example
  `EINVAL Invalid argument`) instead of repeating the error name.

### Changed

- Internal data architecture: typed records and enums replace dicts, tuples and string literals
  inside the package. Readings are unchanged apart from the two fixes above.

## [0.2.0] - 2026-11-27

### Added

- `collect` and `check` run on Linux and read every section listed below; a value only root may
  read is recorded as needing root in its place.
- A `cpuid` section on Windows and Linux: vendor, family, model, stepping, brand string, the
  feature flags of leaves 1, 7 and 0x80000001 (named as `/proc/cpuinfo` names them, unnamed bits
  as `bit<N>`), the hypervisor-present bit, every hypervisor signature found by scanning the
  hypervisor bases from 0x40000000 (a KVM guest with Hyper-V enlightenments shows both "Microsoft
  Hv" and "KVMKVMKVM"), and every leaf read as raw registers. A leaf that cannot be read is one
  recorded error; the rest is still read.
- `collect --no-cpuid` leaves the `cpuid` section out and never maps the executable page CPUID
  needs.
- `meta.os` records `windows` or `linux`.
- Linux `smbios`: the raw DMI table decoded as on Windows (same `smbios.system` shape) with the
  version from its entry point, both read as root; `dmi_id` holds every `/sys/class/dmi/id`
  attribute, readable unprivileged except the serials and the UUID.
- Linux `acpi`: the header of every table under `/sys/firmware/acpi/tables` (runtime-loaded ones
  under `dynamic/` too), read as root; MSDM only as present with the key masked to its last five.
- Linux `platform`: kernel release, version and command line, os-release, hostname, machine id
  (systemd and D-Bus), boot id, DMI modalias, container type, `/sys/hypervisor`, the clock source,
  and a `virtualization` verdict like `systemd-detect-virt`'s, decided from CPUID and DMI without
  running anything (with `--no-cpuid` from DMI alone).
- Linux `cpu`: `/proc/cpuinfo` per logical CPU (flags and bugs as lists), each CPU's topology,
  caches and frequency limits, the system CPU masks and SMT state, every vulnerability verdict.
- Linux `memory`: `/proc/meminfo` in bytes, memory blocks, NUMA nodes, huge page pools and the
  transparent huge page mode.
- Linux `security`: firmware type and Secure Boot under the Windows key names, shim MOK state, the
  TPM and its EK certificates (read from the TPM through `/dev/tpmrm0` as root, public fields
  only), kernel lockdown, LSMs, SELinux, AppArmor profile counts per mode, IMA, device-mapper
  volumes (dm-crypt with the LUKS version, cipher and UUID read as root, never a key slot; LVM),
  and the loaded netfilter modules.
- Linux `services`: the guest agents (open-vm-tools, qemu-guest-agent, Hyper-V daemons, waagent,
  cloud-init, spice, VirtualBox, Xen, Google and Amazon agents) installed, enabled and running,
  and cloud-init's instance id.
- Linux `pci`: every PCI device with its address, its parent chain from the root bus
  (so the reading is a topology), ids, class, driver, IOMMU group, NUMA node, ACPI path, slot, bus
  numbers, resource ranges, link speed and width, power state, the configuration space header and
  (as root) the capability walk with the Device Serial Number, PCI Express port type, MSI, MSI-X,
  AER and SR-IOV; per device its legacy IRQ and pin, MSI vectors, `/proc/interrupts` rows and CPU
  affinity; and system-wide the interrupt descriptors, named interrupt counters, `/proc/ioports`,
  `/proc/iomem` and DMA channels. Values only root can read are recorded as needing root.
- Linux `devices`: every device on the pci, usb, virtio, vmbus, scsi, acpi and
  platform buses and every input device, with modalias, driver and the bus's id files; the loaded
  kernel modules; and the EDID of every display connector (manufacturer, product, serial, name,
  date).
- Linux `disks`: every block device with its size, queue limits, I/O scheduler, the identity its
  device reports (vendor, model, serial, WWID, VPD pages 0x80 and 0x83 decoded), the PCI controller
  and bridges above it, its partitions and what udev recorded for them (filesystem UUID and label,
  partition UUID); NVMe controllers and namespaces, SCSI hosts, Fibre Channel and SAS ports, each
  controller's PCI ids and Device Serial Number (root), and for a VMware PVSCSI controller the
  `sas_wwid` that serial encodes.
- Linux `network`: per interface the sysfs values, the PCI function behind it with its serial,
  every ethtool answer (driver, burned-in address, each offload feature, link modes, rings,
  channels, coalescing, pause, wake-on-LAN as root) and the rtnetlink link, addresses, routes and
  neighbours joined to it by interface index; rows naming no interface under `unmatched`; DNS from
  `resolv.conf` and systemd-resolved. A netlink table is kept to 10000 rows.
- Windows `pci`: every PCI function under `Enum\PCI`, present or not, under the Linux key names
  (address `0000:bb:dd.f`, vendor, device, subsystem, revision, class code, driver, Device Serial
  Number where the instance id is the device's own serial), its parent and location paths, link
  speed and width and the other PCI device properties (through the configuration manager), the
  memory, I/O and IRQ ranges Windows allocated to it, its line-based and message-signaled
  interrupts and MSI settings; and system-wide the IRQ, I/O port, memory and DMA tables and the
  PCI buses.
- Windows `cpu.cpus`: every logical processor's registry description, in processor order.
- Windows `memory`: the totals, the page files and their settings, and the NUMA nodes with their
  processors.
- Windows `disks.scsi`: the SCSI device map port by port down to each logical unit, its INQUIRY
  answer decoded (vendor, model, rev, type) and its Device Identification page.
- Windows `devices`: the installed kernel drivers (`Win32_SystemDriver`) and every monitor's EDID
  decoded.
- Windows `security`: Secure Boot policy and servicing state, the TPM service's values (a cached
  TPM authorization value is withheld), BitLocker per volume and its policy (recovery material is
  never read, key protector ids never recorded), LSA protection, Kernel DMA Protection, Microsoft Defender,
  the firewall profiles, UAC, SmartScreen, Windows Update policy and results, Windows Hello for
  Business policy and the credential providers.
- Windows `security`: the values WMI answers only through methods, under each row's `methods`:
  per BitLocker volume the conversion status with its encryption percentage, the lock and
  protection status, the encryption method, the metadata version and its key protectors by type
  (`trusted platform module`, `numerical password` and so on); for the TPM its readiness,
  ownership, activation, the endorsement key's presence, the dictionary-attack parameters and the
  lockout counter. One refused method is one recorded error. Needs pwshpy 1.13.0.
- The `summary` has the same fields on Windows and Linux, so a Windows and a Linux reading of one
  machine compare field by field. System, BIOS, board and chassis values come from the decoded
  SMBIOS table and the CPU values from the `cpuid` section on both, falling back to WMI or to
  `/sys/class/dmi/id` and `/proc/cpuinfo` where those are missing; memory module sizes come from
  SMBIOS type 17. New fields: `system.bios_vendor`, `bios_date`, `board_manufacturer`,
  `board_product`, `board_serial`, `chassis_type`, `chassis_serial`; `cpu.vendor`, `hypervisor`,
  `hypervisors`; `pci_address` and `driver` per NIC and storage controller; `controller` per disk
  (its PCI address, on Windows read from the disk's location); an `os` group (name, version, hostname, machine id). The `windows` group is present on
  Linux with every field empty. The summary lists hardware only, on both OSes: on Linux devices
  under `/sys/devices/virtual` (loopback, bridges, loop and device-mapper disks) are left out, on
  Windows adapters that are no hardware interface (tunnel and VPN adapters) and storage
  controllers off the PCI bus (Storage Spaces), and optical drives on Linux, as Windows lists them
  apart from its disk drives. The full sections still list them. Storage controllers include
  AHCI on both OSes (Windows files it under its IDE controllers). NICs and storage controllers are
  in PCI address order on both, so the n-th entry of two readings of one machine is the same
  device. A Linux controller's `driver` is the SCSI driver it registers (`virtio_scsi`, not the
  generic `virtio-pci`); a Windows NIC's comes from the driver's path when the adapter names no
  driver file; a Windows disk's `model` is the SCSI INQUIRY product, as Linux reads it, and a
  Linux disk with no kernel WWID takes its VPD 0x83 logical-unit designator as `unique_id`, as
  Windows does.
- `compare` names where each field comes from in a `source` column (`smbios type 1 system uuid`,
  `pci device serial number`, `cpuid 0x40000000 hypervisor signature`, ...), in the text table and
  in the JSON rows, so a comparison of two machines reads as a list of values to adjust.
- `compare` treats more values as volatile, so two readings of one idle machine taken a minute
  apart compare without differences: interrupt counts, CPU clock readings, the `/proc/meminfo`
  usage counters, CPUID leaf 1 EBX (it carries the APIC id of the CPU that ran the read), PCI power
  state and status register, neighbour tables, kernel module reference counts, the boot id, IMA's
  measurement count, Defender signature ages and scan times, page file usage, a Windows service's
  run state and process id (its start mode still counts), the licensing trusted time, and the CPU
  registry value `Patch Configuration Used`.

### Changed

- `summary` values are written in one form on both OSes: a NIC `mac` in lower case with colons
  (`00:50:56:00:00:01`, was `005056000001`); `pci_serial` as the PCI Device Serial Number in the
  `lspci` form (`00-0c-29-ff-ff-00-00-01`, was the raw PnP instance id part), or empty when the
  device has none or reports all zeros; the system UUID and a disk's GPT GUID in upper case without braces; a disk's
  `unique_id` with its `naa.` or `eui.` prefix in lower case, as Linux writes it. The CPU name and
  `processor_id` come from CPUID first. `cpu.sockets`, `cores` and `logical_processors` are empty
  instead of 0 when the reading cannot tell them.

- Schema version 3. Compare marks fields only a schema 3 reading has as `newer-probe-only`
  against an older baseline.
- Windows `cpu.registry` (processor 0 only) is replaced by `cpu.cpus`, one entry per logical
  processor.
- `collect` and `check` refuse with exit 2 only on an OS that is neither Windows nor Linux.
- Python 3.15 or newer is required (3.10 to 3.14 are dropped); CI tests 3.15. orjson is
  a plain dependency that parses `--set` values on every interpreter; the `orjson` extra and the
  standard-library fallback are gone. The devcontainer uses the Python 3.15 image.
- CI tests on Windows and Linux only; macOS is no longer tested. The package classifiers name
  Windows and Linux instead of "OS Independent".
- A file saved with `--out` or `--save` gets the mode a plain write gives it (0666 less the
  umask) instead of 0600, so a reading taken under `sudo` stays readable to the user.
- Every CPUID question runs on the lowest-numbered CPU the process may use. On a hybrid CPU the
  performance and efficiency cores answer some leaves differently (the L2 size in leaf
  0x80000006), so two readings of one machine could differ, depending on where the scheduler
  ran the read.
- Linux collection reads files in 64 KiB pieces instead of asking for the whole 16 MiB size cap
  in one read: the sections read about twice as fast (476 ms down to 253 ms on a test container).
- `compare` and `check` refuse a reading file larger than 256 MiB as not a reading, instead of
  reading it whole into memory (real readings are a few MB).
- Three patterns that read Windows PCI location strings and WMI object paths scan a long input
  once instead of retrying from every position.

## [0.1.0] - 2026-11-27

### Added

- `collect` reads a Windows machine into one JSON reading: the raw SMBIOS table with every
  structure kept and the identity-bearing types decoded (slots, onboard devices, memory arrays and
  mappings included), ACPI table headers and the MSDM key's presence, firmware and computer-system
  data, CPU and memory, disks with serials and GUIDs, each network adapter with its PCI location,
  advanced driver settings, offloads, class key, addresses and routes, every device under the
  registry's `Enum` key, the Windows ids (product id, device id, MachineGuid, machine SID) and
  licensing, the TPM through WMI and TBS, cached EK certificates, Secure Boot, Device Guard and
  BitLocker status, and every service. A `summary` block comes first.
- `compare` compares two saved readings field by field; `check` reads this machine and compares
  it with a baseline. Counters that change on their own are shown but not scored, and a field only
  a newer schema collects is marked `newer-probe-only`.
- `--out` saves a reading or comparison, `check --save` keeps the fresh reading. `--json` prints an
  `{ok, command, data, skipped}` envelope, `--json-bare` prints only the data and stays JSON on
  failure. Exit codes: 0 done, 1 differences found, 2 refused.
- Each question is read on its own: one a source cannot answer is recorded as an error at its place
  and listed under `skipped`, and the rest of the reading goes on. A registry key that exists only
  when a feature is on (cloud join, the EK certificate store) reads as empty when absent.
- Product keys are cut to their last five characters wherever they appear; `DigitalProductId` and
  `DigitalProductId4` are withheld; EK certificates are reduced to their public fields.
- A VMware PVSCSI controller's SAS WWID is worked out from its PCI serial in the summary.
