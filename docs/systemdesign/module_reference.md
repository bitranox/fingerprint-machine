# Module Reference: Architecture & File Index

## Status

Describes the modules as they are in the source tree. Update it with every change that adds,
moves or removes a module, a CLI option or a public name.

---

## Related Files

### Domain Layer
- `src/fingerprint_machine/domain/enums.py`  -  Type-safe enums (OutputFormat, DeployTarget, MachineOs)
- `src/fingerprint_machine/domain/errors.py`  -  Domain exceptions (ConfigurationError)
- `src/fingerprint_machine/domain/json_types.py`  -  `JsonValue` / `JsonObject` type aliases for readings
- `src/fingerprint_machine/domain/machine_errors.py`  -  `SourceError`, `MissingKeyError`, `MissingPathError`, `NeedsRootError`, `UnsupportedPlatformError`, `NotAReadingError`
- `src/fingerprint_machine/domain/smbios.py`  -  SMBIOS (DSP0134) parser and per-type decoders; `split_raw_smbios` for the RSMB block
- `src/fingerprint_machine/domain/chid.py`  -  The fifteen computer hardware ids (CHIDs, `HardwareID-00` to `-14`) as Windows writes them to the registry at boot (the five baseboard ids, which Windows never lists, as Microsoft's tool computes them; `listed_by_windows` names the rest), from the SMBIOS table or from the `/sys/class/dmi/id` values
- `src/fingerprint_machine/domain/identity.py`  -  PCI instance serials, VMware PVSCSI SAS WWID, product-key masking, withheld registry values, machine SID, ACPI/MSDM, TBS device info
- `src/fingerprint_machine/domain/aml_names.py`  -  Static scan of a DSDT or SSDT: the declared devices, processors, power resources and thermal zones with their constant ids, without running the AML; conditional declarations are listed apart, computed ids and unreadable parts counted
- `src/fingerprint_machine/domain/acpi_tables.py`  -  WAET flags, and the name scan of one definition block under its signature and OEM table id
- `src/fingerprint_machine/domain/vpd.py`  -  SCSI VPD pages 0x80 (unit serial) and 0x83 (device identification designators)
- `src/fingerprint_machine/domain/blockdev.py`  -  I/O scheduler line, udev database record, the PCI addresses in a sysfs device path
- `src/fingerprint_machine/domain/ethtool.py`  -  ethtool ioctl requests and their decoders (driver info, permanent address, string sets, features, link settings, rings, channels, coalescing, pause, wake-on-LAN)
- `src/fingerprint_machine/domain/netlink.py`  -  rtnetlink dump requests, message splitting, link, address, route and neighbour decoders
- `src/fingerprint_machine/domain/resolv.py`  -  `resolv.conf` parser
- `src/fingerprint_machine/domain/cpuid.py`  -  CPUID registers and queries, which leaves to ask next, and the decoder (vendor, signature, brand, feature names, hypervisor bases)
- `src/fingerprint_machine/domain/certificates.py`  -  EK certificate from a registry store blob; public fields only
- `src/fingerprint_machine/domain/uefi_variables.py`  -  UEFI variable ids, the allowlist, the size cap, and the decoders: flags, `BootOrder`, `Boot####` load options, signature lists (db, dbx, PK, KEK)
- `src/fingerprint_machine/domain/vm_generation.py`  -  the VM Generation ID as a reading records it (16 bytes read as a Windows GUID, upper case), and which ACPI modalias names a generation counter device
- `src/fingerprint_machine/domain/mounted_devices.py`  -  a `MountedDevices` value's data: the GPT partition GUID, the MBR disk signature and offset, or a device path; any other bytes as hex
- `src/fingerprint_machine/domain/bcd.py`  -  BCD element ids and the device element decoder (partition and disk GUID of a plain GPT partition device; one with options or flags, and other shapes, kept as hex)
- `src/fingerprint_machine/domain/ek_public_key.py`  -  the TPM endorsement key's public key hash, from the Windows `BCRYPT_RSAPUBLIC_BLOB` or from a DER EK certificate
- `src/fingerprint_machine/domain/linux_identity.py`  -  `/etc/hostid` as `hostid` prints it, and an ssh host public key line as its type and SHA-256 fingerprint
- `src/fingerprint_machine/domain/mounts.py`  -  fstab and crypttab lines: fields, octal escapes, and what each line refers to its disk by
- `src/fingerprint_machine/domain/mount_credentials.py`  -  replaces a password a mount names inline (in an option, a login in the source, or a login in an option's value) before a line is recorded
- `src/fingerprint_machine/domain/net_config.py`  -  udev rule tokenizer, systemd and NetworkManager key-file lines with their allowlists, ifupdown iface stanzas
- `src/fingerprint_machine/domain/efivars.py`  -  efivarfs paths, an efivarfs file's attributes and data, the variable name and GUID a file name holds
- `src/fingerprint_machine/domain/network.py`  -  Joins the per-adapter WMI classes and the network class key into one record per adapter
- `src/fingerprint_machine/domain/summary.py`  -  The `summary` block of a reading: picks the Windows or the Linux builder
- `src/fingerprint_machine/domain/summary_model.py`  -  The summary as frozen records, the same fields on both OSes, and `fill_missing`
- `src/fingerprint_machine/domain/summary_reader.py`  -  `typed_summary`: the `summary` dictionary of a reading, live or from a file, checked and turned back into those records
- `src/fingerprint_machine/domain/summary_shared.py`  -  Summary fields read the same way on both OSes: decoded SMBIOS (system, BIOS, board, chassis, type 17 modules), the `cpuid` section, a display-class PCI function and a monitor's EDID
- `src/fingerprint_machine/domain/summary_windows.py`  -  The summary of a Windows reading (SMBIOS and CPUID first, then WMI, the registry and the `pci` section)
- `src/fingerprint_machine/domain/summary_linux.py`  -  The summary of a Linux reading (SMBIOS and CPUID first, then `/sys/class/dmi/id`, sysfs and procfs; hardware only)
- `src/fingerprint_machine/domain/summary_values.py`  -  Tree walking and the canonical forms of MAC, UUID, PCI serial and address, VMBus channel instance id, disk identifier, DIMM size and ProcessorId; the device order (PCI, then VMBus) of the summary's lists
- `src/fingerprint_machine/domain/sources.py`  -  Where each compared field comes from (the `source` of a comparison row), by path prefix
- `src/fingerprint_machine/domain/compare.py`  -  Flatten, compare and score two readings of the current schema version; volatile rules; a `source` per row
- `src/fingerprint_machine/domain/schema.py`  -  The reading layout version (`SCHEMA_VERSION`) and the check `compare` and `typed_summary` share, which refuses a reading of any other
- `src/fingerprint_machine/domain/list_keys.py`  -  Which lists `compare` pairs by key, the key components per list (an SSDT's OEM table id is one, any other ACPI table's is not), and the labels it gives their entries
- `src/fingerprint_machine/domain/pci_config.py`  -  PCI configuration space: the 64-byte header, the standard and extended capability walk, Device Serial Number, PCI Express port type and slot, MSI, MSI-X, AER, SR-IOV
- `src/fingerprint_machine/domain/pci_sysfs.py`  -  A PCI device's place in the sysfs tree (root bus and parent bridges) and its `resource` ranges
- `src/fingerprint_machine/domain/interrupts.py`  -  `/proc/interrupts`: CPUs, numbered rows (chip, hwirq, trigger, actions, per-CPU counts) and named counters
- `src/fingerprint_machine/domain/kernel_tables.py`  -  `/proc/iomem`, `/proc/ioports` (with the hidden-address check), `/proc/dma`, `/proc/modules`
- `src/fingerprint_machine/domain/edid.py`  -  EDID base block: manufacturer, product code, serial, display name, date of manufacture (OS-neutral)
- `src/fingerprint_machine/domain/windows_pci.py`  -  PCI ids from hardware ids, a PCI location from the registry text or the device address, the DSN in a unique instance id, IRQ numbers in either WMI spelling, interrupt support flags, WMI object paths
- `src/fingerprint_machine/domain/devprops.py`  -  Device property keys (parent, location paths, bus number, address, the PCI device properties) and the decoder for each property type
- `src/fingerprint_machine/domain/numa.py`  -  A NUMA node with its processor group and processors
- `src/fingerprint_machine/domain/scsi_inquiry.py`  -  The standard SCSI INQUIRY answer: peripheral type and qualifier, removable bit, version, vendor, model, revision
- `src/fingerprint_machine/domain/cim_method.py`  -  What a CIM method call answers, and the BitLocker key protector types it can name
- `src/fingerprint_machine/domain/devmapper.py`  -  What a device-mapper device is, read from the UUID its creator gave it
- `src/fingerprint_machine/domain/firmware_tables.py`  -  What asking the firmware for one ACPI table gave: the table, or the refusal in its place
- `src/fingerprint_machine/domain/guest_agents.py`  -  The guest agents a hypervisor or cloud installs in a Linux guest, and how to recognise each
- `src/fingerprint_machine/domain/luks.py`  -  The public fields of a LUKS header: version, UUID, cipher. Never a key slot
- `src/fingerprint_machine/domain/procfs.py`  -  Parse the text files Linux describes itself in: `/proc/cpuinfo`, `/proc/meminfo`, `/proc/modules` and `/etc/os-release`
- `src/fingerprint_machine/domain/smbios_entry.py`  -  Decode the SMBIOS entry point structure (DMTF DSP0134 section 5.2)
- `src/fingerprint_machine/domain/tpm2.py`  -  The two TPM 2.0 commands that read a non-volatile index: NV_ReadPublic and NV_Read
- `src/fingerprint_machine/domain/virt.py`  -  Which hypervisor a machine runs under, decided from what the machine itself shows
- `src/fingerprint_machine/domain/windows_guid.py`  -  The text of a GUID stored in the byte order of a Windows `GUID` structure

### Application Layer
- `src/fingerprint_machine/application/ports.py`  -  Callable Protocol definitions for adapter functions
- `src/fingerprint_machine/application/machine_ports.py`  -  `FirmwareSource` (SMBIOS, ACPI, firmware type, UEFI variables, generation id) and the `PlatformSource` that extends it, `RegistrySource` (Windows), `LinuxSource` (Linux) and `CpuidSource` protocols (a netlink dump is named by the domain's `DumpKind`), the `WindowsSources` and `LinuxSources` bundles (`MachineSources`)
- `src/fingerprint_machine/application/sections.py`  -  The `Section` enum
- `src/fingerprint_machine/application/guard.py`  -  `guarded`: one question, its refusal recorded as `{"error"}`
- `src/fingerprint_machine/application/collect.py`  -  Builds a reading: picks the OS by the sources given, reads the Windows sections, each question guarded, product keys masked
- `src/fingerprint_machine/application/collect_linux.py`  -  The sections of a Linux reading
- `src/fingerprint_machine/application/collect_cpuid.py`  -  The `cpuid` section on either OS: each leaf guarded, recorded raw, then decoded
- `src/fingerprint_machine/application/uefi.py`  -  The `uefi` section on either OS: the allowlisted variables and the boot entries `BootOrder` names, each guarded; on Linux every efivarfs file by name and hash, read one at a time
- `src/fingerprint_machine/application/efivarfs.py`  -  The Linux firmware type and the efivarfs listing, refused when efivarfs is not mounted
- `src/fingerprint_machine/application/windows_values.py`  -  Registry and CIM reader helpers for the Windows sections: an absent key as None, reader factories
- `src/fingerprint_machine/application/windows_pci.py`  -  The Windows `pci` section: every PCI function with its ids, place in the device tree, device properties, allocated ranges and interrupts; system interrupt, I/O, memory and DMA tables
- `src/fingerprint_machine/application/windows_hardware.py`  -  Every processor's registry description, the NUMA nodes, the SCSI device map with decoded INQUIRY and VPD, every monitor's EDID
- `src/fingerprint_machine/application/windows_os_bindings.py`  -  what Windows keyed to a disk or a network: `MountedDevices`, the BCD device elements, the network location profiles; a refused object, element, profile or signature is an error in its own place, a list that is refused is one for the whole item
- `src/fingerprint_machine/application/windows_security.py`  -  The Windows `security` section's items: Secure Boot, TPM, EK certificates and public key hash, BitLocker, Device Guard, LSA, Kernel DMA Protection, Defender, firewall, UAC, SmartScreen, Windows Update, Hello, credential providers
- `src/fingerprint_machine/application/linux_values.py`  -  `optional` (an absent file is None, any other refusal an error), integer files, link names, numeric directory names
- `src/fingerprint_machine/application/linux_pci.py`  -  The Linux `pci` section: every device with its parent chain, ids, config space and interrupts; system interrupts, I/O and memory maps, DMA
- `src/fingerprint_machine/application/linux_devices.py`  -  The Linux `devices` section: devices of the pci, usb, virtio, vmbus, scsi, input, platform and acpi buses, loaded modules, display EDIDs
- `src/fingerprint_machine/application/linux_leaves.py`  -  sysfs leaves read and parsed one guarded file each; the ids, driver and DSN of a PCI function
- `src/fingerprint_machine/application/linux_disks.py`  -  The Linux `disks` section: block devices, partitions and udev ids, NVMe, SCSI, FC and SAS controllers, their PCI ids and a PVSCSI sasWWID
- `src/fingerprint_machine/application/linux_net_config.py`  -  the udev rules and network configuration files that bind a NIC by MAC address or name
- `src/fingerprint_machine/application/linux_mounts.py`  -  reads `/etc/fstab` and `/etc/crypttab` into the `disks` section
- `src/fingerprint_machine/application/linux_network.py`  -  The Linux `network` section: per interface sysfs, ethtool and rtnetlink, joined by interface index; DNS
- `src/fingerprint_machine/application/readings.py`  -  Load and save readings (saved atomically, with the mode a plain write gives), compare two files, check this machine against a baseline
- `src/fingerprint_machine/application/linux_cpu.py`  -  The `cpu` section of a Linux reading: every logical CPU as the kernel sees it
- `src/fingerprint_machine/application/linux_files.py`  -  Small readers the Linux system sections share: one file, a set of files, a section of items
- `src/fingerprint_machine/application/linux_firmware_tables.py`  -  The `smbios` and `acpi` sections of a Linux reading: the firmware's own tables
- `src/fingerprint_machine/application/linux_memory.py`  -  The `memory` section of a Linux reading: how much memory, and how it is laid out
- `src/fingerprint_machine/application/linux_platform.py`  -  The `platform` section of a Linux reading: the kernel, the OS and the machine's own ids
- `src/fingerprint_machine/application/linux_security.py`  -  The `security` section of a Linux reading: firmware trust, the TPM, kernel hardening, encryption
- `src/fingerprint_machine/application/linux_services.py`  -  The `services` section of a Linux reading: which guest agents are installed, enabled, running
- `src/fingerprint_machine/application/windows_cim_methods.py`  -  The BitLocker and TPM values WMI answers only through methods, beside each instance's properties

### Adapters Layer
- `src/fingerprint_machine/adapters/config/loader.py`  -  Configuration loading with LRU caching
- `src/fingerprint_machine/adapters/config/deploy.py`  -  Configuration deployment
- `src/fingerprint_machine/adapters/config/display.py`  -  Configuration display (TOML/JSON output, redaction)
- `src/fingerprint_machine/adapters/config/overrides.py`  -  CLI `--set` override parsing and deep-merge
- `src/fingerprint_machine/adapters/logging/setup.py`  -  lib_log_rich initialization; takes only the `LOG_*` lines of a `.env`, and raises `InvalidLoggingConfigError` for a refused `[lib_log_rich]` value or `LOG_*` variable, after starting logging with its defaults (and without the `LOG_*` variables only when one of them is refused); `check_logging_config` refuses another configuration's logging settings through lib_log_rich's `validate_config`, without touching the running runtime; `run_logdemo` runs lib_log_rich's demo and raises `InvalidLoggingConfigError` for a `LOG_*` variable the demo refuses
- `src/fingerprint_machine/adapters/cli/`  -  CLI adapter package:
  - `__init__.py`  -  Public facade
  - `constants.py`  -  Shared constants
  - `safe_console.py`  -  Encode-safe terminal output; use `safe_console.echo` instead of `click.echo`, and `safe_console.spell_unseen` for text from a reading or a file name, so no control or invisible character of it reaches the terminal; `safe_console.spell_unseen_lines` does the same for a message or traceback whose line breaks must stay
  - `exit_codes.py`  -  POSIX exit codes (ExitCode IntEnum)
  - `context.py`  -  Click context helpers (`CLIContext`) and the traceback preference state
  - `config_load.py`  -  Configuration load for the CLI; records a load failure, `require_config` refuses with exit 78, `check_logging` checks the logging settings of a configuration reloaded by `config --profile`, refusing them as the root does
  - `root.py`  -  Root command group
  - `main.py`  -  Entry point
  - `typed_click.py`  -  Strictly typed wrappers for rich_click's `option`, `version_option` and `get_current_context`
  - `commands/info.py`  -  info, fail commands
  - `commands/config.py`  -  config, config-deploy, config-generate-examples commands
  - `commands/logging.py`  -  logdemo command
  - `commands/machine.py`  -  collect, compare, check commands
  - `machine_output.py`  -  JSON envelope, `--json-bare`, rich tables and `MachineExit` codes for the machine commands
- `src/fingerprint_machine/adapters/windows/platform.py`  -  `PwshpyPlatformSource`: WMI/CIM through pwshpy, firmware tables, UEFI variables, the VM Generation ID
- `src/fingerprint_machine/adapters/windows/firmware.py`  -  ctypes calls: `GetSystemFirmwareTable` (RSMB, ACPI), `GetFirmwareType`, `Tbsi_GetDeviceInfo`; `acpi_tables_from` keeps a refused table's place in the list
- `src/fingerprint_machine/adapters/windows/uefi_vars.py`  -  ctypes calls: one UEFI variable through `GetFirmwareEnvironmentVariableExW`, with `SeSystemEnvironmentPrivilege` enabled for the call and restored; the buffer and error rules
- `src/fingerprint_machine/adapters/windows/devnode.py`  -  ctypes calls into cfgmgr32: one device property of a device instance, present or not
- `src/fingerprint_machine/adapters/windows/kernel.py`  -  ctypes calls: the NUMA nodes (kernel32) and the Kernel DMA Protection state (`NtQuerySystemInformation`)
- `src/fingerprint_machine/adapters/windows/vmgenid.py`  -  ctypes calls: the VM Generation ID through `IOCTL_VMGENCOUNTER_READ` on `\\.\VmGenerationCounter`; the rules that tell "no device" from a refusal
- `src/fingerprint_machine/adapters/windows/registry.py`  -  `LibRegistrySource`: registry through lib_registry (fake_winreg off Windows)
- `src/fingerprint_machine/adapters/live_reading.py`  -  `read_live`: a reading taken now, with label, time and tool version; `collect`, `check` and `read_machine` all use it
- `src/fingerprint_machine/adapters/cpuid.py`  -  `NativeCpuid`: CPUID through a machine-code stub in an executable page (x86-64, Windows and Linux), every question pinned to the lowest-numbered allowed CPU; `CpuidOff` for `--no-cpuid`
- `src/fingerprint_machine/adapters/linux/sysfs.py`  -  `FilesystemReader` (files under a root, typed failures; a pipe, a socket or a character device other than the null device is refused) and `SysfsLinuxSource`, the real `LinuxSource`
- `src/fingerprint_machine/adapters/linux/oserror.py`  -  `typed_os_error`: an `OSError` as `NeedsRootError`, `MissingPathError` or `SourceError`
- `src/fingerprint_machine/adapters/linux/ethtool.py`  -  `ethtool_ioctl`: one `SIOCETHTOOL` request on an interface
- `src/fingerprint_machine/adapters/linux/netlink.py`  -  `netlink_dump`: an rtnetlink dump, yielded one message at a time
- `src/fingerprint_machine/adapters/fixture.py`  -  `FixtureSources` (Windows) and `FixtureLinuxSource` (a directory mirroring `/` plus a JSON document): replay a recorded machine (the test seam); a recording may hold a refused ACPI table
- `src/fingerprint_machine/adapters/linux/tpm.py`  -  Read a TPM 2.0 non-volatile index through the kernel's resource manager, `/dev/tpmrm0`

### Adapters Layer (In-Memory / Testing)
- `src/fingerprint_machine/adapters/memory/__init__.py`  -  Public facade + Protocol conformance assertions
- `src/fingerprint_machine/adapters/memory/config.py`  -  In-memory config adapters
- `src/fingerprint_machine/adapters/memory/logging.py`  -  In-memory logging (a quiet lib_log_rich runtime for tests)

### Composition Layer
- `src/fingerprint_machine/composition/__init__.py`  -  Wires adapters to ports

### Entry Points
- `src/fingerprint_machine/entry.py`  -  Console-script entry point; wires production services before invoking the CLI
- `src/fingerprint_machine/__main__.py`  -  Thin shim for `python -m`
- `src/fingerprint_machine/__init__.py`  -  Public API exports, described in `docs/library.md`
- `src/fingerprint_machine/__init__conf__.py`  -  Package metadata constants

### Configuration Defaults
- `src/fingerprint_machine/adapters/config/defaultconfig.toml`  -  Base defaults
- `src/fingerprint_machine/adapters/config/defaultconfig.d/40-layered-config.toml`  -  lib_layered_config integration docs
- `src/fingerprint_machine/adapters/config/defaultconfig.d/90-logging.toml`  -  Logging defaults

### Tests
- `conftest.py` (repository root)  -  The two configuration-layer redirects; at the root so they also reach the doctests `--doctest-modules` collects from `src/`
- `tests/conftest.py`  -  Shared fixtures (see Test Fixtures below)
- `tests/layer_roots.py`  -  The environment variables that place each configuration layer, shared by both conftests and the subprocess tests
- `tests/machine_builder.py`  -  Synthetic SMBIOS/ACPI bytes, CPUID answers, an EK certificate and a whole recorded machine with a planted product key
- `tests/linux_builder.py`  -  A synthetic Linux machine: a directory tree under `tmp_path` and its non-file answers
- `tests/test_cache_effectiveness.py`  -  Configuration loading returns consistent (cached) results
- `tests/test_cli_config.py`  -  `config`, `config-deploy`, `config-generate-examples` commands
- `tests/test_cli_config_errors.py`  -  A configuration that cannot be loaded: who reports it, and who still runs
- `tests/test_cli_core.py`  -  Traceback, main entry, help, fail, info, unknown command
- `tests/test_cli_env_file.py`  -  `--env-file` path passing, validation and value override
- `tests/test_cli_exit_codes.py`  -  Exit codes through the CLI
- `tests/test_cli_main_exit.py`  -  Exit codes and stderr through the real `main()` entry point
- `tests/test_cli_overrides.py`  -  `--set` through the CLI
- `tests/test_cli_validation.py`  -  Profile name validation
- `tests/test_config_overrides.py`  -  `--set` parsing tests
- `tests/test_declared_dependencies.py`  -  Every third-party module imported at run time is a declared dependency
- `tests/test_deploy_mode_safety.py`  -  `--dir-mode`/`--file-mode` literal, range and safety checks
- `tests/test_deploy_permissions.py`  -  `config-deploy` permission options
- `tests/test_cpuid_adapter.py`  -  `NativeCpuid` refusals anywhere; the real CPUID on x86-64 Linux (vendor equals `/proc/cpuinfo`) and Windows
- `tests/test_cpuid_decode.py`  -  CPUID decoding from hand-built registers: VMware, KVM, Hyper-V with KVM behind it, bare metal, leaf planning
- `tests/test_compare_and_join.py`  -  Volatile compare rules, refusal of a reading of another schema version on either side, the per-adapter NIC join
- `tests/test_list_keys.py`  -  Entry labels: identity over address, duplicate numbering, fallback to indexes
- `tests/test_compare_by_key.py`  -  Keyed pairing in `compare_readings`: an added, a moved and a reordered device, a resource added in front of the IRQ, port and memory lists; volatile and source rules under a key
- `tests/test_display.py`  -  Config display formatting tests
- `tests/test_enums.py`  -  Domain enum tests
- `tests/test_errors.py`  -  Domain error types
- `tests/test_identity_values.py`  -  SAS WWID, key masking, MSDM, TBS, machine SID, EK certificates
- `tests/test_acpi_sections.py`  -  The `acpi` section's WAET, name scan and complete Windows table list, on recorded machines of both OSes; how `compare` pairs ACPI tables and which BGRT field it does not score; a refused table costs only its own row
- `tests/test_aml_names.py`  -  The AML name scan on hand-built tables: ids, conditions, nesting and path limits, peak memory at two table sizes, and a property test that arbitrary bytes never raise
- `tests/test_smbios_caches.py`  -  SMBIOS type 7 and the cache handles of a processor, the socketed and enabled bits
- `tests/test_smbios_ports_boot_tpm.py`  -  SMBIOS types 8, 32 and 43
- `tests/test_linux_collect.py`  -  A Linux reading from a synthetic tree, and a real `collect --section cpuid` on Linux
- `tests/test_linux_source.py`  -  `FilesystemReader` failures (needs root, missing, over the cap, not a link) and the fixture's kernel-interface answers
- `tests/test_logging.py`  -  Logging configuration model
- `tests/test_logging_dotenv_isolation.py`  -  Only `LOG_*` lines of a `.env` reach the environment; an invalid `[lib_log_rich]` section or `LOG_*` variable is a configuration failure that leaves logging running
- `tests/test_memory_logging.py`  -  Testing-composition logging runtime and the per-test logging reset
- `tests/test_library.py`  -  The public API; runs the examples of `docs/library.md` and requires every exported name on that page and a readable signature for each
- `tests/test_machine_cli.py`  -  collect, compare and check end to end on a recorded machine; `--no-cpuid`; the refusal on an OS that is neither Windows nor Linux; the Linux sections `collect --help` names
- `tests/test_metadata.py`  -  Package metadata and PEP 561 marker tests
- `tests/test_metadata_sync.py`  -  `__init__conf__` constants stay in sync with `pyproject.toml`
- `tests/test_module_entry.py`  -  `python -m` entry tests
- `tests/test_permission_defaults.py`  -  `config-deploy` hands permissions to lib_layered_config: `--set` overrides, `.env` and deployed destinations never decide a mode, refusals exit 78
- `tests/test_ports.py`  -  Protocol conformance tests
- `tests/test_property_overrides.py`  -  Property-based `--set` override tests
- `tests/test_registry_adapter.py`  -  `LibRegistrySource` over fake_winreg (POSIX only)
- `tests/test_safe_console.py`  -  Legacy-codepage output tests, plus the guard forbidding direct `click.echo`
- `tests/test_smbios_decode.py`  -  SMBIOS decoding from hand-built bytes, truncation, the RSMB header
- `tests/test_windows_collect.py`  -  A real collect on Windows, its hardware and security sections, the generation id, mounted devices, network list and boot configuration, the configuration manager and kernel adapters (Windows only)
- `tests/test_windows_decoders.py`  -  PCI ids and locations, WMI paths, device property types, INQUIRY answers, NUMA nodes from invented values
- `tests/test_windows_sections.py`  -  The Windows pci, cpu, memory, disks, devices and security sections end to end on a recorded machine
- `tests/windows_builder.py`  -  The recorded machine's Windows answers for those sections (PVSCSI and NIC functions, SCSI map, monitor, security keys)
- `tests/chid_windows_vectors.py`  -  SMBIOS tables of one Windows 11 VM and the computer hardware ids Windows wrote for each
- `tests/edid_bytes.py`  -  Build EDID base blocks by hand, from the VESA E-EDID 1.4 layout. Every value is invented
- `tests/json_shapes.py`  -  Narrow a JSON value to the object or list a test expects, failing with the value it got instead
- `tests/linux_pci_builder.py`  -  Build the PCI and device files of a synthetic Linux machine: a VMware-like and a KVM-like guest
- `tests/linux_storage_net_builder.py`  -  Synthetic Linux machines for the disks and network sections: a VMware-like and a KVM-like guest
- `tests/linux_system_tree.py`  -  Two synthetic Linux guests for the system sections: a VMware-like one and a KVM-like one
- `tests/netlink_messages.py`  -  Build rtnetlink messages by hand, from the layouts in `include/uapi/linux`
- `tests/pci_bytes.py`  -  Build PCI configuration space images by hand, from the documented register layout
- `tests/posix_tree_guard.py`  -  Refuse to write a sysfs-shaped tree from a test that may run on Windows
- `tests/test_acpi_captured_tables.py`  -  The ACPI name scan on tables captured from real machines, against the device list the OS built from them
- `tests/test_blockdev_decode.py`  -  The small Linux text formats the disks section reads: scheduler line, udev database, sysfs paths
- `tests/test_chid.py`  -  Computer hardware ids against Windows' own lists and the vectors fwupd and systemd publish
- `tests/test_cli_docstring_examples.py`  -  Every CLI command's docstring example runs, and asserts something
- `tests/test_cli_unseen_characters.py`  -  What the configuration commands print from elsewhere has its unseen characters spelled out
- `tests/test_compare_boot_variables.py`  -  UEFI variables the firmware rewrites on every boot do not count as a changed machine
- `tests/test_config_layer_isolation.py`  -  The suite never reads the app, host or user configuration layer of the machine it runs on
- `tests/test_coverage_database.py`  -  A pytest run leaves every coverage database it did not create alone
- `tests/test_da_f1.py`  -  Named records the CLI and config adapters return instead of bare tuples, and the dotenv layer
- `tests/test_da_f2.py`  -  Typed comparison score and labels, the immutable network join tables, and the Linux partition-table type
- `tests/test_da_f3.py`  -  Answers and refusals kept apart by type, and the section tables pinned to the Section enum
- `tests/test_da_f4a.py`  -  Typed records and enums behind SMBIOS, CPUID and the UEFI variables keep the reading unchanged
- `tests/test_da_f4b.py`  -  Typed records behind the Linux devices, disks, PCI and network sections, and their pinned tables
- `tests/test_da_f5.py`  -  A recorded machine's fixed-shape blocks answer every malformed shape as before, and the Windows firmware type decodes from the domain's spelling
- `tests/test_da_f6.py`  -  A refused question is recorded where it always was, in the words the guard writes
- `tests/test_da_f7.py`  -  Recorded CPUID leaves and registry keys as boundary records, typed feature words and netlink dumps
- `tests/test_da_f8.py`  -  A refusal that stands for one shared read is recorded the same way in every place it lands
- `tests/test_edid_decode.py`  -  The pure EDID decoder, fed base blocks built from the VESA E-EDID 1.4 layout
- `tests/test_ek_public_key.py`  -  The TPM endorsement key's public key hash: one value both operating systems agree on
- `tests/test_ek_public_key_errors.py`  -  What the reading says when the endorsement key is there and cannot be read or decoded
- `tests/test_ethtool_decode.py`  -  The ethtool ioctl structures built and decoded from hand-built bytes (`include/uapi/linux/ethtool.h`)
- `tests/test_interrupts_decode.py`  -  The pure `/proc/interrupts` parser, fed tables written in the kernel's layout
- `tests/test_kernel_tables_decode.py`  -  The pure parsers of the kernel's text tables and of the PCI sysfs layout
- `tests/test_linux_decoders.py`  -  The pure decoders behind the Linux system sections, fed hand-built bytes and text
- `tests/test_linux_disks_network.py`  -  The disks and network sections of a Linux reading: synthetic VMware and KVM guests, and this machine
- `tests/test_linux_identity.py`  -  Identity values of a Linux machine: the PVSCSI sasWWID, the ZFS hostid and the ssh host keys
- `tests/test_linux_pci_collect.py`  -  The `pci` and `devices` sections of a Linux reading, end to end through the CLI
- `tests/test_linux_system_sections.py`  -  The Linux system sections end to end: `collect --json --section X` over a synthetic guest
- `tests/test_linux_tpm.py`  -  Reading a TPM NV index: the command bytes, the piecewise read, and every refusal
- `tests/test_load_reading.py`  -  Loading a saved reading: what is accepted, and what is refused before memory runs out
- `tests/test_mounts.py`  -  fstab and crypttab: what each line refers to, recorded so a moved machine shows what changed
- `tests/test_net_config.py`  -  udev rules and network configuration files that bind a NIC by MAC address or give it a name
- `tests/test_netlink_decode.py`  -  rtnetlink dump messages decoded from hand-built bytes (`include/uapi/linux/rtnetlink.h`)
- `tests/test_packaging.py`  -  The source distribution carries the package, its tests and its docs, and nothing else
- `tests/test_pci_config_decode.py`  -  The pure PCI configuration space decoder, fed images built from the documented layout
- `tests/test_platform_markers.py`  -  The `os_*` markers skip a test off its platform; registering them alone would skip nothing
- `tests/test_posix_tree_guard.py`  -  Tests for the guard that keeps Windows-refused names out of Windows-capable tests
- `tests/test_quickstart_notebook.py`  -  The Quickstart notebook installs a checkout whatever its path looks like
- `tests/test_reset_git_history.py`  -  reset_git_history.sh publishes the whole project tree, untracked files included
- `tests/test_resolv_decode.py`  -  `/etc/resolv.conf` parsed: resolver addresses, search domains, options (resolv.conf(5))
- `tests/test_rf_netlink_dump.py`  -  What `netlink_dump` yields and raises for the batches a kernel sends, pinned over a fake socket
- `tests/test_settings_dotenv_numbers.py`  -  Digit-only `.env` values reach every text setting as the text the operator wrote
- `tests/test_skill_files.py`  -  The shipped Claude Code skill and its plugin manifests match the package they describe
- `tests/test_summary_builders.py`  -  The per-OS summary builders on the inputs the cross-OS fixture does not reach
- `tests/test_summary_cross_os.py`  -  One VMware guest read under Windows and under Linux: the summaries agree on the hardware
- `tests/test_summary_displays.py`  -  Graphics cards and monitors in the summary, on both OSes
- `tests/test_typed_summary.py`  -  The typed summary: every field comes back; another schema version, a missing or unknown field and a wrong type are refused by path
- `tests/test_uefi_section.py`  -  The `uefi` section: the allowlisted variables read on both OSes, and the efivarfs listing on Linux
- `tests/test_uefi_variables.py`  -  UEFI variable decoding from hand-built bytes, laid out as EDK2's MdePkg headers declare them
- `tests/test_vm_generation_id.py`  -  The VM Generation ID: its value on Windows, its device on Linux, through the real collection
- `tests/test_volatile_and_sources.py`  -  Counters that change between two readings of one machine, and where each compared value comes from
- `tests/test_vpd_decode.py`  -  SCSI VPD pages 0x80 and 0x83 decoded from hand-built bytes (SPC-5 sections 7.7.3 and 7.7.18)
- `tests/test_windows_com_client.py`  -  CIM questions on a machine whose COM client, `win32com.client`, does not load, and on one whose COM cache is damaged
- `tests/test_windows_os_bindings.py`  -  The Windows OS bindings: what Windows itself keyed to a disk, a network or a TPM
- `tests/test_windows_uefi_vars.py`  -  Reading one UEFI variable on Windows: the buffer and error rules, the recorded form, the real call
- `tests/toml_files.py`  -  Read a TOML file in the tests

---

## Architecture

### Layer Assignments

| Directory/Module               | Layer       | Responsibility                                           |
|--------------------------------|-------------|----------------------------------------------------------|
| `domain/`                      | Domain      | Pure logic  -  no I/O, logging, or frameworks            |
| `application/ports.py`         | Application | Protocol definitions for adapters                        |
| `application/machine_ports.py` | Application | The ports a machine reading is collected through         |
| `application/` (the rest)      | Application | Collecting each section of a reading, per OS             |
| `adapters/config/`             | Adapters    | Configuration loading, deployment, display               |
| `adapters/logging/`            | Adapters    | lib_log_rich initialization                              |
| `adapters/cli/`                | Adapters    | Click CLI framework integration                          |
| `adapters/memory/`             | Adapters    | In-memory implementations for testing                    |
| `adapters/windows/`            | Adapters    | Windows sources: WMI, firmware, registry                 |
| `adapters/linux/`              | Adapters    | Linux sources: sysfs, netlink, ethtool, TPM              |
| `adapters/cpuid.py`            | Adapters    | The CPUID instruction, run from Python                   |
| `adapters/live_reading.py`     | Adapters    | Takes a reading now, stamped with host, time and version |
| `adapters/fixture.py`          | Adapters    | Recorded-machine source for tests                        |
| `composition/`                 | Composition | Wires adapters to ports                                  |

### Import Enforcement

Layer boundaries enforced via `import-linter` contracts in `pyproject.toml`:
- **Domain is pure**: Cannot import from adapters or composition
- **Clean Architecture layers**: Validates dependency direction (composition -> adapters -> application -> domain)
- **Domain imports no frameworks**: The domain may not import pydantic, click, rich, lib_layered_config or the other third-party packages the contract names; `cryptography` is allowed, for decoding certificates and keys in memory

Run `lint-imports` to verify compliance.

---

## Exit Codes

POSIX-conventional exit codes defined in `adapters/cli/exit_codes.py`:

| Code | Name                | Usage                                                                                                                         |
|------|---------------------|-------------------------------------------------------------------------------------------------------------------------------|
| 0    | `SUCCESS`           | Command completed successfully                                                                                                |
| 1    | `GENERAL_ERROR`     | `check` or `compare` found differences; for the configuration commands, a general failure                                     |
| 2    | `FILE_NOT_FOUND`    | File not found; an unexpected error; also click's usage error (bad option value, malformed `--set`, invalid `--profile` name) |
| 13   | `PERMISSION_DENIED` | Cannot write to target directory                                                                                              |
| 22   | `INVALID_ARGUMENT`  | Invalid CLI argument or section not found                                                                                     |
| 78   | `CONFIG_ERROR`      | Configuration missing, not loadable or invalid                                                                                |
| 110  | `TIMEOUT`           | Operation timed out                                                                                                           |
| 130  | `SIGNAL_INT`        | Interrupted (SIGINT/Ctrl+C)                                                                                                   |
| 141  | `BROKEN_PIPE`       | Output pipe closed                                                                                                            |
| 143  | `SIGNAL_TERM`       | Terminated (SIGTERM)                                                                                                          |

---

## CLI Commands

### Root Command

**Command:** `fingerprint-machine`

| Option                         | Description                                 |
|--------------------------------|---------------------------------------------|
| `--version`                    | Show version and exit                       |
| `--traceback / --no-traceback` | Show full Python traceback on errors        |
| `--profile NAME`               | Load configuration from a named profile     |
| `--set SECTION.KEY=VALUE`      | Override configuration setting (repeatable) |
| `--env-file PATH`              | Explicit `.env` file path                   |
| `-h, --help`                   | Show help and exit                          |

### collect

Read this machine (Windows or Linux). Options: `--section NAME` (repeatable), `--label TEXT`,
`--out FILE`, `--no-cpuid`, `--json`, `--json-bare`.

**Exit codes:** 0 done; 2 neither Windows nor Linux

### compare

Compare two saved readings: `compare ORIGINAL ACTUAL`. Options: `--diff-only`, `--out FILE`,
`--json`, `--json-bare`.

**Exit codes:** 0 no differences; 1 differences; 2 a file that is not a reading

### check

Read this machine and compare it with a baseline: `check BASELINE`. Options: `--diff-only`,
`--save FILE` (the fresh reading), `--out FILE` (the comparison), `--json`, `--json-bare`.

**Exit codes:** 0 no differences; 1 differences; 2 neither Windows nor Linux, or not a reading

### info

Print resolved package metadata.

**Exit codes:** 0

### fail

Trigger intentional `RuntimeError` for testing error handling.

**Exit codes:** 1

### config

Display merged configuration from all sources.

| Option                   | Description                    |
|--------------------------|--------------------------------|
| `--format [human\|json]` | Output format (default: human) |
| `--section NAME`         | Show only specific section     |
| `--profile NAME`         | Override the root's profile    |

**Exit codes:** 0, 2 (usage error), 22 (section not found), 78 (configuration not loadable)

### config-deploy

Deploy default configuration to system or user directories.

| Option                             | Description                                                      |
|------------------------------------|------------------------------------------------------------------|
| `--target [app\|host\|user]`       | Target layer(s)  -  required, repeatable                         |
| `--force`                          | Replace differing files, keeping the old one as `<name>.bak`     |
| `--profile NAME`                   | Deploy to profile subdirectory                                   |
| `--permissions / --no-permissions` | Set Unix permissions (default: `enabled` from the configuration) |
| `--dir-mode MODE`                  | Directory mode for every target (octal)                          |
| `--file-mode MODE`                 | File mode for every target (octal)                               |

**Exit codes:** 0, 1, 2 (usage error, including a refused `--dir-mode`/`--file-mode` or `--profile` name, and `--no-permissions` together with a mode), 13 (permission denied), 78 (lib_layered_config refused the permission settings: a configured one, which both `--dir-mode` and `--file-mode` or `--no-permissions` deploy past, or a `--set` of `lib_layered_config.default_permissions`)

### config-generate-examples

Generate example configuration files.

| Option              | Description                   |
|---------------------|-------------------------------|
| `--destination DIR` | Target directory  -  required |
| `--force`           | Overwrite existing files      |

**Exit codes:** 0, 1

### logdemo

Run logging demonstration.

| Option         | Description                                                                                                        |
|----------------|--------------------------------------------------------------------------------------------------------------------|
| `--theme NAME` | Logging theme: one of lib_log_rich's `ConsoleTheme` values, `classic`, `dark`, `neon`, `pastel` (default: classic) |

The demo runs lib_log_rich's own demo runtime: it does not read the configuration, so a
`--set lib_log_rich.*` value changes nothing in it, while a `LOG_*` variable does.

**Exit codes:** 0, 2 (an unknown `--theme`), 78 (a `LOG_*` variable lib_log_rich refuses, with lib_log_rich's own line, as `config` writes it)

---

## Profile Validation

Profile names (`--profile` option) are validated using `lib_layered_config.validate_profile_name()`.

### validate_profile()

**Location:** `adapters/config/loader.py`

```python
def validate_profile(profile: str, max_length: int | None = None) -> None:
    """Validate profile name using lib_layered_config."""
```

| Parameter    | Type          | Default  | Description                                 |
|--------------|---------------|----------|---------------------------------------------|
| `profile`    | `str`         | required | Profile name to validate                    |
| `max_length` | `int \| None` | 64       | Maximum length (DEFAULT_MAX_PROFILE_LENGTH) |

### Validation Rules

| Rule             | Description                                          |
|------------------|------------------------------------------------------|
| Maximum length   | 64 characters (configurable via `max_length`)        |
| Character set    | ASCII alphanumeric, hyphens (`-`), underscores (`_`) |
| Start character  | Must start with alphanumeric character               |
| Empty string     | Rejected                                             |
| Windows reserved | CON, PRN, AUX, NUL, COM1-9, LPT1-9 rejected          |
| Path traversal   | `/`, `\`, `..` rejected                              |
| Control chars    | Rejected                                             |

### Error Handling

Raises `ValueError` with descriptive message on invalid input.

---

## Configuration Overrides

`adapters/config/overrides.py` parses and applies `--set SECTION.KEY=VALUE`. Public names
(`__all__`):

| Name              | Kind     | Purpose                                                                                 |
|-------------------|----------|-----------------------------------------------------------------------------------------|
| `parse_override`  | function | Split one `SECTION.KEY[.SUBKEY...]=VALUE` string into a `ConfigOverride`                |
| `coerce_value`    | function | Read a raw value as JSON (bool, number, null, array, object), falling back to the text  |
| `nest_overrides`  | function | Parse all `--set` values into the nested mapping they override, refusing contradictions |
| `apply_overrides` | function | Deep-merge the overrides into a `Config`, recording their provenance as `CLI_LAYER`     |
| `ConfigOverride`  | class    | One parsed override: section, key path and value                                        |
| `CoercedValue`    | type     | Union of the types `coerce_value` can return                                            |
| `CLI_LAYER`       | constant | Provenance layer name (`"cli"`) for a value that came from `--set`                      |

---

## Testing Infrastructure

### In-Memory Adapters

The `adapters/memory/` package provides lightweight implementations for testing:

| Module              | Protocols Satisfied                                                         |
|---------------------|-----------------------------------------------------------------------------|
| `memory/config.py`  | `GetConfig`, `GetDefaultConfigPath`, `DeployConfiguration`, `DisplayConfig` |
| `memory/logging.py` | `InitLogging`, `CheckLoggingConfig`                                         |

Use `composition.build_testing()` to wire all in-memory adapters.

### Test Fixtures (conftest.py)

`system_layers_in_tmp_path` and `user_layer_in_tmp_path` live in the rootdir `conftest.py`; the rest in
`tests/conftest.py`.

| Fixture                     | Purpose                                                                                                                                                                                                                                                   |
|-----------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `config_factory`            | Creates real `Config` instances from test data                                                                                                                                                                                                            |
| `inject_config`             | Injects config into CLI path                                                                                                                                                                                                                              |
| `cli_runner`                | Fresh `CliRunner` per test                                                                                                                                                                                                                                |
| `strip_ansi`                | Strips ANSI escape codes from output                                                                                                                                                                                                                      |
| `clear_config_cache`        | Clears LRU cache before tests                                                                                                                                                                                                                             |
| `managed_traceback_state`   | Resets/restores traceback configuration                                                                                                                                                                                                                   |
| `isolated_logging_state`    | Autouse: after every test, shuts the lib_log_rich runtime down and restores the root logger; yields that restore step                                                                                                                                     |
| `system_layers_in_tmp_path` | Autouse: points the app and host layers (`LIB_LAYERED_CONFIG_ETC`, `_MAC_APP_ROOT`, `_PROGRAMDATA`) at an empty directory under `tmp_path` and returns it                                                                                                 |
| `user_layer_in_tmp_path`    | Autouse: points the user layer (`XDG_CONFIG_HOME`, `LIB_LAYERED_CONFIG_MAC_HOME_ROOT`, `_APPDATA`, `_LOCALAPPDATA`) at an empty directory under `tmp_path` and returns it, so a real deploy writes there; `HOME` is left alone because git and uv read it |
| `app_layer_config_file`     | The app layer's `config.toml` path under the redirect, its directory created                                                                                                                                                                              |
| `user_layer_config_file`    | The user layer's `config.toml` path under the redirect, its directory created                                                                                                                                                                             |

