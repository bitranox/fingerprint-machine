# AI transparency

The author and owner of this project is the human, [@bitranox](https://github.com/bitranox).
Every design and engineering decision is theirs, and they answer for everything published here.
An AI assistant (Claude, run through the Claude Code CLI) was used as a tool along the way,
mostly for the typing and the legwork under that direction. This page says where, plainly, so
you can weigh the work on its merits. The reasoning behind working this way is in
[ai-stance.md](ai-stance.md).

## The human's work

- The problem is theirs: moving Windows and Linux machines between hardware and hypervisors
  changes identity values (system UUID, serials, MAC addresses, NIC slot numbers, disk ids, the
  Windows device id) that licensing, activation and driver bindings depend on, and there was no
  single tool that reads them all, says what changed, and shows which values to adjust so a VM on
  one hypervisor looks like it did on another.
- The scope is theirs: everything a machine says about itself on Windows and on Linux, including
  SMBIOS, CPUID, PCI topology and interrupts, adapter numbers, serials, network card settings,
  storage controllers, the Windows ids, product id, BitLocker and TPM state; a standalone
  tool that prints JSON and can save it to a file; a public repository, not tied to any one
  hypervisor.
- So are the structural choices: building on the bitranox CLI template and its layering, reading
  WMI through `pwshpy` and the registry through `lib_registry` (which falls back to `fake_winreg`
  off Windows, so the registry code runs for real in the tests), and comparing readings field by
  field with changing counters left out of the score. On Linux the tool reads sysfs, procfs and
  kernel ioctls directly and never parses another tool's text output.
- The rules for comparing are theirs too: the exit codes a scheduled check can rely on (0 no
  differences, 1 differences, 2 could not run, which includes a defect in the program), values that
  change on their own are shown but never counted, devices are matched by what they are and not by
  their place in a list, and only readings of the current schema version are compared.
- So is what the package offers besides the command: a small Python API with a typed summary, a
  licence example that asks for at least three parts of the machine, and a Claude Code skill.
- All code is always reviewed by hand. The human corrected the work at each step; what ships is what
  they signed off on.
- Every commit went out under the human's name and authority. The human is responsible for what is
  published.

## Where the AI was used

As a tool, under the human's direction, it did the mechanical parts: typing the SMBIOS decoders,
the readers, the CLI commands, the tests and the docs to the human's design; building synthetic
test machines so no real serial or key appears in the repository; running the tool on real
Windows and Linux machines and fixing what those runs showed; and checking the prose against the
code so the docs describe what the code does now. None of the decisions, and none of the
accountability, were the AI's.

## What's been checked

The gate is `make test`, on Linux and on Windows under Python 3.15: Ruff (lint and format), Pyright in
strict mode, the import-linter layer contracts, Bandit, pip-audit, and Pytest with coverage, including
the doctests in the source modules. A release also needs a passing `make test-all` for exactly the
released files, which runs Pytest and Pyright on every supported Python version.

The end-to-end tests are part of that run and read the real machine they run on, not a recording:

- `tests/test_windows_collect.py` runs `collect --json` on Windows and checks the whole reading.
- `tests/test_linux_collect.py`, `tests/test_linux_pci_collect.py` and
  `tests/test_linux_disks_network.py` run `collect` on Linux for the CPUID, PCI, device, disk and network
  sections. The CPU vendor and the number of PCI devices must match what the kernel reports.
- `tests/test_library.py` and `tests/test_typed_summary.py` read the machine through the Python API, on
  both systems.
- `tests/test_module_entry.py`, `tests/test_cli_config_errors.py` and `tests/test_safe_console.py` start the
  program as a process of its own and check its output and exit code.

The other tests replay a synthetic machine, most of them through the real command line. A planted
product key proves there that no full key reaches the output.

GitHub Actions does not run on every push. It has three workflows:

- `default_cicd_public.yml`, every night or started by hand: the checks above on Linux and Windows with
  Python 3.15 (a pip-audit finding fails `make test`, here it only warns), the built package installed
  into a clean environment, and the notebook `notebooks/Quickstart.ipynb`.
- `codeql.yml`, once a week or started by hand: CodeQL code scanning.
- `default_release_public.yml`, on a version tag: builds the package and publishes it to PyPI. It runs no
  tests.

The badges at the top of the README report the live state.

## Checking it yourself

You do not have to take any of this on faith.

- The source is available. Read `src/fingerprint_machine/`; the module-by-module map is in
  [docs/systemdesign/module_reference.md](docs/systemdesign/module_reference.md).
- The history is available too. Decisions and reversals show up over time.
- The tests live in `tests/` and the doctests live in the modules. Run `make test` and see.

If something does not line up, open an issue. That is what they are for.

## License and attribution

The text and code here are under the MIT License (see [LICENSE](LICENSE)). Anthropic's terms put
ownership of model output with the user, so the human owns this and answers for it.
