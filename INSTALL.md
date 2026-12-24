# Installing fingerprint-machine

[Back to the README](README.md)

## Install or update uv

Linux:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

You already have uv? Update it:

```bash
uv self update
```

If that answers "Self-update is only available for uv binaries installed via the standalone
installation scripts", a package manager installed uv: update it there, for example with
`brew upgrade uv` or `winget upgrade astral-sh.uv`.

## Install fingerprint-machine

fingerprint-machine runs on Python 3.15, on Windows and Linux. You do not need to install Python
yourself, uv brings 3.15 along:

```bash
uv tool install --managed-python --python 3.15 --compile-bytecode --exclude-newer "7 days" --exclude-newer-package "fingerprint-machine=false" --exclude-newer-package "pwshpy=false" --exclude-newer-package "lib-cli-exit-tools=false" --exclude-newer-package "lib-layered-config=false" --exclude-newer-package "lib-log-rich=false" --exclude-newer-package "lib-registry=false" --exclude-newer-package "fake-winreg=false" fingerprint-machine
```

- `--managed-python --python 3.15`: uv downloads its own Python 3.15. The Python of your system is not
  used or changed.
- `--compile-bytecode`: compiles the tool's Python files now, as you. Without it the first run as root
  writes root-owned cache files into the tool's folder, and a later `uv tool upgrade` or
  `uv tool uninstall` fails on them.
- `--exclude-newer "7 days"`: a cooldown. Packages released in the last seven days are skipped, so a
  hijacked release that is pulled within that time never reaches you.
- `--exclude-newer-package "fingerprint-machine=false"`: the cooldown applies to the dependencies, not to
  fingerprint-machine itself. The other packages named this way come from the same author.

If the shell does not find the command afterwards, run `uv tool update-shell` and open a new shell.

Check the installation:

```bash
fingerprint-machine --version
```

The command is also installed as `fingerprint_machine`. Reading everything needs root on Linux and
an elevated prompt on Windows; [Using fingerprint-machine](docs/usage.md) shows how to run it and
what is missing without those rights.

Try it without installing:

```bash
uvx --managed-python --python 3.15 --exclude-newer "7 days" --exclude-newer-package "fingerprint-machine=false" --exclude-newer-package "pwshpy=false" --exclude-newer-package "lib-cli-exit-tools=false" --exclude-newer-package "lib-layered-config=false" --exclude-newer-package "lib-log-rich=false" --exclude-newer-package "lib-registry=false" --exclude-newer-package "fake-winreg=false" fingerprint-machine --help
```

On Linux, install the tool rather than using `sudo uvx`: sudo resets the PATH, so root often finds no
uv, and root's own uv would download a second Python.

## Use it as a library

[Using fingerprint-machine from Python](docs/library.md) shows how to add it to a project and has
examples.

## From source

The repository commits a `uv.lock`, which pins every package, transitive ones included, to an exact
version and file hash. This installs exactly that set:

```bash
git clone https://github.com/bitranox/fingerprint-machine.git
cd fingerprint-machine
uv sync --managed-python --python 3.15 --locked
uv run fingerprint-machine --help
```

The published package declares only lower bounds for its dependencies, so an install from PyPI
takes the newest release of each one that the cooldown allows.

## Update

```bash
uv tool upgrade fingerprint-machine
```

The Python version, the cooldown and the compiling you installed with are kept.

## Uninstall

```bash
uv tool uninstall fingerprint-machine
```

Configuration files you created with `config-deploy` stay; [CONFIG.md](CONFIG.md#file-locations)
lists where they are.
