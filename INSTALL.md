# Installing fingerprint-machine

[Back to the README](README.md)

It needs Python 3.15 or newer, and Windows or Linux. uv fetches a suitable Python by itself; pip
and pipx need one that is already installed. With an older Python, pip and pipx do not refuse: they
install 0.1.0, which reads Windows only and has no Python API.

## With uv (recommended)

### 1. Install uv

```bash
# Linux, through your distribution's pipx
pipx install uv
```

```powershell
# Windows (PowerShell)
winget install --id=astral-sh.uv -e
```

The [uv installation page](https://docs.astral.sh/uv/getting-started/installation/) lists every other way,
its standalone installer included. Open a new terminal afterwards so `uv` and `uvx` are on the PATH.

### 2. Install the tool, with a cooldown

```bash
uv tool install --compile-bytecode --exclude-newer "7 days" fingerprint-machine
uv tool upgrade fingerprint-machine      # later; keeps both options
```

`--exclude-newer "7 days"` skips every release younger than seven days, for the tool and for all its
dependencies. A hijacked release that is found and pulled within that time never reaches you. The
price is that a new version of the tool arrives a week late too. To take a release at once, install
it without the option:

```bash
uv tool install --reinstall --compile-bytecode fingerprint-machine
```

`--compile-bytecode` compiles the tool's Python files at install time, as you. Without it the first
run as root writes root-owned cache files into your tool environment, and a later `uv tool upgrade`
or `uv tool uninstall` fails on them.

### Run it once, without installing

```bash
uvx --exclude-newer "7 days" fingerprint-machine --help
```

On Linux, install the tool rather than using `sudo uvx`: sudo resets the PATH, so root finds no uv,
and root's own uv would download a second Python.

## With pip

Use a virtual environment, made with Python 3.15 or newer (`python --version`):

```bash
python -m venv .venv
source .venv/bin/activate                # Windows: .venv\Scripts\activate
python -m pip install --upgrade "pip>=26.1"
python -m pip install --uploaded-prior-to=P7D fingerprint-machine
```

`--uploaded-prior-to=P7D` is pip's cooldown: only files uploaded at least seven days ago are
considered, dependencies included. It needs pip 26.1 or newer, which the line before it installs.
pip does not remember the option, so repeat it when you upgrade:

```bash
python -m pip install --upgrade --uploaded-prior-to=P7D fingerprint-machine
```

## With pipx

```bash
pipx install --python python3.15 fingerprint-machine
pipx upgrade fingerprint-machine
```

## From source

The repository commits a `uv.lock`, which pins every package, transitive ones included, to an exact
version and file hash. This installs exactly that set:

```bash
git clone https://github.com/bitranox/fingerprint-machine.git
cd fingerprint-machine
uv sync --locked
uv run fingerprint-machine --help
```

The published package declares only lower bounds for its dependencies, so an install from PyPI
without a cooldown takes the newest release of each one at that moment.

## Check the installation

```bash
fingerprint-machine --version
```

It must not say 0.1.0; that release comes from a Python older than 3.15.

The command is also installed as `fingerprint_machine`. Reading everything needs root on Linux and
an elevated prompt on Windows; [Using fingerprint-machine](docs/usage.md) shows how to run it and
what is missing without those rights.

## Uninstall

```bash
uv tool uninstall fingerprint-machine            # installed with uv
pipx uninstall fingerprint-machine               # installed with pipx
python -m pip uninstall fingerprint-machine      # in the virtual environment
```
