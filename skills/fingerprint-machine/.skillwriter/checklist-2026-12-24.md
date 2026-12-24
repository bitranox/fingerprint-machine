# Install instructions: uv first, own Python 3.15, cooldown with exemptions

Changed text: "Install and rights", the Windows block under "Watch for unauthorized changes", and the
project setup under "Bind a licence from Python".

- [x] RED on `opus` and `haiku` with the old text: neither finds a step that installs or updates uv,
      both say nothing in the Linux command makes sure of Python 3.15, both say the cooldown also
      refuses a fresh release of the tool itself, and the project configuration is answered from own
      knowledge or as NONE.
- [x] Commands executed on Linux: the install line (rc 0, `fingerprint-machine --version` answers),
      its `uvx` form (rc 0), and the project recipe with `uv add` followed by an import (rc 0). The
      line is byte for byte the one in `INSTALL.md`, and the Windows block uses the same line. The uv
      installer lines and the Windows block were not executed.
- [x] GREEN on `opus` and `haiku`, four rounds, two tiers each: both install or update uv first, name
      `--managed-python --python 3.15`, accept the tool's own fresh release and refuse the third-party
      one, and give the `[tool.uv]` block. In the last round both let root run every line for a cron job.
- [x] "uv installs the newest older version that fits" checked with `uv pip compile`: with
      third-party releases cut off at 2026-11-20 it resolves an older fingerprint-machine; with a
      cutoff no version fits, it fails.
- [x] "`uv tool upgrade` keeps the cooldown and the exemptions" checked in the tool's `uv-receipt.toml`,
      which stores `exclude-newer-span = "P7D"`, the seven exemptions and `python = "3.15"`.
- [x] Gaps closed: which uv route applies, a new shell after installing uv, starting a project with
      Python 3.15, what happens when a needed third-party release is still skipped, where a scheduled
      job on Linux gets its install.
- [x] Gaps declined: no minimum uv version, because the text has the reader update every time; no list of
      all package managers and no `sudo -i`, `jq`, crontab or task-creation commands, general
      administration outside this skill; `sudo` on a user's own install, a choice of the person at the
      keyboard, while the unattended job has its own protected install; where `uv.exe` lives on
      Windows, since the scheduled task starts the tool and never uv.
- [x] No baseline result is missing from the last round.
- [x] Version-history finder, line by line and with joined lines: no hits.
- [x] `tests/test_skill_files.py` passes; its list of uv options holds the three new ones.
- [x] Decisions: none - the skill keeps no ledger; the install line follows the project's install guide
