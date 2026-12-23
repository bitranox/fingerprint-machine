# Skill review, 2026-12-23: fingerprint-machine

Type: technique and reference skill, one self-contained SKILL.md (no reference pages).

## Change

- New section on listing a machine's hardware for an inventory (CPU, memory, disks, graphics cards,
  monitors), and the matching words in the description.
- The nightly script reports a baseline that is too old to compare every field, and a missing `jq`.
- Windows: where to install the tool for a task that runs as SYSTEM, and a folder for the baseline that
  only administrators and SYSTEM can open.
- Typed summary: its own block, and the licence example uses it. Notes on the time a reading takes on
  Windows, on macOS, and on the VM Generation ID.

## Commands executed

- [x] Inventory `jq` block on a real reading.
- [x] Nightly script, taken from the text, `shellcheck` clean, five states: unchanged (silent, exit 0),
      baseline too old (exit 3), changed (exit 1), no baseline (exit 2), `jq` missing (exit 2).
- [x] The `newer-probe-only` filter on a comparison between schema 5 and schema 6.
- [x] A replaced monitor gives `diff` rows, a missing one `only-original` rows.
- [x] Typed summary block and the licence example's imports.
- [x] Windows install lines in an elevated PowerShell: the tool runs from the new place and only SYSTEM
      and administrators can write there. The `icacls` line: only those two are listed on a new file.
- [x] PowerShell filter for a comparison in Windows PowerShell 5.1: the same number of rows as differences.
- [x] `tests/test_skill_files.py` and `tests/test_library.py` pass; the body is under 20000 characters and
      the description under 1024.

Not run:

- [x] A scheduled task as SYSTEM, a Windows reading without elevation, and macOS.
- [x] `uv add "fingerprint-machine>=0.4.0"`: PyPI has it only after the release.

## Probe

Text only, each on opus and haiku.

- [x] RED (text of 0.3.1), 2 of 2: the inventory fields, the swapped monitor, the tool upgrade, the typed
      object and the graphics card per system are NOT STATED or guessed.
- [x] GREEN round 1, 2 of 2 answer all five questions.
- [x] GREEN round 2, seven questions with the new parts: 2 of 2 answer all; the gaps led to the filter for
      `newer-probe-only` rows, the protected folder and the note on switched-off monitors.
- [x] GREEN round 3 on those parts: 2 of 2 answer all; the gaps led to the `jq` case in the script, the
      values in the filter and the package name in the upgrade command.

Declined gaps: one table from 40 readings and task creation commands (outside this tool), and what a
licensed program does while its check runs (the author's decision).

- [x] An independent reviewer's 14 findings are worked in; the review log ships with the plugin because the
      writing process keeps it beside the skill.

Decisions: none - this skill keeps no decision ledger
