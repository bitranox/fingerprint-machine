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
- [x] `uv add "fingerprint-machine>=0.5.0"`: PyPI has it only after the release.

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

## Readings of different schema versions are refused

- [x] RED (opus, headless, no tools): given the earlier text, the subject answered that a schema
      mismatch gives `check` exit 0 and a "BASELINE TOO OLD" log with exit 3. The tool exits 2.
- [x] The cron script ran against the real tool with a stub `logger`: unchanged baseline exit 0 and
      no log; `summary.cpu.cores` changed: exit 1, "CHANGED: summary.cpu.cores"; baseline with
      schema version 5: exit 2, "CHECK DID NOT RUN (exit 2): Error: the readings have schema
      versions 5 and 6; take a new baseline with this version"; no baseline file: exit 2.
- [x] GREEN (opus and haiku): exit 2, CHECK DID NOT RUN, new baseline.
- [x] Gaps declined: how to read a JSON field (general knowledge); exact stderr text of the refusal
      (the script logs it verbatim); pausing the job during an upgrade (a run in between logs CHECK
      DID NOT RUN, which names the remedy).
- [x] Version-history finder over SKILL.md: no history line.
- [x] Decisions: none - the skill keeps no ledger; the behaviour decision is in the CHANGELOG

## Only readings of the current schema version are read

Changed text: two files of the same older version are refused too, after an upgrade the reader takes
a new baseline or inventory, and the `uv add` floor and cooldown sentence.

- [x] RED (opus and haiku, text only, four questions): on the earlier text both answered that two old
      files of one schema version compare with exit 0 or 1, and both sent the reader with an old
      baseline to a pinned earlier release. The tool exits 2.
- [x] GREEN (opus and haiku): exit 2 for two old files; `collect --out` for a baseline from before the
      upgrade; an old inventory is refused and a new one is taken; floor 0.5.0, wait for the cooldown.
- [x] GREEN round 2 (opus and haiku) after the wording changes below: the same answers.
- [x] Gaps closed: "refuses both files" did not say which files; the inventory section did not say to
      run a last check before the upgrade; the wait for a cooldown had no end.
- [x] Gaps declined: finding a part swapped before the upgrade with the new release (there is no
      migration route; the text says to check before upgrading); a table of releases and schema
      versions; exempting a package from the reader's own cooldown (their policy).
- [x] uv 0.14.0 run with an `exclude-newer` older than the release: exit 1, "No solution found", and a
      hint naming `exclude-newer` and the publishing date. The sentence describes that output.
- [x] The refusals run in the tests: `tests/test_compare_and_join.py` and `tests/test_machine_cli.py`.
- [x] Version-history finder over SKILL.md: no history line.
- [x] Decisions: none - the skill keeps no ledger; the behaviour decision is in the CHANGELOG
