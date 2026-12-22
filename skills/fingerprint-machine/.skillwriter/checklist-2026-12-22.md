# Skill review, 2026-12-22: fingerprint-machine, new skill

Type: technique and reference skill, one self-contained SKILL.md (no reference pages).

## Change

- New skill: compare a machine before and after a move, watch machines for unauthorized changes,
  read the output and exit codes, bind a licence through the Python API.
- New plugin manifests, a README section, a changelog bullet, `tests/test_skill_files.py`.

## Commands executed

All on Linux in a container, against the 0.3.0 source tree unless stated.

- [x] The `uvx` and `uv tool install` lines run, and install 0.2.3, the newest version PyPI has.
- [x] Move block: `check` writes `after.json` and `diff.json`, the `jq` filter prints the changed
      rows, `compare` repeats the comparison.
- [x] Nightly script, five states: no difference (silent, exit 0), difference (CHANGED, exit 1),
      missing baseline (exit 2), a tool that crashes with exit 1 and a tool that is not found (127);
      the last three all report CHECK DID NOT RUN.
- [x] Sectioned variant: no difference (exit 0), removed disk (exit 1), missing baseline (exit 2).
      With `pci` in place of `network`: three runs in a row, exit 0.
- [x] `network` as a noise source: a full `check` on this container host changed from exit 0 to
      exit 1 within a minute, on interface rows only.
- [x] A baseline taken with `--section` or `--no-cpuid` never matches `check`: exit 1, 19594 and
      92 differences.
- [x] A root baseline checked as an ordinary user: exit 1, 7348 differences; as root: exit 0.
- [x] Licence block as an ordinary user (parts `os`, `disks`) and as root (also `board`): the same
      machine matches, an empty reading does not. With made-up parts: a new mainboard plus network
      card passes, one part of four fails, one part of three fails.
- [x] `description` is 754 characters; the body is 10835 characters. ASCII, line width, code span,
      fence, version-history and private-data checks print nothing.
- [x] `tests/test_skill_files.py`: 10 mutations, 10 killed (description too long, `: ` in the
      description, skill name, plugin version, plugin name, marketplace name, wrong option after
      a command, wrong option in a `"$FP"` line, wrong option in prose, wrong import).
- [x] ruff check, ruff format, pyright clean; `claude plugin validate .` passes with one piece of
      advice (a one-line install form for the README).

Not run:

- [x] Windows lines were not run. The commands and options they use are the ones the test checks
      against the CLI. The scheduled-task advice is not exercised.
- [x] `uv add "fingerprint-machine>=0.3.0"` was not run: PyPI does not have 0.3.0 yet.

## Probe

Three scenarios, each on opus and haiku, text only. S1: move two VMs and find what changed. S2:
nightly checks on 50 servers. S3: bind a licence to a machine.

- [x] RED (no skill), 6 of 6 fail the main point: every answer hand-writes readers (CIM, sysfs,
      lsblk, winreg, psutil) and its own comparison; none uses the tool. S1 haiku also sends both
      complete files to the vendor.
- [x] GREEN round 1, 6 of 6 use the tool with the right commands and rights. S3 haiku demands two
      single ids, which locks out plain Linux users.
- [x] GREEN round 2 (revised text), 6 of 6 again. All S3 answers group ids by part and hash as the
      ordinary user; all S2 answers use `collect` plus `compare` for chosen sections and say that
      installed software is not covered; all S1 answers send only the needed rows.
- [x] Round 2 ran as headless sessions of the probe agent, so the user's hooks were active; one
      answer names a recalled note and did not use it.
- [x] The round 2 fixes below were made after the last round. Their commands were run; their
      wording was not probed.

Gaps closed after round 1:

- [x] Licence ids counted one by one locked out a customer with a new mainboard: now per part.
- [x] Which section answers which question; missing values are `None`; `collect` exits 0 with
      skipped values; ids to set before the first boot; power off, not reboot; private directory.

Gaps closed after round 2:

- [x] `check` with `--save` and `--out` together replaces the separate `compare` in the move block.
- [x] Where the root-installed tool lives; noise from `network`; two parts need only one match; a
      hypervisor move fails a licence with three or four parts; `runuser` is the Linux example.

Gaps declined:

- [x] Hypervisor commands, `schtasks` and `icacls` syntax, alert channel, central collection,
      installing `uv` or `jq`: other tools, different on every site.
- [x] Which ids a vendor reads: the tool cannot know; the skill says to ask the vendor.
- [x] Signing and re-issue code: the skill states the rule; the design belongs to the product.
- [x] Exceptions of `read_machine`, reading time: the linked library guide is the place for API
      detail.
- [x] Which ids an ordinary Windows user can read: not measured, so the skill does not claim it;
      its rule (hash and check with the same rights) holds either way.

Tiers: opus x9, haiku x9 (3 scenarios x 3 rounds each).

Decisions: none - new skill, no earlier rule to add to, remove or reject

## Licence example: at least three parts

- [x] User decision 2026-12-22: "Need three parts". The half rule in `matches()` stays.
- [x] RED: opus and haiku, given the two-part text, both issue a licence for a machine with only `os`
      and `nics`, quoting "fewer than two parts". Two repo tests fail: no `can_issue` on the page.
- [x] GREEN: opus and haiku (2 cells) both refuse that machine, quoting "Issue only when `can_issue()`
      is true: at least three parts."; both still issue for `os`, `disks`, `nics` and still fail that
      licence when only `os` is unchanged. No RED answer was lost.
- [x] The page's example is executed by `tests/test_library.py`, `can_issue()` with three and two parts
      included; a second test requires the skill's functions to equal the page's.
- [x] After GREEN, "often gets only two (`os` and `nics`)" became "can get only two, for example": an
      ordinary user in a Linux container read `os` and `disks`. The rule itself did not change.
- [x] Gaps declined: how to build the online activation, how to re-issue and how to treat an offline
      customer are the vendor's design; a clone sharing two ids passes, which the clone bullet states;
      a USB disk as the third part is named in the text above the bullets.
- [x] Gap declined: "half" for three parts is settled by the code beside it, `(3 + 1) // 2` = 2.
- Decisions: none - this repository keeps no decision ledger
