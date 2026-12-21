"""Network configuration that binds a NIC by its MAC address or gives it a name.

A machine moved to new NICs (another hypervisor, a VMware import, new hardware) keeps a network
only where these bindings still match. The reading records them as written and never decides
which one wins.

udev rules (udev(7)): one rule per logical line, a trailing backslash joining the next line.
A rule is comma-separated ``KEY{attr} op "value"`` tokens (a missing comma is only a style issue
to ``udevadm verify``, which still applies the rule, so it is accepted here too); ``op`` is a match (``==``, ``!=``) or
an assignment (``=``, ``+=``, ``-=``, ``:=``), and the value is double-quoted with ``\\"`` and
``\\\\`` escaped. Only the match conditions and the ``NAME`` assignment are kept: the other
assignments (``RUN``, ``PROGRAM``, ``ENV``) can hold a command line with credentials, and they
bind nothing.

Contents:
    * :class:`UdevRule` / :func:`parse_udev_rules` - the rules of one rules file.
    * :class:`UdevRuleError` - a rule that does not tokenize, kept by position.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from .mount_credentials import REDACTED

if TYPE_CHECKING:
    from .json_types import JsonObject, JsonValue

_TOKEN: Final = re.compile(
    r'\s*(?P<key>[A-Za-z_][A-Za-z0-9_]*(?:\{[^}"]*\})?)\s*(?P<op>==|!=|\+=|-=|:=|=)\s*"(?P<value>(?:[^"\\]|\\.)*)"\s*,?'
)
_ESCAPE: Final = re.compile(r"\\(.)")
_MATCH_OPS: Final = frozenset({"==", "!="})
#: Match keys whose value is a device property, recorded as written. Every other match key
#: (PROGRAM, IMPORT{program}, RESULT, ENV, TEST) can hold a command line or its output, so only
#: its name and operator are kept.
_PLAIN_MATCH_KEYS: Final = frozenset(
    {
        "ACTION",
        "DEVPATH",
        "KERNEL",
        "KERNELS",
        "SUBSYSTEM",
        "SUBSYSTEMS",
        "DRIVER",
        "DRIVERS",
        "NAME",
        "TAG",
        "TAGS",
        "ATTR",
        "ATTRS",
    }
)
_MAC_KEYS: Final = frozenset({"ATTR{address}", "ATTRS{address}"})
_NAME_OPS: Final = frozenset({"=", ":="})


@dataclass(frozen=True, slots=True)
class UdevToken:
    """One ``KEY op "value"`` of a rule, its value unescaped."""

    key: str
    op: str
    value: str

    def as_match(self) -> str:
        """Return the token as written, its value replaced unless the key names a device property."""
        plain = self.key.split("{", 1)[0] in _PLAIN_MATCH_KEYS
        return f"{self.key}{self.op}{self.value if plain else REDACTED}"


@dataclass(frozen=True, slots=True)
class UdevRule:
    """A rule that tokenized: where it starts and its tokens in order."""

    line: int
    tokens: tuple[UdevToken, ...]

    @property
    def macs(self) -> list[str]:
        """The MAC addresses the rule matches."""
        return [t.value for t in self.tokens if t.key in _MAC_KEYS and t.op == "=="]

    @property
    def name(self) -> str | None:
        """The interface name the rule assigns, the last one when it assigns several."""
        names = [t.value for t in self.tokens if t.key == "NAME" and t.op in _NAME_OPS]
        return names[-1] if names else None

    def binds(self) -> bool:
        """Whether the rule matches a MAC address or names an interface."""
        return bool(self.macs) or self.name is not None

    def as_json(self, file: str) -> JsonObject:
        """Return the rule as a reading's row; assignments other than ``NAME`` are left out."""
        matches: list[JsonValue] = [t.as_match() for t in self.tokens if t.op in _MATCH_OPS]
        macs: list[JsonValue] = list(self.macs)
        return {"file": file, "line": self.line, "matches": matches, "macs": macs, "name": self.name}


@dataclass(frozen=True, slots=True)
class UdevRuleError:
    """A rule that does not tokenize; its text is not kept (it may hold a command line)."""

    line: int
    column: int

    def as_json(self, file: str) -> JsonObject:
        """Return the rule as an error row."""
        return {"file": file, "line": self.line, "error": f"rule does not tokenize at column {self.column}"}


def _logical_lines(text: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    start, pending = 0, ""
    for number, raw in enumerate(text.splitlines(), start=1):
        if not pending:
            start = number
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        lines.append((start, pending + raw))
        pending = ""
    if pending:
        lines.append((start, pending))
    return lines


def _tokens(rule: str) -> tuple[UdevToken, ...] | int:
    """The rule's tokens, or the column where tokenizing stopped."""
    tokens: list[UdevToken] = []
    position = 0
    while position < len(rule):
        found = _TOKEN.match(rule, position)
        if found is None:
            # 1-based, at the token that failed rather than the blank before it.
            return len(rule) - len(rule[position:].lstrip()) + 1
        tokens.append(UdevToken(found["key"], found["op"], _ESCAPE.sub(r"\1", found["value"])))
        position = found.end()
    return tuple(tokens)


def parse_udev_rules(text: str) -> list[UdevRule | UdevRuleError]:
    """Return every rule of a rules file, comments and blank lines left out.

    Examples:
        >>> rule = parse_udev_rules('ATTR{address}=="02:00:00:00:00:01", NAME="eth0"\\n')[0]
        >>> rule.macs, rule.name
        (['02:00:00:00:00:01'], 'eth0')
        >>> parse_udev_rules('ACTION=="add" NAME="x"\\n')[0].name
        'x'
        >>> parse_udev_rules('ACTION=="add", NAME=x\\n')[0]
        UdevRuleError(line=1, column=16)
    """
    rules: list[UdevRule | UdevRuleError] = []
    for number, line in _logical_lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = _tokens(stripped)
        rules.append(UdevRuleError(number, tokens) if isinstance(tokens, int) else UdevRule(number, tokens))
    return rules


__all__ = ["UdevRule", "UdevRuleError", "UdevToken", "parse_udev_rules"]
