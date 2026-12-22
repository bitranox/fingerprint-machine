"""Network configuration that binds a NIC by its MAC address or gives it a name.

A machine moved to new NICs (another hypervisor, a VMware import, new hardware) keeps a network
only where these bindings still match. The reading records them as written and never decides
which one wins.

udev rules (udev(7)): one rule per logical line, a trailing backslash joining the next line, and
a line starting with ``#`` ignored whether or not it stands inside a joined one.
A rule is comma-separated ``KEY{attr} op "value"`` tokens (a missing comma is only a style issue
to ``udevadm verify``, which still applies the rule, so it is accepted here too); ``op`` is a match (``==``, ``!=``) or
an assignment (``=``, ``+=``, ``-=``, ``:=``), and the value is double-quoted with ``\\"`` and
``\\\\`` escaped. Only the match conditions and the ``NAME`` assignment are kept: the other
assignments (``RUN``, ``PROGRAM``, ``ENV``) can hold a command line with credentials, and they
bind nothing.

Contents:
    * :class:`UdevRule` / :func:`parse_udev_rules` - the rules of one rules file.
    * :class:`UdevRuleError` - a rule that does not tokenize, kept by position.
    * :func:`parse_ini_entries` / :func:`kept_keys` - systemd and GLib key-file lines, allowlisted.
    * :func:`networkd_keys` / :func:`networkmanager_keys` / :func:`parse_ifupdown` - per format.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from .mount_credentials import REDACTED

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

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


def _logical_lines(text: str, *, comments: str, joiner: str) -> list[tuple[int, str]]:
    """The lines with continued ones joined by ``joiner``, each with the number it starts at.

    A line starting with one of ``comments`` is left out before its end is looked at: a comment
    ending in a backslash continues nothing, and one inside a continued line does not end it.
    """
    lines: list[tuple[int, str]] = []
    start, pending = 0, ""
    for number, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith(tuple(comments)):
            continue
        if not pending:
            start = number
        if raw.endswith("\\"):
            pending += raw[:-1] + joiner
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
    for number, line in _logical_lines(text, comments="#", joiner=""):
        stripped = line.strip()
        if not stripped:
            continue
        tokens = _tokens(stripped)
        rules.append(UdevRuleError(number, tokens) if isinstance(tokens, int) else UdevRule(number, tokens))
    return rules


@dataclass(frozen=True, slots=True)
class IniEntry:
    """One ``Key=Value`` line of an INI-style file and the section it sits in."""

    section: str
    key: str
    value: str


def parse_ini_entries(lines: Iterable[str]) -> list[IniEntry]:
    """Return every ``Key=Value`` line with its section, repeated keys kept in order.

    One parser for systemd's files and for GLib key files as NetworkManager writes them. Only
    systemd continues a line, so its caller passes joined lines. Whitespace around ``=`` is
    trimmed (``Name = eth0`` is written that way too); ``#`` and ``;`` start a comment.
    :mod:`configparser` is not used because it keeps only the last of repeated keys, while
    systemd lists accumulate.

    Examples:
        >>> entries = parse_ini_entries(["[Match]", "MACAddress = a b", "; old", "MACAddress=c"])
        >>> [(e.section, e.key, e.value) for e in entries]
        [('Match', 'MACAddress', 'a b'), ('Match', 'MACAddress', 'c')]
    """
    entries: list[IniEntry] = []
    section = ""
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        key, found, value = line.partition("=")
        if found:
            entries.append(IniEntry(section, key.strip(), value.strip()))
    return entries


def kept_keys(entries: list[IniEntry], allowed: frozenset[str], *, aliases: Mapping[str, str]) -> dict[str, list[str]]:
    """Return the allowlisted ``Section.Key`` values in file order; every other key is dropped.

    ``aliases`` maps a section name to the one it stands for (NetworkManager writes
    ``802-3-ethernet`` and ``ethernet`` for the same section).
    """
    kept: dict[str, list[str]] = {}
    for entry in entries:
        name = f"{aliases.get(entry.section, entry.section)}.{entry.key}"
        if name in allowed:
            kept.setdefault(name, []).append(entry.value)
    return kept


def parse_ifupdown(text: str) -> JsonObject:
    """Return the interface stanzas of an ifupdown ``interfaces`` file and their ``hwaddress``.

    Only ``iface <name>`` and its ``hwaddress`` option are kept: the other options can carry
    credentials (``wpa-psk``) and bind no NIC. ``hwaddress`` may name the class first
    (``hwaddress ether 02:00:00:00:00:01``); the address is its last word.

    Examples:
        >>> parse_ifupdown("auto lo\\niface lo inet loopback\\niface eth0 inet dhcp\\n  hwaddress ether 02:aa\\n")
        {'iface': ['lo', 'eth0'], 'iface eth0.hwaddress': ['02:aa']}
    """
    kept: dict[str, list[JsonValue]] = {}
    current: str | None = None
    # interfaces(5): a backslash at the end of a line continues it on the next one.
    for _, line in _logical_lines(text, comments="#", joiner=""):
        words = line.split("#", 1)[0].split()
        if not words:
            continue
        if words[0] == "iface" and len(words) > 1:
            current = words[1]
            kept.setdefault("iface", []).append(current)
        elif words[0] in _IFUPDOWN_STANZAS or words[0].startswith("allow-"):
            current = None
        elif words[0] == "hwaddress" and current is not None and len(words) > 1:
            kept.setdefault(f"iface {current}.hwaddress", []).append(words[-1])
    return dict(kept)


#: networkd keys that bind a NIC (systemd.network(5), systemd.link(5), systemd.netdev(5)).
_NETWORKD_KEYS: Final = frozenset(
    {
        "Match.MACAddress",
        "Match.PermanentMACAddress",
        "Match.Name",
        "Match.OriginalName",
        "Link.MACAddress",
        "Link.Name",
        "Link.MACAddressPolicy",
        "Link.NamePolicy",
        "NetDev.MACAddress",
        "NetDev.Name",
    }
)
#: NetworkManager keys that bind a NIC (nm-settings-keyfile(5), nm-settings-nmcli(5)); the denylist is
#: the newer name of the blacklist, and NetworkManager reads both. Every other key is dropped: a
#: keyfile also holds Wi-Fi psk, 802.1X and VPN passwords.
_NM_KEYS: Final = frozenset(
    {
        "connection.id",
        "connection.uuid",
        "connection.interface-name",
        "ethernet.mac-address",
        "ethernet.cloned-mac-address",
        "ethernet.mac-address-blacklist",
        "ethernet.mac-address-denylist",
        "wifi.mac-address",
        "wifi.cloned-mac-address",
        "wifi.mac-address-blacklist",
        "wifi.mac-address-denylist",
    }
)
_NM_ALIASES: Final = MappingProxyType({"802-3-ethernet": "ethernet", "802-11-wireless": "wifi"})
#: Keywords that end the options of the iface before them: interfaces(5) for ifupdown, plus
#: ifupdown2's "vlan" (its parser ends an iface at source, source-directory, allow-*, auto, iface
#: and vlan, and reports any other line after them as an error, never as the iface's option).
_IFUPDOWN_STANZAS: Final = frozenset({"auto", "mapping", "source", "source-directory", "rename", "vlan"})


def _split_macs(keys: dict[str, list[str]]) -> dict[str, list[str]]:
    # systemd lists MAC addresses separated by whitespace, and a key may repeat.
    return {
        name: [mac for value in values for mac in value.split()] if name.endswith("MACAddress") else values
        for name, values in keys.items()
    }


def _as_json(keys: dict[str, list[str]]) -> JsonObject:
    return {name: [*values] for name, values in keys.items()}


def networkd_keys(text: str) -> JsonObject:
    r"""Return the NIC-binding keys of a ``.network``, ``.link`` or ``.netdev`` file.

    A trailing backslash stands for a space and joins the next line (systemd.syntax(7)).

    Examples:
        >>> networkd_keys("[Match]\nMACAddress=02:aa \\\n# old card\n02:bb\n")
        {'Match.MACAddress': ['02:aa', '02:bb']}
    """
    lines = (line for _, line in _logical_lines(text, comments="#;", joiner=" "))
    return _as_json(_split_macs(kept_keys(parse_ini_entries(lines), _NETWORKD_KEYS, aliases={})))


def networkmanager_keys(text: str) -> JsonObject:
    """Return the NIC-binding keys of a NetworkManager keyfile; secrets never pass the allowlist."""
    return _as_json(kept_keys(parse_ini_entries(text.splitlines()), _NM_KEYS, aliases=_NM_ALIASES))


def networkmanager_generated(text: str) -> bool:
    """Return whether a keyfile carries the mark of a profile NetworkManager made by itself.

    NetworkManager writes one for a device it finds already configured (``docker0``, a veth). It
    reads the mark only in /run, so the caller asks only there.

    Examples:
        >>> networkmanager_generated("[connection]\\nid=docker0\\n[.nmmeta]\\nnm-generated=true\\n")
        True
        >>> networkmanager_generated("[connection]\\nid=netplan-eth0\\n")
        False
    """
    return IniEntry(".nmmeta", "nm-generated", "true") in parse_ini_entries(text.splitlines())


__all__ = [
    "IniEntry",
    "UdevRule",
    "UdevRuleError",
    "UdevToken",
    "kept_keys",
    "networkd_keys",
    "networkmanager_generated",
    "networkmanager_keys",
    "parse_ifupdown",
    "parse_ini_entries",
    "parse_udev_rules",
]
