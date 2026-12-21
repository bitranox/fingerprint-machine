"""Read the network configuration that binds a NIC by MAC address or name.

Contents:
    * :func:`read_naming_rules` - ``network.naming_rules``, the udev rules that do.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from ..domain.net_config import UdevRule, parse_udev_rules
from .guard import guarded
from .linux_files import optional_dir

if TYPE_CHECKING:
    from ..domain.json_types import JsonValue
    from .machine_ports import LinuxSource

#: The admin's rules and the runtime ones. /usr/lib/udev/rules.d is left out: its vendor rules
#: match on properties and globs, never on one machine's literal MAC address.
_RULE_DIRS: Final = ("/etc/udev/rules.d", "/run/udev/rules.d")


def _rules(src: LinuxSource, path: str) -> list[JsonValue]:
    # A rules file linked to /dev/null (a masked vendor rule) reads as empty and adds nothing.
    rules = parse_udev_rules(src.read_text(path))
    return [rule.as_json(path) for rule in rules if not isinstance(rule, UdevRule) or rule.binds()]


def _file_rows(src: LinuxSource, path: str) -> list[JsonValue]:
    rows = guarded(lambda: _rules(src, path))
    if isinstance(rows, list):
        return rows
    return [{"file": path, **rows} if isinstance(rows, dict) else rows]


def read_naming_rules(src: LinuxSource) -> JsonValue:
    """Return each udev rule that matches a MAC address or names an interface, file by file."""
    rows: list[JsonValue] = []
    for directory in _RULE_DIRS:
        for name in optional_dir(src, directory):
            if name.endswith(".rules"):
                rows.extend(_file_rows(src, f"{directory}/{name}"))
    return rows


__all__ = ["read_naming_rules"]
