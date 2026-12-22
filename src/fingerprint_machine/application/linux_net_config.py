"""Read the network configuration that binds a NIC by MAC address or name.

Contents:
    * :func:`read_naming_rules` - ``network.naming_rules``, the udev rules that do.
    * :func:`read_config_files` - ``network.config_files``, the networkd, NetworkManager, netplan
      and ifupdown files that do.
"""

from __future__ import annotations

import hashlib
from functools import partial
from typing import TYPE_CHECKING, Final

from ..domain.net_config import (
    UdevRule,
    networkd_keys,
    networkmanager_generated,
    networkmanager_keys,
    parse_ifupdown,
    parse_udev_rules,
)
from .guard import guarded
from .linux_files import optional_dir

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ..domain.json_types import JsonObject, JsonValue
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


#: networkd reads the admin's files and the runtime ones, where netplan writes what it renders.
#: /usr/lib/systemd/network is left out: its vendor files hold policies and property globs.
_NETWORKD_DIRS: Final = ("/etc/systemd/network", "/run/systemd/network")
_NETWORKD_SUFFIXES: Final = (".network", ".link", ".netdev")
#: Directories of drop-ins (systemd.network(5)): networkd merges every ``*.conf`` in one into the
#: file it is named after, so a MAC address may stand only there.
_NETWORKD_DROP_INS: Final = tuple(f"{suffix}.d" for suffix in _NETWORKD_SUFFIXES)
#: The runtime directory holds what netplan renders beside the profiles NetworkManager makes itself.
_NM_RUN_DIR: Final = "/run/NetworkManager/system-connections"
_NM_DIRS: Final = ("/etc/NetworkManager/system-connections", _NM_RUN_DIR)
_NETPLAN_DIR: Final = "/etc/netplan"
#: ifupdown's file and the directory Debian's default file sources (``source interfaces.d/*``).
_IFUPDOWN_DIR: Final = "/etc/network"
_IFUPDOWN_INCLUDES: Final = "/etc/network/interfaces.d"


def _file_row(path: str, kind: str, read: Callable[[], JsonValue]) -> JsonValue | None:
    """The file's row, None when it binds nothing; a file that cannot be read is a row too."""
    found = guarded(read)
    if isinstance(found, dict) and "error" in found:
        return {"path": path, "kind": kind, **found}
    if not found:
        return None
    return {"path": path, "kind": kind, "keys": found}


def _netplan_row(src: LinuxSource, path: str) -> JsonValue:
    found = guarded(lambda: hashlib.sha256(src.read_bytes(path)).hexdigest())
    if isinstance(found, dict):
        return {"path": path, "kind": "netplan", **found}
    return {"path": path, "kind": "netplan", "sha256": found}


def _networkd_files(src: LinuxSource, directory: str) -> Iterator[str]:
    for name in optional_dir(src, directory):
        path = f"{directory}/{name}"
        if name.endswith(_NETWORKD_SUFFIXES):
            yield path
        elif name.endswith(_NETWORKD_DROP_INS):
            # Read whether or not its main file is here: that may be a vendor file in /usr/lib.
            yield from (f"{path}/{part}" for part in optional_dir(src, path) if part.endswith(".conf"))


def _networkmanager_keys(src: LinuxSource, directory: str, name: str) -> JsonObject:
    text = src.read_text(f"{directory}/{name}")
    # A profile NetworkManager made for a device it found binds nothing: it describes that device,
    # and gets a new random UUID each time, so an unchanged machine would differ after a restart.
    if directory == _NM_RUN_DIR and networkmanager_generated(text):
        return {}
    return networkmanager_keys(text)


def _rows(src: LinuxSource) -> Iterator[JsonValue | None]:
    for directory in _NETWORKD_DIRS:
        for path in _networkd_files(src, directory):
            yield _file_row(path, "networkd", lambda path=path: networkd_keys(src.read_text(path)))
    for directory in _NM_DIRS:
        for name in optional_dir(src, directory):
            read = partial(_networkmanager_keys, src, directory, name)
            yield _file_row(f"{directory}/{name}", "networkmanager", read)
    for name in optional_dir(src, _NETPLAN_DIR):
        if name.endswith(".yaml"):
            yield _netplan_row(src, f"{_NETPLAN_DIR}/{name}")
    ifupdown = [f"{_IFUPDOWN_DIR}/interfaces"] if "interfaces" in optional_dir(src, _IFUPDOWN_DIR) else []
    ifupdown += [f"{_IFUPDOWN_INCLUDES}/{name}" for name in optional_dir(src, _IFUPDOWN_INCLUDES)]
    for path in ifupdown:
        yield _file_row(path, "ifupdown", lambda path=path: parse_ifupdown(src.read_text(path)))


def read_config_files(src: LinuxSource) -> JsonValue:
    """Return each network configuration file that binds a NIC by MAC address or name.

    networkd files, their drop-ins (each a row of its own) and NetworkManager files are recorded
    with their allowlisted keys, ifupdown's ``interfaces`` with its iface names and ``hwaddress``
    options, and each netplan YAML file by its SHA-256 only: what netplan renders lands in /run/systemd/network or /run/NetworkManager,
    which are read above. A profile NetworkManager generated for a device it found is left out:
    it describes the device and binds none. A file only root may read is recorded with its error.
    """
    return [row for row in _rows(src) if row is not None]


__all__ = ["read_config_files", "read_naming_rules"]
