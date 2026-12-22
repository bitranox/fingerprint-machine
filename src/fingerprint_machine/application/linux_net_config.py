"""Read the network configuration that binds a NIC by MAC address or name.

Contents:
    * :func:`read_naming_rules` - ``network.naming_rules``, the udev rules that do.
    * :func:`read_config_files` - ``network.config_files``, the networkd, NetworkManager, netplan
      and ifupdown files that do.

Not read, so an empty ``network.config_files`` does not say that nothing binds a NIC:

* the ``ifcfg-*`` files of RHEL (``/etc/sysconfig/network-scripts``) and SUSE
  (``/etc/sysconfig/network``), which bind by ``HWADDR=`` or ``LLADDR=``;
* what an ifupdown ``source`` or ``source-directory`` line names outside
  ``/etc/network/interfaces.d``.
"""

from __future__ import annotations

import hashlib
from functools import partial
from itertools import chain
from typing import TYPE_CHECKING, Final, NamedTuple

from ..domain.net_config import (
    UdevRule,
    networkd_keys,
    networkmanager_generated,
    networkmanager_keys,
    parse_ifupdown,
    parse_udev_rules,
)
from .guard import Refusal, ask
from .linux_files import optional_dir

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from ..domain.json_types import JsonObject, JsonValue
    from .machine_ports import LinuxSource

#: The admin's rules and the runtime ones. /usr/lib/udev/rules.d is left out: its vendor rules
#: match on properties and globs, never on one machine's literal MAC address.
_RULE_DIRS: Final = ("/etc/udev/rules.d", "/run/udev/rules.d")


class _Listed(NamedTuple):
    """One file to read, or a directory that may not be listed and why."""

    path: str
    refusal: Refusal | None = None


def _listed(src: LinuxSource, directories: Iterable[str], suffixes: tuple[str, ...] = ("",)) -> Iterator[_Listed]:
    """Yield the path of every name with one of ``suffixes``, directory by directory.

    A directory that does not exist holds nothing. One that may not be listed is yielded itself
    with its refusal, which costs only what lies in it.
    """
    for directory in directories:
        names = ask(partial(optional_dir, src, directory))
        if isinstance(names, Refusal):
            yield _Listed(directory, names)
            continue
        for name in names.value:
            if name.endswith(suffixes):
                yield _Listed(f"{directory}/{name}")


def _naming_rows(src: LinuxSource, listed: _Listed) -> list[JsonValue]:
    # A rules file linked to /dev/null (a masked vendor rule) reads as empty and adds nothing.
    rules = listed.refusal or ask(lambda: parse_udev_rules(src.read_text(listed.path)))
    if isinstance(rules, Refusal):
        return [{"file": listed.path, **rules.as_json()}]
    return [rule.as_json(listed.path) for rule in rules.value if not isinstance(rule, UdevRule) or rule.binds()]


def read_naming_rules(src: LinuxSource) -> JsonValue:
    """Return each udev rule that matches a MAC address or names an interface, file by file.

    A file that cannot be read, or a directory that may not be listed, is one row with its error.
    """
    return [row for listed in _listed(src, _RULE_DIRS, (".rules",)) for row in _naming_rows(src, listed)]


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
_IFUPDOWN_FILE: Final = f"{_IFUPDOWN_DIR}/interfaces"
_IFUPDOWN_INCLUDES: Final = "/etc/network/interfaces.d"


def _file_row(listed: _Listed, *, kind: str, keys: Callable[[str], JsonObject]) -> JsonValue | None:
    """The file's row, None when it binds nothing; a path that cannot be read is a row too."""
    found = listed.refusal or ask(lambda: keys(listed.path))
    if isinstance(found, Refusal):
        return {"path": listed.path, "kind": kind, **found.as_json()}
    if not found.value:
        return None
    return {"path": listed.path, "kind": kind, "keys": found.value}


def _networkd_files(src: LinuxSource) -> Iterator[_Listed]:
    for listed in _listed(src, _NETWORKD_DIRS, _NETWORKD_SUFFIXES + _NETWORKD_DROP_INS):
        if listed.path.endswith(_NETWORKD_DROP_INS):
            # Read whether or not its main file is here: that may be a vendor file in /usr/lib.
            yield from _listed(src, (listed.path,), (".conf",))
        else:
            yield listed


def _networkd_rows(src: LinuxSource) -> Iterator[JsonValue | None]:
    for listed in _networkd_files(src):
        yield _file_row(listed, kind="networkd", keys=lambda path: networkd_keys(src.read_text(path)))


def _networkmanager_keys(src: LinuxSource, path: str) -> JsonObject:
    text = src.read_text(path)
    # A profile NetworkManager made for a device it found binds nothing: it describes that device,
    # and gets a new random UUID each time, so an unchanged machine would differ after a restart.
    if path.startswith(f"{_NM_RUN_DIR}/") and networkmanager_generated(text):
        return {}
    return networkmanager_keys(text)


def _networkmanager_rows(src: LinuxSource) -> Iterator[JsonValue | None]:
    for listed in _listed(src, _NM_DIRS):
        yield _file_row(listed, kind="networkmanager", keys=partial(_networkmanager_keys, src))


def _netplan_row(src: LinuxSource, listed: _Listed) -> JsonValue:
    found = listed.refusal or ask(lambda: hashlib.sha256(src.read_bytes(listed.path)).hexdigest())
    outcome: JsonObject = found.as_json() if isinstance(found, Refusal) else {"sha256": found.value}
    return {"path": listed.path, "kind": "netplan", **outcome}


def _netplan_rows(src: LinuxSource) -> Iterator[JsonValue]:
    for listed in _listed(src, (_NETPLAN_DIR,), (".yaml",)):
        yield _netplan_row(src, listed)


def _ifupdown_rows(src: LinuxSource) -> Iterator[JsonValue | None]:
    for listed in _listed(src, (_IFUPDOWN_DIR, _IFUPDOWN_INCLUDES)):
        # /etc/network also holds scripts and options; only its ``interfaces`` configures a NIC.
        if listed.refusal or listed.path == _IFUPDOWN_FILE or listed.path.startswith(f"{_IFUPDOWN_INCLUDES}/"):
            yield _file_row(listed, kind="ifupdown", keys=lambda path: parse_ifupdown(src.read_text(path)))


def read_config_files(src: LinuxSource) -> JsonValue:
    """Return each network configuration file that binds a NIC by MAC address or name.

    networkd files, their drop-ins (each a row of its own) and NetworkManager files are recorded
    with their allowlisted keys, ifupdown's ``interfaces`` with its iface names and ``hwaddress``
    options, and each netplan YAML file by its SHA-256 only: what netplan renders lands in
    /run/systemd/network or /run/NetworkManager, which are read above. A profile NetworkManager
    generated for a device it found is left out: it describes the device and binds none. A file
    only root may read, or a directory only root may list, is recorded with its error.
    """
    rows = chain(_networkd_rows(src), _networkmanager_rows(src), _netplan_rows(src), _ifupdown_rows(src))
    return [row for row in rows if row is not None]


__all__ = ["read_config_files", "read_naming_rules"]
