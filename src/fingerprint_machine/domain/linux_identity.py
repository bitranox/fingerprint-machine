"""Two Linux identity values a move or a re-image can change: the hostid and the ssh host keys.

``/etc/hostid`` holds the 4 bytes glibc's ``gethostid`` returns; ZFS stamps it into every pool it
imports, so a pool moved to a machine with another hostid refuses to import without ``-f``. The
file is in host byte order, so on x86-64 (the only architecture this tool reads CPUID on) the value
is the little-endian integer, printed the way ``hostid(1)`` prints it.

An ssh host key is what every client that ever connected remembers: a new one makes them refuse
the machine as a possible impostor. The reading keeps only the key type and its SHA-256
fingerprint in the form ``ssh-keygen -lf`` prints, never the comment (often ``user@host``), and
reads public key files only.

Contents:
    * :func:`hostid_text` - the hostid as ``hostid(1)`` prints it.
    * :class:`SshHostKey` / :func:`ssh_fingerprint` - one public key line, fingerprinted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from .json_types import JsonObject

_HOSTID_BYTES: Final = 4
#: An OpenSSH public key line is ``type base64-key [comment]``.
_KEY_FIELDS: Final = 2


def hostid_text(raw: bytes) -> str:
    """Return ``/etc/hostid`` as eight lower-case hex digits, as ``hostid(1)`` prints it.

    Raises:
        ValueError: the file is not exactly 4 bytes.

    Examples:
        >>> hostid_text(bytes.fromhex("3d2c1b0a"))
        '0a1b2c3d'
        >>> hostid_text(b"abc")
        Traceback (most recent call last):
        ...
        ValueError: /etc/hostid holds 3 bytes, not 4
    """
    if len(raw) != _HOSTID_BYTES:
        raise ValueError(f"/etc/hostid holds {len(raw)} bytes, not {_HOSTID_BYTES}")
    return f"{int.from_bytes(raw, 'little'):08x}"


@dataclass(frozen=True, slots=True)
class SshHostKey:
    """One host key, reduced to its type and fingerprint."""

    type: str
    sha256: str

    def as_json(self) -> JsonObject:
        """Return the key as a reading's row."""
        return {"type": self.type, "sha256": self.sha256}


def ssh_fingerprint(line: str) -> SshHostKey:
    """Return the type and ``SHA256:`` fingerprint of an OpenSSH public key line.

    The fingerprint is unpadded base64 of the SHA-256 of the decoded key blob, as ``ssh-keygen
    -lf`` prints it. The comment after the key is dropped.

    Raises:
        ValueError: the line has no key, or its key is not base64.

    Examples:
        >>> ssh_fingerprint("ssh-ed25519 AAAA user@host").sha256
        'SHA256:cJ6AyISHokEeHuTfufIqhhSS0gxHZRUMDHlKvXD4FHw'
        >>> ssh_fingerprint("ssh-ed25519")
        Traceback (most recent call last):
        ...
        ValueError: not an OpenSSH public key line
    """
    fields = line.split()
    if len(fields) < _KEY_FIELDS:
        raise ValueError("not an OpenSSH public key line")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except binascii.Error as exc:
        raise ValueError(f"{fields[0]} key is not base64") from exc
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return SshHostKey(type=fields[0], sha256=f"SHA256:{digest}")


__all__ = ["SshHostKey", "hostid_text", "ssh_fingerprint"]
