"""Keep the passwords some fstab and crypttab lines carry out of a reading.

A network mount can name its credentials inline: mount.cifs takes ``password=`` (a comma inside
the password is written doubled, ``,,``) and ``username=user%password``, curlftpfs takes
``user=name:password``, and a URL source can carry ``scheme://user:password@host``. ``/etc/fstab``
is world-readable on the machine, but a reading travels further (a comparison, a bug report), so
the password is replaced before a row is built and nothing downstream ever holds it. The option
name, the user name and everything else on the line stay, because they are what a comparison of
two machines needs.

Contents:
    * :data:`REDACTED` - the text that stands where a password was.
    * :func:`redact_options` - an options field with every password replaced.
    * :func:`redact_spec` - a source field with a URL's password replaced.
"""

from __future__ import annotations

import re
from typing import Final

#: The text that stands where a password was.
REDACTED: Final = "<redacted>"

#: Option names whose whole value is a password, compared case-insensitively.
_SECRET_KEYS: Final = frozenset({"password", "password2", "pass", "passwd", "pwd", "secret"})
#: Option names whose value is a user name that may carry a password after ``%`` or ``:``.
_USER_KEYS: Final = frozenset({"user", "username"})
_USER_PASSWORD_SEPARATORS: Final = ("%", ":")
_URL_PASSWORD: Final = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://[^/@:]*):[^/@]*@")


def _secret_end(options: str, start: int) -> int:
    """Where a password value ends: at the first single comma; ``,,`` is a comma inside it."""
    index = start
    while index < len(options):
        if options[index] != ",":
            index += 1
        elif options[index + 1 : index + 2] == ",":
            index += 2
        else:
            return index
    return index


def _user_value(value: str) -> str:
    for separator in _USER_PASSWORD_SEPARATORS:
        name, found, _ = value.partition(separator)
        if found:
            return f"{name}{separator}{REDACTED}"
    return value


def _option(options: str, start: int) -> tuple[str, int]:
    """Return the option at ``start``, redacted, and the index of the comma that ends it."""
    comma = options.find(",", start)
    plain_end = len(options) if comma == -1 else comma
    equals = options.find("=", start, plain_end)
    if equals == -1:
        return options[start:plain_end], plain_end
    key = options[start:equals]
    if key.lower() in _SECRET_KEYS:
        return f"{key}={REDACTED}", _secret_end(options, equals + 1)
    value = options[equals + 1 : plain_end]
    if key.lower() in _USER_KEYS:
        value = _user_value(value)
    return f"{key}={value}", plain_end


def redact_options(options: str) -> str:
    """Return a comma-separated options field with every password replaced.

    Examples:
        >>> redact_options("username=alice,password=a,,b,uid=0")
        'username=alice,password=<redacted>,uid=0'
        >>> redact_options("username=alice%pw,noauto")
        'username=alice%<redacted>,noauto'
        >>> redact_options("defaults")
        'defaults'
    """
    parts: list[str] = []
    index = 0
    while index <= len(options):
        part, end = _option(options, index)
        parts.append(part)
        index = end + 1
    return ",".join(parts)


def redact_spec(spec: str) -> str:
    """Return a source field with the password of a ``scheme://user:password@`` URL replaced.

    Examples:
        >>> redact_spec("ftp://bob:pw@ftp.example.test/")
        'ftp://bob:<redacted>@ftp.example.test/'
        >>> redact_spec("//server/share")
        '//server/share'
    """
    return _URL_PASSWORD.sub(rf"\1:{REDACTED}@", spec)


__all__ = ["REDACTED", "redact_options", "redact_spec"]
