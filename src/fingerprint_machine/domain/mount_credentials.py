"""Keep the passwords some fstab and crypttab lines carry out of a reading.

A mount can name its credentials inline, in these forms:

    * a login in the source, with a scheme (``ftp://user:password@host``), behind ``//``
      (``//user:password@server/share``) or bare (``user:password@host``), each also behind the old
      FUSE prefix (``curlftpfs#...``);
    * an option whose name says so (``password=``, ``pwd=``, ``secret=``, ``token=``), also one
      nested in another option's value (ecryptfs ``key=passphrase:passphrase_passwd=``, the
      ``pin-value=`` of a pkcs11 URI);
    * a user name that carries the password (mount.cifs ``username=user%password``, curlftpfs
      ``user=name:password``);
    * a login inside an option's value (``proxy=http://user:password@host``).

A comma inside a password is written doubled (``,,``). ``/etc/fstab`` is world-readable on the
machine, but a reading travels further (a comparison, a bug report), so the password is replaced
before a row is built and nothing downstream ever holds it. The option name, the user name and the
other options and fields of the line stay, because they are what a comparison of two machines
needs. What follows a password inside its own option goes with it: where a password ends is not
always certain, and a wrong guess would show the rest of it.

Some lines read both ways: ``nas:/export@snap`` is a path on a host or a login whose password
starts with ``/``. They are redacted, since showing too little is the safe way to be wrong. Three
forms stay readable: a tag (``LABEL=a:b@c``), a host in brackets (``[fe80::1]:/export@snap``) and
sshfs's ``user@host:/path``, which is everyday.

Contents:
    * :data:`REDACTED` - the text that stands where a password was.
    * :func:`redact_options` - an options field with every password replaced.
    * :func:`redact_spec` - a source field with every password replaced.
"""

from __future__ import annotations

import re
from typing import Final

#: The text that stands where a password was.
REDACTED: Final = "<redacted>"

#: Parts of a name that mark its whole value as a password (password=, pass=, passwd=, password2=,
#: proxy_pass=, pwd=, secret=, pin-value=), compared case-insensitively. A pattern, not a list:
#: filesystems add their own credential options, and an unknown one must be redacted too.
_SECRET_NAME_PARTS: Final = ("pass", "pwd", "secret", "pin-value", "pin_value")
#: An ending, not a part: systemd's token-timeout= is an ordinary option.
_CREDENTIAL_ENDING: Final = "token"
#: In a pkcs11 URI the bare ``token=`` attribute is the label of the card, not a credential.
_PKCS11: Final = "pkcs11:"
#: Endings of a name whose value is a user name that may carry a password after ``%`` (mount.cifs)
#: or ``:`` (curlftpfs user= and proxy_user=).
_USER_NAME_ENDINGS: Final = ("user", "username")
_USER_SEPARATOR: Final = re.compile(r"[%:]")
#: ``name=``, at the start or after a character that separates names inside a value. The lookbehind
#: holds the complete class, so a name is tried once and not from each of its characters.
_NAME: Final = re.compile(r"(?<![^=,:;?&])([^=,:;?&]+)=")
#: One option: up to the first single comma; ``,,`` is a comma inside a value.
_OPTION: Final = re.compile(r"(?:[^,]|,,)*")

#: The user part of a login up to its ``:``, looked for only in front of the last ``@``. The user
#: name may itself hold ``@`` (an e-mail address as login). A scheme counts at the start only: a
#: ``://`` further on may stand inside the password (``bob:a://b:c@host``).
_URL_USER: Final = re.compile(r"(?:[A-Za-z0-9_.+-]*#)?[A-Za-z][A-Za-z0-9+.-]*://[^/:]*:")
_BARE_USER: Final = re.compile(r"(?:[A-Za-z0-9_.+-]*#)?(?://)?[^/:]*:")
#: An address inside text that is no login itself (``/pub?next=ftp://user:password@host``).
_INNER_URL_USER: Final = re.compile(r"://[^/:]*:")
#: Text that is no login although a ``:`` stands in front of an ``@``: a tag, a host in brackets,
#: and sshfs's ``user@host:/path``.
_NO_LOGIN: Final = re.compile(
    r"(?:UUID|LABEL|PARTUUID|PARTLABEL|ID)="
    r"|(?:sshfs#)?(?:[^/:#]*@)?\[[0-9A-Fa-f:.]+(?:%[\w.-]+)?\]:/"
    # The host holds no "@": without that, each "@" of a long text would be read to the text's end.
    r"|(?:sshfs#)?[^/:#]*@[^/:@]*:/"
)


def _redact_login(text: str) -> str:
    """Replace the password of a ``user:password@`` login; it runs to the LAST ``@``.

    The password may itself hold ``@`` or ``/``, so a path holding ``@`` can be cut too.
    """
    head, at, tail = text.rpartition("@")
    if not at:
        return text
    user = _URL_USER.match(head)
    if user is None and not _NO_LOGIN.match(text):
        user = _BARE_USER.match(head)
    if user is None:
        user = _INNER_URL_USER.search(head)
    return text if user is None else f"{head[: user.end()]}{REDACTED}@{tail}"


def _is_secret(name: str, *, in_pkcs11: bool) -> bool:
    if any(part in name for part in _SECRET_NAME_PARTS):
        return True
    return name.endswith(_CREDENTIAL_ENDING) and not (in_pkcs11 and name == _CREDENTIAL_ENDING)


def _password_start(text: str) -> int | None:
    """Where the first password behind a name starts: after ``password=``, or after ``user=name:``.

    The earliest start wins: a name that ends behind it is text inside the password.
    """
    pkcs11 = text.lower().find(_PKCS11)
    user_password: int | None = None
    users_done = False
    for match in _NAME.finditer(text):
        if user_password is not None and match.end() > user_password:
            return user_password
        name = match.group(1).strip().lower()
        if _is_secret(name, in_pkcs11=0 <= pkcs11 < match.start()):
            return match.end()
        # The first user name's search covers the text after every later one as well.
        if not users_done and name.endswith(_USER_NAME_ENDINGS):
            separator = _USER_SEPARATOR.search(text, match.end())
            user_password = None if separator is None else separator.end()
            users_done = True
    return user_password


def _redact_named(text: str) -> str:
    """Replace everything behind the first name that marks a password.

    What follows the password stays unknown, so nothing behind it is shown: a guess where it ends
    would show the rest of a password that holds the guessed character.
    """
    start = _password_start(text)
    return text if start is None else f"{text[:start]}{REDACTED}"


def _redact_option(option: str) -> str:
    # The login first: it needs the "@" behind the password, which the name's cut removes.
    name, equals, value = option.partition("=")
    # A ":" in front of the "=" means the "=" may stand inside a login's password.
    whole = _redact_login(option) if ":" in name else option
    return _redact_named(f"{name}{equals}{_redact_login(value)}" if whole == option else whole)


def redact_options(options: str) -> str:
    """Return a comma-separated options field with every password replaced.

    Examples:
        >>> redact_options("username=alice,password=a,,b,uid=0")
        'username=alice,password=<redacted>,uid=0'
        >>> redact_options("username=alice%pw,,x,noauto")
        'username=alice%<redacted>,noauto'
        >>> redact_options("proxy=http://bob:pw@proxy.example.test:3128,ro")
        'proxy=http://bob:<redacted>@proxy.example.test:3128,ro'
        >>> redact_options("defaults")
        'defaults'
    """
    parts: list[str] = []
    index = 0
    while index <= len(options):
        match = _OPTION.match(options, index)
        end = len(options) if match is None else match.end()
        parts.append(_redact_option(options[index:end]))
        index = end + 1
    return ",".join(parts)


def redact_spec(spec: str) -> str:
    """Return a source field with every password replaced.

    Examples:
        >>> redact_spec("ftp://bob:pw@ftp.example.test/")
        'ftp://bob:<redacted>@ftp.example.test/'
        >>> redact_spec("ftp://bob@example.test:pw@ftp.example.test/")
        'ftp://bob@example.test:<redacted>@ftp.example.test/'
        >>> redact_spec("curlftpfs#bob:pw@ftp.example.test")
        'curlftpfs#bob:<redacted>@ftp.example.test'
        >>> redact_spec("bob@files.example.test:/srv/data")
        'bob@files.example.test:/srv/data'
        >>> redact_spec("//server/share")
        '//server/share'
    """
    return _redact_named(_redact_login(spec))


__all__ = ["REDACTED", "redact_options", "redact_spec"]
