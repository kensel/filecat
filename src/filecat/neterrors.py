"""Which OS errors say a share or its server is down, rather than one file.

`enrich` (and anything else that reads many files over SMB) uses this to
stop early: a wrong password on one share of \\\\host fails every share of
that host, since Windows keeps one set of credentials per server, and a
session that drops halfway through a root fails every file after it.

Three kinds matter:

* "credential" -- the server refused the account (1326 wrong password,
  1219 conflicting credentials, 1909 locked out ...). Host-wide.
* "network"    -- the server or share cannot be reached (53, 64, 67, 59 ...).
* "denied"     -- access denied on this file (5, EACCES). Never a sign that
  anything else is down: a changed ACL affects the files it is on.

Anything else is None: a per-file error, as before.

`explain` and `describe` recover the Windows error code where Python lost
it: open() goes through the C runtime, which maps a code it does not know
(1326 among them) to EINVAL, "[Errno 22] Invalid argument".
"""
from __future__ import annotations

import errno
import os
import re
from typing import Any

CREDENTIAL = "credential"
NETWORK = "network"
DENIED = "denied"

# Windows error codes. Credential codes hold for the whole server.
WIN_CREDENTIAL = {
    86,     # ERROR_INVALID_PASSWORD
    1219,   # ERROR_SESSION_CREDENTIAL_CONFLICT
    1326,   # ERROR_LOGON_FAILURE
    1327,   # ERROR_ACCOUNT_RESTRICTION
    1328,   # ERROR_INVALID_LOGON_HOURS
    1329,   # ERROR_INVALID_WORKSTATION
    1330,   # ERROR_PASSWORD_EXPIRED
    1331,   # ERROR_ACCOUNT_DISABLED
    1385,   # ERROR_LOGON_TYPE_NOT_GRANTED
    1793,   # ERROR_ACCOUNT_EXPIRED
    1907,   # ERROR_PASSWORD_MUST_CHANGE
    1909,   # ERROR_ACCOUNT_LOCKED_OUT
    2242,   # NERR_PasswdExpired
}
WIN_NETWORK = {
    51,     # ERROR_REM_NOT_LIST: the remote computer is not available
    53,     # ERROR_BAD_NETPATH
    59,     # ERROR_UNEXP_NET_ERR
    64,     # ERROR_NETNAME_DELETED
    67,     # ERROR_BAD_NET_NAME
    121,    # ERROR_SEM_TIMEOUT
    240,    # ERROR_VC_DISCONNECTED
    1222,   # ERROR_NO_NETWORK
    1231,   # ERROR_NETWORK_UNREACHABLE
    1232,   # ERROR_HOST_UNREACHABLE
    1236,   # ERROR_CONNECTION_ABORTED
    1311,   # ERROR_NO_LOGON_SERVERS
    2250,   # ERROR_NOT_CONNECTED
}
WIN_DENIED = {5, 1314}
POSIX_CREDENTIAL = {getattr(errno, n) for n in ("EKEYEXPIRED", "EKEYREJECTED", "EKEYREVOKED", "ENOKEY")
                    if hasattr(errno, n)}
POSIX_NETWORK = {getattr(errno, n) for n in (
    "ETIMEDOUT", "EHOSTUNREACH", "EHOSTDOWN", "ENETUNREACH", "ENETDOWN", "ENETRESET",
    "ECONNRESET", "ECONNREFUSED", "ECONNABORTED", "ESTALE", "ENOTCONN", "EREMOTEIO",
) if hasattr(errno, n)}
POSIX_DENIED = {errno.EACCES, errno.EPERM}

_WIN_RE = re.compile(r"\[WinError (\d+)\]")
_ERRNO_RE = re.compile(r"\[Errno (\d+)\]")


def classify(error: BaseException | str | None) -> str | None:
    """CREDENTIAL, NETWORK, DENIED or None, from an exception or from the
    text add_error stored for one. The Windows code wins over errno."""
    if error is None:
        return None
    if isinstance(error, BaseException):
        win = getattr(error, "winerror", None)
        number = getattr(error, "errno", None)
        if win is None and number is None and isinstance(error, PermissionError):
            return DENIED
    else:
        m = _WIN_RE.search(error)
        win = int(m.group(1)) if m else None
        m = _ERRNO_RE.search(error)
        number = int(m.group(1)) if m else None
    if win is not None:
        if win in WIN_CREDENTIAL:
            return CREDENTIAL
        if win in WIN_NETWORK:
            return NETWORK
        if win in WIN_DENIED:
            return DENIED
        return None
    if number in POSIX_DENIED:
        return DENIED
    if number in POSIX_CREDENTIAL:
        return CREDENTIAL
    if number in POSIX_NETWORK:
        return NETWORK
    return None


def host_of(path: str) -> str | None:
    """The server of a UNC path (\\\\host\\share\\..., //host/share/...),
    lower case, or None for a local path."""
    p = path.replace("/", "\\")
    if p.startswith("\\\\?\\UNC\\"):
        p = "\\\\" + p[8:]
    elif p.startswith("\\\\?\\") or p.startswith("\\\\.\\"):
        return None
    if not p.startswith("\\\\"):
        return None
    host = p[2:].split("\\", 1)[0]
    return host.lower() or None


def _win_open_error(path: str) -> OSError | None:
    """Open `path` with CreateFileW, as os.stat does, and return the error
    with its Windows code, or None if it opens (or this is not Windows)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create = k32.CreateFileW
        create.restype = wintypes.HANDLE
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                           wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        # no access rights asked: attributes only, never a download of a cloud file
        handle = create(path, 0, 7, None, 3, 0x02000000, None)    # share all, OPEN_EXISTING, BACKUP_SEMANTICS
        if handle in (None, wintypes.HANDLE(-1).value):
            code = ctypes.get_last_error()
            return OSError(None, ctypes.FormatError(code).strip(), path, code) if code else None
        k32.CloseHandle(handle)
    except Exception:
        return None
    return None


def explain(exc: BaseException, path: str | None = None) -> BaseException:
    """`exc`, or, when Python reported a Windows failure as a bare
    "[Errno 22] Invalid argument", the error with its Windows code
    found by opening `path` again."""
    if (path and isinstance(exc, OSError) and getattr(exc, "winerror", None) is None
            and exc.errno == errno.EINVAL and os.name == "nt"):
        better = _win_open_error(os.fspath(path))
        if better is not None:
            return better
    return exc


def describe(exc: BaseException, path: str | None = None) -> str:
    """The error as text, with the Windows code and message when there is one."""
    exc = explain(exc, path)
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) is not None:
        text = f"[WinError {exc.winerror}] {exc.strerror}"
        return f"{text}: {exc.filename!r}" if exc.filename else text
    return str(exc)


class Breaker:
    """Which hosts and roots to give up on, and why.

    A credential error on a root's first check marks its host: every other
    root of that host is skipped untried. During a run, `threshold`
    consecutive credential or network errors on one root stop that root
    (and, if they were credential errors, its host). Any success resets the
    count; access denied neither counts nor resets it, as it says nothing
    about the share."""

    def __init__(self, threshold: int = 3) -> None:
        import threading
        self.threshold = threshold
        self.hosts: dict[str, str] = {}             # host -> why it is down
        self.roots: dict[str, str] = {}             # root -> why it stopped mid-run
        self._streak: dict[str, int] = {}
        self._lock = threading.Lock()

    def host_down(self, host: str | None) -> str | None:
        return self.hosts.get(host) if host else None

    def root_down(self, root: str) -> str | None:
        return self.roots.get(root)

    def mark_host(self, host: str | None, why: str) -> None:
        if host:
            with self._lock:
                self.hosts.setdefault(host, why)

    def success(self, root: str) -> None:
        with self._lock:
            self._streak[root] = 0

    def failure(self, root: str, host: str | None, kind: str | None, why: str) -> bool:
        """Count one failed file; True if it was a credential or network
        error (the file says nothing about itself: leave its record alone)."""
        if kind not in (CREDENTIAL, NETWORK):
            return False
        with self._lock:
            n = self._streak.get(root, 0) + 1
            self._streak[root] = n
            if n >= self.threshold and root not in self.roots:
                self.roots[root] = f"{n} files in a row failed: {why}"
                if kind == CREDENTIAL and host:
                    self.hosts.setdefault(host, why)
        return True

