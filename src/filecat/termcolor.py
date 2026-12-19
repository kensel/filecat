"""ANSI colours for terminal reports, only where the terminal shows them.

`--color auto` (the default) colours when stdout is a terminal, NO_COLOR is
not set (https://no-color.org) and, on Windows, the console accepts virtual
terminal sequences (Windows Terminal, and conhost once they are switched on
here); FORCE_COLOR turns it on regardless. `always` and `never` decide alone.
Piped or redirected output is never coloured under `auto`, so files and
`--json` stay plain.
"""
from __future__ import annotations

import os
import sys
from typing import Any

_RESET = "\x1b[0m"
_CODES = {
    "drive": "1;96",        # bold bright cyan: the physical drive
    "part": "95",           # bright magenta: its partitions and volumes
    "copy": "35",           # magenta: a copy's volumes
    "match": "1",           # bold: an image or drive that matches
    "note": "2",            # dim
    "good": "1;92",         # bold green: imaged
    "warn": "1;93",         # bold yellow: partly / possibly
    "bad": "1;91",          # bold red: not found
}
_VERDICT = {"imaged": "good", "partly imaged": "warn", "not found": "bad"}


def _windows_vt(stream: Any) -> bool:
    """Switch the console to virtual terminal processing; False when it cannot."""
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes
        handle = msvcrt.get_osfhandle(stream.fileno())
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(mode.value & 0x0004) or bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except (OSError, ValueError, AttributeError, ImportError):
        return False


def enabled(stream: Any, mode: str | None = "auto") -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    return _windows_vt(stream) if sys.platform == "win32" else os.environ.get("TERM") != "dumb"


class Paint:
    """paint.drive(text) and so on: the text in its colour, or as it is when off."""

    def __init__(self, on: bool) -> None:
        self.on = on

    def _wrap(self, key: str, text: str) -> str:
        return f"\x1b[{_CODES[key]}m{text}{_RESET}" if self.on and text else text

    def drive(self, text: str) -> str:
        return self._wrap("drive", text)

    def part(self, text: str) -> str:
        return self._wrap("part", text)

    def copy(self, text: str) -> str:
        return self._wrap("copy", text)

    def match(self, text: str) -> str:
        return self._wrap("match", text)

    def note(self, text: str) -> str:
        return self._wrap("note", text)

    def verdict(self, text: str, verdict: str) -> str:
        return self._wrap(_VERDICT.get(verdict, "warn"), text)
