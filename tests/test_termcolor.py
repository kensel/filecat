"""Colours only where the terminal shows them."""
from __future__ import annotations

import io

from filecat import drives, termcolor


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_enabled_rules(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    assert termcolor.enabled(io.StringIO(), "always") and not termcolor.enabled(Tty(), "never")
    assert not termcolor.enabled(io.StringIO(), "auto")              # piped: plain
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert termcolor.enabled(io.StringIO(), "auto")
    monkeypatch.setenv("NO_COLOR", "1")
    assert not termcolor.enabled(Tty(), "auto")


def test_paint():
    on, off = termcolor.Paint(True), termcolor.Paint(False)
    assert off.drive("x") == "x" and on.drive("x") == "\x1b[1;96mx\x1b[0m"
    assert on.verdict("v", "imaged").startswith("\x1b[1;92m") and on.verdict("v", "not found").startswith("\x1b[1;91m")
    assert on.part("") == ""


def test_report_colours_drive_partitions_and_verdict(capsys):
    r = {"device": r"\\.\PhysicalDrive3", "model": "m", "serial": "s", "size": 1, "bus": None, "boot": False,
         "ids_from": "device", "notes": [], "partition_table": "GPT", "disk_ids": [], "verdict": "not found",
         "matches": [], "volumes": [{"location": "partition1", "unreadable": "FAT32: not listed", "copies": []}]}
    drives.print_check(r, termcolor.Paint(True))
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("\x1b[1;96m") and out[2].startswith("\x1b[1;91m") and "back it up" in out[2]
    assert out[3].startswith("\x1b[95m")
    drives.print_check(r)
    assert "\x1b[" not in capsys.readouterr().out
