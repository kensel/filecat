"""neterrors: which errors say a share or server is down, and enrich giving
up on hosts and roots that fail for credential or network reasons."""
from __future__ import annotations

import errno
import os

import pytest

import filecat.scan
from filecat import cloudfiles, enrich as enrich_mod, neterrors, record
from filecat.backends.memory import MemoryBackend
from filecat.dupes_cmd import find_duplicates
from filecat.enrich import enrich
from filecat.options import ScanOptions
from filecat.record import join_root


class _WinErr(OSError):
    """An OSError carrying a Windows code on any platform."""

    def __init__(self, code: int, message: str = "failed", path: str | None = None) -> None:
        super().__init__(errno.EINVAL, message, path)
        self._code = code

    @property
    def winerror(self) -> int:
        return self._code

    def __str__(self) -> str:
        return f"[WinError {self._code}] {self.strerror}"


# --- classify ---------------------------------------------------------------------

@pytest.mark.parametrize("code", [1326, 1219, 86, 1909, 1330])
def test_credential_codes(code):
    assert neterrors.classify(_WinErr(code)) == neterrors.CREDENTIAL


@pytest.mark.parametrize("code", [53, 64, 67, 59, 1231])
def test_network_codes(code):
    assert neterrors.classify(_WinErr(code)) == neterrors.NETWORK


def test_access_denied_is_per_file():
    assert neterrors.classify(_WinErr(5)) == neterrors.DENIED
    assert neterrors.classify(PermissionError(errno.EACCES, "denied")) == neterrors.DENIED
    assert neterrors.classify(PermissionError("denied")) == neterrors.DENIED


def test_other_errors_are_unclassified():
    assert neterrors.classify(FileNotFoundError(errno.ENOENT, "gone")) is None
    assert neterrors.classify(_WinErr(2)) is None
    assert neterrors.classify(OSError(errno.EIO, "io")) is None
    assert neterrors.classify(None) is None


def test_posix_network_errno():
    assert neterrors.classify(OSError(errno.EHOSTUNREACH, "no route")) == neterrors.NETWORK
    assert neterrors.classify(OSError(errno.ETIMEDOUT, "timed out")) == neterrors.NETWORK


def test_classify_reads_stored_messages():
    """add_error keeps text only: the Windows code is read back from it."""
    assert neterrors.classify("OSError: [WinError 1326] The user name or password is incorrect: "
                              "'\\\\nas\\x\\f'") == neterrors.CREDENTIAL
    assert neterrors.classify("PermissionError: [WinError 5] Access is denied") == neterrors.DENIED
    assert neterrors.classify(f"OSError: [Errno {errno.ECONNRESET}] reset") == neterrors.NETWORK
    assert neterrors.classify("OSError: [Errno 22] Invalid argument") is None


def test_host_of():
    assert neterrors.host_of("\\\\NAS01\\Backup\\x") == "nas01"
    assert neterrors.host_of("//nas01/share") == "nas01"
    assert neterrors.host_of("\\\\?\\UNC\\nas01\\share\\f") == "nas01"
    assert neterrors.host_of("\\\\?\\C:\\x") is None
    assert neterrors.host_of("C:\\data") is None
    assert neterrors.host_of("/mnt/data") is None


def test_describe_shows_the_windows_code():
    text = neterrors.describe(_WinErr(1326, "The user name or password is incorrect", "\\\\h\\s\\f"))
    assert text.startswith("[WinError 1326] The user name or password is incorrect")


@pytest.mark.skipif(os.name != "nt", reason="the C runtime's EINVAL is a Windows matter")
def test_explain_recovers_the_code_open_hid(tmp_path):
    """open() of a bad path reports EINVAL; CreateFileW gives the real code."""
    bad = str(tmp_path / "no such dir" / "f")
    exc = neterrors.explain(OSError(errno.EINVAL, "Invalid argument"), bad)
    assert exc.winerror == 3        # ERROR_PATH_NOT_FOUND, not "[Errno 22]"
    assert "[WinError 3]" in neterrors.describe(OSError(errno.EINVAL, "Invalid argument"), bad)


# --- Breaker -----------------------------------------------------------------------

def test_breaker_trips_after_consecutive_failures_and_resets_on_success():
    b = neterrors.Breaker(3)
    for _ in range(2):
        assert b.failure("r", "h", neterrors.NETWORK, "x")
    b.success("r")
    for _ in range(2):
        b.failure("r", "h", neterrors.NETWORK, "x")
    assert b.root_down("r") is None
    b.failure("r", "h", neterrors.NETWORK, "x")
    assert b.root_down("r") and b.host_down("h") is None   # network: the root only


def test_breaker_ignores_access_denied():
    b = neterrors.Breaker(2)
    for _ in range(10):
        assert not b.failure("r", "h", neterrors.DENIED, "denied")
    assert b.root_down("r") is None


def test_breaker_credential_trip_marks_the_host():
    b = neterrors.Breaker(2)
    b.failure("r", "h", neterrors.CREDENTIAL, "1326")
    b.failure("r", "h", neterrors.CREDENTIAL, "1326")
    assert b.root_down("r") and b.host_down("h") == "1326"


# --- enrich ------------------------------------------------------------------------

class _NoIdent:
    def by_name(self, *a):
        return None

    def close(self):
        pass


def _measure_stub(root, rel_path, abs_path, st, options, identifier):
    doc = record.new_document(root, rel_path, kind="text", size=st.st_size,
                              mtime_ns=st.st_mtime_ns, ctime_ns=st.st_mtime_ns)
    doc["probe"] = {"format": "text"}
    return doc


class _Shares:
    """Stands in for os.stat over SMB: `fail` maps a path (or a root, for
    everything under it) to the error it raises, or to a callable that
    returns one or None."""

    def __init__(self, real: str) -> None:
        self.real = os.stat(real)
        self.fail: dict[str, object] = {}
        self.calls: list[str] = []

    def __call__(self, path: str):
        self.calls.append(path)
        for key in (path, *[k for k in self.fail if path.startswith(k + "\\")]):
            if key in self.fail:
                err = self.fail[key]
                err = err(path) if callable(err) and not isinstance(err, BaseException) else err
                if err is not None:
                    raise err
        return self.real


def _setup(tmp_path, monkeypatch, roots: dict[str, int]):
    real = tmp_path / "f.txt"
    real.write_bytes(b"hello")
    st = os.stat(real)
    backend = MemoryBackend()
    for root, n in roots.items():
        for i in range(n):
            doc = record.new_document(root, f"f{i:03}.txt", kind="text", size=st.st_size,
                                      mtime_ns=st.st_mtime_ns, ctime_ns=st.st_mtime_ns)
            backend.put(doc)
    shares = _Shares(str(real))
    monkeypatch.setattr(enrich_mod, "_stat", shares)
    monkeypatch.setattr(cloudfiles, "file_attributes", lambda p: None)
    monkeypatch.setattr(filecat.scan, "measure_file", _measure_stub)
    return backend, shares


def _run(backend, **kw):
    return enrich(backend, ScanOptions(workers=1), stages={"probe"}, identifier=_NoIdent(), **kw)


def test_credential_error_on_one_share_skips_the_hosts_other_shares(tmp_path, monkeypatch):
    # any case: one server ("SRV1" sorts first, so it is the one tried)
    a, b, c, other = "\\\\SRV1.invalid\\a", "\\\\srv1.invalid\\b", "\\\\srv1.invalid\\c", "\\\\srv2.invalid\\x"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 2, b: 2, c: 2, other: 2})
    shares.fail[a] = _WinErr(1326, "The user name or password is incorrect")
    stats = _run(backend)
    # b and c were never tried: a credential error holds for the whole server
    assert not any(p.startswith((b, c)) for p in shares.calls)
    assert stats.skipped_hosts["srv1.invalid"][1] == [a, b, c]
    assert "[WinError 1326]" in stats.skipped_hosts["srv1.invalid"][0]
    assert stats.skipped_roots == {}
    assert stats.measured == 2      # srv2's files
    for root in (a, b, c):
        assert all("errors" not in d for d in backend.list(root=root))


def test_network_error_on_a_share_skips_that_share_only(tmp_path, monkeypatch):
    a, b = "\\\\srv1.invalid\\gone", "\\\\srv1.invalid\\b"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 2, b: 2})
    shares.fail[a] = _WinErr(67, "The network name cannot be found")
    stats = _run(backend)
    assert list(stats.skipped_roots) == [a] and "[WinError 67]" in stats.skipped_roots[a]
    assert stats.skipped_hosts == {} and stats.measured == 2


def test_root_given_up_after_consecutive_network_errors(tmp_path, monkeypatch):
    a, b = "\\\\srv1.invalid\\a", "\\\\srv1.invalid\\b"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 10, b: 2})
    # the root itself answers; from the fourth file on, the session is gone
    files = [join_root(a, f"f{i:03}.txt") for i in range(3, 10)]
    for f in files:
        shares.fail[f] = _WinErr(64, "The specified network name is no longer available")
    stats = _run(backend)
    assert stats.measured == 3 + 2
    assert stats.net_errors == 3                    # the three that tripped it
    assert "[WinError 64]" in stats.stopped_roots[a]
    assert stats.left_unread[a] == 4                # not even stat'ed
    assert not any(p in shares.calls for p in files[3:])
    assert stats.missing == 0 and stats.errors == 0
    for d in backend.list(root=a):
        assert "errors" not in d                    # not recorded as missing or broken
    assert b not in stats.stopped_roots and stats.skipped_hosts == {}


def test_vanished_share_is_not_reported_as_missing_files(tmp_path, monkeypatch):
    """53 and 67 are raised as FileNotFoundError: still a network error."""
    a = "\\\\srv1.invalid\\a"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 5})

    class _Gone(FileNotFoundError):
        winerror = 53

    shares.fail.update({join_root(a, f"f{i:03}.txt"): _Gone(errno.ENOENT, "path not found") for i in range(5)})
    stats = _run(backend)
    assert stats.missing == 0 and a in stats.stopped_roots


def test_mid_run_credential_trip_skips_the_hosts_later_roots(tmp_path, monkeypatch):
    a, b = "\\\\srv1.invalid\\a", "\\\\srv1.invalid\\b"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 5, b: 3})
    for i in range(5):
        shares.fail[join_root(a, f"f{i:03}.txt")] = _WinErr(1326, "The user name or password is incorrect")
    stats = _run(backend)
    assert a in stats.stopped_roots
    # b was checked before a gave up (the queue runs ahead), or skipped untried after:
    # either way none of its files is read
    assert not any(p.startswith(b + "\\") for p in shares.calls)
    assert stats.left_unread.get(b) == 3 or stats.skipped_hosts["srv1.invalid"][1] == [b]
    assert stats.measured == 0


def test_access_denied_never_trips_the_breaker(tmp_path, monkeypatch):
    a = "\\\\srv1.invalid\\a"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 12})
    for i in range(10):     # a changed ACL on most of the folder
        shares.fail[join_root(a, f"f{i:03}.txt")] = PermissionError(errno.EACCES, "Access is denied")
    stats = _run(backend)
    assert stats.stopped_roots == {} and stats.left_unread == {}
    assert stats.measured == 2 and stats.errors == 10
    denied = backend.get(a, "f000.txt")
    assert denied["errors"][0]["stage"] == "stat"


def test_success_resets_the_count(tmp_path, monkeypatch):
    a = "\\\\srv1.invalid\\a"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 12})
    for i in range(12):     # two bad, one good, over and over: never three in a row
        if i % 3 != 2:
            shares.fail[join_root(a, f"f{i:03}.txt")] = _WinErr(64, "network name no longer available")
    stats = _run(backend)
    assert stats.stopped_roots == {} and stats.measured == 4 and stats.net_errors == 8


def test_read_error_after_a_good_stat_counts_too(tmp_path, monkeypatch):
    """stat answers, the read fails: measure_file records it as text."""
    a = "\\\\srv1.invalid\\a"
    backend, shares = _setup(tmp_path, monkeypatch, {a: 6})

    def broken(root, rel_path, abs_path, st, options, identifier):
        doc = _measure_stub(root, rel_path, abs_path, st, options, identifier)
        record.add_error(doc, "read", _WinErr(1326, "The user name or password is incorrect"))
        return doc

    monkeypatch.setattr(filecat.scan, "measure_file", broken)
    stats = _run(backend)
    assert a in stats.stopped_roots and stats.left_unread[a] == 3 and stats.errors == 0


# --- dupes ------------------------------------------------------------------------

def test_dupes_error_text_keeps_the_windows_code(tmp_path, monkeypatch):
    import filecat.dupes_cmd as dupes_cmd
    docs = [{"root": "r", "rel_path": f"f{i}", "kind": "data", "size": 100} for i in range(2)]

    def fail(*a, **k):
        raise _WinErr(1326, "The user name or password is incorrect")

    monkeypatch.setattr(dupes_cmd, "sparse_digests", fail)
    _, errors = find_duplicates(docs, lambda root, rel: str(tmp_path / rel),
                                min_size=1, samples=3, window=16, workers=1)
    assert len(errors) == 2 and all("[WinError 1326]" in e for e in errors)
