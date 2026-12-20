#!/usr/bin/env python3
"""Deterministic in-flight space reclamation helper for inflight-space-claim.

Stdlib-only Python 3.10+ CLI implementing:
- SQLite authoritative ledger (WAL, synchronous=FULL) outside scratch roots
- Non-inferential ownership: exclusive file/dir allocation, helper-registered
  child files (--parent), and custody-locked run-producer execution (no adopt)
- Descriptor-relative O_NOFOLLOW traversal from trusted canonical roots,
  mount-crossing & hardlink guards, protected-descendant checks
- Three-state HandleProbe (ACTIVE / CLEAR_IN_SCOPE / UNKNOWN; fail-closed)
- Atomic kernel no-overwrite rename (macOS renameatx_np RENAME_EXCL, Linux
  renameat2 RENAME_NOREPLACE) for quarantine and restore
- Centralized rolling N-checkpoint retention with coverage revocation on drift,
  dependency chains, artifact-bound verification receipts, protected unfreeze/unpin
- Read-only historical discovery (strictly Tier 2; incomplete scopes blocked)
- Independent asymmetric public-key approval verification (OpenSSL) with
  one-shot nonce consumption and full stored-plan digest verification
- Complete write-ahead INTENT/DONE/FAILED journal (including container rmdir)
  and fail-closed crash reconciliation
- Per-filesystem accounting with signed free-space deltas & pressure hysteresis
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import ctypes
import dataclasses
import datetime as dt
import errno
try:
    import fcntl
except ImportError:  # non-POSIX (e.g., Windows)
    fcntl = None  # type: ignore[assignment]
import fnmatch
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from enum import Enum
from typing import Any, Callable, Iterator, Protocol

SCHEMA_VERSION = 2
POLICY_VERSION = "2.0.0"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INVALID_ARGS = 2
EXIT_BLOCKED = 3
EXIT_APPROVAL = 4
EXIT_PARTIAL = 5

GIB = 1024 ** 3
DEFAULT_OPERATOR_PUBKEY_PATH = "/etc/inflight-space-claim/operator_pubkey.pem"
DARWIN_RENAME_EXCL = 0x00000004
LINUX_RENAME_NOREPLACE = 1
AT_FDCWD = -100

DISALLOWED_ISSUERS = frozenset({
    "",
    "agent",
    "self",
    "auto",
    "assistant",
    "ai",
    "llm",
    "codex",
    "antigravity",
    "hermes",
    "claude",
    "gpt",
    "gemini",
})

ALLOWED_CLASSES = ("scratch", "intermediate", "staging", "checkpoint")
ALLOWED_EVENT_OPS = (
    "write-start",
    "seal",
    "lease-acquire",
    "lease-release",
    "verify",
    "consume",
    "pin",
    "unpin",
    "freeze",
    "unfreeze",
    "fail-stage",
    "depend",
)


class ProbeStatus(str, Enum):
    ACTIVE = "ACTIVE"
    CLEAR_IN_SCOPE = "CLEAR_IN_SCOPE"
    UNKNOWN = "UNKNOWN"


@dataclasses.dataclass(frozen=True)
class ProbeResult:
    status: ProbeStatus
    reason_code: str
    details: str
    observed_pids: tuple[int, ...] = ()
    scope_notes: str = ""


class HandleProbe(Protocol):
    def inspect(self, paths: list[str], *, is_dir: bool) -> ProbeResult:
        ...


class MountChecker(Protocol):
    def is_submount(self, path: str, root: str) -> bool:
        ...

    def available(self) -> tuple[bool, str]:
        ...


class ApprovalVerifier(Protocol):
    def is_configured(self) -> tuple[bool, str]:
        ...

    def verify_signature(self, payload_bytes: bytes, token: dict[str, Any]) -> tuple[bool, str, str]:
        ...


class ReclaimError(Exception):
    def __init__(
        self,
        message: str,
        *,
        exit_code: int = EXIT_ERROR,
        reason_code: str = "operational_error",
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.reason_code = reason_code
        self.extra = extra or {}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso_utc(raw: str) -> dt.datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(dt.timezone.utc)


def parse_size(raw: str) -> int:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGT]?i?B|B)?\s*", raw, re.IGNORECASE)
    if not m:
        raise ReclaimError(f"invalid size specification: {raw!r}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_size")
    value = float(m.group(1))
    unit = (m.group(2) or "B").lower()
    factors = {
        "b": 1,
        "kb": 1000,
        "mb": 1000 ** 2,
        "gb": 1000 ** 3,
        "tb": 1000 ** 4,
        "kib": 1024,
        "mib": 1024 ** 2,
        "gib": 1024 ** 3,
        "tib": 1024 ** 4,
    }
    return int(value * factors[unit])


def parse_duration_seconds(raw: str) -> float:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd])\s*", raw, re.IGNORECASE)
    if not m:
        raise ReclaimError(f"invalid duration specification: {raw!r}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_duration")
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return val * mult


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
    return "sha256:" + h.hexdigest()


def sha256_file_nofollow(parent_fd: int, name: str) -> tuple[str, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReclaimError(f"non-regular file rejected: {name}", exit_code=EXIT_BLOCKED, reason_code="special_file_rejected")
        return sha256_fd(fd), st
    finally:
        os.close(fd)


def get_birthtime_ns(st: os.stat_result) -> int | None:
    bt = getattr(st, "st_birthtime", None)
    if bt is None:
        return None
    return int(round(bt * 1_000_000_000))


def validate_safe_name(name: str, field_name: str = "name") -> str:
    if not name or name in {".", ".."}:
        raise ReclaimError(f"invalid {field_name}: {name!r}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_name")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ReclaimError(f"path separators or NUL not allowed in {field_name}: {name!r}", exit_code=EXIT_BLOCKED, reason_code="path_escape_rejected")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise ReclaimError(f"unsafe characters in {field_name}: {name!r}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_name")
    return name


def validate_relpath(relpath: str) -> list[str]:
    if not relpath or relpath == ".":
        return []
    if relpath.startswith("/") or relpath.startswith("\\") or "\x00" in relpath or "\\" in relpath:
        raise ReclaimError(f"invalid relpath: {relpath!r}", exit_code=EXIT_BLOCKED, reason_code="path_escape_rejected")
    parts = relpath.split("/")
    for p in parts:
        if not p or p in {".", ".."}:
            raise ReclaimError(f"unsafe relpath segment: {relpath!r}", exit_code=EXIT_BLOCKED, reason_code="path_escape_rejected")
    return parts


def is_within(path: str, parent: str) -> bool:
    p = os.path.normpath(path)
    base = os.path.normpath(parent)
    try:
        return os.path.commonpath([p, base]) == base
    except ValueError:
        return False


def statvfs_snapshot(path: str) -> tuple[int, int]:
    """Return (st_dev, available_bytes) for the filesystem containing `path`."""
    probe = path
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    st = os.lstat(probe)
    sv = os.statvfs(probe)
    return int(st.st_dev), int(sv.f_bavail * sv.f_frsize)


def statvfs_available_bytes(path: str) -> int:
    _, avail = statvfs_snapshot(path)
    return avail


def _atomic_rename_support() -> tuple[bool, str]:
    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            if hasattr(libc, "renameatx_np"):
                return True, "darwin_renameatx_np_RENAME_EXCL"
            return False, "darwin_renameatx_np_missing"
        except OSError as exc:
            return False, f"libc_load_error:{exc}"
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            if hasattr(libc, "renameat2"):
                return True, "linux_renameat2_RENAME_NOREPLACE"
            return False, "linux_renameat2_missing"
        except OSError as exc:
            return False, f"libc_load_error:{exc}"
    return False, f"unsupported_platform:{sys.platform}"


def _atomic_rename_noreplace(src_dir_fd: int, src_name: str, dst_dir_fd: int, dst_name: str) -> None:
    """Kernel-atomic no-overwrite rename using dir_fds."""
    src_b = os.fsencode(src_name)
    dst_b = os.fsencode(dst_name)
    if sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameatx_np
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = fn(src_dir_fd, src_b, dst_dir_fd, dst_b, DARWIN_RENAME_EXCL)
        if rc != 0:
            err = ctypes.get_errno() or errno.EIO
            raise OSError(err, os.strerror(err))
        return
    if sys.platform.startswith("linux"):
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = fn(src_dir_fd, src_b, dst_dir_fd, dst_b, LINUX_RENAME_NOREPLACE)
        if rc != 0:
            err = ctypes.get_errno() or errno.EIO
            raise OSError(err, os.strerror(err))
        return
    raise OSError(errno.ENOTSUP, "atomic no-overwrite rename unsupported on this platform")


@contextlib.contextmanager
def _run_custody_lock(state_dir: str) -> Iterator[None]:
    """Exclusive non-blocking flock protecting helper namespace operations."""
    if os.name != "posix" or fcntl is None:
        raise ReclaimError("exclusive flock custody unsupported on non-POSIX host", exit_code=EXIT_BLOCKED, reason_code="platform_capability_unsupported")
    lock_path = os.path.join(state_dir, "run.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ReclaimError("another reclaim operation holds custody lock", exit_code=EXIT_BLOCKED, reason_code="namespace_custody_busy") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


class SystemMountChecker:
    """Fail-closed platform-native mount table inspection catching bind mounts."""

    def __init__(self) -> None:
        self._available = False
        self._error = ""
        self._mounts: set[str] = set()
        self._load()

    def _parse_darwin_mount_output(self, text: str) -> tuple[bool, set[str], str]:
        mounts: set[str] = set()
        nonempty = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            nonempty += 1
            m = re.match(r"^.+? on (.+) \([^)]*\)$", stripped)
            if not m:
                return False, set(), "mount_output_unparseable"
            mounts.add(os.path.realpath(m.group(1)))
        if nonempty == 0 or "/" not in mounts:
            return False, set(), "mount_output_incomplete"
        return True, mounts, ""

    def _parse_linux_mountinfo(self, text: str) -> tuple[bool, set[str], str]:
        mounts: set[str] = set()
        nonempty = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            nonempty += 1
            fields = stripped.split()
            if len(fields) < 6 or "-" not in fields:
                return False, set(), "mountinfo_unparseable"
            mp = fields[4].replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
            if not mp.startswith("/"):
                return False, set(), "mountinfo_invalid_mountpoint"
            mounts.add(os.path.realpath(mp))
        if nonempty == 0 or "/" not in mounts:
            return False, set(), "mountinfo_incomplete"
        return True, mounts, ""

    def _load(self) -> None:
        if os.name != "posix":
            self._error = "non_posix_os"
            return
        if sys.platform.startswith("linux") and os.path.exists("/proc/self/mountinfo"):
            try:
                with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                ok, mounts, err = self._parse_linux_mountinfo(text)
                self._available = ok
                self._mounts = mounts
                self._error = err
                return
            except OSError as exc:
                self._error = f"mountinfo_error:{exc}"
                return
        mount_bin = shutil.which("mount")
        if not mount_bin:
            self._error = "mount_binary_missing"
            return
        try:
            proc = subprocess.run([mount_bin], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode != 0:
                self._error = f"mount_rc_{proc.returncode}"
                return
            if proc.stderr.strip():
                self._error = "mount_stderr_warning"
                return
            ok, mounts, err = self._parse_darwin_mount_output(proc.stdout)
            self._available = ok
            self._mounts = mounts
            self._error = err
        except (OSError, subprocess.SubprocessError) as exc:
            self._error = f"mount_exec_error:{exc}"

    def available(self) -> tuple[bool, str]:
        return self._available, self._error

    def is_submount(self, path: str, root: str) -> bool:
        rp = os.path.realpath(path)
        rr = os.path.realpath(root)
        if rp == rr:
            return False
        return rp in self._mounts


def _parse_lsof_field_output(stdout: str) -> tuple[bool, tuple[int, ...], str]:
    """Strictly parse `lsof -F pcn` output.

    Every non-PID field MUST follow a `p<pid>` line. Returns (ok, pids, err).
    """
    pids: list[int] = []
    current_pid: int | None = None
    allowed_fields = {"p", "c", "n", "f", "t", "d", "i", "s", "o", "a", "l", "k", "u", "g", "P", "R", "T", "D"}
    for raw_line in stdout.splitlines():
        if not raw_line:
            continue
        prefix = raw_line[0]
        if prefix not in allowed_fields:
            return False, (), f"unexpected lsof prefix: {prefix!r}"
        if prefix == "p":
            val = raw_line[1:]
            if not val.isdigit() or int(val) <= 0:
                return False, (), f"invalid lsof pid: {val!r}"
            current_pid = int(val)
            pids.append(current_pid)
        else:
            if current_pid is None:
                return False, (), f"lsof field {prefix!r} appeared before any pid record"
    return True, tuple(sorted(set(pids))), ""


class LsofHandleProbe:
    """Fail-closed three-state handle probe backed by lsof with self-visibility check."""

    def __init__(self, self_probe_dir: str, *, timeout_sec: float = 10.0) -> None:
        self._self_probe_dir = self_probe_dir
        self._timeout_sec = timeout_sec

    def check_self_visibility(self) -> ProbeResult:
        lsof_bin = shutil.which("lsof")
        if not lsof_bin:
            return ProbeResult(ProbeStatus.UNKNOWN, "lsof_missing", "lsof binary not found")
        if not os.path.isdir(self._self_probe_dir):
            return ProbeResult(ProbeStatus.UNKNOWN, "self_probe_dir_missing", f"missing {self._self_probe_dir}")
        fd = -1
        tmp_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".handle_probe_", dir=self._self_probe_dir)
            real_tmp = os.path.realpath(tmp_path)
            proc = subprocess.run(
                [lsof_bin, "-nP", "-F", "pcn", "--", real_tmp],
                capture_output=True,
                text=True,
                timeout=min(5.0, self._timeout_sec),
                check=False,
            )
            if proc.returncode != 0:
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "lsof_self_visibility_failed",
                    f"self-probe exit={proc.returncode} stderr={proc.stderr.strip()[:200]}",
                )
            if proc.stderr.strip():
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "lsof_stderr_warning",
                    f"self-probe stderr={proc.stderr.strip()[:200]}",
                )
            ok, pids, err = _parse_lsof_field_output(proc.stdout)
            if not ok or not pids:
                return ProbeResult(ProbeStatus.UNKNOWN, "lsof_malformed_output", err or "empty pid list on self-probe")
            if os.getpid() not in pids:
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "lsof_self_visibility_failed",
                    f"own pid {os.getpid()} not observed in {pids}",
                )
            return ProbeResult(
                ProbeStatus.CLEAR_IN_SCOPE,
                "lsof_self_visible",
                "lsof observed helper pid open descriptor",
                observed_pids=pids,
                scope_notes="same-uid visibility verified via self-probe; does not guarantee cross-namespace visibility",
            )
        except subprocess.TimeoutExpired:
            return ProbeResult(ProbeStatus.UNKNOWN, "lsof_timeout", "lsof self-probe timed out")
        except (OSError, subprocess.SubprocessError) as exc:
            return ProbeResult(ProbeStatus.UNKNOWN, "lsof_exec_error", str(exc))
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def inspect(self, paths: list[str], *, is_dir: bool) -> ProbeResult:
        if not paths:
            return ProbeResult(ProbeStatus.CLEAR_IN_SCOPE, "no_paths", "no paths to inspect")
        vis = self.check_self_visibility()
        if vis.status != ProbeStatus.CLEAR_IN_SCOPE:
            return vis
        lsof_bin = shutil.which("lsof")
        if not lsof_bin:
            return ProbeResult(ProbeStatus.UNKNOWN, "lsof_missing", "lsof binary not found")
        observed: set[int] = set()
        for raw_path in paths:
            target = os.path.realpath(raw_path)
            if not os.path.exists(target):
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "target_missing",
                    f"inspection target missing: {target}",
                )
            cmd = [lsof_bin, "-nP", "-F", "pcn", "+D", target] if is_dir else [lsof_bin, "-nP", "-F", "pcn", "--", target]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout_sec,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return ProbeResult(ProbeStatus.UNKNOWN, "lsof_timeout", f"timeout inspecting {target}")
            except (OSError, subprocess.SubprocessError) as exc:
                return ProbeResult(ProbeStatus.UNKNOWN, "lsof_exec_error", str(exc))

            if proc.stderr.strip():
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "lsof_stderr_warning",
                    f"lsof stderr on {target}: {proc.stderr.strip()[:240]}",
                )
            if proc.returncode == 0:
                if not proc.stdout.strip():
                    return ProbeResult(
                        ProbeStatus.UNKNOWN,
                        "lsof_empty_exit0",
                        f"lsof exit 0 with empty stdout on {target}",
                    )
                ok, pids, err = _parse_lsof_field_output(proc.stdout)
                if not ok:
                    return ProbeResult(ProbeStatus.UNKNOWN, "lsof_malformed_output", err)
                if not pids:
                    return ProbeResult(
                        ProbeStatus.UNKNOWN,
                        "lsof_pidless_exit0",
                        f"lsof exit 0 without any pid record on {target}",
                    )
                observed.update(pids)
            elif proc.returncode == 1:
                if proc.stdout.strip():
                    return ProbeResult(
                        ProbeStatus.UNKNOWN,
                        "lsof_ambiguous_exit1",
                        f"exit 1 with unexpected stdout on {target}",
                    )
            else:
                return ProbeResult(
                    ProbeStatus.UNKNOWN,
                    "lsof_unexpected_exit",
                    f"lsof exit={proc.returncode} on {target}",
                )
        if observed:
            return ProbeResult(
                ProbeStatus.ACTIVE,
                "open_handle_detected",
                f"open handles detected from pids {sorted(observed)}",
                observed_pids=tuple(sorted(observed)),
                scope_notes=vis.scope_notes,
            )
        return ProbeResult(
            ProbeStatus.CLEAR_IN_SCOPE,
            "clear_in_scope",
            "no open handles observed within lsof visibility scope",
            scope_notes=vis.scope_notes,
        )


class OpenSslPublicKeyVerifier:
    """Asymmetric signature verifier anchored to a non-agent-writable public key."""

    def __init__(
        self,
        pubkey_path: str = DEFAULT_OPERATOR_PUBKEY_PATH,
        *,
        allow_writable_for_test: bool = False,
    ) -> None:
        self._pubkey_path = pubkey_path
        self._allow_writable_for_test = allow_writable_for_test

    def is_configured(self) -> tuple[bool, str]:
        if not shutil.which("openssl"):
            return False, "openssl_missing"
        if not os.path.exists(self._pubkey_path):
            return False, "approval_authority_unconfigured"
        st = os.lstat(self._pubkey_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False, "approval_pubkey_unsafe"
        if not self._allow_writable_for_test:
            if os.access(self._pubkey_path, os.W_OK):
                return False, "approval_pubkey_agent_writable"
            parent = os.path.dirname(os.path.realpath(self._pubkey_path))
            if os.access(parent, os.W_OK):
                return False, "approval_pubkey_dir_agent_writable"
        return True, "ok"

    def verify_signature(self, payload_bytes: bytes, token: dict[str, Any]) -> tuple[bool, str, str]:
        ok_cfg, cfg_reason = self.is_configured()
        if not ok_cfg:
            return False, cfg_reason, f"independent public-key verifier unavailable: {cfg_reason}"
        sig_b64 = token.get("signature_b64")
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            return False, "approval_missing_signature", "signature_b64 required"
        try:
            sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            return False, "approval_signature_invalid", f"invalid base64 signature: {exc}"
        if not sig_bytes:
            return False, "approval_signature_invalid", "empty signature"
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            return False, "openssl_missing", "openssl binary missing"
        with tempfile.TemporaryDirectory(prefix="reclaim_verify_") as td:
            p_path = os.path.join(td, "payload.bin")
            s_path = os.path.join(td, "sig.bin")
            with open(p_path, "wb") as fh:
                fh.write(payload_bytes)
            with open(s_path, "wb") as fh:
                fh.write(sig_bytes)
            try:
                proc = subprocess.run(
                    [openssl_bin, "dgst", "-sha256", "-verify", self._pubkey_path, "-signature", s_path, p_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return False, "approval_verify_error", str(exc)
            if proc.returncode == 0 and "Verified OK" in proc.stdout:
                return True, "signature_verified", "Verified OK"
            return False, "approval_signature_invalid", (proc.stderr.strip() or proc.stdout.strip() or "verification failed")[:200]


def detect_capabilities(
    self_probe_dir: str,
    *,
    handle_probe: HandleProbe | None = None,
    mount_checker: MountChecker | None = None,
) -> dict[str, Any]:
    posix_ok = os.name == "posix"
    o_nofollow = hasattr(os, "O_NOFOLLOW")
    o_directory = hasattr(os, "O_DIRECTORY")
    dir_fd_open = os.open in os.supports_dir_fd
    dir_fd_unlink = os.unlink in os.supports_dir_fd
    dir_fd_rmdir = os.rmdir in os.supports_dir_fd
    dir_fd_stat = os.stat in os.supports_dir_fd
    rename_ok, rename_detail = _atomic_rename_support()
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    mount_ok, mount_err = mc.available()
    probe = handle_probe if handle_probe is not None else LsofHandleProbe(self_probe_dir)
    if isinstance(probe, LsofHandleProbe):
        vis = probe.check_self_visibility()
        handle_ok = vis.status == ProbeStatus.CLEAR_IN_SCOPE
        handle_reason = vis.reason_code
    else:
        probe_res = probe.inspect([], is_dir=False)
        handle_ok = probe_res.status == ProbeStatus.CLEAR_IN_SCOPE
        handle_reason = probe_res.reason_code

    autonomous_ok = all([
        posix_ok,
        o_nofollow,
        o_directory,
        dir_fd_open,
        dir_fd_unlink,
        dir_fd_rmdir,
        dir_fd_stat,
        rename_ok,
        mount_ok,
        handle_ok,
    ])
    reasons: list[str] = []
    if not posix_ok:
        reasons.append("non_posix_os")
    if not (o_nofollow and o_directory):
        reasons.append("missing_nofollow_or_directory_flags")
    if not (dir_fd_open and dir_fd_unlink and dir_fd_rmdir and dir_fd_stat):
        reasons.append("missing_dir_fd_support")
    if not rename_ok:
        reasons.append(f"atomic_rename_unavailable:{rename_detail}")
    if not mount_ok:
        reasons.append(f"mount_check_unavailable:{mount_err}")
    if not handle_ok:
        reasons.append(f"handle_check_unknown:{handle_reason}")
    return {
        "os_name": os.name,
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "posix": posix_ok,
        "o_nofollow": o_nofollow,
        "o_directory": o_directory,
        "dir_fd_open": dir_fd_open,
        "dir_fd_unlink": dir_fd_unlink,
        "dir_fd_rmdir": dir_fd_rmdir,
        "dir_fd_stat": dir_fd_stat,
        "atomic_rename_noreplace": rename_ok,
        "atomic_rename_detail": rename_detail,
        "mount_check_available": mount_ok,
        "mount_check_error": mount_err,
        "handle_check_available": handle_ok,
        "handle_check_reason": handle_reason,
        "autonomous_mutation_capable": autonomous_ok,
        "blocking_reasons": reasons,
    }


def init_db_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        PRAGMA busy_timeout=5000;

        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            created_at_ns INTEGER NOT NULL,
            state_dir TEXT NOT NULL,
            scratch_dir TEXT NOT NULL,
            quarantine_dir TEXT NOT NULL,
            scratch_dev INTEGER NOT NULL,
            authorized_roots_json TEXT NOT NULL,
            protected_paths_json TEXT NOT NULL,
            protected_inodes_json TEXT NOT NULL,
            protected_inventory_incomplete INTEGER NOT NULL DEFAULT 0,
            protected_inventory_errors_json TEXT NOT NULL DEFAULT '[]',
            warning_bytes INTEGER NOT NULL,
            critical_bytes INTEGER NOT NULL,
            min_verified_checkpoints INTEGER NOT NULL,
            current_pressure_state TEXT NOT NULL DEFAULT 'NORMAL',
            baseline_available_bytes INTEGER NOT NULL,
            policy_version TEXT NOT NULL,
            capabilities_json TEXT NOT NULL,
            unresolved_integrity_failures_json TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE IF NOT EXISTS artifacts (
            artifact_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('file', 'dir')),
            artifact_class TEXT NOT NULL CHECK (artifact_class IN ('scratch', 'intermediate', 'staging', 'checkpoint', 'historical')),
            tier INTEGER NOT NULL CHECK (tier IN (0, 1, 2, 3)),
            origin TEXT NOT NULL,
            stage TEXT NOT NULL,
            abs_path TEXT NOT NULL UNIQUE,
            root_dev INTEGER NOT NULL,
            root_ino INTEGER NOT NULL,
            root_birthtime_ns INTEGER,
            root_ctime_ns INTEGER NOT NULL,
            allocated_at_ns INTEGER NOT NULL,
            state TEXT NOT NULL,
            pinned INTEGER NOT NULL DEFAULT 0,
            frozen INTEGER NOT NULL DEFAULT 0,
            producer_completed INTEGER NOT NULL DEFAULT 0,
            producer_exit_code INTEGER,
            producer_provenance TEXT NOT NULL DEFAULT 'unproven',
            sealed_at_ns INTEGER,
            verified_at_ns INTEGER,
            entries_manifest_sha256 TEXT,
            consumed_by TEXT,
            superseded_by TEXT,
            sealed_logical_bytes INTEGER NOT NULL DEFAULT 0,
            quarantine_path TEXT,
            quarantine_dev INTEGER,
            quarantine_ino INTEGER,
            quarantine_original_parent TEXT,
            quarantine_original_name TEXT,
            blocked_reason TEXT
        );

        CREATE TABLE IF NOT EXISTS preallocated_children (
            parent_artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
            relpath TEXT NOT NULL,
            dev INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            birthtime_ns INTEGER,
            created_at_ns INTEGER NOT NULL,
            PRIMARY KEY (parent_artifact_id, relpath)
        );

        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
            relpath TEXT NOT NULL,
            entry_type TEXT NOT NULL CHECK (entry_type IN ('file', 'dir')),
            dev INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            size INTEGER NOT NULL,
            nlink INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            ctime_ns INTEGER NOT NULL,
            birthtime_ns INTEGER,
            sha256 TEXT,
            UNIQUE(artifact_id, relpath)
        );

        CREATE TABLE IF NOT EXISTS dependencies (
            artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
            depends_on_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
            created_at TEXT NOT NULL,
            PRIMARY KEY (artifact_id, depends_on_id)
        );

        CREATE TABLE IF NOT EXISTS leases (
            lease_id TEXT PRIMARY KEY,
            artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
            holder TEXT NOT NULL,
            lease_kind TEXT NOT NULL CHECK (lease_kind IN ('producer', 'consumer')),
            acquired_at_ns INTEGER NOT NULL,
            released_at_ns INTEGER
        );

        CREATE TABLE IF NOT EXISTS events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            artifact_id TEXT,
            op TEXT NOT NULL,
            created_at TEXT NOT NULL,
            created_at_ns INTEGER NOT NULL,
            detail_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS discoveries (
            discovery_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            created_at TEXT NOT NULL,
            root_path TEXT NOT NULL,
            min_size_bytes INTEGER NOT NULL,
            older_than_seconds REAL NOT NULL,
            pattern TEXT,
            incomplete_inventory INTEGER NOT NULL,
            warnings_json TEXT NOT NULL,
            candidates_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS plans (
            plan_digest TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            created_at TEXT NOT NULL,
            plan_path TEXT NOT NULL,
            pressure_state TEXT NOT NULL,
            tier2_action TEXT NOT NULL,
            plan_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS approvals (
            nonce TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            scope_digest TEXT NOT NULL,
            action TEXT NOT NULL,
            issuer TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT NOT NULL,
            token_sha256 TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS operations (
            op_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES runs(run_id),
            plan_digest TEXT NOT NULL,
            artifact_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target_relpath TEXT NOT NULL,
            target_abs_path TEXT NOT NULL,
            entry_type TEXT NOT NULL,
            expected_dev INTEGER NOT NULL,
            expected_ino INTEGER NOT NULL,
            expected_size INTEGER NOT NULL,
            expected_mtime_ns INTEGER NOT NULL,
            expected_ctime_ns INTEGER NOT NULL,
            expected_sha256 TEXT,
            dest_path TEXT,
            status TEXT NOT NULL CHECK (status IN ('INTENT', 'DONE', 'FAILED', 'RECONCILED_ABSENT', 'RECONCILED_PRESENT', 'UNKNOWN')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            detail TEXT
        );
        """
    )
    conn.commit()


def open_run_db(state_root: str, run_id: str) -> tuple[sqlite3.Connection, dict[str, Any]]:
    run_id = validate_safe_name(run_id, "run_id")
    state_dir = os.path.realpath(os.path.join(state_root, run_id))
    db_path = os.path.join(state_dir, "ledger.sqlite3")
    if not os.path.isfile(db_path):
        raise ReclaimError(f"run ledger not found: {db_path}", exit_code=EXIT_INVALID_ARGS, reason_code="run_not_found")
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        conn.close()
        raise ReclaimError(f"run_id {run_id!r} missing from ledger", exit_code=EXIT_INVALID_ARGS, reason_code="run_not_found")
    if "unresolved_integrity_failures_json" not in row.keys():
        conn.execute("ALTER TABLE runs ADD COLUMN unresolved_integrity_failures_json TEXT NOT NULL DEFAULT '[]'")
        conn.commit()
        row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    return conn, dict(row)


def record_event(
    conn: sqlite3.Connection,
    run_id: str,
    op: str,
    detail: dict[str, Any],
    artifact_id: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO events (run_id, artifact_id, op, created_at, created_at_ns, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, artifact_id, op, utc_now_iso(), time.time_ns(), canonical_json(detail)),
    )


def close_fds(fds: list[int]) -> None:
    for fd in reversed(fds):
        try:
            os.close(fd)
        except OSError:
            pass


def open_dir_chain_nofollow_checked(
    trusted_root: str,
    rel_parts: list[str],
    expected_dev: int | None,
    mount_checker: MountChecker,
) -> tuple[int, list[int]]:
    """Open `trusted_root` and walk `rel_parts` using O_DIRECTORY | O_NOFOLLOW.

    Checks device equality and submount boundaries on every component.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(trusted_root, flags)
    fds = [root_fd]
    try:
        root_st = os.fstat(root_fd)
        dev_ref = int(root_st.st_dev) if expected_dev is None else int(expected_dev)
        if int(root_st.st_dev) != dev_ref:
            raise ReclaimError("mount_crossing_detected:root", exit_code=EXIT_BLOCKED, reason_code="mount_crossing_detected")
        cur_fd = root_fd
        cur_abs = trusted_root
        for part in rel_parts:
            if not part or part in {".", ".."} or "/" in part or "\\" in part or "\x00" in part:
                raise ReclaimError(f"unsafe path component: {part!r}", exit_code=EXIT_BLOCKED, reason_code="path_escape_rejected")
            cur_abs = os.path.join(cur_abs, part)
            nxt_fd = os.open(part, flags, dir_fd=cur_fd)
            fds.append(nxt_fd)
            nxt_st = os.fstat(nxt_fd)
            if int(nxt_st.st_dev) != dev_ref:
                raise ReclaimError(f"mount_crossing_detected:{cur_abs}", exit_code=EXIT_BLOCKED, reason_code="mount_crossing_detected")
            if mount_checker.is_submount(cur_abs, trusted_root):
                raise ReclaimError(f"bind_mount_detected:{cur_abs}", exit_code=EXIT_BLOCKED, reason_code="bind_mount_detected")
            cur_fd = nxt_fd
        return cur_fd, fds
    except BaseException:
        close_fds(fds)
        raise


def _relative_parts_under(target_abs: str, trusted_root: str) -> list[str]:
    if not is_within(target_abs, trusted_root):
        raise ReclaimError(f"path escapes trusted root: {target_abs}", exit_code=EXIT_BLOCKED, reason_code="path_escape_rejected")
    rel = os.path.relpath(os.path.normpath(target_abs), os.path.normpath(trusted_root))
    return [] if rel == "." else validate_relpath(rel)


def _collect_protected_inodes(protected_paths: list[str]) -> tuple[list[str], list[list[int]], bool, list[str]]:
    canon_paths: list[str] = []
    inodes: list[list[int]] = []
    errors: list[str] = []
    incomplete = False
    for raw in protected_paths:
        rp = os.path.realpath(raw)
        canon_paths.append(rp)
        if not os.path.exists(rp):
            continue
        try:
            st = os.lstat(rp)
            inodes.append([int(st.st_dev), int(st.st_ino)])
            if stat.S_ISDIR(st.st_mode):
                stack = [(rp, 0)]
                count = 0
                while stack and count < 10000:
                    dpath, depth = stack.pop()
                    if depth > 6:
                        incomplete = True
                        errors.append(f"protected_depth_limit:{dpath}")
                        continue
                    try:
                        with os.scandir(dpath) as it:
                            for entry in it:
                                count += 1
                                try:
                                    est = entry.stat(follow_symlinks=False)
                                    inodes.append([int(est.st_dev), int(est.st_ino)])
                                    if entry.is_dir(follow_symlinks=False):
                                        stack.append((entry.path, depth + 1))
                                except OSError as exc:
                                    incomplete = True
                                    errors.append(f"protected_stat_error:{entry.path}:{exc.errno}")
                    except OSError as exc:
                        incomplete = True
                        errors.append(f"protected_scandir_error:{dpath}:{exc.errno}")
                if stack:
                    incomplete = True
                    errors.append(f"protected_entry_limit:{rp}")
        except OSError as exc:
            incomplete = True
            errors.append(f"protected_lstat_error:{rp}:{exc.errno}")
    uniq_inodes = sorted({(a, b) for a, b in inodes})
    return sorted(set(canon_paths)), [[a, b] for a, b in uniq_inodes], incomplete, errors


def _is_protected_path(path: str, protected_paths: list[str]) -> bool:
    rp = os.path.realpath(path)
    for pp in protected_paths:
        if is_within(rp, pp) or rp == pp:
            return True
    return False


def _compute_entries_manifest_digest(entries: list[dict[str, Any]]) -> str:
    canonical = sorted(
        (
            {
                "relpath": e["relpath"],
                "entry_type": e["entry_type"],
                "size": int(e["size"]),
                "sha256": e.get("sha256"),
            }
            for e in entries
        ),
        key=lambda x: x["relpath"],
    )
    return sha256_bytes(canonical_json(canonical).encode("utf-8"))


def _walk_artifact_tree(
    artifact_abs: str,
    root_dev: int,
    mount_checker: MountChecker,
    *,
    scratch_root: str | None = None,
    compute_hash: bool = True,
    protected_paths: list[str] | None = None,
    protected_inodes: set[tuple[int, int]] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Walk an artifact directory safely via dir_fd + O_NOFOLLOW from trusted root."""
    entries: list[dict[str, Any]] = []
    reasons: list[str] = []
    flags_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fds: list[int] = []
    try:
        if scratch_root is not None:
            parts = _relative_parts_under(artifact_abs, scratch_root)
            root_fd, parent_fds = open_dir_chain_nofollow_checked(scratch_root, parts, root_dev, mount_checker)
        else:
            root_fd = os.open(artifact_abs, flags_dir)
            parent_fds = [root_fd]
    except ReclaimError as exc:
        return [], [exc.reason_code]
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return [], ["symlink_detected"]
        return [], [f"open_root_failed:{exc.errno}"]

    try:
        try:
            root_st = os.fstat(root_fd)
        except OSError as exc:
            return [], [f"fstat_root_failed:{exc.errno}"]
        if not stat.S_ISDIR(root_st.st_mode):
            return [], ["root_not_directory"]
        if int(root_st.st_dev) != root_dev:
            return [], ["mount_crossing_detected"]
        if mount_checker.is_submount(artifact_abs, os.path.dirname(artifact_abs)):
            return [], ["bind_mount_detected"]
        if protected_paths and _is_protected_path(artifact_abs, protected_paths):
            return [], ["protected_tier3"]
        entries.append({
            "relpath": ".",
            "entry_type": "dir",
            "dev": int(root_st.st_dev),
            "ino": int(root_st.st_ino),
            "size": int(root_st.st_size),
            "nlink": int(root_st.st_nlink),
            "mtime_ns": int(root_st.st_mtime_ns),
            "ctime_ns": int(root_st.st_ctime_ns),
            "birthtime_ns": get_birthtime_ns(root_st),
            "sha256": None,
        })

        def _recurse(dir_fd: int, rel_prefix: str, abs_prefix: str) -> None:
            try:
                names = sorted(os.listdir(dir_fd))
            except OSError as exc:
                reasons.append(f"listdir_failed:{rel_prefix}:{exc.errno}")
                return
            for name in names:
                rel = name if not rel_prefix else f"{rel_prefix}/{name}"
                child_abs = os.path.join(abs_prefix, name)
                try:
                    lst = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc:
                    reasons.append(f"stat_failed:{rel}:{exc.errno}")
                    continue

                if stat.S_ISLNK(lst.st_mode):
                    reasons.append(f"symlink_detected:{rel}")
                    continue
                if (protected_paths and _is_protected_path(child_abs, protected_paths)) or (protected_inodes and (int(lst.st_dev), int(lst.st_ino)) in protected_inodes):
                    reasons.append(f"protected_descendant:{rel}")
                    continue
                if int(lst.st_dev) != root_dev:
                    reasons.append(f"mount_crossing_detected:{rel}")
                    continue
                if mount_checker.is_submount(child_abs, artifact_abs):
                    reasons.append(f"bind_mount_detected:{rel}")
                    continue

                if stat.S_ISDIR(lst.st_mode):
                    try:
                        sub_fd = os.open(name, flags_dir, dir_fd=dir_fd)
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            reasons.append(f"symlink_detected:{rel}")
                        else:
                            reasons.append(f"open_dir_failed:{rel}:{exc.errno}")
                        continue
                    try:
                        try:
                            sub_st = os.fstat(sub_fd)
                        except OSError as exc:
                            reasons.append(f"fstat_dir_failed:{rel}:{exc.errno}")
                            continue
                        if sub_st.st_dev != lst.st_dev or sub_st.st_ino != lst.st_ino:
                            reasons.append(f"dir_swap_detected:{rel}")
                            continue
                        if mount_checker.is_submount(child_abs, artifact_abs):
                            reasons.append(f"bind_mount_detected:{rel}")
                            continue
                        entries.append({
                            "relpath": rel,
                            "entry_type": "dir",
                            "dev": int(sub_st.st_dev),
                            "ino": int(sub_st.st_ino),
                            "size": int(sub_st.st_size),
                            "nlink": int(sub_st.st_nlink),
                            "mtime_ns": int(sub_st.st_mtime_ns),
                            "ctime_ns": int(sub_st.st_ctime_ns),
                            "birthtime_ns": get_birthtime_ns(sub_st),
                            "sha256": None,
                        })
                        _recurse(sub_fd, rel, child_abs)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(lst.st_mode):
                    if lst.st_nlink != 1:
                        reasons.append(f"hardlink_detected:{rel}:nlink={lst.st_nlink}")
                        continue
                    digest: str | None = None
                    try:
                        ffd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            reasons.append(f"symlink_detected:{rel}")
                        else:
                            reasons.append(f"open_file_failed:{rel}:{exc.errno}")
                        continue
                    try:
                        try:
                            fst = os.fstat(ffd)
                            if not stat.S_ISREG(fst.st_mode):
                                reasons.append(f"special_file_rejected:{rel}")
                                continue
                            if fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino:
                                reasons.append(f"file_swap_detected:{rel}")
                                continue
                            if fst.st_nlink != 1:
                                reasons.append(f"hardlink_detected:{rel}:nlink={fst.st_nlink}")
                                continue
                            if compute_hash:
                                digest = sha256_fd(ffd)
                        except OSError as exc:
                            reasons.append(f"read_file_failed:{rel}:{exc.errno}")
                            continue
                        entries.append({
                            "relpath": rel,
                            "entry_type": "file",
                            "dev": int(fst.st_dev),
                            "ino": int(fst.st_ino),
                            "size": int(fst.st_size),
                            "nlink": int(fst.st_nlink),
                            "mtime_ns": int(fst.st_mtime_ns),
                            "ctime_ns": int(fst.st_ctime_ns),
                            "birthtime_ns": get_birthtime_ns(fst),
                            "sha256": digest,
                        })
                    finally:
                        os.close(ffd)
                else:
                    reasons.append(f"special_file_rejected:{rel}")

        _recurse(root_fd, "", artifact_abs)
    finally:
        close_fds(parent_fds)
    return entries, reasons


def _inspect_single_file_artifact(
    artifact_abs: str,
    root_dev: int,
    mount_checker: MountChecker | None = None,
    *,
    scratch_root: str | None = None,
    compute_hash: bool = True,
    protected_paths: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    if protected_paths and _is_protected_path(artifact_abs, protected_paths):
        return [], ["protected_tier3"]
    parent = os.path.dirname(artifact_abs)
    base = os.path.basename(artifact_abs)
    parent_fds: list[int] = []
    try:
        if scratch_root is not None and mount_checker is not None:
            parts = _relative_parts_under(parent, scratch_root)
            pfd, parent_fds = open_dir_chain_nofollow_checked(scratch_root, parts, root_dev, mount_checker)
        else:
            pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            parent_fds = [pfd]
    except ReclaimError as exc:
        return [], [exc.reason_code]
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return [], ["symlink_detected"]
        return [], [f"open_parent_failed:{exc.errno}"]
    try:
        try:
            lst = os.stat(base, dir_fd=pfd, follow_symlinks=False)
        except OSError as exc:
            return [], [f"stat_failed:{exc.errno}"]
        if stat.S_ISLNK(lst.st_mode):
            return [], ["symlink_detected"]
        if not stat.S_ISREG(lst.st_mode):
            return [], ["special_file_rejected"]
        if int(lst.st_dev) != root_dev:
            return [], ["mount_crossing_detected"]
        if lst.st_nlink != 1:
            return [], [f"hardlink_detected:nlink={lst.st_nlink}"]
        ffd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
        try:
            fst = os.fstat(ffd)
            if not stat.S_ISREG(fst.st_mode):
                return [], ["special_file_rejected"]
            if fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino:
                return [], ["file_swap_detected"]
            if fst.st_nlink != 1:
                return [], [f"hardlink_detected:nlink={fst.st_nlink}"]
            digest = sha256_fd(ffd) if compute_hash else None
            return [{
                "relpath": ".",
                "entry_type": "file",
                "dev": int(fst.st_dev),
                "ino": int(fst.st_ino),
                "size": int(fst.st_size),
                "nlink": int(fst.st_nlink),
                "mtime_ns": int(fst.st_mtime_ns),
                "ctime_ns": int(fst.st_ctime_ns),
                "birthtime_ns": get_birthtime_ns(fst),
                "sha256": digest,
            }], []
        finally:
            os.close(ffd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return [], ["symlink_detected"]
        return [], [f"inspect_file_failed:{exc.errno}"]
    finally:
        close_fds(parent_fds)


def _protected_inode_set(run_row: dict[str, Any]) -> set[tuple[int, int]]:
    return {(int(pair[0]), int(pair[1])) for pair in json.loads(run_row.get("protected_inodes_json", "[]"))}


def _is_protected_object(path: str, st: os.stat_result | None, protected_paths: list[str], protected_inodes: set[tuple[int, int]]) -> bool:
    if _is_protected_path(path, protected_paths):
        return True
    if st is not None and (int(st.st_dev), int(st.st_ino)) in protected_inodes:
        return True
    return False


def _known_foreign_inodes(conn: sqlite3.Connection, run_row: dict[str, Any]) -> set[tuple[int, int]]:
    foreign: set[tuple[int, int]] = _protected_inode_set(run_row)
    disc_rows = conn.execute("SELECT candidates_json FROM discoveries WHERE run_id = ?", (run_row["run_id"],)).fetchall()
    for r in disc_rows:
        for cand in json.loads(r["candidates_json"]):
            foreign.add((int(cand["dev"]), int(cand["ino"])))
    return foreign


def _check_entry_provenance(
    entries: list[dict[str, Any]],
    artifact_row: dict[str, Any],
    foreign_inodes: set[tuple[int, int]],
    *,
    registered_children: dict[str, tuple[int, int]] | None = None,
    helper_executed_producer: bool = False,
    min_birthtime_ns: int | None = None,
) -> list[str]:
    """Strictly verify creation-time ownership without trusting caller assertions.

    - Always verifies root (dev, ino) (for BOTH files and directories).
    - For directory artifacts NOT produced under `run-producer`, EVERY regular
      file descendant must match an exclusively helper-created child registered
      via `allocate --parent <dir_id>`. Any unproven descendant is rejected.
    - Birthtime/mtime and foreign-inode checks serve as supplemental rejection evidence.
    """
    reasons: list[str] = []
    root_bt = artifact_row["root_birthtime_ns"]
    floor_bt = root_bt
    if min_birthtime_ns is not None:
        floor_bt = max(int(floor_bt), int(min_birthtime_ns)) if floor_bt is not None else int(min_birthtime_ns)
    alloc_ns = int(artifact_row["allocated_at_ns"])
    reg_map = registered_children or {}

    root_entry = next((e for e in entries if e["relpath"] == "."), None)
    if root_entry is None:
        return ["missing_root_entry"]
    if int(root_entry["dev"]) != int(artifact_row["root_dev"]) or int(root_entry["ino"]) != int(artifact_row["root_ino"]):
        return ["dir_root_identity_replaced" if artifact_row["kind"] == "dir" else "identity_replaced_before_seal"]
    if root_bt is not None and root_entry.get("birthtime_ns") is not None and int(root_entry["birthtime_ns"]) != int(root_bt):
        return ["dir_root_birthtime_replaced" if artifact_row["kind"] == "dir" else "identity_replaced_before_seal"]

    for e in entries:
        rel = e["relpath"]
        if rel == "." and artifact_row["kind"] == "dir":
            continue
        pair = (int(e["dev"]), int(e["ino"]))
        if e["entry_type"] in ("file", "dir"):
            if pair in foreign_inodes:
                reasons.append(f"imported_known_preexisting_entry:{rel}")
                continue
            bt = e.get("birthtime_ns")
            if floor_bt is not None and bt is not None and bt < floor_bt:
                reasons.append(f"imported_preexisting_entry_birthtime:{rel}")
                continue
            if floor_bt is None and int(e["mtime_ns"]) < alloc_ns - 50_000_000:
                reasons.append(f"imported_preexisting_entry_mtime:{rel}")
                continue
            if artifact_row["kind"] == "dir" and not helper_executed_producer:
                expected_pair = reg_map.get(rel)
                if expected_pair is None:
                    reasons.append(f"unproven_directory_contents:{rel}")
                    continue
                if expected_pair != pair:
                    reasons.append(f"registered_child_identity_replaced:{rel}")
                    continue
    return reasons


def _verify_sealed_tree_matches(
    conn: sqlite3.Connection,
    artifact_row: dict[str, Any],
    mount_checker: MountChecker,
    *,
    scratch_root: str | None = None,
    protected_paths: list[str] | None = None,
    verify_hash: bool = False,
    target_abs_override: str | None = None,
    ignore_root_ctime: bool = False,
) -> tuple[bool, list[str]]:
    sealed_rows = conn.execute(
        "SELECT * FROM entries WHERE artifact_id = ? ORDER BY relpath ASC",
        (artifact_row["artifact_id"],),
    ).fetchall()
    if not sealed_rows:
        return False, ["no_sealed_entries"]
    expected = {r["relpath"]: dict(r) for r in sealed_rows}
    target_abs = target_abs_override or artifact_row["abs_path"]
    if artifact_row["kind"] == "file":
        actual_list, walk_reasons = _inspect_single_file_artifact(
            target_abs,
            int(artifact_row["root_dev"]),
            mount_checker,
            scratch_root=scratch_root,
            compute_hash=verify_hash,
            protected_paths=protected_paths,
        )
    else:
        actual_list, walk_reasons = _walk_artifact_tree(
            target_abs,
            int(artifact_row["root_dev"]),
            mount_checker,
            scratch_root=scratch_root,
            compute_hash=verify_hash,
            protected_paths=protected_paths,
        )
    if walk_reasons:
        return False, walk_reasons
    actual = {e["relpath"]: e for e in actual_list}
    reasons: list[str] = []
    extra = sorted(set(actual.keys()) - set(expected.keys()))
    missing = sorted(set(expected.keys()) - set(actual.keys()))
    if extra:
        reasons.append(f"unexpected_entries:{','.join(extra[:5])}")
    if missing:
        reasons.append(f"missing_entries:{','.join(missing[:5])}")
    for rel in sorted(set(actual.keys()) & set(expected.keys())):
        a = actual[rel]
        e = expected[rel]
        if a["entry_type"] != e["entry_type"]:
            reasons.append(f"entry_type_changed:{rel}")
            continue
        ctime_ok = (ignore_root_ctime and rel == ".") or (a["ctime_ns"] == e["ctime_ns"])
        if (
            a["dev"] != e["dev"]
            or a["ino"] != e["ino"]
            or a["size"] != e["size"]
            or a["nlink"] != e["nlink"]
            or a["mtime_ns"] != e["mtime_ns"]
            or not ctime_ok
        ):
            reasons.append(f"identity_drift:{rel}")
            continue
        if verify_hash and a["entry_type"] == "file" and e["sha256"] and a["sha256"] != e["sha256"]:
            reasons.append(f"sha256_mismatch:{rel}")
    return (len(reasons) == 0), reasons


def _live_leases_count(conn: sqlite3.Connection, artifact_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM leases WHERE artifact_id = ? AND released_at_ns IS NULL",
        (artifact_id,),
    ).fetchone()
    return int(row["c"])


def _live_dependents(conn: sqlite3.Connection, artifact_id: str) -> list[str]:
    rows = conn.execute(
        """
        SELECT d.artifact_id
        FROM dependencies d
        JOIN artifacts a ON a.artifact_id = d.artifact_id
        WHERE d.depends_on_id = ? AND a.state != 'DELETED'
        ORDER BY d.artifact_id ASC
        """,
        (artifact_id,),
    ).fetchall()
    return [r["artifact_id"] for r in rows]


def _orphan_move_ops_count(conn: sqlite3.Connection, run_id: str) -> int:
    move_rows = conn.execute(
        """
        SELECT op_id, artifact_id, action, status
        FROM operations
        WHERE run_id = ? AND action IN ('quarantine', 'quarantine_tier2', 'restore') AND status IN ('DONE', 'RECONCILED_ABSENT')
        ORDER BY rowid DESC
        """,
        (run_id,),
    ).fetchall()
    latest_move_by_art: dict[str, sqlite3.Row] = {}
    for mr in move_rows:
        if mr["artifact_id"] not in latest_move_by_art:
            latest_move_by_art[mr["artifact_id"]] = mr
    orphan_count = 0
    for aid_chk, mr in latest_move_by_art.items():
        arow_chk = conn.execute("SELECT state, quarantine_path FROM artifacts WHERE artifact_id = ? AND run_id = ?", (aid_chk, run_id)).fetchone()
        if mr["action"] in ("quarantine", "quarantine_tier2"):
            if arow_chk is None or arow_chk["state"] != "QUARANTINED" or not arow_chk["quarantine_path"]:
                orphan_count += 1
        elif mr["action"] == "restore":
            if arow_chk is None or arow_chk["state"] == "QUARANTINED" or arow_chk["quarantine_path"] is not None:
                orphan_count += 1
    return orphan_count


def _recovery_blockers(conn: sqlite3.Connection, run_id: str) -> dict[str, int]:
    intents = int(conn.execute("SELECT COUNT(*) AS c FROM operations WHERE run_id = ? AND status = 'INTENT'", (run_id,)).fetchone()["c"])
    unknowns = int(conn.execute("SELECT COUNT(*) AS c FROM operations WHERE run_id = ? AND status = 'UNKNOWN'", (run_id,)).fetchone()["c"])
    artifacts_bad = int(conn.execute("SELECT COUNT(*) AS c FROM artifacts WHERE run_id = ? AND state IN ('RELEASING', 'PARTIAL')", (run_id,)).fetchone()["c"])
    orphan_moves = _orphan_move_ops_count(conn, run_id)
    rrow = conn.execute("SELECT unresolved_integrity_failures_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    raw_int = rrow["unresolved_integrity_failures_json"] if rrow is not None else "[]"
    try:
        integrity_list = json.loads(raw_int or "[]")
        if not isinstance(integrity_list, list):
            integrity_list = []
    except (json.JSONDecodeError, TypeError, ValueError):
        integrity_list = ["corrupt_integrity_failure_record"]
    return {
        "unresolved_intents": intents,
        "unresolved_unknown_ops": unknowns,
        "unresolved_artifacts": artifacts_bad,
        "orphan_move_ops": orphan_moves,
        "unresolved_integrity_failures": len(integrity_list),
    }


def _has_recovery_blockers(blockers: dict[str, int]) -> bool:
    return any(v > 0 for v in blockers.values())


def _compute_pressure(
    available_bytes: int,
    warning_base_bytes: int,
    critical_base_bytes: int,
    next_stage_bytes: int,
    previous_state: str = "NORMAL",
) -> dict[str, Any]:
    warning_threshold = max(warning_base_bytes, int(round(1.25 * next_stage_bytes)))
    critical_threshold = max(critical_base_bytes, next_stage_bytes)
    recovery_threshold = int(round(1.20 * warning_threshold))
    if available_bytes < critical_threshold:
        state = "CRITICAL"
    elif available_bytes < warning_threshold:
        state = "WARNING"
    elif previous_state in ("WARNING", "CRITICAL") and available_bytes < recovery_threshold:
        state = "WARNING"
    else:
        state = "NORMAL"
    return {
        "pressure_state": state,
        "previous_pressure_state": previous_state,
        "available_bytes": available_bytes,
        "next_stage_bytes": next_stage_bytes,
        "warning_threshold_bytes": warning_threshold,
        "critical_threshold_bytes": critical_threshold,
        "recovery_threshold_bytes": recovery_threshold,
    }


def _artifact_dependency_chain_intact(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    artifact_id: str,
    mc: MountChecker,
    protected_paths: list[str],
    _visited: set[str] | None = None,
) -> bool:
    """Return True iff every ancestor in `dependencies` is intact and uncorrupted."""
    visited = set() if _visited is None else _visited
    dep_rows = conn.execute(
        "SELECT depends_on_id FROM dependencies WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchall()
    for dr in dep_rows:
        did = dr["depends_on_id"]
        if did in visited:
            continue
        visited.add(did)
        drow = conn.execute(
            "SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?",
            (did, run_row["run_id"]),
        ).fetchone()
        if drow is None:
            return False
        dart = dict(drow)
        if dart["state"] in ("DELETED", "QUARANTINED", "FROZEN", "BLOCKED", "PARTIAL", "RELEASING"):
            return False
        if dart["sealed_at_ns"] is None:
            return False
        ok_dep, _ = _verify_sealed_tree_matches(
            conn,
            dart,
            mc,
            scratch_root=run_row["scratch_dir"],
            protected_paths=protected_paths,
            verify_hash=False,
        )
        if not ok_dep:
            return False
        if not _artifact_dependency_chain_intact(conn, run_row, did, mc, protected_paths, visited):
            return False
    return True


def _intact_verified_checkpoints(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    mc: MountChecker,
) -> list[dict[str, Any]]:
    """Return all checkpoints in VERIFIED/RELEASE_ELIGIBLE whose sealed tree AND dependency chain are intact."""
    protected_paths = json.loads(run_row["protected_paths_json"])
    rows = conn.execute(
        """
        SELECT * FROM artifacts
        WHERE run_id = ? AND artifact_class = 'checkpoint' AND state IN ('VERIFIED', 'RELEASE_ELIGIBLE') AND frozen = 0
        ORDER BY verified_at_ns ASC, allocated_at_ns ASC, artifact_id ASC
        """,
        (run_row["run_id"],),
    ).fetchall()
    intact: list[dict[str, Any]] = []
    for r in rows:
        art = dict(r)
        ok_tree, _ = _verify_sealed_tree_matches(
            conn,
            art,
            mc,
            scratch_root=run_row["scratch_dir"],
            protected_paths=protected_paths,
            verify_hash=False,
        )
        if not ok_tree:
            continue
        if not _artifact_dependency_chain_intact(conn, run_row, art["artifact_id"], mc, protected_paths):
            continue
        intact.append(art)
    return intact


def _reconcile_checkpoint_retention(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    mc: MountChecker,
) -> tuple[list[str], list[str]]:
    """Centralized checkpoint retention reconciler.

    Returns (newly_released_eligible, revoked_back_to_verified).
    """
    keep_n = int(run_row["min_verified_checkpoints"])
    intact = _intact_verified_checkpoints(conn, run_row, mc)
    keep_ids = {r["artifact_id"] for r in intact[-keep_n:]} if keep_n > 0 else set()
    released: list[str] = []
    revoked: list[str] = []

    all_ckpts = conn.execute(
        "SELECT * FROM artifacts WHERE run_id = ? AND artifact_class = 'checkpoint' AND state IN ('VERIFIED', 'RELEASE_ELIGIBLE') ORDER BY verified_at_ns ASC, allocated_at_ns ASC, artifact_id ASC",
        (run_row["run_id"],),
    ).fetchall()
    intact_ids = {r["artifact_id"] for r in intact}
    newest_intact_id = intact[-1]["artifact_id"] if intact else None

    for r in all_ckpts:
        aid = r["artifact_id"]
        must_keep = (
            len(intact) <= keep_n
            or aid in keep_ids
            or aid not in intact_ids
            or int(r["pinned"]) == 1
            or int(r["frozen"]) == 1
            or bool(_live_dependents(conn, aid))
            or _live_leases_count(conn, aid) > 0
        )
        if must_keep:
            if r["state"] == "RELEASE_ELIGIBLE":
                conn.execute("UPDATE artifacts SET state = 'VERIFIED', superseded_by = NULL WHERE artifact_id = ?", (aid,))
                record_event(conn, run_row["run_id"], "auto_release_revoked", {"reason": "coverage_or_retention_guard", "intact_count": len(intact), "keep_n": keep_n}, aid)
                revoked.append(aid)
        else:
            if r["state"] == "VERIFIED":
                conn.execute("UPDATE artifacts SET state = 'RELEASE_ELIGIBLE', superseded_by = ? WHERE artifact_id = ?", (newest_intact_id, aid))
                record_event(conn, run_row["run_id"], "auto_release_eligible", {"reason": "rolling_checkpoint_retention", "keep_n": keep_n, "kept_ids": sorted(keep_ids)}, aid)
                released.append(aid)
    return released, revoked


def _checkpoint_release_allowed(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    art: dict[str, Any],
    mc: MountChecker,
) -> tuple[bool, list[str]]:
    """Verify releasing `art` leaves at least `min_verified_checkpoints` OTHER intact VERIFIED checkpoints."""
    if art["artifact_class"] != "checkpoint":
        return True, []
    keep_n = int(run_row["min_verified_checkpoints"])
    intact = _intact_verified_checkpoints(conn, run_row, mc)
    other_verified = [r["artifact_id"] for r in intact if r["artifact_id"] != art["artifact_id"] and r["state"] == "VERIFIED"]
    if len(other_verified) < keep_n:
        if art["state"] == "RELEASE_ELIGIBLE":
            conn.execute("UPDATE artifacts SET state = 'VERIFIED', superseded_by = NULL WHERE artifact_id = ?", (art["artifact_id"],))
            record_event(conn, run_row["run_id"], "auto_release_revoked", {"reason": "insufficient_verified_checkpoint_coverage", "other_verified": len(other_verified), "keep_n": keep_n}, art["artifact_id"])
            conn.commit()
        return False, ["insufficient_verified_checkpoint_coverage"]
    return True, []


def _verify_and_consume_approval(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    verifier: ApprovalVerifier,
    scope_digest: str,
    expected_action: str,
    approval_file: str | None,
) -> tuple[bool, str, str]:
    ok_cfg, cfg_reason = verifier.is_configured()
    if not ok_cfg:
        return False, cfg_reason, f"independent approval authority unavailable: {cfg_reason}"
    if not approval_file:
        return False, "approval_required", "independent operator-signed --approval-file required"

    ap = os.path.realpath(approval_file)
    if not os.path.isfile(ap):
        return False, "approval_file_missing", f"not found: {ap}"
    try:
        with open(ap, "rb") as fh:
            raw_bytes = fh.read()
        token = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, "approval_malformed", str(exc)

    if not isinstance(token, dict):
        return False, "approval_malformed", "approval token must be a JSON object"
    required = ("schema_version", "run_id", "plan_digest", "action", "expires_at", "nonce", "issuer", "signature_b64")
    missing = [k for k in required if k not in token]
    if missing:
        return False, "approval_missing_fields", f"missing fields: {missing}"
    if token["schema_version"] != SCHEMA_VERSION:
        return False, "approval_schema_mismatch", f"unexpected schema_version {token['schema_version']}"
    if token["run_id"] != run_row["run_id"]:
        return False, "approval_run_mismatch", "run_id mismatch"
    if token["plan_digest"] != scope_digest:
        return False, "approval_plan_mismatch", "plan_digest/scope_digest mismatch"
    if token["action"] != expected_action:
        return False, "approval_action_mismatch", f"expected action {expected_action!r}, got {token['action']!r}"
    issuer = str(token["issuer"]).strip().lower()
    if issuer in DISALLOWED_ISSUERS or issuer.startswith("agent"):
        return False, "approval_issuer_forbidden", f"issuer {token['issuer']!r} is not independent"
    try:
        expires_dt = parse_iso_utc(str(token["expires_at"]))
    except ValueError:
        return False, "approval_invalid_expiry", "invalid expires_at timestamp"
    if expires_dt <= dt.datetime.now(dt.timezone.utc):
        return False, "approval_expired", f"approval expired at {token['expires_at']}"
    nonce = str(token["nonce"]).strip()
    if len(nonce) < 8:
        return False, "approval_weak_nonce", "nonce too short"

    payload_obj = {k: token[k] for k in ("schema_version", "run_id", "plan_digest", "action", "expires_at", "nonce", "issuer")}
    ok_sig, sig_reason, sig_detail = verifier.verify_signature(canonical_json(payload_obj).encode("utf-8"), token)
    if not ok_sig:
        return False, sig_reason, sig_detail

    existing = conn.execute("SELECT nonce FROM approvals WHERE nonce = ?", (nonce,)).fetchone()
    if existing is not None:
        return False, "approval_replayed", f"nonce already consumed: {nonce}"

    conn.execute(
        "INSERT INTO approvals (nonce, run_id, scope_digest, action, issuer, expires_at, consumed_at, token_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (nonce, run_row["run_id"], scope_digest, expected_action, str(token["issuer"]), str(token["expires_at"]), utc_now_iso(), sha256_bytes(raw_bytes)),
    )
    conn.commit()
    return True, "approval_verified", f"consumed nonce {nonce}"


def _journal_intent(
    conn: sqlite3.Connection,
    run_id: str,
    plan_digest: str,
    artifact_id: str,
    action: str,
    target_relpath: str,
    target_abs_path: str,
    entry_type: str,
    entry_row: dict[str, Any],
    dest_path: str | None = None,
    *,
    commit: bool = True,
) -> str:
    op_id = f"op_{uuid.uuid4().hex[:14]}"
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO operations (
            op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
            entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
            expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INTENT', ?, ?, NULL)
        """,
        (
            op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
            entry_type, int(entry_row["dev"]), int(entry_row["ino"]), int(entry_row["size"]),
            int(entry_row["mtime_ns"]), int(entry_row["ctime_ns"]), entry_row.get("sha256"),
            dest_path, now, now,
        ),
    )
    if commit:
        conn.commit()
    return op_id


def _journal_finish(conn: sqlite3.Connection, op_id: str, status: str, detail: str = "") -> None:
    conn.execute(
        "UPDATE operations SET status = ?, updated_at = ?, detail = ? WHERE op_id = ?",
        (status, utc_now_iso(), detail, op_id),
    )
    conn.commit()


def _remove_empty_container_journaled(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    plan_digest: str,
    artifact_id: str,
    container_name: str,
) -> tuple[bool, list[str]]:
    """Journaled removal of the empty artifact container dir inside scratch_dir."""
    scratch_dir = run_row["scratch_dir"]
    container_abs = os.path.join(scratch_dir, container_name)
    try:
        sfd = os.open(scratch_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        return False, [f"open_scratch_dir_failed:{exc.errno}"]
    try:
        try:
            st = os.stat(container_name, dir_fd=sfd, follow_symlinks=False)
        except OSError as exc:
            return False, [f"container_stat_failed:{exc.errno}"]
        if not stat.S_ISDIR(st.st_mode) or int(st.st_dev) != int(run_row["scratch_dev"]):
            return False, ["container_identity_invalid"]
        e_info = {
            "dev": int(st.st_dev),
            "ino": int(st.st_ino),
            "size": int(st.st_size),
            "mtime_ns": int(st.st_mtime_ns),
            "ctime_ns": int(st.st_ctime_ns),
            "sha256": None,
        }
        op_id = _journal_intent(conn, run_row["run_id"], plan_digest, artifact_id, "rmdir_container", ".", container_abs, "dir", e_info)
        try:
            os.rmdir(container_name, dir_fd=sfd)
        except OSError as exc:
            _journal_finish(conn, op_id, "FAILED", f"rmdir_container_error:{exc.errno}")
            return False, [f"rmdir_container_error:{exc.errno}"]
        if os.path.lexists(container_abs):
            _journal_finish(conn, op_id, "FAILED", "container_still_exists")
            return False, ["container_still_exists"]
        _journal_finish(conn, op_id, "DONE", "rmdir_container")
        return True, []
    finally:
        os.close(sfd)


def _seal_artifact_locked(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    art: dict[str, Any],
    mc: MountChecker,
    *,
    helper_executed_producer: bool,
    producer_exit_code: int,
    min_birthtime_ns: int | None = None,
) -> tuple[int, dict[str, Any]]:
    run_id = run_row["run_id"]
    aid = art["artifact_id"]
    protected_paths = json.loads(run_row["protected_paths_json"])

    if int(producer_exit_code) != 0:
        conn.execute(
            "UPDATE artifacts SET frozen = 1, state = 'FROZEN', producer_exit_code = ?, blocked_reason = 'producer_failed' WHERE artifact_id = ?",
            (int(producer_exit_code), aid),
        )
        record_event(conn, run_id, "seal_failed_producer", {"producer_exit_code": int(producer_exit_code)}, aid)
        conn.commit()
        return EXIT_BLOCKED, {
            "ok": False,
            "command": "event",
            "op": "seal",
            "artifact_id": aid,
            "state": "FROZEN",
            "reason_codes": ["producer_failed"],
        }

    conn.execute("UPDATE artifacts SET state = 'SEALING' WHERE artifact_id = ?", (aid,))
    conn.commit()

    if art["kind"] == "file":
        entries, walk_reasons = _inspect_single_file_artifact(
            art["abs_path"],
            int(art["root_dev"]),
            mc,
            scratch_root=run_row["scratch_dir"],
            compute_hash=True,
            protected_paths=protected_paths,
        )
    else:
        entries, walk_reasons = _walk_artifact_tree(
            art["abs_path"],
            int(art["root_dev"]),
            mc,
            scratch_root=run_row["scratch_dir"],
            compute_hash=True,
            protected_paths=protected_paths,
            protected_inodes=_protected_inode_set(run_row),
        )

    if walk_reasons:
        conn.execute(
            "UPDATE artifacts SET state = 'BLOCKED', blocked_reason = ?, producer_exit_code = 0 WHERE artifact_id = ?",
            (";".join(walk_reasons[:10]), aid),
        )
        record_event(conn, run_id, "seal_blocked", {"reason_codes": walk_reasons}, aid)
        conn.commit()
        return EXIT_BLOCKED, {
            "ok": False,
            "command": "event",
            "op": "seal",
            "artifact_id": aid,
            "state": "BLOCKED",
            "reason_codes": walk_reasons,
        }

    foreign = _known_foreign_inodes(conn, run_row)
    child_rows = conn.execute(
        "SELECT relpath, dev, ino FROM preallocated_children WHERE parent_artifact_id = ?",
        (aid,),
    ).fetchall()
    reg_children = {r["relpath"]: (int(r["dev"]), int(r["ino"])) for r in child_rows}

    prov_reasons = _check_entry_provenance(
        entries,
        art,
        foreign,
        registered_children=reg_children,
        helper_executed_producer=helper_executed_producer,
        min_birthtime_ns=min_birthtime_ns,
    )
    if prov_reasons:
        is_unproven_only = all(r.startswith("unproven_directory_contents") for r in prov_reasons)
        new_origin = "untrusted_unproven" if is_unproven_only else "untrusted_contaminated"
        conn.execute(
            "UPDATE artifacts SET state = 'BLOCKED', origin = ?, tier = 2, blocked_reason = ?, producer_exit_code = 0 WHERE artifact_id = ?",
            (new_origin, ";".join(prov_reasons[:10]), aid),
        )
        record_event(conn, run_id, "seal_blocked_provenance", {"reason_codes": prov_reasons, "origin": new_origin}, aid)
        conn.commit()
        return EXIT_BLOCKED, {
            "ok": False,
            "command": "event",
            "op": "seal",
            "artifact_id": aid,
            "state": "BLOCKED",
            "origin": new_origin,
            "tier": 2,
            "reason_codes": prov_reasons,
        }

    now_ns = time.time_ns()
    conn.execute(
        "UPDATE leases SET released_at_ns = ? WHERE artifact_id = ? AND lease_kind = 'producer' AND released_at_ns IS NULL",
        (now_ns, aid),
    )
    logical_bytes = sum(int(e["size"]) for e in entries if e["entry_type"] == "file")
    manifest_digest = _compute_entries_manifest_digest(entries)
    provenance_tag = "helper_executed" if helper_executed_producer else "helper_allocated_children"
    conn.execute("DELETE FROM entries WHERE artifact_id = ?", (aid,))
    for e in entries:
        conn.execute(
            """
            INSERT INTO entries (
                artifact_id, relpath, entry_type, dev, ino, size, nlink,
                mtime_ns, ctime_ns, birthtime_ns, sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                aid, e["relpath"], e["entry_type"], e["dev"], e["ino"],
                e["size"], e["nlink"], e["mtime_ns"], e["ctime_ns"],
                e["birthtime_ns"], e["sha256"],
            ),
        )
    conn.execute(
        """
        UPDATE artifacts SET
            state = 'SEALED',
            producer_completed = 1,
            producer_exit_code = 0,
            producer_provenance = ?,
            sealed_at_ns = ?,
            entries_manifest_sha256 = ?,
            sealed_logical_bytes = ?,
            blocked_reason = NULL
        WHERE artifact_id = ?
        """,
        (provenance_tag, now_ns, manifest_digest, logical_bytes, aid),
    )
    record_event(conn, run_id, "seal", {"entry_count": len(entries), "logical_bytes": logical_bytes, "entries_manifest_sha256": manifest_digest, "producer_provenance": provenance_tag}, aid)
    conn.commit()
    return EXIT_OK, {
        "ok": True,
        "command": "event",
        "op": "seal",
        "artifact_id": aid,
        "state": "SEALED",
        "producer_provenance": provenance_tag,
        "entry_count": len(entries),
        "logical_bytes": logical_bytes,
        "entries_manifest_sha256": manifest_digest,
    }


def _get_artifact_row(conn: sqlite3.Connection, run_id: str, artifact_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?", (artifact_id, run_id)).fetchone()
    if row is None:
        raise ReclaimError(f"artifact not found: {artifact_id}", exit_code=EXIT_INVALID_ARGS, reason_code="artifact_not_found")
    return dict(row)


def _load_and_verify_plan(conn: sqlite3.Connection, run_row: dict[str, Any], plan_digest: str) -> dict[str, Any]:
    prow = conn.execute("SELECT * FROM plans WHERE plan_digest = ? AND run_id = ?", (plan_digest, run_row["run_id"])).fetchone()
    if prow is None:
        raise ReclaimError(f"plan_digest not found: {plan_digest}", exit_code=EXIT_INVALID_ARGS, reason_code="plan_not_found")
    try:
        db_plan = json.loads(prow["plan_json"])
    except json.JSONDecodeError as exc:
        raise ReclaimError(f"stored SQLite plan corrupted: {exc}", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch") from exc
    if db_plan.get("plan_digest") != plan_digest:
        raise ReclaimError("stored SQLite plan_digest mismatch", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch")
    db_body = {k: v for k, v in db_plan.items() if k != "plan_digest"}
    recomputed_db = sha256_bytes(canonical_json(db_body).encode("utf-8"))
    if recomputed_db != plan_digest:
        raise ReclaimError(f"SQLite plan digest mismatch: expected {plan_digest}, got {recomputed_db}", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch")

    plan_path = prow["plan_path"]
    if not os.path.isfile(plan_path):
        raise ReclaimError(f"stored plan JSON missing on disk: {plan_path}", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch")
    try:
        with open(plan_path, "r", encoding="utf-8") as fh:
            disk_plan = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReclaimError(f"disk plan unreadable: {exc}", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch") from exc
    disk_body = {k: v for k, v in disk_plan.items() if k != "plan_digest"}
    recomputed_disk = sha256_bytes(canonical_json(disk_body).encode("utf-8"))
    if recomputed_disk != plan_digest or canonical_json(disk_body) != canonical_json(db_body):
        raise ReclaimError("on-disk plan does not match SQLite plan digest", exit_code=EXIT_BLOCKED, reason_code="plan_integrity_mismatch")
    return db_plan


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_init(
    args: argparse.Namespace,
    *,
    handle_probe: HandleProbe | None = None,
    mount_checker: MountChecker | None = None,
) -> tuple[int, dict[str, Any]]:
    state_root = os.path.realpath(args.state_root)
    scratch_root = os.path.realpath(args.scratch_root)
    if is_within(state_root, scratch_root) or is_within(scratch_root, state_root):
        raise ReclaimError(
            "state-root and scratch-root must be strictly disjoint directories",
            exit_code=EXIT_INVALID_ARGS,
            reason_code="overlapping_roots",
        )
    if args.min_verified_checkpoints < 1:
        raise ReclaimError("min-verified-checkpoints must be >= 1", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_policy")

    os.makedirs(state_root, mode=0o700, exist_ok=True)
    os.makedirs(scratch_root, mode=0o700, exist_ok=True)

    run_id = args.run_id or f"run_{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(4)}"
    run_id = validate_safe_name(run_id, "run_id")

    state_dir = os.path.join(state_root, run_id)
    scratch_dir = os.path.join(scratch_root, run_id)
    quarantine_dir = os.path.join(scratch_dir, ".quarantine")
    if os.path.exists(state_dir) or os.path.exists(scratch_dir):
        raise ReclaimError(f"run_id already exists: {run_id}", exit_code=EXIT_INVALID_ARGS, reason_code="run_exists")

    os.mkdir(state_dir, 0o700)
    os.mkdir(os.path.join(state_dir, "plans"), 0o700)
    os.mkdir(os.path.join(state_dir, "reports"), 0o700)
    os.mkdir(scratch_dir, 0o700)
    os.mkdir(quarantine_dir, 0o700)
    scratch_st = os.lstat(scratch_dir)

    authorized_roots = sorted({os.path.realpath(r) for r in (args.authorized_root or [scratch_root])})
    protected_paths, protected_inodes, prot_incomplete, prot_errors = _collect_protected_inodes(args.protected or [])

    caps = detect_capabilities(state_dir, handle_probe=handle_probe, mount_checker=mount_checker)
    baseline_avail = statvfs_available_bytes(scratch_dir)
    warning_bytes = int(round(args.warning_gib * GIB))
    critical_bytes = int(round(args.critical_gib * GIB))

    db_path = os.path.join(state_dir, "ledger.sqlite3")
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        init_db_schema(conn)
        conn.execute(
            """
            INSERT INTO runs (
                run_id, created_at, created_at_ns, state_dir, scratch_dir, quarantine_dir,
                scratch_dev, authorized_roots_json, protected_paths_json, protected_inodes_json,
                protected_inventory_incomplete, protected_inventory_errors_json,
                warning_bytes, critical_bytes, min_verified_checkpoints, current_pressure_state,
                baseline_available_bytes, policy_version, capabilities_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NORMAL', ?, ?, ?)
            """,
            (
                run_id,
                utc_now_iso(),
                time.time_ns(),
                state_dir,
                scratch_dir,
                quarantine_dir,
                int(scratch_st.st_dev),
                canonical_json(authorized_roots),
                canonical_json(protected_paths),
                canonical_json(protected_inodes),
                1 if prot_incomplete else 0,
                canonical_json(prot_errors),
                warning_bytes,
                critical_bytes,
                int(args.min_verified_checkpoints),
                baseline_avail,
                POLICY_VERSION,
                canonical_json(caps),
            ),
        )
        record_event(conn, run_id, "init", {
            "baseline_available_bytes": baseline_avail,
            "autonomous_mutation_capable": caps["autonomous_mutation_capable"],
            "protected_inventory_incomplete": prot_incomplete,
        })
        conn.commit()
    finally:
        conn.close()

    verifier_ok, verifier_reason = OpenSslPublicKeyVerifier().is_configured()
    return EXIT_OK, {
        "ok": True,
        "command": "init",
        "run_id": run_id,
        "state_dir": state_dir,
        "scratch_dir": scratch_dir,
        "quarantine_dir": quarantine_dir,
        "ledger_path": db_path,
        "authorized_roots": authorized_roots,
        "protected_paths": protected_paths,
        "protected_inode_count": len(protected_inodes),
        "protected_inventory_incomplete": prot_incomplete,
        "protected_inventory_errors": prot_errors,
        "baseline_available_bytes": baseline_avail,
        "warning_bytes": warning_bytes,
        "critical_bytes": critical_bytes,
        "min_verified_checkpoints": int(args.min_verified_checkpoints),
        "independent_approval_authority_ready": verifier_ok,
        "independent_approval_authority_reason": verifier_reason,
        "capabilities": caps,
        "reason_codes": caps["blocking_reasons"],
    }


def cmd_allocate(
    args: argparse.Namespace,
    *,
    mount_checker: MountChecker | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        with _run_custody_lock(run_row["state_dir"]):
            name = validate_safe_name(args.name, "name")
            if args.artifact_class not in ALLOWED_CLASSES:
                raise ReclaimError(f"invalid class: {args.artifact_class}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_class")
            tier = int(args.tier)
            if tier not in (0, 1):
                raise ReclaimError("allocate only supports tier 0 or tier 1", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_tier")
            stage = validate_safe_name(args.stage, "stage")
            dep_ids = list(args.depends_on or [])
            for dep in dep_ids:
                drow = conn.execute("SELECT artifact_id FROM artifacts WHERE artifact_id = ? AND run_id = ?", (dep, run_row["run_id"])).fetchone()
                if drow is None:
                    raise ReclaimError(f"dependency not found: {dep}", exit_code=EXIT_INVALID_ARGS, reason_code="dependency_not_found")

            # Helper-registered child file inside an existing allocated directory artifact
            if args.parent:
                if args.kind != "file":
                    raise ReclaimError("--parent is only supported for --kind file", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_parent_kind")
                parent_art = _get_artifact_row(conn, run_row["run_id"], args.parent)
                if parent_art["kind"] != "dir" or parent_art["state"] not in ("ALLOCATED", "WRITING"):
                    raise ReclaimError("parent must be an ALLOCATED/WRITING directory artifact", exit_code=EXIT_BLOCKED, reason_code="invalid_parent_state")
                if args.pin or dep_ids or stage != parent_art["stage"] or tier != int(parent_art["tier"]) or args.artifact_class != parent_art["artifact_class"]:
                    raise ReclaimError(
                        "child allocated via --parent cannot declare stricter or differing stage/retention/tier/class/pin/dependencies than its parent container",
                        exit_code=EXIT_INVALID_ARGS,
                        reason_code="parent_child_policy_conflict",
                    )
                parts = _relative_parts_under(parent_art["abs_path"], run_row["scratch_dir"])
                pfd, fds = open_dir_chain_nofollow_checked(run_row["scratch_dir"], parts, int(parent_art["root_dev"]), mc)
                try:
                    pst = os.fstat(pfd)
                    if int(pst.st_dev) != int(parent_art["root_dev"]) or int(pst.st_ino) != int(parent_art["root_ino"]):
                        raise ReclaimError("parent directory root identity changed", exit_code=EXIT_BLOCKED, reason_code="dir_root_identity_replaced")
                    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, mode=0o600, dir_fd=pfd)
                    try:
                        cst = os.fstat(fd)
                    finally:
                        os.close(fd)
                finally:
                    close_fds(fds)
                now_ns = time.time_ns()
                conn.execute(
                    "INSERT INTO preallocated_children (parent_artifact_id, relpath, dev, ino, birthtime_ns, created_at_ns) VALUES (?, ?, ?, ?, ?, ?)",
                    (parent_art["artifact_id"], name, int(cst.st_dev), int(cst.st_ino), get_birthtime_ns(cst), now_ns),
                )
                child_abs = os.path.join(parent_art["abs_path"], name)
                record_event(conn, run_row["run_id"], "allocate_child", {"parent_artifact_id": parent_art["artifact_id"], "relpath": name, "dev": int(cst.st_dev), "ino": int(cst.st_ino)}, parent_art["artifact_id"])
                conn.commit()
                return EXIT_OK, {
                    "ok": True,
                    "command": "allocate",
                    "run_id": run_row["run_id"],
                    "parent_artifact_id": parent_art["artifact_id"],
                    "relpath": name,
                    "path": child_abs,
                    "kind": "file",
                    "dev": int(cst.st_dev),
                    "ino": int(cst.st_ino),
                    "origin": "helper_allocated_child",
                }

            artifact_id = f"art_{uuid.uuid4().hex[:12]}"
            container_dir = os.path.join(run_row["scratch_dir"], artifact_id)
            os.mkdir(container_dir, 0o700)
            sfd, sfds = open_dir_chain_nofollow_checked(run_row["scratch_dir"], [artifact_id], int(run_row["scratch_dev"]), mc)
            alloc_ns = time.time_ns()
            target_abs = os.path.join(container_dir, name)
            try:
                if args.kind == "file":
                    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW
                    fd = os.open(name, flags, mode=0o600, dir_fd=sfd)
                    try:
                        st = os.fstat(fd)
                    finally:
                        os.close(fd)
                else:
                    os.mkdir(name, mode=0o700, dir_fd=sfd)
                    st = os.stat(name, dir_fd=sfd, follow_symlinks=False)
            finally:
                close_fds(sfds)

            bt_ns = get_birthtime_ns(st)
            conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, run_id, name, kind, artifact_class, tier, origin, stage,
                    abs_path, root_dev, root_ino, root_birthtime_ns, root_ctime_ns,
                    allocated_at_ns, state, pinned, frozen, producer_completed,
                    producer_provenance
                ) VALUES (?, ?, ?, ?, ?, ?, 'run_allocated', ?, ?, ?, ?, ?, ?, ?, 'ALLOCATED', ?, 0, 0, 'unproven')
                """,
                (
                    artifact_id,
                    run_row["run_id"],
                    name,
                    args.kind,
                    args.artifact_class,
                    tier,
                    stage,
                    target_abs,
                    int(st.st_dev),
                    int(st.st_ino),
                    bt_ns,
                    int(st.st_ctime_ns),
                    alloc_ns,
                    1 if args.pin else 0,
                ),
            )
            lease_id = f"lease_{uuid.uuid4().hex[:10]}"
            conn.execute(
                "INSERT INTO leases (lease_id, artifact_id, holder, lease_kind, acquired_at_ns, released_at_ns) VALUES (?, ?, ?, 'producer', ?, NULL)",
                (lease_id, artifact_id, f"producer:{stage}", alloc_ns),
            )
            for dep in dep_ids:
                conn.execute(
                    "INSERT INTO dependencies (artifact_id, depends_on_id, created_at) VALUES (?, ?, ?)",
                    (artifact_id, dep, utc_now_iso()),
                )
            if dep_ids:
                _reconcile_checkpoint_retention(conn, run_row, mc)
            record_event(
                conn,
                run_row["run_id"],
                "allocate",
                {"kind": args.kind, "name": name, "class": args.artifact_class, "tier": tier, "stage": stage, "pinned": bool(args.pin), "producer_lease": lease_id, "depends_on": dep_ids},
                artifact_id,
            )
            conn.commit()
    finally:
        conn.close()

    return EXIT_OK, {
        "ok": True,
        "command": "allocate",
        "run_id": run_row["run_id"],
        "artifact_id": artifact_id,
        "kind": args.kind,
        "path": target_abs,
        "tier": tier,
        "artifact_class": args.artifact_class,
        "origin": "run_allocated",
        "state": "ALLOCATED",
        "producer_lease_id": lease_id,
        "pinned": bool(args.pin),
        "depends_on": dep_ids,
    }


def cmd_run_producer(
    args: argparse.Namespace,
    *,
    mount_checker: MountChecker | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute a producer command strictly inside a custody-locked allocated directory and seal on exit 0."""
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    producer_cmd = list(args.producer_cmd or [])
    if producer_cmd and producer_cmd[0] == "--":
        producer_cmd = producer_cmd[1:]
    if not producer_cmd:
        raise ReclaimError("producer command required after --", exit_code=EXIT_INVALID_ARGS, reason_code="missing_producer_cmd")

    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        with _run_custody_lock(run_row["state_dir"]):
            art = _get_artifact_row(conn, run_row["run_id"], args.artifact_id)
            if art["kind"] != "dir":
                raise ReclaimError("run-producer requires a --kind dir artifact", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_artifact_kind")
            if art["state"] != "ALLOCATED":
                raise ReclaimError(f"run-producer requires ALLOCATED state (got {art['state']})", exit_code=EXIT_BLOCKED, reason_code="invalid_state_transition")

            parts = _relative_parts_under(art["abs_path"], run_row["scratch_dir"])
            dfd, fds = open_dir_chain_nofollow_checked(run_row["scratch_dir"], parts, int(art["root_dev"]), mc)
            try:
                st = os.fstat(dfd)
                if int(st.st_dev) != int(art["root_dev"]) or int(st.st_ino) != int(art["root_ino"]):
                    conn.execute("UPDATE artifacts SET state = 'BLOCKED', origin = 'untrusted_contaminated', tier = 2, blocked_reason = 'dir_root_identity_replaced' WHERE artifact_id = ?", (art["artifact_id"],))
                    conn.commit()
                    return EXIT_BLOCKED, {"ok": False, "command": "run-producer", "artifact_id": art["artifact_id"], "reason_codes": ["dir_root_identity_replaced"]}
                if os.listdir(dfd):
                    raise ReclaimError("allocated directory must be empty before run-producer", exit_code=EXIT_BLOCKED, reason_code="producer_dir_not_empty")
            finally:
                close_fds(fds)

            conn.execute("UPDATE artifacts SET state = 'WRITING' WHERE artifact_id = ?", (art["artifact_id"],))
            conn.commit()
            # Capture filesystem-clock birthtime floor immediately before launching producer
            marker_bt_ns: int | None = None
            m_fd = -1
            m_path = ""
            try:
                m_fd, m_path = tempfile.mkstemp(prefix=".producer_bt_", dir=run_row["scratch_dir"])
                marker_bt_ns = get_birthtime_ns(os.fstat(m_fd))
            finally:
                if m_fd >= 0:
                    try:
                        os.close(m_fd)
                    except OSError:
                        pass
                if m_path:
                    try:
                        os.unlink(m_path)
                    except OSError:
                        pass

            env = dict(os.environ)
            env["RECLAIM_PRODUCER_DIR"] = art["abs_path"]
            env["RECLAIM_ARTIFACT_ID"] = art["artifact_id"]
            t0 = time.time_ns()
            proc = subprocess.run(
                producer_cmd,
                cwd=art["abs_path"],
                env=env,
                capture_output=True,
                text=True,
                timeout=args.timeout_sec,
                check=False,
            )
            t1 = time.time_ns()
            record_event(
                conn,
                run_row["run_id"],
                "run_producer",
                {
                    "argv": producer_cmd,
                    "returncode": proc.returncode,
                    "started_at_ns": t0,
                    "finished_at_ns": t1,
                    "marker_birthtime_ns": marker_bt_ns,
                    "stdout_sha256": sha256_bytes(proc.stdout.encode("utf-8", errors="replace")),
                    "stderr_sha256": sha256_bytes(proc.stderr.encode("utf-8", errors="replace")),
                },
                art["artifact_id"],
            )
            conn.commit()
            art_fresh = _get_artifact_row(conn, run_row["run_id"], art["artifact_id"])
            rc, seal_res = _seal_artifact_locked(
                conn,
                run_row,
                art_fresh,
                mc,
                helper_executed_producer=True,
                producer_exit_code=proc.returncode,
                min_birthtime_ns=marker_bt_ns,
            )
            seal_res["command"] = "run-producer"
            seal_res["producer_returncode"] = proc.returncode
            return rc, seal_res
    finally:
        conn.close()


def _verify_evidence_receipt(
    conn: sqlite3.Connection,
    art: dict[str, Any],
    evidence_file: str,
) -> tuple[bool, str, dict[str, Any]]:
    ep = os.path.realpath(evidence_file)
    if not os.path.isfile(ep):
        return False, "evidence_missing", {}
    pfd = os.open(os.path.dirname(ep), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ehash, est = sha256_file_nofollow(pfd, os.path.basename(ep))
        ffd = os.open(os.path.basename(ep), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
        try:
            raw = os.read(ffd, 1024 * 1024)
        finally:
            os.close(ffd)
    finally:
        os.close(pfd)
    if est.st_size <= 0:
        return False, "evidence_empty", {}
    if est.st_size > 1024 * 1024:
        return False, "evidence_too_large", {"path": ep, "sha256": ehash}
    try:
        receipt = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return False, "evidence_not_bound_to_artifact", {"path": ep, "sha256": ehash}
    if not isinstance(receipt, dict):
        return False, "evidence_not_bound_to_artifact", {"path": ep, "sha256": ehash}
    if receipt.get("artifact_id") != art["artifact_id"]:
        return False, "evidence_not_bound_to_artifact", {"path": ep, "sha256": ehash}
    if receipt.get("verified") is False:
        return False, "evidence_explicitly_negative", {"path": ep, "sha256": ehash}

    expected_manifest = art["entries_manifest_sha256"]
    primary_row = conn.execute("SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.' AND entry_type = 'file'", (art["artifact_id"],)).fetchone()
    expected_primary = primary_row["sha256"] if primary_row else None

    hash_bound = (
        (expected_manifest and receipt.get("entries_sha256") == expected_manifest)
        or (expected_primary and receipt.get("sha256") == expected_primary)
    )
    if not hash_bound:
        return False, "evidence_hash_mismatch", {"path": ep, "sha256": ehash}

    if art["artifact_class"] == "checkpoint" and receipt.get("restart_verified") is not True:
        return False, "checkpoint_requires_restart_evidence", {"path": ep, "sha256": ehash}

    return True, "ok", {"path": ep, "size": int(est.st_size), "sha256": ehash, "receipt_bound": True}


def cmd_event(
    args: argparse.Namespace,
    *,
    mount_checker: MountChecker | None = None,
    approval_verifier: ApprovalVerifier | None = None,
) -> tuple[int, dict[str, Any]]:
    if args.op not in ALLOWED_EVENT_OPS:
        raise ReclaimError(f"unsupported event op: {args.op}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_op")
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    verifier = approval_verifier if approval_verifier is not None else OpenSslPublicKeyVerifier()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        run_id = run_row["run_id"]
        with _run_custody_lock(run_row["state_dir"]):
            if args.op == "fail-stage":
                if not args.stage:
                    raise ReclaimError("--stage required for fail-stage", exit_code=EXIT_INVALID_ARGS, reason_code="missing_stage")
                rows = conn.execute(
                    "SELECT artifact_id FROM artifacts WHERE run_id = ? AND (stage = ? OR (artifact_class = 'checkpoint' AND state IN ('ALLOCATED', 'WRITING', 'SEALED', 'VERIFIED', 'RELEASE_ELIGIBLE'))) AND state NOT IN ('DELETED', 'QUARANTINED')",
                    (run_id, args.stage),
                ).fetchall()
                frozen_ids: list[str] = []
                for r in rows:
                    aid = r["artifact_id"]
                    conn.execute("UPDATE artifacts SET frozen = 1, state = 'FROZEN', blocked_reason = 'stage_failure_frozen' WHERE artifact_id = ?", (aid,))
                    frozen_ids.append(aid)
                if args.artifact_id:
                    art = _get_artifact_row(conn, run_id, args.artifact_id)
                    if art["state"] not in ("DELETED", "QUARANTINED"):
                        conn.execute("UPDATE artifacts SET frozen = 1, state = 'FROZEN', blocked_reason = 'stage_failure_frozen' WHERE artifact_id = ?", (art["artifact_id"],))
                        if art["artifact_id"] not in frozen_ids:
                            frozen_ids.append(art["artifact_id"])
                record_event(conn, run_id, "fail-stage", {"stage": args.stage, "reason": args.reason or "stage_failed", "frozen_artifacts": frozen_ids}, args.artifact_id)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "fail-stage", "stage": args.stage, "frozen_artifacts": frozen_ids}

            if not args.artifact_id:
                raise ReclaimError(f"--artifact-id required for op {args.op}", exit_code=EXIT_INVALID_ARGS, reason_code="missing_artifact_id")
            art = _get_artifact_row(conn, run_id, args.artifact_id)
            aid = art["artifact_id"]

            if args.op == "write-start":
                if art["state"] not in ("ALLOCATED", "WRITING"):
                    raise ReclaimError(f"cannot enter WRITING from state {art['state']}", exit_code=EXIT_BLOCKED, reason_code="invalid_state_transition")
                conn.execute("UPDATE artifacts SET state = 'WRITING' WHERE artifact_id = ?", (aid,))
                record_event(conn, run_id, "write-start", {}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "write-start", "artifact_id": aid, "state": "WRITING"}

            if args.op == "lease-acquire":
                holder = args.holder or "consumer:unknown"
                lkind = args.lease_kind or "consumer"
                lease_id = f"lease_{uuid.uuid4().hex[:10]}"
                conn.execute(
                    "INSERT INTO leases (lease_id, artifact_id, holder, lease_kind, acquired_at_ns, released_at_ns) VALUES (?, ?, ?, ?, ?, NULL)",
                    (lease_id, aid, holder, lkind, time.time_ns()),
                )
                record_event(conn, run_id, "lease-acquire", {"lease_id": lease_id, "holder": holder, "lease_kind": lkind}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "lease-acquire", "artifact_id": aid, "lease_id": lease_id}

            if args.op == "lease-release":
                now_ns = time.time_ns()
                if args.lease_id:
                    cur = conn.execute(
                        "UPDATE leases SET released_at_ns = ? WHERE lease_id = ? AND artifact_id = ? AND released_at_ns IS NULL",
                        (now_ns, args.lease_id, aid),
                    )
                elif args.holder:
                    cur = conn.execute(
                        "UPDATE leases SET released_at_ns = ? WHERE holder = ? AND artifact_id = ? AND released_at_ns IS NULL",
                        (now_ns, args.holder, aid),
                    )
                else:
                    raise ReclaimError("--lease-id or --holder required for lease-release", exit_code=EXIT_INVALID_ARGS, reason_code="missing_lease_target")
                if cur.rowcount == 0:
                    raise ReclaimError("no matching active lease found", exit_code=EXIT_INVALID_ARGS, reason_code="lease_not_found")
                record_event(conn, run_id, "lease-release", {"lease_id": args.lease_id, "holder": args.holder, "released_count": cur.rowcount}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "lease-release", "artifact_id": aid, "released_count": cur.rowcount}

            if args.op == "depend":
                if not args.depends_on:
                    raise ReclaimError("--depends-on required for depend", exit_code=EXIT_INVALID_ARGS, reason_code="missing_dependency")
                for dep in args.depends_on:
                    _get_artifact_row(conn, run_id, dep)
                    if dep == aid:
                        raise ReclaimError("artifact cannot depend on itself", exit_code=EXIT_INVALID_ARGS, reason_code="self_dependency")
                    conn.execute("INSERT OR IGNORE INTO dependencies (artifact_id, depends_on_id, created_at) VALUES (?, ?, ?)", (aid, dep, utc_now_iso()))
                if art["artifact_class"] == "checkpoint":
                    _reconcile_checkpoint_retention(conn, run_row, mc)
                record_event(conn, run_id, "depend", {"depends_on": args.depends_on}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "depend", "artifact_id": aid, "depends_on": args.depends_on}

            if args.op == "pin":
                conn.execute("UPDATE artifacts SET pinned = 1 WHERE artifact_id = ?", (aid,))
                if art["state"] == "RELEASE_ELIGIBLE":
                    conn.execute("UPDATE artifacts SET state = 'VERIFIED', superseded_by = NULL WHERE artifact_id = ?", (aid,))
                record_event(conn, run_id, "pin", {"reason": args.reason or "pinned"}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "pin", "artifact_id": aid, "pinned": True}

            if args.op == "unpin":
                scope_digest = sha256_bytes(f"event:unpin:{aid}".encode("utf-8"))
                ok_appr, appr_reason, appr_detail = _verify_and_consume_approval(conn, run_row, verifier, scope_digest, "unpin", args.approval_file)
                if not ok_appr:
                    record_event(conn, run_id, "unpin_rejected", {"reason": appr_reason, "detail": appr_detail}, aid)
                    conn.commit()
                    return EXIT_APPROVAL, {"ok": False, "command": "event", "op": "unpin", "artifact_id": aid, "reason_codes": [appr_reason], "error": appr_detail}
                conn.execute("UPDATE artifacts SET pinned = 0 WHERE artifact_id = ?", (aid,))
                record_event(conn, run_id, "unpin", {"reason": args.reason or "operator_approved_unpin"}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "unpin", "artifact_id": aid, "pinned": False}

            if args.op == "freeze":
                conn.execute("UPDATE artifacts SET frozen = 1, state = 'FROZEN', blocked_reason = ? WHERE artifact_id = ?", (args.reason or "frozen_by_event", aid))
                _reconcile_checkpoint_retention(conn, run_row, mc)
                for pr in conn.execute(
                    "SELECT artifact_id, consumed_by, superseded_by FROM artifacts WHERE run_id = ? AND state = 'RELEASE_ELIGIBLE' AND (consumed_by = ? OR superseded_by = ?)",
                    (run_id, aid, aid),
                ).fetchall():
                    if pr["consumed_by"] == aid:
                        conn.execute("UPDATE artifacts SET state = 'SEALED', consumed_by = NULL WHERE artifact_id = ?", (pr["artifact_id"],))
                    if pr["superseded_by"] == aid:
                        conn.execute("UPDATE artifacts SET state = 'SEALED', superseded_by = NULL WHERE artifact_id = ?", (pr["artifact_id"],))
                    record_event(conn, run_id, "auto_release_revoked", {"reason": "successor_frozen", "successor": aid}, pr["artifact_id"])
                record_event(conn, run_id, "freeze", {"reason": args.reason or "frozen_by_event"}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "freeze", "artifact_id": aid, "state": "FROZEN", "frozen": True}

            if args.op == "unfreeze":
                scope_digest = sha256_bytes(f"event:unfreeze:{aid}".encode("utf-8"))
                ok_appr, appr_reason, appr_detail = _verify_and_consume_approval(conn, run_row, verifier, scope_digest, "unfreeze", args.approval_file)
                if not ok_appr:
                    record_event(conn, run_id, "unfreeze_rejected", {"reason": appr_reason, "detail": appr_detail}, aid)
                    conn.commit()
                    return EXIT_APPROVAL, {"ok": False, "command": "event", "op": "unfreeze", "artifact_id": aid, "reason_codes": [appr_reason], "error": appr_detail}
                conn.execute("UPDATE artifacts SET frozen = 0, state = 'SEALED', blocked_reason = NULL WHERE artifact_id = ? AND state = 'FROZEN'", (aid,))
                record_event(conn, run_id, "unfreeze", {"reason": args.reason or "operator_approved_unfreeze"}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "unfreeze", "artifact_id": aid, "frozen": False}

            if args.op == "seal":
                if art["state"] not in ("ALLOCATED", "WRITING"):
                    raise ReclaimError(f"refusing to seal/reseal artifact in state {art['state']}", exit_code=EXIT_BLOCKED, reason_code="reseal_forbidden")
                if args.producer_exit_code is None:
                    raise ReclaimError("--producer-exit-code is required for seal", exit_code=EXIT_INVALID_ARGS, reason_code="missing_producer_exit_code")
                return _seal_artifact_locked(
                    conn,
                    run_row,
                    art,
                    mc,
                    helper_executed_producer=False,
                    producer_exit_code=int(args.producer_exit_code),
                )

            if args.op == "verify":
                if getattr(args, "verified", None) is not None:
                    raise ReclaimError("bare --verified flag is rejected; provide artifact-bound validation evidence", exit_code=EXIT_INVALID_ARGS, reason_code="bare_verified_rejected")
                if art["state"] not in ("SEALED", "VERIFIED", "RELEASE_ELIGIBLE"):
                    raise ReclaimError(f"cannot verify artifact in state {art['state']}", exit_code=EXIT_BLOCKED, reason_code="invalid_state_transition")
                is_checkpoint = (art["artifact_class"] == "checkpoint")
                if is_checkpoint:
                    if not (args.evidence_file or args.validator_cmd):
                        raise ReclaimError(
                            "checkpoint verification requires artifact-bound --evidence-file (with restart_verified:true) or --validator-cmd (emitting verified/restartable JSON receipt)",
                            exit_code=EXIT_INVALID_ARGS,
                            reason_code="checkpoint_requires_restart_evidence",
                        )
                elif not (args.evidence_file or args.validator_cmd or args.reopen_check):
                    raise ReclaimError(
                        "verify requires validation evidence: --evidence-file, --validator-cmd, or --reopen-check",
                        exit_code=EXIT_INVALID_ARGS,
                        reason_code="missing_verification_evidence",
                    )

                protected_paths = json.loads(run_row["protected_paths_json"])

                def _fail_verify(reason_code_or_list: str | list[str], ev_payload: dict[str, Any], *, event_op: str = "verify_failed") -> tuple[int, dict[str, Any]]:
                    rcodes = list(reason_code_or_list) if isinstance(reason_code_or_list, list) else [reason_code_or_list]
                    blocked_msg = ";".join(str(x) for x in rcodes[:10])
                    conn.execute("UPDATE artifacts SET frozen = 1, state = 'FROZEN', blocked_reason = ? WHERE artifact_id = ?", (blocked_msg, aid))
                    _reconcile_checkpoint_retention(conn, run_row, mc)
                    for pr in conn.execute(
                        "SELECT artifact_id, consumed_by, superseded_by FROM artifacts WHERE run_id = ? AND state = 'RELEASE_ELIGIBLE' AND (consumed_by = ? OR superseded_by = ?)",
                        (run_id, aid, aid),
                    ).fetchall():
                        if pr["consumed_by"] == aid:
                            conn.execute("UPDATE artifacts SET state = 'SEALED', consumed_by = NULL WHERE artifact_id = ?", (pr["artifact_id"],))
                        if pr["superseded_by"] == aid:
                            conn.execute("UPDATE artifacts SET state = 'SEALED', superseded_by = NULL WHERE artifact_id = ?", (pr["artifact_id"],))
                        record_event(conn, run_id, "auto_release_revoked", {"reason": "successor_verify_failed", "successor": aid}, pr["artifact_id"])
                    record_event(conn, run_id, event_op, {"reason_codes": rcodes, "evidence": ev_payload}, aid)
                    conn.commit()
                    return EXIT_BLOCKED, {
                        "ok": False,
                        "command": "event",
                        "op": "verify",
                        "artifact_id": aid,
                        "state": "FROZEN",
                        "reason_codes": rcodes,
                        "evidence": ev_payload,
                    }

                # Always run internal reopen hash verification first
                try:
                    ok_tree, tree_reasons = _verify_sealed_tree_matches(
                        conn,
                        art,
                        mc,
                        scratch_root=run_row["scratch_dir"],
                        protected_paths=protected_paths,
                        verify_hash=True,
                    )
                except (OSError, ReclaimError) as exc:
                    return _fail_verify("verify_reopen_exception", {"error": str(exc)}, event_op="verify_failed_reopen")
                if not ok_tree:
                    return _fail_verify(tree_reasons, {}, event_op="verify_failed_reopen")
                if int(art["sealed_logical_bytes"]) <= 0:
                    return _fail_verify("empty_artifact", {}, event_op="verify_failed_empty")

                evidence: dict[str, Any] = {"reopen_check": {"passed": True, "sealed_logical_bytes": int(art["sealed_logical_bytes"])}}

                if args.evidence_file:
                    try:
                        ok_ev, ev_reason, ev_info = _verify_evidence_receipt(conn, art, args.evidence_file)
                    except (OSError, ReclaimError, UnicodeDecodeError, ValueError, RecursionError) as exc:
                        return _fail_verify("evidence_read_failed", {"error": str(exc)}, event_op="verify_failed_receipt")
                    if not ok_ev:
                        return _fail_verify(ev_reason, ev_info, event_op="verify_failed_receipt")
                    evidence["evidence_file"] = ev_info

                if args.validator_cmd:
                    try:
                        raw_argv = shlex.split(args.validator_cmd)
                    except ValueError as exc:
                        return _fail_verify("invalid_validator_cmd", {"validator_cmd": args.validator_cmd, "error": str(exc)}, event_op="verify_failed_validator")
                    if not raw_argv:
                        return _fail_verify("invalid_validator_cmd", {"validator_cmd": args.validator_cmd, "error": "empty validator command"}, event_op="verify_failed_validator")
                    argv = [tok.replace("{artifact_path}", art["abs_path"]).replace("{artifact_id}", aid) for tok in raw_argv]
                    env = dict(os.environ)
                    env["RECLAIM_VERIFY_ARTIFACT_ID"] = aid
                    env["RECLAIM_VERIFY_ARTIFACT_PATH"] = art["abs_path"]
                    try:
                        proc = subprocess.run(argv, env=env, capture_output=True, text=False, timeout=60, check=False)
                    except (OSError, subprocess.SubprocessError, ValueError) as exc:
                        return _fail_verify("validator_launch_or_timeout_failed", {"argv": argv, "error": str(exc)}, event_op="verify_failed_validator")
                    raw_out = proc.stdout or b""
                    raw_err = proc.stderr or b""
                    evidence["validator_cmd"] = {
                        "argv": argv,
                        "returncode": proc.returncode,
                        "stdout_sha256": sha256_bytes(raw_out),
                        "stderr_sha256": sha256_bytes(raw_err),
                    }
                    if proc.returncode != 0:
                        return _fail_verify("verification_failed", evidence, event_op="verify_failed")
                    try:
                        stdout_text = raw_out.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        evidence["validator_cmd"]["decode_error"] = str(exc)
                        return _fail_verify("validator_invalid_utf8", evidence, event_op="verify_failed_validator")
                    try:
                        vrec = json.loads(stdout_text.strip())
                    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                        evidence["validator_cmd"]["parse_error"] = str(exc)
                        return _fail_verify("validator_receipt_missing", evidence, event_op="verify_failed_validator")
                    if not isinstance(vrec, dict) or vrec.get("artifact_id") != aid or vrec.get("verified") is not True:
                        return _fail_verify("validator_receipt_not_bound", evidence, event_op="verify_failed_validator")
                    expected_manifest = art["entries_manifest_sha256"]
                    primary_row = conn.execute("SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.' AND entry_type = 'file'", (aid,)).fetchone()
                    expected_primary = primary_row["sha256"] if primary_row else None
                    v_hash_ok = (
                        (expected_manifest and vrec.get("entries_sha256") == expected_manifest)
                        or (expected_primary and vrec.get("sha256") == expected_primary)
                    )
                    if not v_hash_ok:
                        return _fail_verify("validator_hash_not_bound", evidence, event_op="verify_failed_validator")
                    if is_checkpoint and vrec.get("restartable") is not True:
                        return _fail_verify("checkpoint_requires_restart_evidence", evidence, event_op="verify_failed_validator")
                    evidence["validator_cmd"]["receipt"] = vrec

                # Validate --supersedes BEFORE committing VERIFIED state changes
                if args.supersedes:
                    if args.supersedes == aid:
                        raise ReclaimError("self-supersession forbidden", exit_code=EXIT_BLOCKED, reason_code="self_supersession_forbidden")
                    old = _get_artifact_row(conn, run_id, args.supersedes)
                    if old["artifact_class"] != art["artifact_class"]:
                        raise ReclaimError(
                            f"cross-class supersession forbidden ({old['artifact_class']} vs {art['artifact_class']})",
                            exit_code=EXIT_BLOCKED,
                            reason_code="incompatible_class_supersession",
                        )

                now_ns = time.time_ns()
                conn.execute("UPDATE artifacts SET state = 'VERIFIED', verified_at_ns = ? WHERE artifact_id = ?", (now_ns, aid))
                released_ids: list[str] = []
                revoked_ids: list[str] = []
                if args.supersedes:
                    old = _get_artifact_row(conn, run_id, args.supersedes)
                    if old["artifact_class"] != "checkpoint":
                        if old["state"] in ("SEALED", "VERIFIED") and int(old["pinned"]) == 0 and int(old["frozen"]) == 0 and not _live_dependents(conn, old["artifact_id"]):
                            conn.execute("UPDATE artifacts SET state = 'RELEASE_ELIGIBLE', superseded_by = ? WHERE artifact_id = ?", (aid, old["artifact_id"]))
                            released_ids.append(old["artifact_id"])
                if art["artifact_class"] == "checkpoint":
                    r_rel, r_rev = _reconcile_checkpoint_retention(conn, run_row, mc)
                    released_ids.extend(r_rel)
                    revoked_ids.extend(r_rev)
                record_event(conn, run_id, "verify", {"evidence": evidence, "released_eligible": released_ids, "revoked": revoked_ids}, aid)
                conn.commit()
                return EXIT_OK, {
                    "ok": True,
                    "command": "event",
                    "op": "verify",
                    "artifact_id": aid,
                    "state": "VERIFIED",
                    "evidence": evidence,
                    "released_eligible": sorted(set(released_ids)),
                    "revoked_release_eligible": sorted(set(revoked_ids)),
                }

            if args.op == "consume":
                if art["artifact_class"] == "checkpoint":
                    raise ReclaimError("checkpoints cannot be released via consume; use verified rolling retention", exit_code=EXIT_BLOCKED, reason_code="checkpoint_consume_forbidden")
                if art["state"] not in ("SEALED", "VERIFIED", "RELEASE_ELIGIBLE"):
                    raise ReclaimError(f"cannot consume artifact in state {art['state']}", exit_code=EXIT_BLOCKED, reason_code="invalid_state_transition")
                if not args.consumed_by:
                    raise ReclaimError("--consumed-by <verified-artifact-id> or 'promoted' required", exit_code=EXIT_INVALID_ARGS, reason_code="missing_consumed_by")
                if args.consumed_by == aid:
                    raise ReclaimError("self-consumption forbidden", exit_code=EXIT_BLOCKED, reason_code="self_consume_forbidden")
                if args.consumed_by != "promoted":
                    successor = _get_artifact_row(conn, run_id, args.consumed_by)
                    if successor["state"] != "VERIFIED":
                        raise ReclaimError(
                            f"successor {args.consumed_by} must be VERIFIED (got {successor['state']})",
                            exit_code=EXIT_BLOCKED,
                            reason_code="successor_not_verified",
                        )
                else:
                    if not args.evidence_file:
                        raise ReclaimError("--evidence-file (artifact-bound JSON receipt) required when --consumed-by promoted", exit_code=EXIT_INVALID_ARGS, reason_code="missing_verification_evidence")
                    ok_ev, ev_reason, ev_info = _verify_evidence_receipt(conn, art, args.evidence_file)
                    if not ok_ev:
                        raise ReclaimError(f"promotion evidence rejected: {ev_reason}", exit_code=EXIT_BLOCKED, reason_code=ev_reason)
                if int(art["pinned"]) == 1:
                    raise ReclaimError("artifact is pinned", exit_code=EXIT_BLOCKED, reason_code="artifact_pinned")
                if int(art["frozen"]) == 1:
                    raise ReclaimError("artifact is frozen", exit_code=EXIT_BLOCKED, reason_code="artifact_frozen")
                deps = _live_dependents(conn, aid)
                if deps:
                    raise ReclaimError(f"artifact has live dependents: {deps}", exit_code=EXIT_BLOCKED, reason_code="live_dependencies")
                conn.execute("UPDATE artifacts SET state = 'RELEASE_ELIGIBLE', consumed_by = ? WHERE artifact_id = ?", (args.consumed_by, aid))
                record_event(conn, run_id, "consume", {"consumed_by": args.consumed_by}, aid)
                conn.commit()
                return EXIT_OK, {"ok": True, "command": "event", "op": "consume", "artifact_id": aid, "state": "RELEASE_ELIGIBLE", "consumed_by": args.consumed_by}

            raise ReclaimError(f"unhandled op: {args.op}", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_op")
    finally:
        conn.close()


def cmd_discover(
    args: argparse.Namespace,
    *,
    mount_checker: MountChecker | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    ok_m, m_err = mc.available()
    if not ok_m:
        raise ReclaimError(f"mount table unavailable during discover: {m_err}", exit_code=EXIT_BLOCKED, reason_code="mount_check_unavailable")
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        root_abs = os.path.realpath(args.root)
        if not os.path.isdir(root_abs):
            raise ReclaimError(f"discover root not found: {root_abs}", exit_code=EXIT_INVALID_ARGS, reason_code="root_not_found")
        authorized_roots = json.loads(run_row["authorized_roots_json"])
        if not any(is_within(root_abs, ar) for ar in authorized_roots):
            raise ReclaimError(f"root outside authorized_roots: {root_abs}", exit_code=EXIT_BLOCKED, reason_code="root_outside_authorized")
        protected_paths = json.loads(run_row["protected_paths_json"])
        protected_inodes = _protected_inode_set(run_row)
        min_size = parse_size(args.min_size) if args.min_size else 0
        older_than_s = parse_duration_seconds(args.older_than) if args.older_than else 0.0
        pattern = args.pattern
        now_s = time.time()
        candidates: list[dict[str, Any]] = []
        warnings: list[str] = []
        incomplete = False
        root_st = os.lstat(root_abs)
        root_dev = int(root_st.st_dev)

        def _scan_dir(dir_fd: int, abs_dir: str, rel_prefix: str) -> None:
            nonlocal incomplete
            try:
                names = sorted(os.listdir(dir_fd))
            except OSError as exc:
                incomplete = True
                warnings.append(f"unreadable_dir:{abs_dir}:{exc.errno}")
                return
            for name in names:
                rel = name if not rel_prefix else f"{rel_prefix}/{name}"
                child_abs = os.path.join(abs_dir, name)
                if child_abs == run_row["scratch_dir"] or is_within(child_abs, run_row["scratch_dir"]) or is_within(child_abs, run_row["state_dir"]):
                    continue
                try:
                    lst = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc:
                    incomplete = True
                    warnings.append(f"unstatable:{child_abs}:{exc.errno}")
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    warnings.append(f"symlink_skipped:{child_abs}")
                    continue
                if int(lst.st_dev) != root_dev or mc.is_submount(child_abs, root_abs):
                    warnings.append(f"mount_crossing_skipped:{child_abs}")
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    try:
                        sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    except OSError as exc:
                        incomplete = True
                        warnings.append(f"unopenable_dir:{child_abs}:{exc.errno}")
                        continue
                    try:
                        _scan_dir(sfd, child_abs, rel)
                    finally:
                        os.close(sfd)
                elif stat.S_ISREG(lst.st_mode):
                    if pattern and not fnmatch.fnmatch(name, pattern):
                        continue
                    if lst.st_size < min_size:
                        continue
                    if older_than_s > 0 and (now_s - lst.st_mtime) < older_than_s:
                        continue
                    is_prot = _is_protected_object(child_abs, lst, protected_paths, protected_inodes)
                    digest: str | None = None
                    if not is_prot:
                        try:
                            digest, _ = sha256_file_nofollow(dir_fd, name)
                        except (OSError, ReclaimError) as exc:
                            incomplete = True
                            warnings.append(f"hash_failed:{child_abs}:{exc}")
                            continue
                    candidates.append({
                        "path": child_abs,
                        "relpath": rel,
                        "origin": "preexisting_untrusted",
                        "tier": 3 if is_prot else 2,
                        "auto_delete": False,
                        "auto_quarantine": False,
                        "approval_required": not is_prot,
                        "protected": is_prot,
                        "dev": int(lst.st_dev),
                        "ino": int(lst.st_ino),
                        "size": int(lst.st_size),
                        "nlink": int(lst.st_nlink),
                        "mtime_ns": int(lst.st_mtime_ns),
                        "ctime_ns": int(lst.st_ctime_ns),
                        "sha256": digest,
                    })

        rfd = os.open(root_abs, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _scan_dir(rfd, root_abs, "")
        finally:
            os.close(rfd)

        discovery_id = f"disc_{uuid.uuid4().hex[:10]}"
        conn.execute(
            """
            INSERT INTO discoveries (
                discovery_id, run_id, created_at, root_path, min_size_bytes,
                older_than_seconds, pattern, incomplete_inventory, warnings_json, candidates_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                discovery_id,
                run_row["run_id"],
                utc_now_iso(),
                root_abs,
                min_size,
                older_than_s,
                pattern,
                1 if incomplete else 0,
                canonical_json(warnings),
                canonical_json(candidates),
            ),
        )
        record_event(conn, run_row["run_id"], "discover", {"discovery_id": discovery_id, "root": root_abs, "candidate_count": len(candidates), "incomplete_inventory": incomplete})
        conn.commit()
    finally:
        conn.close()

    return EXIT_OK, {
        "ok": True,
        "command": "discover",
        "run_id": run_row["run_id"],
        "discovery_id": discovery_id,
        "root": root_abs,
        "candidate_count": len(candidates),
        "incomplete_inventory": incomplete,
        "warnings": warnings,
        "candidates": candidates,
    }


def _evaluate_artifact_for_plan(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    art: dict[str, Any],
    protected_paths: list[str],
    probe: HandleProbe,
    mc: MountChecker,
) -> tuple[str, list[str]]:
    aid = art["artifact_id"]
    state = art["state"]

    if state in ("DELETED", "QUARANTINED"):
        return "retained", [f"already_{state.lower()}"]
    if state in ("PARTIAL", "RELEASING"):
        return "blocked", [f"recovery_required:{state.lower()}"]
    if state == "BLOCKED":
        return "blocked", [art["blocked_reason"] or "artifact_blocked"]
    if state == "FROZEN" or int(art["frozen"]) == 1:
        return "retained", ["artifact_frozen"]
    if int(art["pinned"]) == 1:
        return "retained", ["artifact_pinned"]
    if int(run_row.get("protected_inventory_incomplete", 0)) == 1:
        return "blocked", ["protected_inventory_incomplete"]
    if _is_protected_path(art["abs_path"], protected_paths):
        return "blocked", ["protected_tier3"]
    if art["origin"] != "run_allocated":
        return "blocked", [f"untrusted_origin:{art['origin']}"]
    if int(art["tier"]) not in (0, 1):
        return "blocked", [f"tier_{art['tier']}_not_auto_eligible"]
    if state != "RELEASE_ELIGIBLE":
        return "retained", [f"state_{state.lower()}_not_release_eligible"]
    if int(art["producer_completed"]) != 1:
        return "blocked", ["producer_not_completed"]
    if art["kind"] == "dir" and art["producer_provenance"] not in ("helper_executed", "helper_allocated_children"):
        return "blocked", ["unproven_directory_provenance"]
    if _live_leases_count(conn, aid) > 0:
        return "blocked", ["active_lease"]
    deps = _live_dependents(conn, aid)
    if deps:
        return "blocked", [f"live_dependencies:{','.join(deps)}"]
    if not is_within(art["abs_path"], run_row["scratch_dir"]):
        return "blocked", ["outside_scratch_root"]

    ok_ckpt, ckpt_reasons = _checkpoint_release_allowed(conn, run_row, art, mc)
    if not ok_ckpt:
        return "blocked", ckpt_reasons

    # Revalidate non-checkpoint release successors (consumed_by / superseded_by)
    if art.get("consumed_by") and art["consumed_by"] != "promoted":
        srow = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?", (art["consumed_by"], run_row["run_id"])).fetchone()
        succ_ok = False
        if srow is not None:
            sart = dict(srow)
            if sart["state"] == "VERIFIED" and int(sart["frozen"]) == 0:
                tree_ok, _ = _verify_sealed_tree_matches(conn, sart, mc, scratch_root=run_row["scratch_dir"], protected_paths=protected_paths, verify_hash=False)
                if tree_ok:
                    succ_ok = _artifact_dependency_chain_intact(conn, run_row, sart["artifact_id"], mc, protected_paths)
        if not succ_ok:
            conn.execute("UPDATE artifacts SET state = 'SEALED', consumed_by = NULL WHERE artifact_id = ?", (aid,))
            record_event(conn, run_row["run_id"], "auto_release_revoked", {"reason": "consumed_by_successor_invalid", "successor": art["consumed_by"]}, aid)
            conn.commit()
            return "blocked", ["consumed_by_successor_invalid"]

    if art.get("superseded_by") and art["artifact_class"] != "checkpoint":
        srow = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?", (art["superseded_by"], run_row["run_id"])).fetchone()
        succ_ok = False
        if srow is not None:
            sart = dict(srow)
            if sart["state"] == "VERIFIED" and int(sart["frozen"]) == 0:
                tree_ok, _ = _verify_sealed_tree_matches(conn, sart, mc, scratch_root=run_row["scratch_dir"], protected_paths=protected_paths, verify_hash=False)
                if tree_ok:
                    succ_ok = _artifact_dependency_chain_intact(conn, run_row, sart["artifact_id"], mc, protected_paths)
        if not succ_ok:
            conn.execute("UPDATE artifacts SET state = 'SEALED', superseded_by = NULL WHERE artifact_id = ?", (aid,))
            record_event(conn, run_row["run_id"], "auto_release_revoked", {"reason": "superseded_by_successor_invalid", "successor": art["superseded_by"]}, aid)
            conn.commit()
            return "blocked", ["superseded_by_successor_invalid"]

    ok_tree, tree_reasons = _verify_sealed_tree_matches(
        conn,
        art,
        mc,
        scratch_root=run_row["scratch_dir"],
        protected_paths=protected_paths,
        verify_hash=False,
    )
    if not ok_tree:
        return "blocked", tree_reasons

    probe_res = probe.inspect([art["abs_path"]], is_dir=(art["kind"] == "dir"))
    if probe_res.status == ProbeStatus.ACTIVE:
        return "blocked", [f"handle_active:{probe_res.reason_code}"]
    if probe_res.status != ProbeStatus.CLEAR_IN_SCOPE:
        return "blocked", [f"handle_check_unknown:{probe_res.reason_code}"]

    return ("delete" if int(art["tier"]) == 0 else "quarantine"), ["auto_eligible_all_gates_passed"]


def cmd_plan(
    args: argparse.Namespace,
    *,
    handle_probe: HandleProbe | None = None,
    mount_checker: MountChecker | None = None,
    available_bytes_override: int | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        run_id = run_row["run_id"]
        with _run_custody_lock(run_row["state_dir"]):
            probe = handle_probe if handle_probe is not None else LsofHandleProbe(run_row["state_dir"])
            protected_paths = json.loads(run_row["protected_paths_json"])
            avail_bytes = int(available_bytes_override) if available_bytes_override is not None else statvfs_available_bytes(run_row["scratch_dir"])
            capacity = _compute_pressure(
                avail_bytes,
                int(run_row["warning_bytes"]),
                int(run_row["critical_bytes"]),
                int(args.next_stage_bytes),
                previous_state=str(run_row.get("current_pressure_state", "NORMAL")),
            )
            conn.execute("UPDATE runs SET current_pressure_state = ? WHERE run_id = ?", (capacity["pressure_state"], run_id))
            _reconcile_checkpoint_retention(conn, run_row, mc)
            conn.commit()

            tier2_action = args.tier2_action
            if tier2_action not in ("quarantine", "delete"):
                raise ReclaimError("tier2-action must be quarantine or delete", exit_code=EXIT_INVALID_ARGS, reason_code="invalid_action")

            delete_manifest: list[dict[str, Any]] = []
            quarantine_manifest: list[dict[str, Any]] = []
            approval_required_manifest: list[dict[str, Any]] = []
            retained_manifest: list[dict[str, Any]] = []
            blocked_manifest: list[dict[str, Any]] = []

            art_rows = conn.execute("SELECT * FROM artifacts WHERE run_id = ? ORDER BY allocated_at_ns ASC, artifact_id ASC", (run_id,)).fetchall()
            for r in art_rows:
                art = dict(r)
                if art["artifact_class"] == "historical":
                    retained_manifest.append({
                        "artifact_id": art["artifact_id"],
                        "path": art["abs_path"],
                        "kind": art["kind"],
                        "artifact_class": art["artifact_class"],
                        "origin": art["origin"],
                        "tier": int(art["tier"]),
                        "state": art["state"],
                        "logical_bytes": int(art["sealed_logical_bytes"]),
                        "reason_codes": [f"historical_{art['state'].lower()}"],
                    })
                    continue
                disp, reasons = _evaluate_artifact_for_plan(conn, run_row, art, protected_paths, probe, mc)
                item = {
                    "artifact_id": art["artifact_id"],
                    "path": art["abs_path"],
                    "kind": art["kind"],
                    "artifact_class": art["artifact_class"],
                    "origin": art["origin"],
                    "tier": int(art["tier"]),
                    "state": art["state"],
                    "logical_bytes": int(art["sealed_logical_bytes"]),
                    "root_dev": int(art["root_dev"]),
                    "root_ino": int(art["root_ino"]),
                    "reason_codes": reasons,
                }
                if disp == "delete":
                    item["action"] = "delete"
                    delete_manifest.append(item)
                elif disp == "quarantine":
                    item["action"] = "quarantine"
                    item["dest_path"] = os.path.join(run_row["quarantine_dir"], art["artifact_id"], art["name"])
                    quarantine_manifest.append(item)
                elif disp == "blocked":
                    blocked_manifest.append(item)
                else:
                    retained_manifest.append(item)

            if args.include_discovery:
                drow = conn.execute("SELECT * FROM discoveries WHERE discovery_id = ? AND run_id = ?", (args.include_discovery, run_id)).fetchone()
                if drow is None:
                    raise ReclaimError(f"discovery_id not found: {args.include_discovery}", exit_code=EXIT_INVALID_ARGS, reason_code="discovery_not_found")
                protected_inodes = _protected_inode_set(run_row)
                if int(run_row.get("protected_inventory_incomplete", 0)) == 1:
                    blocked_manifest.append({
                        "discovery_id": args.include_discovery,
                        "path": drow["root_path"],
                        "origin": "preexisting_untrusted",
                        "tier": 2,
                        "reason_codes": ["protected_inventory_incomplete"],
                    })
                elif int(drow["incomplete_inventory"]) == 1:
                    blocked_manifest.append({
                        "discovery_id": args.include_discovery,
                        "path": drow["root_path"],
                        "origin": "preexisting_untrusted",
                        "tier": 2,
                        "reason_codes": ["incomplete_inventory"],
                    })
                else:
                    for cand in json.loads(drow["candidates_json"]):
                        cand_inode = (int(cand["dev"]), int(cand["ino"]))
                        if cand.get("protected") or _is_protected_path(cand["path"], protected_paths) or cand_inode in protected_inodes:
                            retained_manifest.append({
                                "path": cand["path"],
                                "origin": "preexisting_untrusted",
                                "tier": 3,
                                "logical_bytes": int(cand["size"]),
                                "reason_codes": ["protected_tier3"],
                            })
                            continue
                        cid = f"hist_{sha256_bytes(cand['path'].encode())[-12:]}"
                        entry = {
                            "candidate_id": cid,
                            "discovery_id": args.include_discovery,
                            "path": cand["path"],
                            "kind": "file",
                            "origin": "preexisting_untrusted",
                            "tier": 2,
                            "action": tier2_action,
                            "dev": int(cand["dev"]),
                            "ino": int(cand["ino"]),
                            "size": int(cand["size"]),
                            "nlink": int(cand["nlink"]),
                            "mtime_ns": int(cand["mtime_ns"]),
                            "ctime_ns": int(cand["ctime_ns"]),
                            "sha256": cand["sha256"],
                            "approval_required": True,
                            "reason_codes": ["preexisting_requires_independent_approval"],
                        }
                        if tier2_action == "quarantine":
                            entry["dest_path"] = os.path.join(run_row["quarantine_dir"], cid, os.path.basename(cand["path"]))
                        approval_required_manifest.append(entry)

            plan_body = {
                "schema_version": SCHEMA_VERSION,
                "policy_version": POLICY_VERSION,
                "run_id": run_id,
                "created_at": utc_now_iso(),
                "tier2_action": tier2_action,
                "capacity_assessment": capacity,
                "delete_manifest": delete_manifest,
                "quarantine_manifest": quarantine_manifest,
                "approval_required_manifest": approval_required_manifest,
                "retained_manifest": retained_manifest,
                "blocked_manifest": blocked_manifest,
            }
            plan_digest = sha256_bytes(canonical_json(plan_body).encode("utf-8"))
            full_plan = dict(plan_body)
            full_plan["plan_digest"] = plan_digest
            plan_path = os.path.join(run_row["state_dir"], "plans", f"{plan_digest.replace(':', '_')}.json")
            tmp_plan = plan_path + ".tmp"
            with open(tmp_plan, "w", encoding="utf-8") as fh:
                json.dump(full_plan, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_plan, plan_path)

            conn.execute(
                "INSERT INTO plans (plan_digest, run_id, created_at, plan_path, pressure_state, tier2_action, plan_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (plan_digest, run_id, plan_body["created_at"], plan_path, capacity["pressure_state"], tier2_action, canonical_json(full_plan)),
            )
            record_event(
                conn,
                run_id,
                "plan",
                {
                    "plan_digest": plan_digest,
                    "pressure_state": capacity["pressure_state"],
                    "delete_count": len(delete_manifest),
                    "quarantine_count": len(quarantine_manifest),
                    "approval_required_count": len(approval_required_manifest),
                    "retained_count": len(retained_manifest),
                    "blocked_count": len(blocked_manifest),
                },
            )
            conn.commit()
    finally:
        conn.close()

    return EXIT_OK, {
        "ok": True,
        "command": "plan",
        "run_id": run_id,
        "plan_digest": plan_digest,
        "plan_path": plan_path,
        "capacity_assessment": capacity,
        "delete_count": len(delete_manifest),
        "quarantine_count": len(quarantine_manifest),
        "approval_required_count": len(approval_required_manifest),
        "retained_count": len(retained_manifest),
        "blocked_count": len(blocked_manifest),
        "delete_logical_bytes": sum(i["logical_bytes"] for i in delete_manifest),
        "quarantine_logical_bytes": sum(i["logical_bytes"] for i in quarantine_manifest),
        "approval_required_logical_bytes": sum(i["size"] for i in approval_required_manifest),
        "delete_manifest": delete_manifest,
        "quarantine_manifest": quarantine_manifest,
        "approval_required_manifest": approval_required_manifest,
        "retained_manifest": retained_manifest,
        "blocked_manifest": blocked_manifest,
    }


def _delete_sealed_artifact(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    plan_digest: str,
    art: dict[str, Any],
    mount_checker: MountChecker,
    *,
    mutation_hook: Callable[[str, str], None] | None = None,
) -> tuple[bool, int, list[str]]:
    aid = art["artifact_id"]
    run_id = run_row["run_id"]
    scratch_root = run_row["scratch_dir"]
    entries = [dict(r) for r in conn.execute("SELECT * FROM entries WHERE artifact_id = ?", (aid,)).fetchall()]
    file_entries = sorted([e for e in entries if e["entry_type"] == "file"], key=lambda x: x["relpath"])
    # Strict component-depth descending sort so "." (depth 0) is strictly last
    dir_entries = sorted(
        [e for e in entries if e["entry_type"] == "dir"],
        key=lambda x: (0 if x["relpath"] == "." else len(x["relpath"].split("/")), x["relpath"]),
        reverse=True,
    )
    deleted_bytes = 0
    container_name = os.path.basename(os.path.dirname(art["abs_path"]))

    if art["kind"] == "file":
        if len(file_entries) != 1:
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'invalid_file_entry_count' WHERE artifact_id = ?", (aid,))
            conn.commit()
            return False, 0, ["invalid_file_entry_count"]
        e = file_entries[0]
        base = os.path.basename(art["abs_path"])
        parent_parts = _relative_parts_under(os.path.dirname(art["abs_path"]), scratch_root)
        conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (aid,))
        op_id = _journal_intent(conn, run_id, plan_digest, aid, "delete", ".", art["abs_path"], "file", e, commit=False)
        conn.commit()
        if mutation_hook:
            mutation_hook("after_intent", art["abs_path"])
        fds: list[int] = []
        try:
            pfd, fds = open_dir_chain_nofollow_checked(scratch_root, parent_parts, int(art["root_dev"]), mount_checker)
            st = os.stat(base, dir_fd=pfd, follow_symlinks=False)
            if (
                not stat.S_ISREG(st.st_mode)
                or int(st.st_dev) != int(e["dev"])
                or int(st.st_ino) != int(e["ino"])
                or int(st.st_size) != int(e["size"])
                or int(st.st_nlink) != 1
                or int(st.st_mtime_ns) != int(e["mtime_ns"])
                or int(st.st_ctime_ns) != int(e["ctime_ns"])
            ):
                _journal_finish(conn, op_id, "FAILED", "identity_drift_at_unlink")
                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'identity_drift_at_unlink' WHERE artifact_id = ?", (aid,))
                conn.commit()
                return False, 0, ["identity_drift_at_unlink"]
            os.unlink(base, dir_fd=pfd)
            if mutation_hook:
                mutation_hook("after_unlink", art["abs_path"])
            if os.path.lexists(art["abs_path"]):
                _journal_finish(conn, op_id, "FAILED", "still_exists_after_unlink")
                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'still_exists_after_unlink' WHERE artifact_id = ?", (aid,))
                conn.commit()
                return False, 0, ["still_exists_after_unlink"]
            _journal_finish(conn, op_id, "DONE", "unlinked")
            deleted_bytes += int(e["size"])
        except (OSError, ReclaimError) as exc:
            msg = getattr(exc, "reason_code", f"os_error:{getattr(exc, 'errno', exc)}")
            _journal_finish(conn, op_id, "FAILED", msg)
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (msg, aid))
            conn.commit()
            return False, deleted_bytes, [msg]
        finally:
            close_fds(fds)

        ok_c, c_reasons = _remove_empty_container_journaled(conn, run_row, plan_digest, aid, container_name)
        if not ok_c:
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (";".join(c_reasons), aid))
            conn.commit()
            return False, deleted_bytes, c_reasons
        conn.execute("UPDATE artifacts SET state = 'DELETED', blocked_reason = NULL WHERE artifact_id = ?", (aid,))
        record_event(conn, run_id, "deleted", {"logical_bytes": deleted_bytes, "plan_digest": plan_digest}, aid)
        conn.commit()
        return True, deleted_bytes, []

    # Directory artifact
    if not file_entries and not dir_entries:
        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'empty_directory_entries' WHERE artifact_id = ?", (aid,))
        conn.commit()
        return False, 0, ["empty_directory_entries"]
    releasing_committed = False
    root_parts = _relative_parts_under(art["abs_path"], scratch_root)
    for e in file_entries:
        rel_parts = validate_relpath(e["relpath"])
        full_parts = root_parts + rel_parts[:-1]
        base = rel_parts[-1]
        full_path = os.path.join(art["abs_path"], *rel_parts)
        if not releasing_committed:
            conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (aid,))
            op_id = _journal_intent(conn, run_id, plan_digest, aid, "delete", e["relpath"], full_path, "file", e, commit=False)
            conn.commit()
            releasing_committed = True
        else:
            op_id = _journal_intent(conn, run_id, plan_digest, aid, "delete", e["relpath"], full_path, "file", e)
        if mutation_hook:
            mutation_hook("after_intent", full_path)
        fds = []
        try:
            pfd, fds = open_dir_chain_nofollow_checked(scratch_root, full_parts, int(art["root_dev"]), mount_checker)
            st = os.stat(base, dir_fd=pfd, follow_symlinks=False)
            if (
                not stat.S_ISREG(st.st_mode)
                or int(st.st_dev) != int(e["dev"])
                or int(st.st_ino) != int(e["ino"])
                or int(st.st_size) != int(e["size"])
                or int(st.st_nlink) != 1
                or int(st.st_mtime_ns) != int(e["mtime_ns"])
                or int(st.st_ctime_ns) != int(e["ctime_ns"])
            ):
                _journal_finish(conn, op_id, "FAILED", f"identity_drift_at_unlink:{e['relpath']}")
                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (f"identity_drift_at_unlink:{e['relpath']}", aid))
                conn.commit()
                return False, deleted_bytes, [f"identity_drift_at_unlink:{e['relpath']}"]
            os.unlink(base, dir_fd=pfd)
            if mutation_hook:
                mutation_hook("after_unlink", full_path)
            _journal_finish(conn, op_id, "DONE", "unlinked")
            deleted_bytes += int(e["size"])
        except (OSError, ReclaimError) as exc:
            msg = getattr(exc, "reason_code", f"os_error:{e['relpath']}:{getattr(exc, 'errno', exc)}")
            _journal_finish(conn, op_id, "FAILED", msg)
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (msg, aid))
            conn.commit()
            return False, deleted_bytes, [msg]
        finally:
            close_fds(fds)

    for e in dir_entries:
        rel = e["relpath"]
        if rel == ".":
            target_abs = art["abs_path"]
            parent_parts = root_parts[:-1]
            base = root_parts[-1]
        else:
            parts = validate_relpath(rel)
            target_abs = os.path.join(art["abs_path"], *parts)
            parent_parts = root_parts + parts[:-1]
            base = parts[-1]
        if not releasing_committed:
            conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (aid,))
            op_id = _journal_intent(conn, run_id, plan_digest, aid, "rmdir", rel, target_abs, "dir", e, commit=False)
            conn.commit()
            releasing_committed = True
        else:
            op_id = _journal_intent(conn, run_id, plan_digest, aid, "rmdir", rel, target_abs, "dir", e)
        fds = []
        try:
            pfd, fds = open_dir_chain_nofollow_checked(scratch_root, parent_parts, int(art["root_dev"]), mount_checker)
            st = os.stat(base, dir_fd=pfd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode) or int(st.st_dev) != int(e["dev"]) or int(st.st_ino) != int(e["ino"]):
                _journal_finish(conn, op_id, "FAILED", f"dir_identity_drift:{rel}")
                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (f"dir_identity_drift:{rel}", aid))
                conn.commit()
                return False, deleted_bytes, [f"dir_identity_drift:{rel}"]
            os.rmdir(base, dir_fd=pfd)
            _journal_finish(conn, op_id, "DONE", "rmdir")
        except (OSError, ReclaimError) as exc:
            msg = getattr(exc, "reason_code", f"rmdir_error:{rel}:{getattr(exc, 'errno', exc)}")
            _journal_finish(conn, op_id, "FAILED", msg)
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (msg, aid))
            conn.commit()
            return False, deleted_bytes, [msg]
        finally:
            close_fds(fds)

    if os.path.lexists(art["abs_path"]):
        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'root_still_exists' WHERE artifact_id = ?", (aid,))
        conn.commit()
        return False, deleted_bytes, ["root_still_exists"]

    ok_c, c_reasons = _remove_empty_container_journaled(conn, run_row, plan_digest, aid, container_name)
    if not ok_c:
        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = ? WHERE artifact_id = ?", (";".join(c_reasons), aid))
        conn.commit()
        return False, deleted_bytes, c_reasons
    conn.execute("UPDATE artifacts SET state = 'DELETED', blocked_reason = NULL WHERE artifact_id = ?", (aid,))
    record_event(conn, run_id, "deleted", {"logical_bytes": deleted_bytes, "plan_digest": plan_digest, "file_count": len(file_entries), "dir_count": len(dir_entries)}, aid)
    conn.commit()
    return True, deleted_bytes, []


def _quarantine_artifact(
    conn: sqlite3.Connection,
    run_row: dict[str, Any],
    plan_digest: str,
    art: dict[str, Any],
    dest_path: str,
    mount_checker: MountChecker,
    *,
    mutation_hook: Callable[[str, str], None] | None = None,
) -> tuple[bool, int, list[str]]:
    aid = art["artifact_id"]
    run_id = run_row["run_id"]
    scratch_root = run_row["scratch_dir"]
    q_dir = run_row["quarantine_dir"]
    if int(os.lstat(q_dir).st_dev) != int(art["root_dev"]):
        return False, 0, ["cross_volume_quarantine_refused"]
    if not is_within(dest_path, q_dir):
        return False, 0, ["quarantine_destination_outside_root"]

    dest_parent = os.path.dirname(dest_path)
    os.makedirs(dest_parent, mode=0o700, exist_ok=True)
    src_parent_parts = _relative_parts_under(os.path.dirname(art["abs_path"]), scratch_root)
    dst_parent_parts = _relative_parts_under(dest_parent, scratch_root)
    src_name = os.path.basename(art["abs_path"])
    dst_name = os.path.basename(dest_path)

    src_fds: list[int] = []
    dst_fds: list[int] = []
    try:
        src_pfd, src_fds = open_dir_chain_nofollow_checked(scratch_root, src_parent_parts, int(art["root_dev"]), mount_checker)
        dst_pfd, dst_fds = open_dir_chain_nofollow_checked(scratch_root, dst_parent_parts, int(art["root_dev"]), mount_checker)
        src_st = os.stat(src_name, dir_fd=src_pfd, follow_symlinks=False)
        if int(src_st.st_dev) != int(art["root_dev"]) or int(src_st.st_ino) != int(art["root_ino"]):
            return False, 0, ["identity_drift_at_quarantine"]
        expected_sha: str | None = None
        if art["kind"] == "file":
            srow = conn.execute(
                "SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.' AND entry_type = 'file'",
                (aid,),
            ).fetchone()
            expected_sha = srow["sha256"] if srow is not None else None
        entry_row = {
            "dev": int(src_st.st_dev),
            "ino": int(src_st.st_ino),
            "size": int(art["sealed_logical_bytes"]),
            "mtime_ns": int(src_st.st_mtime_ns),
            "ctime_ns": int(src_st.st_ctime_ns),
            "sha256": expected_sha,
        }
        conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (aid,))
        op_id = _journal_intent(conn, run_id, plan_digest, aid, "quarantine", ".", art["abs_path"], art["kind"], entry_row, dest_path=dest_path, commit=False)
        conn.commit()
        if mutation_hook:
            mutation_hook("after_intent", art["abs_path"])
        # Re-verify FULL sealed tree + SHA-256 immediately before kernel rename (R3)
        ok_full, full_reasons = _verify_sealed_tree_matches(
            conn,
            art,
            mount_checker,
            scratch_root=scratch_root,
            verify_hash=True,
        )
        if not ok_full:
            _journal_finish(conn, op_id, "FAILED", f"identity_drift_at_quarantine:{','.join(full_reasons[:3])}")
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'identity_drift_at_quarantine' WHERE artifact_id = ?", (aid,))
            conn.commit()
            return False, 0, ["identity_drift_at_quarantine"] + full_reasons
        try:
            _atomic_rename_noreplace(src_pfd, src_name, dst_pfd, dst_name)
        except OSError as exc:
            _journal_finish(conn, op_id, "FAILED", f"rename_error:{exc.errno}")
            conn.execute("UPDATE artifacts SET state = 'SEALED', blocked_reason = ? WHERE artifact_id = ?", (f"rename_error:{exc.errno}", aid))
            conn.commit()
            return False, 0, ["quarantine_destination_exists" if exc.errno == errno.EEXIST else f"rename_error:{exc.errno}"]
        if mutation_hook:
            mutation_hook("after_rename", dest_path)
        dst_st = os.stat(dst_name, dir_fd=dst_pfd, follow_symlinks=False)
        post_ok = (not os.path.lexists(art["abs_path"])) and int(dst_st.st_dev) == int(src_st.st_dev) and int(dst_st.st_ino) == int(src_st.st_ino)
        post_reasons: list[str] = []
        if post_ok:
            post_ok, post_reasons = _verify_sealed_tree_matches(
                conn,
                art,
                mount_checker,
                scratch_root=scratch_root,
                verify_hash=True,
                target_abs_override=dest_path,
                ignore_root_ctime=True,
            )
        if not post_ok:
            _journal_finish(conn, op_id, "FAILED", f"quarantine_postcheck_failed:{','.join(post_reasons[:3])}")
            conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'quarantine_postcheck_failed' WHERE artifact_id = ?", (aid,))
            conn.commit()
            return False, 0, ["quarantine_postcheck_failed"] + post_reasons
        q_bytes = int(art["sealed_logical_bytes"])
        # Commit DONE + QUARANTINED state + event in ONE atomic SQLite transaction (R3)
        conn.execute(
            "UPDATE operations SET status = 'DONE', updated_at = ?, detail = ? WHERE op_id = ?",
            (utc_now_iso(), "quarantined", op_id),
        )
        conn.execute(
            """
            UPDATE artifacts SET
                state = 'QUARANTINED',
                quarantine_path = ?,
                quarantine_dev = ?,
                quarantine_ino = ?,
                quarantine_original_parent = ?,
                quarantine_original_name = ?,
                blocked_reason = NULL
            WHERE artifact_id = ?
            """,
            (dest_path, int(dst_st.st_dev), int(dst_st.st_ino), os.path.dirname(art["abs_path"]), src_name, aid),
        )
        record_event(conn, run_id, "quarantined", {"logical_bytes": q_bytes, "dest_path": dest_path, "plan_digest": plan_digest}, aid)
        conn.commit()
        return True, q_bytes, []
    except (OSError, ReclaimError) as exc:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        return False, 0, [getattr(exc, "reason_code", f"rename_error:{getattr(exc, 'errno', exc)}")]
    finally:
        close_fds(dst_fds)
        close_fds(src_fds)


def _snapshot_filesystems(paths: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for p in paths:
        dev, avail = statvfs_snapshot(p)
        out[str(dev)] = avail
    return out


def cmd_apply(
    args: argparse.Namespace,
    *,
    handle_probe: HandleProbe | None = None,
    mount_checker: MountChecker | None = None,
    approval_verifier: ApprovalVerifier | None = None,
    mutation_hook: Callable[[str, str], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    verifier = approval_verifier if approval_verifier is not None else OpenSslPublicKeyVerifier()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        run_id = run_row["run_id"]
        with contextlib.ExitStack() as _custody_stack:
            try:
                _custody_stack.enter_context(_run_custody_lock(run_row["state_dir"]))
            except ReclaimError as exc:
                avail_err = statvfs_available_bytes(run_row["scratch_dir"])
                return exc.exit_code, {
                    "ok": False,
                    "command": "apply",
                    "mode": "commit" if args.commit else "dry_run",
                    "run_id": run_id,
                    "plan_digest": args.plan_digest,
                    "logical_bytes_deleted": 0,
                    "logical_bytes_quarantined": 0,
                    "available_bytes_before": avail_err,
                    "available_bytes_after": avail_err,
                    "observed_free_space_delta": 0,
                    "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": avail_err, "available_bytes_after": avail_err, "observed_free_space_delta": 0}},
                    "attributable_physical_reclamation": "UNKNOWN",
                    "retained_count": 0,
                    "blocked_count": 1,
                    "reason_codes": [exc.reason_code],
                    "error": str(exc),
                }
            # Recompute and verify stored SQLite & on-disk plan digests for BOTH dry-run and commit
            plan = _load_and_verify_plan(conn, run_row, args.plan_digest)
            protected_paths = json.loads(run_row["protected_paths_json"])
            probe = handle_probe if handle_probe is not None else LsofHandleProbe(run_row["state_dir"])

            blockers = _recovery_blockers(conn, run_id)
            if _has_recovery_blockers(blockers):
                avail_blk = statvfs_available_bytes(run_row["scratch_dir"])
                all_pending = len(plan["delete_manifest"]) + len(plan["quarantine_manifest"]) + len(plan["approval_required_manifest"])
                return EXIT_PARTIAL, {
                    "ok": False,
                    "command": "apply",
                    "mode": "commit" if args.commit else "dry_run",
                    "run_id": run_id,
                    "plan_digest": args.plan_digest,
                    "logical_bytes_deleted": 0,
                    "logical_bytes_quarantined": 0,
                    "available_bytes_before": avail_blk,
                    "available_bytes_after": avail_blk,
                    "observed_free_space_delta": 0,
                    "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": avail_blk, "available_bytes_after": avail_blk, "observed_free_space_delta": 0}},
                    "attributable_physical_reclamation": "UNKNOWN",
                    "retained_count": len(plan["retained_manifest"]),
                    "blocked_count": len(plan["blocked_manifest"]) + all_pending,
                    "reason_codes": ["unresolved_recovery_state"],
                    "error": f"unresolved recovery state blocks apply: {blockers}; run audit --reconcile",
                    **blockers,
                }

            if not args.commit:
                avail_dry = statvfs_available_bytes(run_row["scratch_dir"])
                return EXIT_OK, {
                    "ok": True,
                    "command": "apply",
                    "mode": "dry_run",
                    "run_id": run_id,
                    "plan_digest": args.plan_digest,
                    "would_delete_count": len(plan["delete_manifest"]),
                    "would_quarantine_count": len(plan["quarantine_manifest"]),
                    "approval_required_count": len(plan["approval_required_manifest"]),
                    "retained_count": len(plan["retained_manifest"]),
                    "blocked_count": len(plan["blocked_manifest"]),
                    "logical_bytes_deleted": 0,
                    "logical_bytes_quarantined": 0,
                    "available_bytes_before": avail_dry,
                    "available_bytes_after": avail_dry,
                    "observed_free_space_delta": 0,
                    "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": avail_dry, "available_bytes_after": avail_dry, "observed_free_space_delta": 0}},
                    "attributable_physical_reclamation": "UNKNOWN",
                    "reason_codes": ["dry_run_only"],
                }

            caps = detect_capabilities(run_row["state_dir"], handle_probe=probe, mount_checker=mc)
            if not caps["autonomous_mutation_capable"]:
                avail_cap = statvfs_available_bytes(run_row["scratch_dir"])
                all_pending = len(plan["delete_manifest"]) + len(plan["quarantine_manifest"]) + len(plan["approval_required_manifest"])
                return EXIT_BLOCKED, {
                    "ok": False,
                    "command": "apply",
                    "mode": "commit",
                    "run_id": run_id,
                    "plan_digest": args.plan_digest,
                    "logical_bytes_deleted": 0,
                    "logical_bytes_quarantined": 0,
                    "available_bytes_before": avail_cap,
                    "available_bytes_after": avail_cap,
                    "observed_free_space_delta": 0,
                    "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": avail_cap, "available_bytes_after": avail_cap, "observed_free_space_delta": 0}},
                    "attributable_physical_reclamation": "UNKNOWN",
                    "retained_count": len(plan["retained_manifest"]),
                    "blocked_count": len(plan["blocked_manifest"]) + all_pending,
                    "reason_codes": ["platform_capability_unsupported"] + caps["blocking_reasons"],
                }

            # Mixed plans: validate & consume ALL required approvals BEFORE the first mutation!
            tier2_approved = False
            if plan["approval_required_manifest"]:
                tier2_action = plan["tier2_action"]
                ok_appr, appr_reason, appr_detail = _verify_and_consume_approval(
                    conn, run_row, verifier, args.plan_digest, tier2_action, args.approval_file
                )
                if not ok_appr:
                    record_event(conn, run_id, "approval_rejected", {"plan_digest": args.plan_digest, "reason": appr_reason, "detail": appr_detail})
                    conn.commit()
                    avail_now = statvfs_available_bytes(run_row["scratch_dir"])
                    all_pending = len(plan["delete_manifest"]) + len(plan["quarantine_manifest"]) + len(plan["approval_required_manifest"])
                    return EXIT_APPROVAL, {
                        "ok": False,
                        "command": "apply",
                        "mode": "commit",
                        "run_id": run_id,
                        "plan_digest": args.plan_digest,
                        "logical_bytes_deleted": 0,
                        "logical_bytes_quarantined": 0,
                        "available_bytes_before": avail_now,
                        "available_bytes_after": avail_now,
                        "observed_free_space_delta": 0,
                        "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": avail_now, "available_bytes_after": avail_now, "observed_free_space_delta": 0}},
                        "attributable_physical_reclamation": "UNKNOWN",
                        "retained_count": len(plan["retained_manifest"]),
                        "blocked_count": len(plan["blocked_manifest"]) + all_pending,
                        "reason_codes": [appr_reason],
                        "error": appr_detail,
                    }
                tier2_approved = True

            affected_paths = [run_row["scratch_dir"]] + [c["path"] for c in plan["approval_required_manifest"] if os.path.exists(os.path.dirname(c["path"]))]
            fs_before = _snapshot_filesystems(affected_paths)
            avail_before = fs_before[str(int(run_row["scratch_dev"]))]

            logical_deleted = 0
            logical_quarantined = 0
            blocked_count = len(plan["blocked_manifest"])
            retained_count = len(plan["retained_manifest"])
            reason_codes: list[str] = []
            partial_failure = False

            for item in plan["delete_manifest"]:
                aid = item["artifact_id"]
                art = _get_artifact_row(conn, run_id, aid)
                disp, reasons = _evaluate_artifact_for_plan(conn, run_row, art, protected_paths, probe, mc)
                if disp != "delete":
                    blocked_count += 1
                    reason_codes.extend(reasons)
                    continue
                ok, dbytes, ereasons = _delete_sealed_artifact(conn, run_row, args.plan_digest, art, mc, mutation_hook=mutation_hook)
                logical_deleted += dbytes
                if not ok:
                    partial_failure = True
                    reason_codes.extend(ereasons)
                    break

            if not partial_failure:
                for item in plan["quarantine_manifest"]:
                    aid = item["artifact_id"]
                    art = _get_artifact_row(conn, run_id, aid)
                    disp, reasons = _evaluate_artifact_for_plan(conn, run_row, art, protected_paths, probe, mc)
                    if disp != "quarantine":
                        blocked_count += 1
                        reason_codes.extend(reasons)
                        continue
                    ok, qbytes, ereasons = _quarantine_artifact(conn, run_row, args.plan_digest, art, item["dest_path"], mc, mutation_hook=mutation_hook)
                    logical_quarantined += qbytes
                    if not ok:
                        partial_failure = True
                        reason_codes.extend(ereasons)
                        break

            if not partial_failure and tier2_approved:
                if int(run_row.get("protected_inventory_incomplete", 0)) == 1:
                    blocked_count += len(plan["approval_required_manifest"])
                    reason_codes.append("protected_inventory_incomplete")
                else:
                    tier2_action = plan["tier2_action"]
                    authorized_roots = json.loads(run_row["authorized_roots_json"])
                    protected_inodes = _protected_inode_set(run_row)
                    for cand in plan["approval_required_manifest"]:
                        cpath = cand["path"]
                        if _is_protected_path(cpath, protected_paths) or (int(cand["dev"]), int(cand["ino"])) in protected_inodes:
                            blocked_count += 1
                            reason_codes.append("protected_tier3")
                            continue
                        matching_root = next((ar for ar in authorized_roots if is_within(cpath, ar)), None)
                        if matching_root is None:
                            blocked_count += 1
                            reason_codes.append("outside_authorized_root")
                            continue
                        base = os.path.basename(cpath)
                        src_fds: list[int] = []
                        dst_fds: list[int] = []
                        try:
                            parent_parts = _relative_parts_under(os.path.dirname(cpath), matching_root)
                            pfd, src_fds = open_dir_chain_nofollow_checked(matching_root, parent_parts, int(cand["dev"]), mc)
                            try:
                                actual_hash, st = sha256_file_nofollow(pfd, base)
                            except (OSError, ReclaimError) as exc:
                                blocked_count += 1
                                reason_codes.append(f"tier2_revalidate_failed:{getattr(exc, 'reason_code', exc)}")
                                continue
                            if _is_protected_object(cpath, st, protected_paths, protected_inodes):
                                blocked_count += 1
                                reason_codes.append("protected_tier3")
                                continue
                            if (
                                int(st.st_dev) != int(cand["dev"])
                                or int(st.st_ino) != int(cand["ino"])
                                or int(st.st_size) != int(cand["size"])
                                or int(st.st_nlink) != 1
                                or int(st.st_mtime_ns) != int(cand["mtime_ns"])
                                or int(st.st_ctime_ns) != int(cand["ctime_ns"])
                                or actual_hash != cand["sha256"]
                            ):
                                blocked_count += 1
                                reason_codes.append("tier2_identity_or_hash_drift")
                                continue
                            probe_res = probe.inspect([cpath], is_dir=False)
                            if probe_res.status != ProbeStatus.CLEAR_IN_SCOPE:
                                blocked_count += 1
                                reason_codes.append(f"handle_{probe_res.status.value.lower()}:{probe_res.reason_code}")
                                continue
                            entry_info = {
                                "dev": int(st.st_dev),
                                "ino": int(st.st_ino),
                                "size": int(st.st_size),
                                "mtime_ns": int(st.st_mtime_ns),
                                "ctime_ns": int(st.st_ctime_ns),
                                "sha256": actual_hash,
                            }
                            if tier2_action == "delete":
                                op_id = _journal_intent(conn, run_id, args.plan_digest, cand["candidate_id"], "delete_tier2", ".", cpath, "file", entry_info)
                                if mutation_hook:
                                    mutation_hook("after_intent", cpath)
                                cur_st = os.stat(base, dir_fd=pfd, follow_symlinks=False)
                                if (
                                    not stat.S_ISREG(cur_st.st_mode)
                                    or int(cur_st.st_dev) != int(entry_info["dev"])
                                    or int(cur_st.st_ino) != int(entry_info["ino"])
                                    or int(cur_st.st_size) != int(entry_info["size"])
                                    or int(cur_st.st_nlink) != 1
                                    or int(cur_st.st_mtime_ns) != int(entry_info["mtime_ns"])
                                    or int(cur_st.st_ctime_ns) != int(entry_info["ctime_ns"])
                                ):
                                    _journal_finish(conn, op_id, "FAILED", "tier2_identity_drift_at_mutate")
                                    partial_failure = True
                                    reason_codes.append("tier2_identity_drift_at_mutate")
                                    break
                                try:
                                    os.unlink(base, dir_fd=pfd)
                                    _journal_finish(conn, op_id, "DONE", "tier2_deleted")
                                    logical_deleted += int(st.st_size)
                                except OSError as exc:
                                    _journal_finish(conn, op_id, "FAILED", f"os_error:{exc.errno}")
                                    partial_failure = True
                                    reason_codes.append(f"tier2_unlink_error:{exc.errno}")
                                    break
                            else:
                                dest_path = cand["dest_path"]
                                if not is_within(dest_path, run_row["quarantine_dir"]):
                                    blocked_count += 1
                                    reason_codes.append("quarantine_destination_outside_root")
                                    continue
                                if int(os.lstat(run_row["quarantine_dir"]).st_dev) != int(st.st_dev):
                                    blocked_count += 1
                                    reason_codes.append("cross_volume_quarantine_refused")
                                    continue
                                dest_parent = os.path.dirname(dest_path)
                                os.makedirs(dest_parent, mode=0o700, exist_ok=True)
                                dst_parts = _relative_parts_under(dest_parent, run_row["scratch_dir"])
                                dst_pfd, dst_fds = open_dir_chain_nofollow_checked(run_row["scratch_dir"], dst_parts, int(st.st_dev), mc)
                                dst_name = os.path.basename(dest_path)
                                op_id = _journal_intent(conn, run_id, args.plan_digest, cand["candidate_id"], "quarantine_tier2", ".", cpath, "file", entry_info, dest_path=dest_path)
                                if mutation_hook:
                                    mutation_hook("after_intent", cpath)
                                cur_st = os.stat(base, dir_fd=pfd, follow_symlinks=False)
                                if (
                                    not stat.S_ISREG(cur_st.st_mode)
                                    or int(cur_st.st_dev) != int(entry_info["dev"])
                                    or int(cur_st.st_ino) != int(entry_info["ino"])
                                    or int(cur_st.st_size) != int(entry_info["size"])
                                    or int(cur_st.st_nlink) != 1
                                    or int(cur_st.st_mtime_ns) != int(entry_info["mtime_ns"])
                                    or int(cur_st.st_ctime_ns) != int(entry_info["ctime_ns"])
                                ):
                                    _journal_finish(conn, op_id, "FAILED", "tier2_identity_drift_at_mutate")
                                    partial_failure = True
                                    reason_codes.append("tier2_identity_drift_at_mutate")
                                    break
                                try:
                                    _atomic_rename_noreplace(pfd, base, dst_pfd, dst_name)
                                except OSError as exc:
                                    _journal_finish(conn, op_id, "FAILED", f"rename_error:{exc.errno}")
                                    if exc.errno == errno.EEXIST:
                                        blocked_count += 1
                                        reason_codes.append("quarantine_destination_exists")
                                        continue
                                    partial_failure = True
                                    reason_codes.append(f"tier2_rename_error:{exc.errno}")
                                    break
                                dst_st = os.stat(dst_name, dir_fd=dst_pfd, follow_symlinks=False)
                                # Persist DONE + recoverable historical artifact/entry records in ONE atomic SQLite transaction (R4)
                                cid = cand["candidate_id"]
                                conn.execute(
                                    "UPDATE operations SET status = 'DONE', updated_at = ?, detail = ? WHERE op_id = ?",
                                    (utc_now_iso(), "tier2_quarantined", op_id),
                                )
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO artifacts (
                                        artifact_id, run_id, name, kind, artifact_class, tier, origin, stage,
                                        abs_path, root_dev, root_ino, root_birthtime_ns, root_ctime_ns,
                                        allocated_at_ns, state, pinned, frozen, producer_completed,
                                        producer_provenance, sealed_at_ns, sealed_logical_bytes,
                                        quarantine_path, quarantine_dev, quarantine_ino,
                                        quarantine_original_parent, quarantine_original_name
                                    ) VALUES (?, ?, ?, 'file', 'historical', 2, 'preexisting_untrusted', 'discovered',
                                              ?, ?, ?, ?, ?, ?, 'QUARANTINED', 0, 0, 0, 'preexisting', ?, ?,
                                              ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        cid, run_id, base, cpath, int(dst_st.st_dev), int(dst_st.st_ino),
                                        get_birthtime_ns(dst_st), int(dst_st.st_ctime_ns), time.time_ns(),
                                        time.time_ns(), int(dst_st.st_size), dest_path,
                                        int(dst_st.st_dev), int(dst_st.st_ino), os.path.dirname(cpath), base,
                                    ),
                                )
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO entries (
                                        artifact_id, relpath, entry_type, dev, ino, size, nlink,
                                        mtime_ns, ctime_ns, birthtime_ns, sha256
                                    ) VALUES (?, '.', 'file', ?, ?, ?, 1, ?, ?, ?, ?)
                                    """,
                                    (
                                        cid, int(dst_st.st_dev), int(dst_st.st_ino), int(dst_st.st_size),
                                        int(dst_st.st_mtime_ns), int(dst_st.st_ctime_ns), get_birthtime_ns(dst_st), actual_hash,
                                    ),
                                )
                                conn.commit()
                                logical_quarantined += int(st.st_size)
                        except ReclaimError as exc:
                            blocked_count += 1
                            reason_codes.append(exc.reason_code)
                        finally:
                            close_fds(dst_fds)
                            close_fds(src_fds)

            fs_after = _snapshot_filesystems(affected_paths)
            fs_accounting = {
                dev: {
                    "available_bytes_before": fs_before[dev],
                    "available_bytes_after": fs_after[dev],
                    "observed_free_space_delta": fs_after[dev] - fs_before[dev],
                }
                for dev in sorted(fs_before.keys())
            }
            avail_after = fs_after[str(int(run_row["scratch_dev"]))]
            delta = avail_after - avail_before

            exit_code = EXIT_OK
            if partial_failure:
                exit_code = EXIT_PARTIAL
            elif blocked_count > 0 and logical_deleted == 0 and logical_quarantined == 0 and (plan["delete_manifest"] or plan["quarantine_manifest"] or plan["approval_required_manifest"]):
                exit_code = EXIT_BLOCKED

            record_event(
                conn,
                run_id,
                "apply",
                {
                    "plan_digest": args.plan_digest,
                    "exit_code": exit_code,
                    "logical_bytes_deleted": logical_deleted,
                    "logical_bytes_quarantined": logical_quarantined,
                    "available_bytes_before": avail_before,
                    "available_bytes_after": avail_after,
                    "observed_free_space_delta": delta,
                    "filesystem_accounting": fs_accounting,
                    "blocked_count": blocked_count,
                    "reason_codes": sorted(set(reason_codes)),
                },
            )
            conn.commit()
    finally:
        conn.close()

    return exit_code, {
        "ok": exit_code == EXIT_OK,
        "command": "apply",
        "mode": "commit",
        "run_id": run_id,
        "plan_digest": args.plan_digest,
        "logical_bytes_deleted": logical_deleted,
        "logical_bytes_quarantined": logical_quarantined,
        "available_bytes_before": avail_before,
        "available_bytes_after": avail_after,
        "observed_free_space_delta": delta,
        "filesystem_accounting": fs_accounting,
        "attributable_physical_reclamation": "UNKNOWN",
        "retained_count": retained_count,
        "blocked_count": blocked_count,
        "reason_codes": sorted(set(reason_codes)),
    }


def cmd_restore(
    args: argparse.Namespace,
    *,
    handle_probe: HandleProbe | None = None,
    mount_checker: MountChecker | None = None,
    mutation_hook: Callable[[str, str], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        run_id = run_row["run_id"]
        with _run_custody_lock(run_row["state_dir"]):
            probe = handle_probe if handle_probe is not None else LsofHandleProbe(run_row["state_dir"])
            blockers = _recovery_blockers(conn, run_id)
            op_blockers = {k: blockers[k] for k in ("unresolved_intents", "unresolved_unknown_ops", "unresolved_artifacts", "orphan_move_ops")}
            if any(v > 0 for v in op_blockers.values()):
                raise ReclaimError(f"unresolved recovery state blocks restore: {blockers}", exit_code=EXIT_PARTIAL, reason_code="unresolved_recovery_state", extra=blockers)

            art = _get_artifact_row(conn, run_id, args.artifact_id)
            if art["state"] != "QUARANTINED" or not art["quarantine_path"]:
                raise ReclaimError(f"artifact {art['artifact_id']} is not QUARANTINED (got {art['state']})", exit_code=EXIT_BLOCKED, reason_code="not_quarantined")
            src = art["quarantine_path"]
            dst = art["abs_path"]
            if not os.path.lexists(src):
                raise ReclaimError(f"quarantined source missing: {src}", exit_code=EXIT_PARTIAL, reason_code="quarantine_source_missing")
            if os.path.lexists(dst):
                raise ReclaimError(f"refusing to overwrite existing destination: {dst}", exit_code=EXIT_BLOCKED, reason_code="restore_destination_exists")

            if not args.commit:
                return EXIT_OK, {
                    "ok": True,
                    "command": "restore",
                    "mode": "dry_run",
                    "run_id": run_id,
                    "artifact_id": art["artifact_id"],
                    "source": src,
                    "destination": dst,
                    "reason_codes": ["dry_run_only"],
                }

            caps = detect_capabilities(run_row["state_dir"], handle_probe=probe, mount_checker=mc)
            if not caps["autonomous_mutation_capable"]:
                return EXIT_BLOCKED, {
                    "ok": False,
                    "command": "restore",
                    "mode": "commit",
                    "run_id": run_id,
                    "artifact_id": art["artifact_id"],
                    "reason_codes": ["platform_capability_unsupported"] + caps["blocking_reasons"],
                }

            probe_res = probe.inspect([src], is_dir=(art["kind"] == "dir"))
            if probe_res.status != ProbeStatus.CLEAR_IN_SCOPE:
                return EXIT_BLOCKED, {
                    "ok": False,
                    "command": "restore",
                    "mode": "commit",
                    "run_id": run_id,
                    "artifact_id": art["artifact_id"],
                    "reason_codes": [f"handle_{probe_res.status.value.lower()}:{probe_res.reason_code}"],
                }

            authorized_roots = json.loads(run_row["authorized_roots_json"]) + [run_row["scratch_dir"]]
            dst_root = next((ar for ar in authorized_roots if is_within(dst, ar)), None)
            if dst_root is None:
                return EXIT_BLOCKED, {"ok": False, "command": "restore", "reason_codes": ["restore_destination_outside_authorized"]}

            # Verify FULL quarantined tree/file integrity & SHA-256 BEFORE restoring!
            ok_q, q_reasons = _verify_sealed_tree_matches(
                conn,
                art,
                mc,
                scratch_root=run_row["scratch_dir"],
                verify_hash=True,
                target_abs_override=src,
                ignore_root_ctime=True,
            )
            if not ok_q:
                return EXIT_BLOCKED, {
                    "ok": False,
                    "command": "restore",
                    "mode": "commit",
                    "run_id": run_id,
                    "artifact_id": art["artifact_id"],
                    "reason_codes": ["quarantine_integrity_failed"] + q_reasons,
                }
            if blockers.get("unresolved_integrity_failures", 0) > 0:
                raise ReclaimError(f"unresolved recovery state blocks restore: {blockers}", exit_code=EXIT_PARTIAL, reason_code="unresolved_recovery_state", extra=blockers)

            src_name = os.path.basename(src)
            dst_name = os.path.basename(dst)
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            src_fds: list[int] = []
            dst_fds: list[int] = []
            try:
                src_parts = _relative_parts_under(os.path.dirname(src), run_row["scratch_dir"])
                dst_parts = _relative_parts_under(os.path.dirname(dst), dst_root)
                src_pfd, src_fds = open_dir_chain_nofollow_checked(run_row["scratch_dir"], src_parts, int(art["quarantine_dev"]), mc)
                dst_pfd, dst_fds = open_dir_chain_nofollow_checked(dst_root, dst_parts, int(art["quarantine_dev"]), mc)
                src_st = os.stat(src_name, dir_fd=src_pfd, follow_symlinks=False)
                if int(src_st.st_dev) != int(art["quarantine_dev"]) or int(src_st.st_ino) != int(art["quarantine_ino"]):
                    raise ReclaimError("quarantined artifact identity mismatch", exit_code=EXIT_BLOCKED, reason_code="quarantine_identity_mismatch")

                expected_sha: str | None = None
                if art["kind"] == "file":
                    srow = conn.execute(
                        "SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.' AND entry_type = 'file'",
                        (art["artifact_id"],),
                    ).fetchone()
                    expected_sha = srow["sha256"] if srow is not None else None
                entry_info = {
                    "dev": int(src_st.st_dev),
                    "ino": int(src_st.st_ino),
                    "size": int(art["sealed_logical_bytes"]),
                    "mtime_ns": int(src_st.st_mtime_ns),
                    "ctime_ns": int(src_st.st_ctime_ns),
                    "sha256": expected_sha,
                }
                op_id = _journal_intent(conn, run_id, "restore", art["artifact_id"], "restore", ".", src, art["kind"], entry_info, dest_path=dst)
                if mutation_hook:
                    mutation_hook("after_intent", src)
                # Post-INTENT revalidation of FULL quarantined tree + SHA-256 right before rename (R3)
                ok_q2, q2_reasons = _verify_sealed_tree_matches(
                    conn,
                    art,
                    mc,
                    scratch_root=run_row["scratch_dir"],
                    verify_hash=True,
                    target_abs_override=src,
                    ignore_root_ctime=True,
                )
                if not ok_q2:
                    _journal_finish(conn, op_id, "FAILED", "quarantine_integrity_failed_at_restore")
                    return EXIT_BLOCKED, {
                        "ok": False,
                        "command": "restore",
                        "mode": "commit",
                        "run_id": run_id,
                        "artifact_id": art["artifact_id"],
                        "reason_codes": ["quarantine_integrity_failed_at_restore"] + q2_reasons,
                    }
                try:
                    _atomic_rename_noreplace(src_pfd, src_name, dst_pfd, dst_name)
                except OSError as exc:
                    _journal_finish(conn, op_id, "FAILED", f"rename_error:{exc.errno}")
                    if exc.errno == errno.EEXIST:
                        return EXIT_BLOCKED, {"ok": False, "command": "restore", "reason_codes": ["restore_destination_exists"]}
                    return EXIT_PARTIAL, {"ok": False, "command": "restore", "reason_codes": [f"rename_error:{exc.errno}"]}

                if mutation_hook:
                    mutation_hook("after_rename", dst)
                dst_st = os.stat(dst_name, dir_fd=dst_pfd, follow_symlinks=False)
                if int(dst_st.st_dev) != int(src_st.st_dev) or int(dst_st.st_ino) != int(src_st.st_ino):
                    _journal_finish(conn, op_id, "FAILED", "restore_postcheck_mismatch")
                    return EXIT_PARTIAL, {"ok": False, "command": "restore", "reason_codes": ["restore_postcheck_mismatch"]}

                # Full post-rename tree/file integrity & SHA-256 verification before marking DONE (R3)
                ok_post, post_reasons = _verify_sealed_tree_matches(
                    conn,
                    art,
                    mc,
                    scratch_root=dst_root,
                    verify_hash=True,
                    target_abs_override=dst,
                    ignore_root_ctime=True,
                )
                if not ok_post:
                    _journal_finish(conn, op_id, "FAILED", f"restore_postcheck_integrity_failed:{','.join(post_reasons[:3])}")
                    conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'restore_postcheck_integrity_failed' WHERE artifact_id = ?", (art["artifact_id"],))
                    conn.commit()
                    return EXIT_PARTIAL, {"ok": False, "command": "restore", "reason_codes": ["restore_postcheck_integrity_failed"] + post_reasons}

                new_ctime_ns = int(dst_st.st_ctime_ns)
                next_state = "RESTORED_UNTRUSTED" if art["artifact_class"] == "historical" else "SEALED"
                # Finalize DONE + artifact/entry state atomically ONLY after all post-checks pass (R3)
                conn.execute("UPDATE operations SET status = 'DONE', updated_at = ?, detail = ? WHERE op_id = ?", (utc_now_iso(), "restored", op_id))
                conn.execute("UPDATE entries SET ctime_ns = ? WHERE artifact_id = ? AND relpath = '.'", (new_ctime_ns, art["artifact_id"]))
                conn.execute(
                    "UPDATE artifacts SET state = ?, root_ctime_ns = ?, quarantine_path = NULL, quarantine_dev = NULL, quarantine_ino = NULL, quarantine_original_parent = NULL, quarantine_original_name = NULL, blocked_reason = NULL WHERE artifact_id = ?",
                    (next_state, new_ctime_ns, art["artifact_id"]),
                )
                record_event(conn, run_id, "restored", {"destination": dst, "updated_root_ctime_ns": new_ctime_ns, "state": next_state}, art["artifact_id"])
                conn.commit()
            finally:
                close_fds(dst_fds)
                close_fds(src_fds)
    finally:
        conn.close()
    return EXIT_OK, {
        "ok": True,
        "command": "restore",
        "mode": "commit",
        "run_id": run_id,
        "artifact_id": art["artifact_id"],
        "destination": dst,
        "state": next_state,
        "reason_codes": [],
    }


def _verify_op_endpoint(path: str, op: dict[str, Any], *, require_sha256: bool = True) -> tuple[bool, os.stat_result | None]:
    """Strictly verify a filesystem endpoint against a journaled operation row."""
    try:
        dp = os.path.dirname(path)
        db = os.path.basename(path)
        pfd = os.open(dp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.stat(db, dir_fd=pfd, follow_symlinks=False)
            if int(st.st_dev) != int(op["expected_dev"]) or int(st.st_ino) != int(op["expected_ino"]):
                return False, None
            if op["entry_type"] == "file":
                if (
                    not stat.S_ISREG(st.st_mode)
                    or int(st.st_size) != int(op["expected_size"])
                    or int(st.st_nlink) != 1
                    or int(st.st_mtime_ns) != int(op["expected_mtime_ns"])
                ):
                    return False, None
                if op["expected_sha256"]:
                    actual_h, _ = sha256_file_nofollow(pfd, db)
                    if actual_h != op["expected_sha256"]:
                        return False, None
                elif require_sha256:
                    return False, None
                return True, st
            if op["entry_type"] == "dir":
                return (stat.S_ISDIR(st.st_mode), st if stat.S_ISDIR(st.st_mode) else None)
            return False, None
        finally:
            os.close(pfd)
    except (OSError, ReclaimError):
        return False, None


def cmd_audit(
    args: argparse.Namespace,
    *,
    mount_checker: MountChecker | None = None,
) -> tuple[int, dict[str, Any]]:
    mc = mount_checker if mount_checker is not None else SystemMountChecker()
    conn, run_row = open_run_db(args.state_root, args.run_id)
    try:
        run_id = run_row["run_id"]
        with _run_custody_lock(run_row["state_dir"]):
            reconciled: list[dict[str, Any]] = []
            intent_rows = [dict(r) for r in conn.execute("SELECT * FROM operations WHERE run_id = ? AND status = 'INTENT'", (run_id,)).fetchall()]
            if args.reconcile:
                touched_artifacts: set[str] = set()
                authorized_roots = json.loads(run_row["authorized_roots_json"]) + [run_row["scratch_dir"]]
                for op in intent_rows:
                    target = op["target_abs_path"]
                    exists = os.path.lexists(target)
                    if op["action"] in ("delete", "rmdir", "rmdir_container", "delete_tier2"):
                        if not exists:
                            new_status = "RECONCILED_ABSENT"
                        else:
                            src_ok, _ = _verify_op_endpoint(target, op, require_sha256=(op["action"] == "delete_tier2"))
                            new_status = "RECONCILED_PRESENT" if src_ok else "UNKNOWN"
                    elif op["action"] in ("quarantine", "quarantine_tier2", "restore"):
                        dest = op["dest_path"]
                        dest_exists = bool(dest) and os.path.lexists(dest)
                        existing_art_row = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?", (op["artifact_id"], run_id)).fetchone()
                        if not exists and dest_exists and dest:
                            endpoint_ok, dst_st = _verify_op_endpoint(dest, op, require_sha256=(op["action"] == "quarantine_tier2"))
                            if endpoint_ok and op["action"] in ("quarantine", "restore"):
                                if existing_art_row is None:
                                    endpoint_ok = False
                                else:
                                    dst_root = next((ar for ar in authorized_roots if is_within(dest, ar)), None)
                                    endpoint_ok, _ = _verify_sealed_tree_matches(
                                        conn,
                                        dict(existing_art_row),
                                        mc,
                                        scratch_root=dst_root,
                                        verify_hash=True,
                                        target_abs_override=dest,
                                        ignore_root_ctime=True,
                                    )
                            elif endpoint_ok and op["action"] == "quarantine_tier2" and op["entry_type"] == "dir" and existing_art_row is not None:
                                endpoint_ok, _ = _verify_sealed_tree_matches(
                                    conn,
                                    dict(existing_art_row),
                                    mc,
                                    scratch_root=run_row["scratch_dir"] if is_within(dest, run_row["scratch_dir"]) else None,
                                    verify_hash=True,
                                    target_abs_override=dest,
                                    ignore_root_ctime=True,
                                )
                            new_status = "RECONCILED_ABSENT" if endpoint_ok else "UNKNOWN"
                            # Atomically UPSERT recoverable QUARANTINED record for BOTH new & repeated Tier 2 quarantine (R4)
                            if endpoint_ok and op["action"] == "quarantine_tier2" and dst_st is not None:
                                base_name = os.path.basename(target)
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO artifacts (
                                        artifact_id, run_id, name, kind, artifact_class, tier, origin, stage,
                                        abs_path, root_dev, root_ino, root_birthtime_ns, root_ctime_ns,
                                        allocated_at_ns, state, pinned, frozen, producer_completed,
                                        producer_provenance, sealed_at_ns, sealed_logical_bytes,
                                        quarantine_path, quarantine_dev, quarantine_ino,
                                        quarantine_original_parent, quarantine_original_name
                                    ) VALUES (?, ?, ?, 'file', 'historical', 2, 'preexisting_untrusted', 'discovered',
                                              ?, ?, ?, ?, ?, ?, 'QUARANTINED', 0, 0, 0, 'preexisting', ?, ?,
                                              ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        op["artifact_id"], run_id, base_name, target, int(dst_st.st_dev), int(dst_st.st_ino),
                                        get_birthtime_ns(dst_st), int(dst_st.st_ctime_ns), time.time_ns(),
                                        time.time_ns(), int(dst_st.st_size), dest,
                                        int(dst_st.st_dev), int(dst_st.st_ino), os.path.dirname(target), base_name,
                                    ),
                                )
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO entries (
                                        artifact_id, relpath, entry_type, dev, ino, size, nlink,
                                        mtime_ns, ctime_ns, birthtime_ns, sha256
                                    ) VALUES (?, '.', 'file', ?, ?, ?, 1, ?, ?, ?, ?)
                                    """,
                                    (
                                        op["artifact_id"], int(dst_st.st_dev), int(dst_st.st_ino), int(dst_st.st_size),
                                        int(dst_st.st_mtime_ns), int(dst_st.st_ctime_ns), get_birthtime_ns(dst_st), op["expected_sha256"],
                                    ),
                                )
                            elif endpoint_ok and op["action"] == "quarantine" and dst_st is not None:
                                conn.execute(
                                    """
                                    UPDATE artifacts SET
                                        state = 'QUARANTINED',
                                        quarantine_path = ?,
                                        quarantine_dev = ?,
                                        quarantine_ino = ?,
                                        quarantine_original_parent = ?,
                                        quarantine_original_name = ?,
                                        blocked_reason = NULL
                                    WHERE artifact_id = ? AND run_id = ?
                                    """,
                                    (dest, int(dst_st.st_dev), int(dst_st.st_ino), os.path.dirname(target), os.path.basename(target), op["artifact_id"], run_id),
                                )
                            elif endpoint_ok and op["action"] == "restore" and dst_st is not None and existing_art_row is not None:
                                new_ctime_ns = int(dst_st.st_ctime_ns)
                                next_state = "RESTORED_UNTRUSTED" if existing_art_row["artifact_class"] == "historical" else "SEALED"
                                conn.execute("UPDATE entries SET ctime_ns = ? WHERE artifact_id = ? AND relpath = '.'", (new_ctime_ns, op["artifact_id"]))
                                conn.execute(
                                    "UPDATE artifacts SET state = ?, root_ctime_ns = ?, quarantine_path = NULL, quarantine_dev = NULL, quarantine_ino = NULL, quarantine_original_parent = NULL, quarantine_original_name = NULL, blocked_reason = NULL WHERE artifact_id = ? AND run_id = ?",
                                    (next_state, new_ctime_ns, op["artifact_id"], run_id),
                                )
                                record_event(conn, run_id, "restored_reconciled", {"op_id": op["op_id"], "destination": dest, "state": next_state}, op["artifact_id"])
                            elif not endpoint_ok and op["action"] == "restore" and existing_art_row is not None:
                                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'restore_reconcile_integrity_failed' WHERE artifact_id = ? AND run_id = ?", (op["artifact_id"], run_id))
                        elif exists and not dest_exists:
                            src_ok, _ = _verify_op_endpoint(target, op, require_sha256=(op["action"] == "quarantine_tier2"))
                            if src_ok and op["action"] in ("quarantine", "restore") and existing_art_row is not None:
                                src_root = next((ar for ar in authorized_roots if is_within(target, ar)), None)
                                src_ok, _ = _verify_sealed_tree_matches(
                                    conn,
                                    dict(existing_art_row),
                                    mc,
                                    scratch_root=src_root,
                                    verify_hash=True,
                                    target_abs_override=target,
                                    ignore_root_ctime=(op["action"] == "restore"),
                                )
                            new_status = "RECONCILED_PRESENT" if src_ok else "UNKNOWN"
                            if not src_ok and op["action"] == "restore" and existing_art_row is not None:
                                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'restore_reconcile_source_corrupted' WHERE artifact_id = ? AND run_id = ?", (op["artifact_id"], run_id))
                        else:
                            new_status = "UNKNOWN"
                            if op["action"] == "restore" and existing_art_row is not None:
                                conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'restore_reconcile_ambiguous' WHERE artifact_id = ? AND run_id = ?", (op["artifact_id"], run_id))
                    else:
                        new_status = "UNKNOWN"
                    conn.execute("UPDATE operations SET status = ?, updated_at = ?, detail = ? WHERE op_id = ?", (new_status, utc_now_iso(), "reconciled_by_audit", op["op_id"]))
                    reconciled.append({"op_id": op["op_id"], "artifact_id": op["artifact_id"], "action": op["action"], "target": target, "new_status": new_status})
                    touched_artifacts.add(op["artifact_id"])

                # Reconcile corresponding RELEASING artifact states safely in the same atomic transaction
                releasing_ids = {
                    r["artifact_id"]
                    for r in conn.execute("SELECT artifact_id FROM artifacts WHERE run_id = ? AND state = 'RELEASING'", (run_id,)).fetchall()
                }
                for aid in sorted(touched_artifacts | releasing_ids):
                    arow = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ? AND run_id = ?", (aid, run_id)).fetchone()
                    if arow is None or arow["state"] != "RELEASING":
                        continue
                    all_ops = conn.execute(
                        "SELECT op_id, plan_digest, action, status FROM operations WHERE run_id = ? AND artifact_id = ? ORDER BY rowid DESC",
                        (run_id, aid),
                    ).fetchall()
                    if not all_ops:
                        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'releasing_without_operations' WHERE artifact_id = ?", (aid,))
                        continue
                    cur_plan = all_ops[0]["plan_digest"]
                    cur_ops: list[sqlite3.Row] = []
                    for o in all_ops:
                        if o["action"] == "restore" or o["plan_digest"] != cur_plan:
                            break
                        cur_ops.append(o)
                    all_statuses = {o["status"] for o in all_ops}
                    cur_statuses = {o["status"] for o in cur_ops}
                    cur_actions = {o["action"] for o in cur_ops}
                    if not cur_ops or "UNKNOWN" in all_statuses or "INTENT" in all_statuses or "FAILED" in cur_statuses:
                        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'audit_unresolved_operation' WHERE artifact_id = ?", (aid,))
                    elif cur_statuses == {"RECONCILED_PRESENT"} and _verify_sealed_tree_matches(conn, dict(arow), mc, scratch_root=run_row["scratch_dir"], verify_hash=True)[0]:
                        conn.execute("UPDATE artifacts SET state = 'SEALED', blocked_reason = NULL WHERE artifact_id = ?", (aid,))
                    elif cur_actions <= {"delete", "rmdir", "rmdir_container"} and cur_statuses <= {"DONE", "RECONCILED_ABSENT"} and not os.path.lexists(arow["abs_path"]):
                        conn.execute("UPDATE artifacts SET state = 'DELETED', blocked_reason = NULL WHERE artifact_id = ?", (aid,))
                    else:
                        conn.execute("UPDATE artifacts SET state = 'PARTIAL', blocked_reason = 'audit_incomplete_state' WHERE artifact_id = ?", (aid,))
                conn.commit()

            blockers = _recovery_blockers(conn, run_id)
            protected_paths = json.loads(run_row["protected_paths_json"])
            retained_checks: list[dict[str, Any]] = []
            intact_failures: list[str] = []
            for r in conn.execute("SELECT * FROM artifacts WHERE run_id = ? AND (pinned = 1 OR frozen = 1 OR state IN ('VERIFIED', 'SEALED', 'RELEASE_ELIGIBLE', 'QUARANTINED'))", (run_id,)).fetchall():
                art = dict(r)
                if art["state"] == "QUARANTINED":
                    if not art["quarantine_path"]:
                        intact_failures.append(art["artifact_id"])
                        retained_checks.append({"artifact_id": art["artifact_id"], "state": art["state"], "pinned": bool(art["pinned"]), "frozen": bool(art["frozen"]), "intact": False, "reason_codes": ["quarantine_path_missing"]})
                        continue
                    ok_tree, reasons = _verify_sealed_tree_matches(
                        conn,
                        art,
                        mc,
                        scratch_root=run_row["scratch_dir"],
                        verify_hash=True,
                        target_abs_override=art["quarantine_path"],
                        ignore_root_ctime=True,
                    )
                    if not ok_tree:
                        intact_failures.append(art["artifact_id"])
                    retained_checks.append({"artifact_id": art["artifact_id"], "state": art["state"], "pinned": bool(art["pinned"]), "frozen": bool(art["frozen"]), "intact": ok_tree, "reason_codes": reasons})
                    continue
                if art["sealed_at_ns"] is None:
                    exists = os.path.lexists(art["abs_path"])
                    if not exists:
                        intact_failures.append(art["artifact_id"])
                    retained_checks.append({
                        "artifact_id": art["artifact_id"],
                        "state": art["state"],
                        "pinned": bool(art["pinned"]),
                        "frozen": bool(art["frozen"]),
                        "intact": exists,
                        "reason_codes": [] if exists else ["unsealed_artifact_missing"],
                    })
                    continue
                ok_tree, reasons = _verify_sealed_tree_matches(
                    conn,
                    art,
                    mc,
                    scratch_root=run_row["scratch_dir"],
                    protected_paths=protected_paths,
                    verify_hash=False,
                )
                if not ok_tree:
                    intact_failures.append(art["artifact_id"])
                retained_checks.append({"artifact_id": art["artifact_id"], "state": art["state"], "pinned": bool(art["pinned"]), "frozen": bool(art["frozen"]), "intact": ok_tree, "reason_codes": reasons})

            state_counts = {
                r["state"]: int(r["c"])
                for r in conn.execute("SELECT state, COUNT(*) AS c FROM artifacts WHERE run_id = ? GROUP BY state", (run_id,)).fetchall()
            }
            total_deleted = int(conn.execute(
                "SELECT COALESCE(SUM(expected_size), 0) AS s FROM operations WHERE run_id = ? AND action IN ('delete', 'delete_tier2') AND entry_type = 'file' AND status IN ('DONE', 'RECONCILED_ABSENT')",
                (run_id,),
            ).fetchone()["s"])
            total_quarantined = int(conn.execute(
                "SELECT COALESCE(SUM(expected_size), 0) AS s FROM operations WHERE run_id = ? AND action IN ('quarantine', 'quarantine_tier2') AND status IN ('DONE', 'RECONCILED_ABSENT')",
                (run_id,),
            ).fetchone()["s"])
            # Persist & COMMIT fresh integrity failures BEFORE fallible report export so apply stays blocked even if writing fails (v7 P0)
            conn.execute(
                "UPDATE runs SET unresolved_integrity_failures_json = ? WHERE run_id = ?",
                (canonical_json(sorted(set(intact_failures))), run_id),
            )
            conn.commit()
            blockers = _recovery_blockers(conn, run_id)
            orphan_q_count = blockers["orphan_move_ops"]

            avail_now = statvfs_available_bytes(run_row["scratch_dir"])
            baseline = int(run_row["baseline_available_bytes"])
            audit_reasons: list[str] = []
            if blockers["unresolved_intents"] > 0:
                audit_reasons.append("unresolved_intents")
            if blockers["unresolved_unknown_ops"] > 0:
                audit_reasons.append("unresolved_unknown_ops")
            if blockers["unresolved_artifacts"] > 0:
                audit_reasons.append("unresolved_artifacts")
            if orphan_q_count > 0:
                audit_reasons.append("orphan_tier2_quarantine_missing_artifact")
            if intact_failures:
                audit_reasons.append("retained_or_quarantined_integrity_failed")

            all_ok = (not _has_recovery_blockers(blockers)) and (orphan_q_count == 0) and (len(intact_failures) == 0)
            blocked_cnt = sum(1 for v in blockers.values() if v > 0)
            audit_id = f"audit_{uuid.uuid4().hex[:10]}"
            report = {
                "ok": all_ok,
                "command": "audit",
                "audit_id": audit_id,
                "run_id": run_id,
                "created_at": utc_now_iso(),
                "unresolved_intents": blockers["unresolved_intents"],
                "unresolved_unknown_ops": blockers["unresolved_unknown_ops"],
                "unresolved_artifacts": blockers["unresolved_artifacts"] + orphan_q_count,
                "unresolved_integrity_failures": len(intact_failures),
                "orphan_tier2_quarantine_ops": orphan_q_count,
                "reconciled": reconciled,
                "artifact_state_counts": state_counts,
                "retained_checks": retained_checks,
                "retained_count": len(retained_checks),
                "blocked_count": blocked_cnt,
                "intact_failures": intact_failures,
                "logical_bytes_deleted": total_deleted,
                "logical_bytes_quarantined": total_quarantined,
                "logical_bytes_deleted_total": total_deleted,
                "logical_bytes_quarantined_total": total_quarantined,
                "available_bytes_before": baseline,
                "available_bytes_after": avail_now,
                "observed_free_space_delta": avail_now - baseline,
                "filesystem_accounting": {str(int(run_row["scratch_dev"])): {"available_bytes_before": baseline, "available_bytes_after": avail_now, "observed_free_space_delta": avail_now - baseline}},
                "attributable_physical_reclamation": "UNKNOWN",
                "reason_codes": audit_reasons,
                "current_pressure_state": str(run_row.get("current_pressure_state", "NORMAL")),
                "capabilities": json.loads(run_row["capabilities_json"]),
            }
            report_path = os.path.join(run_row["state_dir"], "reports", f"{audit_id}.json")
            try:
                with open(report_path, "w", encoding="utf-8") as fh:
                    json.dump(report, fh, indent=2, sort_keys=True)
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError as exc:
                try:
                    persisted_failures = sorted(set(intact_failures) | {"audit_report_write_failed"})
                    conn.execute(
                        "UPDATE runs SET unresolved_integrity_failures_json = ? WHERE run_id = ?",
                        (canonical_json(persisted_failures), run_id),
                    )
                    conn.commit()
                except sqlite3.Error:
                    pass
                report["ok"] = False
                report["report_path"] = None
                report["report_write_error"] = str(exc)
                if "audit_report_write_failed" not in report["reason_codes"]:
                    report["reason_codes"].append("audit_report_write_failed")
                report["blocked_count"] = max(int(report["blocked_count"]), 1) + (0 if intact_failures else 1)
                try:
                    record_event(conn, run_id, "audit_report_write_failed", {"audit_id": audit_id, "error": str(exc), "intact_failures": len(intact_failures)})
                    conn.commit()
                except sqlite3.Error:
                    pass
            else:
                report["report_path"] = report_path
                record_event(conn, run_id, "audit", {"audit_id": audit_id, "ok": all_ok, **blockers, "intact_failures": len(intact_failures)})
                conn.commit()
    finally:
        conn.close()
    return (EXIT_OK if report["ok"] else EXIT_PARTIAL), report


class JsonArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ReclaimError(message, exit_code=EXIT_INVALID_ARGS, reason_code="invalid_arguments")


def build_parser() -> argparse.ArgumentParser:
    p = JsonArgumentParser(
        prog="reclaim.py",
        description="Deterministic in-flight space reclamation helper (fail-closed, stdlib-only).",
    )
    sub = p.add_subparsers(dest="command", required=True, parser_class=JsonArgumentParser)

    pi = sub.add_parser("init", help="Initialize run ledger, scratch root, policy, and baseline.")
    pi.add_argument("--state-root", required=True)
    pi.add_argument("--scratch-root", required=True)
    pi.add_argument("--run-id")
    pi.add_argument("--authorized-root", action="append", default=[])
    pi.add_argument("--protected", action="append", default=[])
    pi.add_argument("--warning-gib", type=float, default=10.0)
    pi.add_argument("--critical-gib", type=float, default=5.0)
    pi.add_argument("--min-verified-checkpoints", type=int, default=2)

    pa = sub.add_parser("allocate", help="Exclusively create and register a disposable file or directory.")
    pa.add_argument("--state-root", required=True)
    pa.add_argument("--run-id", required=True)
    pa.add_argument("--kind", choices=("file", "dir"), required=True)
    pa.add_argument("--name", required=True)
    pa.add_argument("--class", dest="artifact_class", choices=ALLOWED_CLASSES, required=True)
    pa.add_argument("--tier", type=int, choices=(0, 1), default=0)
    pa.add_argument("--stage", required=True)
    pa.add_argument("--parent")
    pa.add_argument("--pin", action="store_true")
    pa.add_argument("--depends-on", action="append", default=[])

    prp = sub.add_parser("run-producer", help="Execute a producer inside a custody-locked allocated directory and seal on exit 0.")
    prp.add_argument("--state-root", required=True)
    prp.add_argument("--run-id", required=True)
    prp.add_argument("--artifact-id", required=True)
    prp.add_argument("--timeout-sec", type=float, default=300.0)
    prp.add_argument("producer_cmd", nargs=argparse.REMAINDER)

    pe = sub.add_parser("event", help="Record validated lifecycle transitions, leases, and freezes.")
    pe.add_argument("--state-root", required=True)
    pe.add_argument("--run-id", required=True)
    pe.add_argument("--op", choices=ALLOWED_EVENT_OPS, required=True)
    pe.add_argument("--artifact-id")
    pe.add_argument("--stage")
    pe.add_argument("--reason")
    pe.add_argument("--producer-exit-code", type=int)
    pe.add_argument("--lease-id")
    pe.add_argument("--holder")
    pe.add_argument("--lease-kind", choices=("producer", "consumer"))
    pe.add_argument("--depends-on", action="append", default=[])
    pe.add_argument("--evidence-file")
    pe.add_argument("--validator-cmd")
    pe.add_argument("--reopen-check", action="store_true")
    pe.add_argument("--verified", default=None, help=argparse.SUPPRESS)
    pe.add_argument("--supersedes")
    pe.add_argument("--consumed-by")
    pe.add_argument("--approval-file")

    pd = sub.add_parser("discover", help="Read-only historical discovery (strictly Tier 2 approval-required).")
    pd.add_argument("--state-root", required=True)
    pd.add_argument("--run-id", required=True)
    pd.add_argument("--root", required=True)
    pd.add_argument("--min-size")
    pd.add_argument("--older-than")
    pd.add_argument("--pattern")

    pp = sub.add_parser("plan", help="Produce immutable exact-path action and retention manifests.")
    pp.add_argument("--state-root", required=True)
    pp.add_argument("--run-id", required=True)
    pp.add_argument("--include-discovery")
    pp.add_argument("--tier2-action", choices=("quarantine", "delete"), default="quarantine")
    pp.add_argument("--next-stage-bytes", type=int, default=0)

    pap = sub.add_parser("apply", help="Apply a frozen plan (dry-run by default; --commit required).")
    pap.add_argument("--state-root", required=True)
    pap.add_argument("--run-id", required=True)
    pap.add_argument("--plan-digest", required=True)
    pap.add_argument("--commit", action="store_true")
    pap.add_argument("--approval-file")

    pr = sub.add_parser("restore", help="Restore a quarantined artifact without overwriting existing paths.")
    pr.add_argument("--state-root", required=True)
    pr.add_argument("--run-id", required=True)
    pr.add_argument("--artifact-id", required=True)
    pr.add_argument("--commit", action="store_true")

    pau = sub.add_parser("audit", help="Reconcile journal, retained evidence, and space accounting.")
    pau.add_argument("--state-root", required=True)
    pau.add_argument("--run-id", required=True)
    pau.add_argument("--reconcile", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except ReclaimError as exc:
        payload = {
            "ok": False,
            "command": None,
            "error": str(exc),
            "reason_codes": [exc.reason_code],
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        sys.stderr.write(f"ERROR [{exc.reason_code}]: {exc}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID_ARGS
        return code if code == 0 else EXIT_INVALID_ARGS

    try:
        dispatch = {
            "init": cmd_init,
            "allocate": cmd_allocate,
            "run-producer": cmd_run_producer,
            "event": cmd_event,
            "discover": cmd_discover,
            "plan": cmd_plan,
            "apply": cmd_apply,
            "restore": cmd_restore,
            "audit": cmd_audit,
        }
        code, result = dispatch[args.command](args)
        sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
        return code
    except ReclaimError as exc:
        payload = {
            "ok": False,
            "command": args.command,
            "error": str(exc),
            "reason_codes": [exc.reason_code],
            **exc.extra,
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        sys.stderr.write(f"ERROR [{exc.reason_code}]: {exc}\n")
        return exc.exit_code
    except Exception as exc:  # pragma: no cover - fail-closed fallback
        payload = {
            "ok": False,
            "command": args.command,
            "error": str(exc),
            "reason_codes": ["unexpected_internal_error"],
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        sys.stderr.write(f"INTERNAL ERROR: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
