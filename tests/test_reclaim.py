#!/usr/bin/env python3
"""Expanded adversarial acceptance test suite (T01-T08 + Round 1 P0/P1 regressions)."""

from __future__ import annotations

import base64
import datetime as dt
import errno
import importlib.util
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "reclaim.py"

sys.dont_write_bytecode = True

_spec = importlib.util.spec_from_file_location("reclaim", str(SCRIPT_PATH))
assert _spec is not None and _spec.loader is not None
reclaim = importlib.util.module_from_spec(_spec)
sys.modules["reclaim"] = reclaim
_spec.loader.exec_module(reclaim)


def generate_ec_keypair(directory: str) -> tuple[str, str]:
    """Generate a real ECDSA P-256 keypair via openssl for approval tests."""
    priv = os.path.join(directory, "op_priv.pem")
    pub = os.path.join(directory, "op_pub.pem")
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv],
        check=True,
        capture_output=True,
    )
    os.chmod(priv, 0o600)
    subprocess.run(
        ["openssl", "ec", "-in", priv, "-pubout", "-out", pub],
        check=True,
        capture_output=True,
    )
    return priv, pub


def sign_approval_token(
    priv_key_path: str,
    *,
    run_id: str,
    plan_digest: str,
    action: str,
    issuer: str = "human:operator",
    expires_delta_s: int = 3600,
    nonce: str | None = None,
) -> dict[str, Any]:
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=expires_delta_s)).isoformat().replace("+00:00", "Z")
    token_body = {
        "schema_version": 2,
        "run_id": run_id,
        "plan_digest": plan_digest,
        "action": action,
        "expires_at": exp,
        "nonce": nonce or secrets.token_hex(12),
        "issuer": issuer,
    }
    payload_bytes = reclaim.canonical_json(token_body).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="reclaim_sign_") as td:
        p_path = os.path.join(td, "payload.bin")
        s_path = os.path.join(td, "sig.bin")
        with open(p_path, "wb") as fh:
            fh.write(payload_bytes)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", priv_key_path, "-out", s_path, p_path],
            check=True,
            capture_output=True,
        )
        with open(s_path, "rb") as fh:
            sig_bytes = fh.read()
    token_body["signature_b64"] = base64.b64encode(sig_bytes).decode("ascii")
    return token_body


def write_json(path: str, obj: Any) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return path


class FakeHandleProbe:
    def __init__(self, result: reclaim.ProbeResult) -> None:
        self._result = result

    def inspect(self, paths: list[str], *, is_dir: bool) -> reclaim.ProbeResult:
        return self._result


class FakeBindMountChecker:
    def __init__(self, bind_paths: set[str]) -> None:
        self._bind_paths = {os.path.realpath(p) for p in bind_paths}

    def available(self) -> tuple[bool, str]:
        return True, ""

    def is_submount(self, path: str, root: str) -> bool:
        rp = os.path.realpath(path)
        rr = os.path.realpath(root)
        return rp != rr and rp in self._bind_paths


class BaseReclaimTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="reclaim_test_")
        self.state_root = os.path.join(self.tmp, "state")
        self.scratch_root = os.path.join(self.tmp, "scratch")
        self.project_root = os.path.join(self.tmp, "project")
        self.protected_dir = os.path.join(self.project_root, "protected")
        os.makedirs(self.protected_dir, exist_ok=True)
        self.sentinel = os.path.join(self.protected_dir, "sentinel.dat")
        self.sentinel_bytes = b"IMMUTABLE_SENTINEL_PAYLOAD_12345"
        with open(self.sentinel, "wb") as fh:
            fh.write(self.sentinel_bytes)
        self.sentinel_ino = os.lstat(self.sentinel).st_ino

        self.key_dir = os.path.join(self.tmp, "keys")
        os.makedirs(self.key_dir, exist_ok=True)
        self.priv_key, self.pub_key = generate_ec_keypair(self.key_dir)
        self.verifier = reclaim.OpenSslPublicKeyVerifier(self.pub_key, allow_writable_for_test=True)
        self.clear_probe = FakeHandleProbe(
            reclaim.ProbeResult(reclaim.ProbeStatus.CLEAR_IN_SCOPE, "mock_clear", "test clear")
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *args: str) -> tuple[int, dict[str, Any]]:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        data = json.loads(proc.stdout)
        return proc.returncode, data

    def init_run(
        self,
        *,
        warning_gib: float = 0.01,
        critical_gib: float = 0.005,
        min_ckpts: int = 2,
        authorized_roots: list[str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        cmd = [
            "init",
            "--state-root", self.state_root,
            "--scratch-root", self.scratch_root,
            "--protected", self.protected_dir,
            "--warning-gib", str(warning_gib),
            "--critical-gib", str(critical_gib),
            "--min-verified-checkpoints", str(min_ckpts),
        ]
        for ar in (authorized_roots or [self.project_root, self.scratch_root]):
            cmd.extend(["--authorized-root", ar])
        rc, res = self.run_cli(*cmd)
        self.assertEqual(rc, 0, res)
        return res["run_id"], res

    def _make_bound_receipt(self, artifact_id: str, seal_res: dict[str, Any], *, restart_verified: bool = True, filename: str | None = None) -> str:
        rec = {
            "artifact_id": artifact_id,
            "entries_sha256": seal_res["entries_manifest_sha256"],
            "restart_verified": restart_verified,
        }
        p = os.path.join(self.tmp, filename or f"receipt_{artifact_id}.json")
        return write_json(p, rec)

    def _assert_sentinel_intact(self) -> None:
        self.assertTrue(os.path.exists(self.sentinel))
        self.assertEqual(os.lstat(self.sentinel).st_ino, self.sentinel_ino)
        with open(self.sentinel, "rb") as fh:
            self.assertEqual(fh.read(), self.sentinel_bytes)


class TestReclaimAdversarialV2(BaseReclaimTest):
    # ------------------------------------------------------------------
    # T01: Ownership laundering, replaced dir root, unproven newer child,
    #      run-producer & allocate --parent
    # ------------------------------------------------------------------
    def test_t01_ownership_and_provenance(self) -> None:
        tmp_file = os.path.join(self.project_root, "old_artifact.tmp")
        with open(tmp_file, "wb") as fh:
            fh.write(b"PREEXISTING_TMP_DATA")
        preexisting_import = os.path.join(self.project_root, "historical_import.bin")
        with open(preexisting_import, "wb") as fh:
            fh.write(b"HISTORICAL_USER_FILE")

        time.sleep(0.02)
        run_id, init_res = self.init_run()

        # Verify caller-supplied --producer-provenance & --approval-key-file were removed
        rc, _ = self.run_cli("init", "--state-root", self.state_root + "_x", "--scratch-root", self.scratch_root + "_x", "--approval-key-file", self.priv_key)
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)
        rc, _ = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "d_bad", "--class", "intermediate", "--stage", "s1", "--producer-provenance", "controlled")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)

        # 1. Pre-existing file moved into allocated dir -> BLOCKED
        rc, alloc_imp = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "stage_import", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        moved_dest = os.path.join(alloc_imp["path"], "historical_import.bin")
        os.rename(preexisting_import, moved_dest)
        rc, seal_imp = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", alloc_imp["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, seal_imp)
        self.assertEqual(seal_imp["tier"], 2)

        # 2. Replaced directory root (new inode) -> BLOCKED (P0-02 regression)
        rc, alloc_rep = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "replaced_root", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        os.rmdir(alloc_rep["path"])
        os.mkdir(alloc_rep["path"], 0o700)
        rc, seal_rep = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", alloc_rep["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, seal_rep)
        self.assertTrue(any("dir_root_identity_replaced" in r for r in seal_rep["reason_codes"]), seal_rep)

        # 3. Unregistered NEWER child dropped manually into dir -> BLOCKED (P0-02 regression)
        rc, alloc_unreg = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "unproven_dir", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        new_child = os.path.join(alloc_unreg["path"], "unregistered_newer.bin")
        with open(new_child, "wb") as fh:
            fh.write(b"DROPPED_AFTER_ALLOCATE")
        rc, seal_unreg = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", alloc_unreg["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, seal_unreg)
        self.assertTrue(any("unproven_directory_contents" in r for r in seal_unreg["reason_codes"]), seal_unreg)
        self.assertEqual(seal_unreg["origin"], "untrusted_unproven")

        # 4. Helper-registered child via `allocate --parent` -> seals cleanly!
        rc, alloc_par = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "owned_children", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        rc, child = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "out.bin", "--class", "intermediate", "--stage", "s1", "--parent", alloc_par["artifact_id"])
        self.assertEqual(rc, 0, child)
        with open(child["path"], "wb") as fh:
            fh.write(b"REGISTERED_CHILD_DATA")
        rc, seal_par = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", alloc_par["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0, seal_par)
        self.assertEqual(seal_par["producer_provenance"], "helper_allocated_children")

        # 5. Custody-locked `run-producer` -> populates and seals atomically!
        rc, alloc_rp = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "rp_dir", "--class", "intermediate", "--tier", "0", "--stage", "s2")
        self.assertEqual(rc, 0)
        rc, rp_res = self.run_cli(
            "run-producer", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", alloc_rp["artifact_id"],
            "--", sys.executable, "-c", "import os; os.mkdir('sub'); open('sub/data.bin','wb').write(b'PRODUCER_OUTPUT')",
        )
        self.assertEqual(rc, 0, rp_res)
        self.assertEqual(rp_res["producer_provenance"], "helper_executed")
        self.assertEqual(rp_res["state"], "SEALED")

        # Clean up owned_children & rp_dir; untrusted files must survive
        # Arbitrary 1-byte evidence rejected for consume --consumed-by promoted (Fix #11)
        arb_ev = write_json(os.path.join(self.tmp, "ev_arb.done"), {"ok": True})
        rc, bad_prom = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", alloc_par["artifact_id"], "--consumed-by", "promoted", "--evidence-file", arb_ev)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, bad_prom)
        # Bound JSON receipts succeed
        for aid, sres in ((alloc_par["artifact_id"], seal_par), (alloc_rp["artifact_id"], rp_res)):
            rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", aid, "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(aid, sres, restart_verified=False))
            self.assertEqual(rc, 0)
        rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(plan["delete_count"], 2)
        rc, app = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", plan["plan_digest"], "--commit")
        self.assertEqual(rc, 0, app)

        # Fix #1: fast-import file created AFTER allocate but BEFORE run-producer MUST be blocked!
        rc, alloc_fi = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "fast_imp", "--class", "intermediate", "--tier", "0", "--stage", "s3")
        self.assertEqual(rc, 0)
        later_file = os.path.join(self.project_root, "created_after_alloc.bin")
        with open(later_file, "wb") as fh:
            fh.write(b"IMPORTED_AFTER_ALLOC")
        time.sleep(0.02)
        rc, fi_res = self.run_cli(
            "run-producer", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", alloc_fi["artifact_id"],
            "--", sys.executable, "-c", f"import os; os.rename({later_file!r}, 'imported.bin')",
        )
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, fi_res)
        self.assertTrue(any("imported_preexisting_entry_birthtime" in r for r in fi_res["reason_codes"]), fi_res)

        # Fix #2: allocate --parent rejects conflicting stage/class/tier/pin/dependencies!
        rc, alloc_pc = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "pc_dir", "--class", "intermediate", "--tier", "0", "--stage", "s4")
        self.assertEqual(rc, 0)
        rc, pc_bad = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "cp.bin", "--class", "checkpoint", "--tier", "1", "--stage", "s4", "--parent", alloc_pc["artifact_id"], "--pin")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS, pc_bad)
        self.assertIn("parent_child_policy_conflict", pc_bad["reason_codes"])
        # R5: differing --stage also rejected
        rc, pc_stage = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "cs.bin", "--class", "intermediate", "--tier", "0", "--stage", "other_stage", "--parent", alloc_pc["artifact_id"])
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS, pc_stage)
        self.assertIn("parent_child_policy_conflict", pc_stage["reason_codes"])

        # R1: relocated protected empty subdirectory inside allocated dir with registered child file MUST be blocked!
        prot_empty = os.path.join(self.project_root, "prot_empty_sub")
        os.mkdir(prot_empty, 0o700)
        pe_st = os.lstat(prot_empty)
        s_r1, sc_r1 = os.path.join(self.tmp, "s_r1"), os.path.join(self.tmp, "sc_r1")
        _, init_r1 = self.run_cli("init", "--state-root", s_r1, "--scratch-root", sc_r1, "--protected", prot_empty)
        rr1 = init_r1["run_id"]
        _, r1_dir = self.run_cli("allocate", "--state-root", s_r1, "--run-id", rr1, "--kind", "dir", "--name", "r1_parent", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        _, r1_child = self.run_cli("allocate", "--state-root", s_r1, "--run-id", rr1, "--kind", "file", "--name", "ok.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1", "--parent", r1_dir["artifact_id"])
        with open(r1_child["path"], "wb") as fh:
            fh.write(b"OK")
        os.rename(prot_empty, os.path.join(r1_dir["path"], "moved_prot_empty"))
        rc, r1_seal = self.run_cli("event", "--state-root", s_r1, "--run-id", rr1, "--op", "seal", "--artifact-id", r1_dir["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, r1_seal)
        self.assertTrue(any("protected_descendant" in x or "imported_known_preexisting" in x for x in r1_seal["reason_codes"]), r1_seal)
        _ = pe_st

        for p in (tmp_file, moved_dest, new_child):
            self.assertTrue(os.path.exists(p), f"must survive: {p}")
        self._assert_sentinel_intact()

        # No adopt subcommand
        rc, _ = self.run_cli("adopt", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)

    # ------------------------------------------------------------------
    # T02: Filesystem escape, unparseable mount output & protected descendant
    # ------------------------------------------------------------------
    def test_t02_filesystem_escape_and_mount_fail_closed(self) -> None:
        run_id, _ = self.init_run()

        # Path traversal
        rc, _ = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "../escape.bin", "--class", "scratch", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED)

        # Symlink, hardlink (protected & non-protected), FIFO via run-producer
        ext_reg = os.path.join(self.project_root, "nonprot_ext.bin")
        with open(ext_reg, "wb") as fh:
            fh.write(b"NONPROT_EXT")
        for label, py_code, expected in (
            ("sym", f"import os; os.symlink({self.sentinel!r}, 's')", "symlink_detected"),
            ("hl", f"import os; os.link({ext_reg!r}, 'h')", "hardlink_detected"),
            ("hl_prot", f"import os; os.link({self.sentinel!r}, 'hp')", "protected_descendant"),
            ("fifo", "import os; os.mkfifo('p.fifo')", "special_file_rejected"),
        ):
            rc, a = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", f"bad_{label}", "--class", "intermediate", "--tier", "0", "--stage", "s1")
            self.assertEqual(rc, 0)
            rc, res = self.run_cli("run-producer", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", a["artifact_id"], "--", sys.executable, "-c", py_code)
            self.assertEqual(rc, reclaim.EXIT_BLOCKED, res)
            self.assertTrue(any(expected in r for r in res["reason_codes"]), res)

        # Bind mount crossing
        rc, bm = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "bm_dir", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        sub_mount = os.path.join(bm["path"], "nested_mount")
        args_rp = reclaim.build_parser().parse_args(["run-producer", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", bm["artifact_id"], "--", sys.executable, "-c", "import os; os.mkdir('nested_mount'); open('nested_mount/x','wb').write(b'M')"])
        rc, res = reclaim.cmd_run_producer(args_rp, mount_checker=FakeBindMountChecker({sub_mount}))
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, res)
        self.assertTrue(any("bind_mount_detected" in r for r in res["reason_codes"]), res)

        # Unparseable macOS mount output MUST fail closed (P0-05 regression)
        mc = reclaim.SystemMountChecker()
        ok, _, err = mc._parse_darwin_mount_output("GARBAGE NOT A MOUNT LINE\n")
        self.assertFalse(ok)
        self.assertEqual(err, "mount_output_unparseable")
        ok2, _, err2 = mc._parse_darwin_mount_output("/dev/disk3s1 on /System/Volumes/Data (apfs)\n")
        self.assertFalse(ok2)  # missing "/"
        self.assertEqual(err2, "mount_output_incomplete")
        ok3, _, _ = mc._parse_darwin_mount_output("")
        self.assertFalse(ok3)

        # Protected descendant inside allocated dir rejected (P1 regression)
        rc, pd_art = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "dir", "--name", "prot_parent", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        # Re-init a run with a path inside prot_parent declared protected
        prot_child = os.path.join(pd_art["path"], "keep_me.dat")
        state2 = os.path.join(self.tmp, "state2")
        scratch2 = os.path.join(self.tmp, "scratch2")
        rc, init2 = self.run_cli("init", "--state-root", state2, "--scratch-root", scratch2, "--protected", os.path.join(scratch2, "r2_placeholder"))
        self.assertEqual(rc, 0)
        r2_id = init2["run_id"]
        rc, pdir = self.run_cli("allocate", "--state-root", state2, "--run-id", r2_id, "--kind", "dir", "--name", "d_prot", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        # Update protected_paths_json to include a descendant inside d_prot
        conn = sqlite3.connect(init2["ledger_path"])
        conn.execute("UPDATE runs SET protected_paths_json = ? WHERE run_id = ?", (json.dumps([os.path.join(pdir["path"], "keep.dat")]), r2_id))
        conn.commit()
        conn.close()
        rc, res_p = self.run_cli("run-producer", "--state-root", state2, "--run-id", r2_id, "--artifact-id", pdir["artifact_id"], "--", sys.executable, "-c", "open('keep.dat','wb').write(b'PROTECTED')")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, res_p)
        self.assertTrue(any("protected_descendant" in r for r in res_p["reason_codes"]), res_p)

        self._assert_sentinel_intact()

    # ------------------------------------------------------------------
    # T03: Seal integrity, single-file timestamp drift, single-char dir
    #      depth sort, abbreviated flags & mid-op fault
    # ------------------------------------------------------------------
    def test_t03_integrity_races_depth_sort_and_no_abbrev(self) -> None:
        run_id, _ = self.init_run()

        # Abbreviated --c flag MUST be rejected (P1 regression)
        rc, _ = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", "sha256:00", "--c")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)
        rc, _ = self.run_cli("restore", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", "art_x", "--c")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)

        # Single-file same-size mtime/ctime drift at final pre-unlink check (P0-04 regression)
        rc, sf = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "ts_drift.bin", "--class", "scratch", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        with open(sf["path"], "wb") as fh:
            fh.write(b"SAME_SIZE_50" + b"X" * 38)
        rc, sf_s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", sf["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", sf["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(sf["artifact_id"], sf_s, restart_verified=False))
        self.assertEqual(rc, 0)
        rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(plan["delete_count"], 1)

        def touch_before_unlink(phase: str, path: str) -> None:
            if phase == "after_intent" and path == sf["path"]:
                future = time.time() + 120
                os.utime(path, (future, future))

        args_app = reclaim.build_parser().parse_args(["apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", plan["plan_digest"], "--commit"])
        rc, app_res = reclaim.cmd_apply(args_app, handle_probe=self.clear_probe, mutation_hook=touch_before_unlink)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, app_res)
        self.assertTrue(os.path.exists(sf["path"]), "single file with drifted mtime/ctime must NOT be unlinked")

        # Resolve partial state on fresh run to test single-char subdir "a" vs "." depth ordering (P1 regression)
        s2, sc2 = os.path.join(self.tmp, "s2_t03"), os.path.join(self.tmp, "sc2_t03")
        rc, init2 = self.run_cli("init", "--state-root", s2, "--scratch-root", sc2)
        self.assertEqual(rc, 0)
        r2 = init2["run_id"]
        rc, dd = self.run_cli("allocate", "--state-root", s2, "--run-id", r2, "--kind", "dir", "--name", "depth_dir", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        rc, rp = self.run_cli("run-producer", "--state-root", s2, "--run-id", r2, "--artifact-id", dd["artifact_id"], "--", sys.executable, "-c", "import os; os.makedirs('a/b'); open('a/b/f.bin','wb').write(b'Z')")
        self.assertEqual(rc, 0, rp)
        rc, _ = self.run_cli("event", "--state-root", s2, "--run-id", r2, "--op", "consume", "--artifact-id", dd["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(dd["artifact_id"], rp, restart_verified=False))
        self.assertEqual(rc, 0)
        rc, p2 = self.run_cli("plan", "--state-root", s2, "--run-id", r2)
        self.assertEqual(p2["delete_count"], 1)
        rc, a2 = self.run_cli("apply", "--state-root", s2, "--run-id", r2, "--plan-digest", p2["plan_digest"], "--commit")
        self.assertEqual(rc, 0, a2)
        self.assertFalse(os.path.exists(dd["path"]))
        # Verify rmdir_container was journaled! (P0-06 regression)
        conn = sqlite3.connect(init2["ledger_path"])
        ops = conn.execute("SELECT action, status FROM operations ORDER BY rowid ASC").fetchall()
        conn.close()
        self.assertIn(("rmdir_container", "DONE"), ops)
        self.assertTrue(all(st == "DONE" for _, st in ops), ops)

    # ------------------------------------------------------------------
    # T04: Active handles, real lsof, malformed production lsof output
    # ------------------------------------------------------------------
    def test_t04_active_handles_and_malformed_lsof(self) -> None:
        run_id, init_res = self.init_run()
        rc, art = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "held.bin", "--class", "scratch", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        with open(art["path"], "wb") as fh:
            fh.write(b"ACTIVE_FD")
        rc, art_s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", art["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", art["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(art["artifact_id"], art_s, restart_verified=False))
        self.assertEqual(rc, 0)

        # Real open FD detected by real macOS lsof
        holder = subprocess.Popen(
            [sys.executable, "-c", "import sys,time; f=open(sys.argv[1],'rb'); print('READY',flush=True); time.sleep(30)", art["path"]],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert holder.stdout is not None
            self.assertEqual(holder.stdout.readline().strip(), "READY")
            rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
            self.assertEqual(plan["delete_count"], 0)
            self.assertTrue(any("handle_active" in r for r in plan["blocked_manifest"][0]["reason_codes"]))
        finally:
            if holder.stdout is not None:
                holder.stdout.close()
            holder.terminate()
            holder.wait(timeout=5)

        # Malformed production LsofHandleProbe outputs MUST return UNKNOWN (P0-05 regression)
        probe = reclaim.LsofHandleProbe(init_res["state_dir"])
        with mock.patch.object(probe, "check_self_visibility", return_value=reclaim.ProbeResult(reclaim.ProbeStatus.CLEAR_IN_SCOPE, "ok", "ok")):
            for fake_rc, fake_out, fake_err, label in (
                (0, "", "", "empty_exit0"),
                (0, f"n{art['path']}\n", "", "pidless_exit0"),
                (1, "", "lsof: WARNING: cannot stat\n", "stderr_exit1"),
                (1, f"p{os.getpid()}\n", "", "ambiguous_exit1"),
            ):
                fake_proc = subprocess.CompletedProcess(args=["lsof"], returncode=fake_rc, stdout=fake_out, stderr=fake_err)
                with mock.patch.object(reclaim.subprocess, "run", return_value=fake_proc):
                    res = probe.inspect([art["path"]], is_dir=False)
                    self.assertEqual(res.status, reclaim.ProbeStatus.UNKNOWN, f"{label}: got {res}")

        # No bypass CLI flag
        rc, _ = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", "sha256:00", "--skip-handle-check")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS)

        # R6: missing target path MUST return UNKNOWN (target_missing), NOT CLEAR_IN_SCOPE
        miss_res = probe.inspect([os.path.join(self.tmp, "does_not_exist_target")], is_dir=False)
        self.assertEqual(miss_res.status, reclaim.ProbeStatus.UNKNOWN)
        self.assertEqual(miss_res.reason_code, "target_missing")

        # v5 Reporting: apply --commit with unavailable handle probe includes all 10 documented fields
        rc, p_rep = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
        unk_probe = FakeHandleProbe(reclaim.ProbeResult(reclaim.ProbeStatus.UNKNOWN, "lsof_missing", "missing"))
        a_unk = reclaim.build_parser().parse_args(["apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", p_rep["plan_digest"], "--commit"])
        rc_u, res_u = reclaim.cmd_apply(a_unk, handle_probe=unk_probe)
        self.assertEqual(rc_u, reclaim.EXIT_BLOCKED, res_u)
        req_fields = {
            "logical_bytes_deleted", "logical_bytes_quarantined",
            "available_bytes_before", "available_bytes_after",
            "observed_free_space_delta", "filesystem_accounting",
            "attributable_physical_reclamation", "retained_count",
            "blocked_count", "reason_codes",
        }
        self.assertTrue(req_fields.issubset(set(res_u.keys())), req_fields - set(res_u.keys()))

    # ------------------------------------------------------------------
    # T05: Asymmetric OpenSSL approval, stored-plan digest check,
    #      incomplete discovery, mixed-plan atomicity & Tier 2 restore
    # ------------------------------------------------------------------
    def test_t05_asymmetric_approval_plan_integrity_and_tier2_restore(self) -> None:
        hist = os.path.join(self.project_root, "old_hist.bin")
        with open(hist, "wb") as fh:
            fh.write(b"H" * 4096)
        old_ts = time.time() - (10 * 86400)
        os.utime(hist, (old_ts, old_ts))

        run_id, init_res = self.init_run()

        # Also create one eligible Tier 0 artifact to test mixed-plan approval gate (P1)
        rc, t0 = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "t0.bin", "--class", "scratch", "--tier", "0", "--stage", "s1")
        self.assertEqual(rc, 0)
        with open(t0["path"], "wb") as fh:
            fh.write(b"TIER0_MIXED")
        rc, t0_s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", t0["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", t0["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(t0["artifact_id"], t0_s, restart_verified=False))
        self.assertEqual(rc, 0)

        # Fix #6: unavailable MountChecker during discover MUST block
        class DeadMount:
            def available(self) -> tuple[bool, str]:
                return False, "mock_unavailable"
            def is_submount(self, path: str, root: str) -> bool:
                return False
        d_args = reclaim.build_parser().parse_args(["discover", "--state-root", self.state_root, "--run-id", run_id, "--root", self.project_root])
        with self.assertRaises(reclaim.ReclaimError) as cm:
            reclaim.cmd_discover(d_args, mount_checker=DeadMount())
        self.assertEqual(cm.exception.exit_code, reclaim.EXIT_BLOCKED)

        rc, disc = self.run_cli("discover", "--state-root", self.state_root, "--run-id", run_id, "--root", self.project_root, "--min-size", "1KiB", "--older-than", "7d")
        self.assertEqual(rc, 0, disc)
        rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--include-discovery", disc["discovery_id"], "--tier2-action", "quarantine")
        self.assertEqual(rc, 0, plan)
        self.assertEqual(plan["delete_count"], 1)
        self.assertEqual(plan["approval_required_count"], 1)
        pdig = plan["plan_digest"]

        # Without system pubkey configured, CLI fails closed (exit 4) AND Tier 0 is untouched! (mixed-plan P1!)
        rc, res_nocfg = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", pdig, "--commit")
        self.assertEqual(rc, reclaim.EXIT_APPROVAL, res_nocfg)
        self.assertTrue(os.path.exists(t0["path"]), "mixed plan must NOT mutate Tier 0 when Tier 2 approval fails")
        self.assertTrue(os.path.exists(hist))

        # Forged signature (signed with wrong keypair) -> exit 4, zero mutations
        other_key_dir = os.path.join(self.tmp, "other_key")
        os.makedirs(other_key_dir, exist_ok=True)
        other_priv, _ = generate_ec_keypair(other_key_dir)
        p_forged = write_json(os.path.join(self.tmp, "f.json"), sign_approval_token(other_priv, run_id=run_id, plan_digest=pdig, action="quarantine"))
        a_forged = reclaim.build_parser().parse_args(["apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", pdig, "--commit", "--approval-file", p_forged])
        rc, res_f = reclaim.cmd_apply(a_forged, handle_probe=self.clear_probe, approval_verifier=self.verifier)
        self.assertEqual(rc, reclaim.EXIT_APPROVAL, res_f)
        self.assertTrue(os.path.exists(t0["path"]))

        # Incomplete discovery MUST emit zero approval candidates (P0-03 regression)
        conn = sqlite3.connect(init_res["ledger_path"])
        conn.execute("UPDATE discoveries SET incomplete_inventory = 1 WHERE discovery_id = ?", (disc["discovery_id"],))
        conn.commit()
        conn.close()
        rc, plan_inc = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--include-discovery", disc["discovery_id"], "--tier2-action", "quarantine")
        self.assertEqual(rc, 0)
        self.assertEqual(plan_inc["approval_required_count"], 0)
        self.assertTrue(any("incomplete_inventory" in str(b.get("reason_codes")) for b in plan_inc["blocked_manifest"]))

        # Tampered stored SQLite plan JSON MUST be rejected in dry-run AND commit (P0-03 regression)
        conn = sqlite3.connect(init_res["ledger_path"])
        orig_plan_json = conn.execute("SELECT plan_json FROM plans WHERE plan_digest = ?", (pdig,)).fetchone()[0]
        tampered = json.loads(orig_plan_json)
        tampered["retained_manifest"].append({"tampered": True})
        conn.execute("UPDATE plans SET plan_json = ? WHERE plan_digest = ?", (reclaim.canonical_json(tampered), pdig))
        conn.commit()
        conn.close()
        rc, res_tamp = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", pdig)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, res_tamp)
        self.assertIn("plan_integrity_mismatch", res_tamp["reason_codes"])
        # Restore original plan JSON
        conn = sqlite3.connect(init_res["ledger_path"])
        conn.execute("UPDATE plans SET plan_json = ? WHERE plan_digest = ?", (orig_plan_json, pdig))
        conn.commit()
        conn.close()

        # Valid operator-signed token executes mixed plan once & Tier 2 quarantine is RESTORABLE (P1 regression)!
        p_valid = write_json(os.path.join(self.tmp, "valid.json"), sign_approval_token(self.priv_key, run_id=run_id, plan_digest=pdig, action="quarantine"))
        a_ok = reclaim.build_parser().parse_args(["apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", pdig, "--commit", "--approval-file", p_valid])
        rc, res_ok = reclaim.cmd_apply(a_ok, handle_probe=self.clear_probe, approval_verifier=self.verifier)
        self.assertEqual(rc, 0, res_ok)
        self.assertFalse(os.path.exists(t0["path"]))
        self.assertFalse(os.path.exists(hist))
        self.assertEqual(res_ok["logical_bytes_quarantined"], 4096)

        # Replay fails (exit 4)
        rc, res_rep = reclaim.cmd_apply(a_ok, handle_probe=self.clear_probe, approval_verifier=self.verifier)
        self.assertEqual(rc, reclaim.EXIT_APPROVAL, res_rep)

        # Restore quarantined Tier 2 historical file
        cand_id = plan["approval_required_manifest"][0]["candidate_id"]
        rc, rst = self.run_cli("restore", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", cand_id, "--commit")
        self.assertEqual(rc, 0, rst)
        self.assertTrue(os.path.exists(hist))
        self.assertEqual(rst["state"], "RESTORED_UNTRUSTED")

        # Fix #5: protected inode & incomplete protected inventory block Tier 2
        conn = sqlite3.connect(init_res["ledger_path"])
        hst = os.lstat(hist)
        conn.execute("UPDATE runs SET protected_inodes_json = ? WHERE run_id = ?", (json.dumps([[int(hst.st_dev), int(hst.st_ino)]]), run_id))
        conn.commit()
        conn.close()
        rc, disc_p = self.run_cli("discover", "--state-root", self.state_root, "--run-id", run_id, "--root", self.project_root, "--min-size", "1KiB", "--older-than", "7d")
        self.assertEqual(rc, 0)
        rc, plan_p = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--include-discovery", disc_p["discovery_id"], "--tier2-action", "delete")
        self.assertEqual(plan_p["approval_required_count"], 0)
        # Incomplete protected inventory blocks Tier 2 plan candidates
        conn = sqlite3.connect(init_res["ledger_path"])
        conn.execute("UPDATE runs SET protected_inodes_json = '[]', protected_inventory_incomplete = 1 WHERE run_id = ?", (run_id,))
        conn.commit()
        conn.close()
        rc, plan_pi = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--include-discovery", disc_p["discovery_id"], "--tier2-action", "delete")
        self.assertEqual(plan_pi["approval_required_count"], 0)
        self.assertTrue(any("protected_inventory_incomplete" in str(b.get("reason_codes")) for b in plan_pi["blocked_manifest"]))
        conn = sqlite3.connect(init_res["ledger_path"])
        conn.execute("UPDATE runs SET protected_inventory_incomplete = 0 WHERE run_id = ?", (run_id,))
        conn.commit()
        conn.close()

        # Fix #7: Tier 2 post-INTENT source drift aborts BEFORE unlink!
        rc, disc_d = self.run_cli("discover", "--state-root", self.state_root, "--run-id", run_id, "--root", self.project_root, "--min-size", "1KiB", "--older-than", "7d")
        self.assertEqual(rc, 0)
        rc, plan_d = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--include-discovery", disc_d["discovery_id"], "--tier2-action", "delete")
        self.assertEqual(plan_d["approval_required_count"], 1)
        p_d_tok = write_json(os.path.join(self.tmp, "d_tok.json"), sign_approval_token(self.priv_key, run_id=run_id, plan_digest=plan_d["plan_digest"], action="delete"))
        saved_hist = os.path.join(self.tmp, "saved_hist")
        def swap_t2(phase: str, path: str) -> None:
            if phase == "after_intent" and path == os.path.realpath(hist):
                os.rename(path, saved_hist)
                with open(path, "wb") as fh:
                    fh.write(b"UNAPPROVED_REPLACEMENT")
        a_d = reclaim.build_parser().parse_args(["apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", plan_d["plan_digest"], "--commit", "--approval-file", p_d_tok])
        rc, res_d = reclaim.cmd_apply(a_d, handle_probe=self.clear_probe, approval_verifier=self.verifier, mutation_hook=swap_t2)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, res_d)
        self.assertTrue(os.path.exists(hist))
        with open(hist, "rb") as fh:
            self.assertEqual(fh.read(), b"UNAPPROVED_REPLACEMENT")

    # ------------------------------------------------------------------
    # T06: Checkpoint retention, self-consume/cross-class blocks,
    #      coverage revocation, bound receipts, protected unfreeze/unpin
    # ------------------------------------------------------------------
    def test_t06_checkpoint_retention_and_protected_unfreeze(self) -> None:
        run_id, _ = self.init_run(min_ckpts=2)

        def make_ckpt(name: str, stage: str, data: bytes, depends_on: str | None = None) -> tuple[str, dict[str, Any], str]:
            cmd = ["allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", name, "--class", "checkpoint", "--tier", "0", "--stage", stage]
            if depends_on:
                cmd.extend(["--depends-on", depends_on])
            rc, a = self.run_cli(*cmd)
            self.assertEqual(rc, 0, a)
            with open(a["path"], "wb") as fh:
                fh.write(data)
            rc, s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
            self.assertEqual(rc, 0, s)
            return a["artifact_id"], s, a["path"]

        c1_id, c1_s, c1_p = make_ckpt("ckpt_01.bin", "s1", b"CKPT1")
        # Bare --reopen-check alone rejected for checkpoint (P0-07 regression)
        rc, bad_v = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c1_id, "--reopen-check")
        self.assertEqual(rc, reclaim.EXIT_INVALID_ARGS, bad_v)
        # Arbitrary non-JSON evidence file rejected & freezes checkpoint (P0-07 + R2 regression)
        c_bad_ev, _, _ = make_ckpt("ckpt_badev.bin", "s0", b"BADEV")
        arb = os.path.join(self.tmp, "arb.txt")
        with open(arb, "w", encoding="utf-8") as fh:
            fh.write("not a receipt")
        rc, bad_e = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c_bad_ev, "--evidence-file", arb)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, bad_e)
        self.assertEqual(bad_e["state"], "FROZEN")

        # Verify C1 with bound restart receipt
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c1_id, "--evidence-file", self._make_bound_receipt(c1_id, c1_s))
        self.assertEqual(rc, 0)

        # Self-consume checkpoint MUST be rejected (P0-01 regression!)
        rc, sc = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", c1_id, "--consumed-by", c1_id)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, sc)

        # Cross-class supersession MUST be rejected (P0-01 regression!)
        rc, tmp_i = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "inter.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2")
        self.assertEqual(rc, 0)
        with open(tmp_i["path"], "wb") as fh:
            fh.write(b"INT")
        rc, si = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", tmp_i["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0)
        rc, cross = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", tmp_i["artifact_id"], "--reopen-check", "--supersedes", c1_id)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, cross)

        # Verify C2 & C3 -> C1 becomes RELEASE_ELIGIBLE (since 2 intact verified remain: C2, C3)
        c2_id, c2_s, c2_p = make_ckpt("ckpt_02.bin", "s2", b"CKPT2")
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c2_id, "--evidence-file", self._make_bound_receipt(c2_id, c2_s))
        self.assertEqual(rc, 0)
        c3_id, c3_s, c3_p = make_ckpt("ckpt_03.bin", "s3", b"CKPT3")
        rc, v3 = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c3_id, "--evidence-file", self._make_bound_receipt(c3_id, c3_s))
        self.assertEqual(rc, 0, v3)
        self.assertIn(c1_id, v3["released_eligible"])

        # Corrupt C3 -> coverage drops below 2 -> plan MUST revoke C1 back to VERIFIED! (P0-01 regression!)
        with open(c3_p, "wb") as fh:
            fh.write(b"CORRUPT")
        rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(plan["delete_count"], 0)
        self.assertTrue(os.path.exists(c1_p) and os.path.exists(c2_p))

        # Fix #4: validator receipt MUST bind entries_sha256/sha256!
        no_hash_cmd = f"{sys.executable} -B -c \"import os,json; print(json.dumps({{'artifact_id': os.environ['RECLAIM_VERIFY_ARTIFACT_ID'], 'verified': True, 'restartable': True}}))\""
        c_nh_id, c_nh_s, _ = make_ckpt("ckpt_nohash.bin", "s9", b"NOHASH")
        rc, nh_res = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c_nh_id, "--validator-cmd", no_hash_cmd)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, nh_res)
        self.assertIn("validator_hash_not_bound", nh_res["reason_codes"])

        # Fix #3: negative restart_verified:false on C3 MUST freeze C3 AND revoke C1 back to VERIFIED!
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c2_id, "--evidence-file", self._make_bound_receipt(c2_id, c2_s))
        self.assertEqual(rc, 0)
        rc, v_neg_base = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "verify", "--artifact-id", c3_id, "--evidence-file", self._make_bound_receipt(c3_id, c3_s, restart_verified=False, filename="neg_c3.json"))
        # Note: make_ckpt creates a separate c3; test revocation cleanly on a fresh run below
        s_ck, sc_ck = os.path.join(self.tmp, "s_ck"), os.path.join(self.tmp, "sc_ck")
        rc, init_ck = self.run_cli("init", "--state-root", s_ck, "--scratch-root", sc_ck, "--min-verified-checkpoints", "2")
        self.assertEqual(rc, 0)
        rck = init_ck["run_id"]
        def mk(n: str, st: str, d: bytes, dep: str | None = None) -> tuple[str, dict[str, Any], str]:
            cmd = ["allocate", "--state-root", s_ck, "--run-id", rck, "--kind", "file", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st]
            if dep:
                cmd.extend(["--depends-on", dep])
            _, a = self.run_cli(*cmd)
            with open(a["path"], "wb") as fh:
                fh.write(d)
            _, s = self.run_cli("event", "--state-root", s_ck, "--run-id", rck, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
            return a["artifact_id"], s, a["path"]
        dep_id, dep_s, dep_p = mk("dep.bin", "s0", b"BASE_STATE")
        self.run_cli("event", "--state-root", s_ck, "--run-id", rck, "--op", "verify", "--artifact-id", dep_id, "--evidence-file", self._make_bound_receipt(dep_id, dep_s, filename="dep_r.json"))
        k1, k1_s, k1_p = mk("k1.bin", "s1", b"K1")
        self.run_cli("event", "--state-root", s_ck, "--run-id", rck, "--op", "verify", "--artifact-id", k1, "--evidence-file", self._make_bound_receipt(k1, k1_s, filename="k1_r.json"))
        k2, k2_s, k2_p = mk("k2.bin", "s2", b"K2", dep=dep_id)
        self.run_cli("event", "--state-root", s_ck, "--run-id", rck, "--op", "verify", "--artifact-id", k2, "--evidence-file", self._make_bound_receipt(k2, k2_s, filename="k2_r.json"))
        k3, k3_s, k3_p = mk("k3.bin", "s3", b"K3")
        rc, vk3 = self.run_cli("event", "--state-root", s_ck, "--run-id", rck, "--op", "verify", "--artifact-id", k3, "--evidence-file", self._make_bound_receipt(k3, k3_s, filename="k3_r.json"))
        self.assertEqual(rc, 0, vk3)
        # Damaging dep_p invalidates k2's dependency chain -> plan MUST NOT delete k1!
        with open(dep_p, "wb") as fh:
            fh.write(b"BASE_CORRUPTED")
        rc, p_dep = self.run_cli("plan", "--state-root", s_ck, "--run-id", rck)
        self.assertEqual(p_dep["delete_count"], 0, p_dep)
        self.assertTrue(os.path.exists(k1_p))

        # Test negative restart receipt revocation on fresh run
        s_nr, sc_nr = os.path.join(self.tmp, "s_nr"), os.path.join(self.tmp, "sc_nr")
        _, init_nr = self.run_cli("init", "--state-root", s_nr, "--scratch-root", sc_nr, "--min-verified-checkpoints", "2")
        rnr = init_nr["run_id"]
        def mknr(n: str, st: str, d: bytes) -> tuple[str, dict[str, Any], str]:
            _, a = self.run_cli("allocate", "--state-root", s_nr, "--run-id", rnr, "--kind", "file", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st)
            with open(a["path"], "wb") as fh:
                fh.write(d)
            _, s = self.run_cli("event", "--state-root", s_nr, "--run-id", rnr, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
            return a["artifact_id"], s, a["path"]
        n1, n1_s, n1_p = mknr("n1.bin", "s1", b"N1")
        n2, n2_s, _ = mknr("n2.bin", "s2", b"N2")
        n3, n3_s, _ = mknr("n3.bin", "s3", b"N3")
        for nid, ns in ((n1, n1_s), (n2, n2_s), (n3, n3_s)):
            rc, _ = self.run_cli("event", "--state-root", s_nr, "--run-id", rnr, "--op", "verify", "--artifact-id", nid, "--evidence-file", self._make_bound_receipt(nid, ns, filename=f"nr_{nid}.json"))
            self.assertEqual(rc, 0)
        rc, old_p = self.run_cli("plan", "--state-root", s_nr, "--run-id", rnr)
        self.assertEqual(old_p["delete_count"], 1)
        # Re-verify n3 with restart_verified=False -> n3 FROZEN and n1 REVOKED back to VERIFIED
        rc, nr_res = self.run_cli("event", "--state-root", s_nr, "--run-id", rnr, "--op", "verify", "--artifact-id", n3, "--evidence-file", self._make_bound_receipt(n3, n3_s, restart_verified=False, filename="nr_neg.json"))
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, nr_res)
        rc, old_app = self.run_cli("apply", "--state-root", s_nr, "--run-id", rnr, "--plan-digest", old_p["plan_digest"], "--commit")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, old_app)
        self.assertTrue(os.path.exists(n1_p))

        # R2: malformed validator JSON on newest checkpoint freezes it AND revokes C1 back to VERIFIED!
        s_r2, sc_r2 = os.path.join(self.tmp, "s_r2"), os.path.join(self.tmp, "sc_r2")
        _, init_r2 = self.run_cli("init", "--state-root", s_r2, "--scratch-root", sc_r2, "--min-verified-checkpoints", "2")
        rr2 = init_r2["run_id"]
        def mkr2(n: str, st: str, d: bytes) -> tuple[str, dict[str, Any], str]:
            _, a = self.run_cli("allocate", "--state-root", s_r2, "--run-id", rr2, "--kind", "file", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st)
            with open(a["path"], "wb") as fh:
                fh.write(d)
            _, s = self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
            return a["artifact_id"], s, a["path"]
        x1, x1_s, x1_p = mkr2("x1.bin", "s1", b"X1")
        x2, x2_s, _ = mkr2("x2.bin", "s2", b"X2")
        x3, x3_s, _ = mkr2("x3.bin", "s3", b"X3")
        for xid, xs in ((x1, x1_s), (x2, x2_s), (x3, x3_s)):
            rc, _ = self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "verify", "--artifact-id", xid, "--evidence-file", self._make_bound_receipt(xid, xs, filename=f"r2_{xid}.json"))
            self.assertEqual(rc, 0)
        bad_json_cmd = f"{sys.executable} -B -c \"print('NOT_JSON')\""
        rc, bad_v = self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "verify", "--artifact-id", x3, "--validator-cmd", bad_json_cmd)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, bad_v)
        self.assertEqual(bad_v["state"], "FROZEN")
        rc, p_r2 = self.run_cli("plan", "--state-root", s_r2, "--run-id", rr2)
        self.assertEqual(p_r2["delete_count"], 0, p_r2)
        self.assertTrue(os.path.exists(x1_p))

        # v5 R2: missing validator executable AND invalid UTF-8 stdout both freeze C3 & revoke C1!
        for label, vcmd in (
            ("missing_exec", "/nonexistent_validator_bin_xyz"),
            ("invalid_utf8", f"{sys.executable} -B -c \"import sys; sys.stdout.buffer.write(b'\\xff\\xfe')\""),
        ):
            s_v, sc_v = os.path.join(self.tmp, f"s_v_{label}"), os.path.join(self.tmp, f"sc_v_{label}")
            _, init_v = self.run_cli("init", "--state-root", s_v, "--scratch-root", sc_v, "--min-verified-checkpoints", "2")
            rv = init_v["run_id"]
            def mkv(n: str, st: str, d: bytes) -> tuple[str, dict[str, Any], str]:
                _, a = self.run_cli("allocate", "--state-root", s_v, "--run-id", rv, "--kind", "file", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st)
                with open(a["path"], "wb") as fh:
                    fh.write(d)
                _, s = self.run_cli("event", "--state-root", s_v, "--run-id", rv, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
                return a["artifact_id"], s, a["path"]
            c1v, c1vs, c1vp = mkv("v1.bin", "s1", b"V1")
            c2v, c2vs, _ = mkv("v2.bin", "s2", b"V2")
            c3v, c3vs, _ = mkv("v3.bin", "s3", b"V3")
            for vid, vs in ((c1v, c1vs), (c2v, c2vs), (c3v, c3vs)):
                rc_v, _ = self.run_cli("event", "--state-root", s_v, "--run-id", rv, "--op", "verify", "--artifact-id", vid, "--evidence-file", self._make_bound_receipt(vid, vs, filename=f"rv_{label}_{vid}.json"))
                self.assertEqual(rc_v, 0)
            rc_fv, fv_res = self.run_cli("event", "--state-root", s_v, "--run-id", rv, "--op", "verify", "--artifact-id", c3v, "--validator-cmd", vcmd)
            self.assertEqual(rc_fv, reclaim.EXIT_BLOCKED, (label, fv_res))
            self.assertEqual(fv_res["state"], "FROZEN", (label, fv_res))
            _, pv_after = self.run_cli("plan", "--state-root", s_v, "--run-id", rv)
            self.assertEqual(pv_after["delete_count"], 0, (label, pv_after))
            self.assertTrue(os.path.exists(c1vp))

        # R5: freezing a consumed_by verified successor revokes intermediate's RELEASE_ELIGIBLE!
        _, src_i = self.run_cli("allocate", "--state-root", s_r2, "--run-id", rr2, "--kind", "file", "--name", "src_i.bin", "--class", "intermediate", "--tier", "0", "--stage", "s5")
        with open(src_i["path"], "wb") as fh:
            fh.write(b"SRC_I")
        self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "seal", "--artifact-id", src_i["artifact_id"], "--producer-exit-code", "0")
        _, dst_i = self.run_cli("allocate", "--state-root", s_r2, "--run-id", rr2, "--kind", "file", "--name", "dst_i.bin", "--class", "intermediate", "--tier", "0", "--stage", "s6")
        with open(dst_i["path"], "wb") as fh:
            fh.write(b"DST_I")
        _, dst_s = self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "seal", "--artifact-id", dst_i["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "verify", "--artifact-id", dst_i["artifact_id"], "--evidence-file", self._make_bound_receipt(dst_i["artifact_id"], dst_s, restart_verified=False, filename="r5_dst.json"))
        rc, _ = self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "consume", "--artifact-id", src_i["artifact_id"], "--consumed-by", dst_i["artifact_id"])
        self.assertEqual(rc, 0)
        self.run_cli("event", "--state-root", s_r2, "--run-id", rr2, "--op", "freeze", "--artifact-id", dst_i["artifact_id"], "--reason", "failed_later")
        rc, p_r5 = self.run_cli("plan", "--state-root", s_r2, "--run-id", rr2)
        self.assertEqual(p_r5["delete_count"], 0, p_r5)

        # v5 R5a: non-checkpoint successor whose validator fails freezes and blocks old plan!
        s_r5a, sc_r5a = os.path.join(self.tmp, "s_r5a"), os.path.join(self.tmp, "sc_r5a")
        _, init_r5a = self.run_cli("init", "--state-root", s_r5a, "--scratch-root", sc_r5a)
        rr5a = init_r5a["run_id"]
        _, orig5a = self.run_cli("allocate", "--state-root", s_r5a, "--run-id", rr5a, "--kind", "file", "--name", "orig5a.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        with open(orig5a["path"], "wb") as fh:
            fh.write(b"ORIG5")
        self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "seal", "--artifact-id", orig5a["artifact_id"], "--producer-exit-code", "0")
        _, dep5 = self.run_cli("allocate", "--state-root", s_r5a, "--run-id", rr5a, "--kind", "file", "--name", "dep5.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        with open(dep5["path"], "wb") as fh:
            fh.write(b"DEP55")
        _, dep5_s = self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "seal", "--artifact-id", dep5["artifact_id"], "--producer-exit-code", "0")
        _, succ5 = self.run_cli("allocate", "--state-root", s_r5a, "--run-id", rr5a, "--kind", "file", "--name", "succ5.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2", "--depends-on", dep5["artifact_id"])
        with open(succ5["path"], "wb") as fh:
            fh.write(b"SUCC5")
        _, succ5_s = self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "seal", "--artifact-id", succ5["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "verify", "--artifact-id", succ5["artifact_id"], "--evidence-file", self._make_bound_receipt(succ5["artifact_id"], succ5_s, restart_verified=False, filename="ev_succ5.json"))
        self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "consume", "--artifact-id", orig5a["artifact_id"], "--consumed-by", succ5["artifact_id"])
        _, old_p5 = self.run_cli("plan", "--state-root", s_r5a, "--run-id", rr5a)
        self.assertEqual(old_p5["delete_count"], 1)
        # Fail validator on non-checkpoint successor -> freezes succ5 -> old_p5 blocks orig5a!
        rc_s5, res_s5 = self.run_cli("event", "--state-root", s_r5a, "--run-id", rr5a, "--op", "verify", "--artifact-id", succ5["artifact_id"], "--validator-cmd", f"{sys.executable} -B -c \"print('BAD')\"")
        self.assertEqual(rc_s5, reclaim.EXIT_BLOCKED, res_s5)
        self.assertEqual(res_s5["state"], "FROZEN")
        rc_ap5, ap5 = self.run_cli("apply", "--state-root", s_r5a, "--run-id", rr5a, "--plan-digest", old_p5["plan_digest"], "--commit")
        self.assertEqual(rc_ap5, reclaim.EXIT_BLOCKED, ap5)
        self.assertTrue(os.path.exists(orig5a["path"]))

        # v5 R5b: freezing a dependency of a verified successor revokes intermediate's RELEASE_ELIGIBLE!
        s_r5b, sc_r5b = os.path.join(self.tmp, "s_r5b"), os.path.join(self.tmp, "sc_r5b")
        _, init_r5b = self.run_cli("init", "--state-root", s_r5b, "--scratch-root", sc_r5b)
        rr5b = init_r5b["run_id"]
        _, orig5b = self.run_cli("allocate", "--state-root", s_r5b, "--run-id", rr5b, "--kind", "file", "--name", "orig5b.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        with open(orig5b["path"], "wb") as fh:
            fh.write(b"ORIGB")
        self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "seal", "--artifact-id", orig5b["artifact_id"], "--producer-exit-code", "0")
        _, dep5b = self.run_cli("allocate", "--state-root", s_r5b, "--run-id", rr5b, "--kind", "file", "--name", "dep5b.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1")
        with open(dep5b["path"], "wb") as fh:
            fh.write(b"DEPBB")
        self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "seal", "--artifact-id", dep5b["artifact_id"], "--producer-exit-code", "0")
        _, succ5b = self.run_cli("allocate", "--state-root", s_r5b, "--run-id", rr5b, "--kind", "file", "--name", "succ5b.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2", "--depends-on", dep5b["artifact_id"])
        with open(succ5b["path"], "wb") as fh:
            fh.write(b"SUCCB")
        _, succ5b_s = self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "seal", "--artifact-id", succ5b["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "verify", "--artifact-id", succ5b["artifact_id"], "--evidence-file", self._make_bound_receipt(succ5b["artifact_id"], succ5b_s, restart_verified=False, filename="ev_succ5b.json"))
        self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "consume", "--artifact-id", orig5b["artifact_id"], "--consumed-by", succ5b["artifact_id"])
        _, old_p5b = self.run_cli("plan", "--state-root", s_r5b, "--run-id", rr5b)
        self.assertEqual(old_p5b["delete_count"], 1)
        self.run_cli("event", "--state-root", s_r5b, "--run-id", rr5b, "--op", "freeze", "--artifact-id", dep5b["artifact_id"], "--reason", "dep_frozen")
        rc_ap5b, ap5b = self.run_cli("apply", "--state-root", s_r5b, "--run-id", rr5b, "--plan-digest", old_p5b["plan_digest"], "--commit")
        self.assertEqual(rc_ap5b, reclaim.EXIT_BLOCKED, ap5b)
        self.assertTrue(os.path.exists(orig5b["path"]))

        # v6 P0: Directory-child EIO during verification freezes target and blocks old & fresh plans
        # (a) newest directory checkpoint, (b) consumed_by dir successor, (c) superseded_by dir successor
        s_eio_c, sc_eio_c = os.path.join(self.tmp, "s_eio_c"), os.path.join(self.tmp, "sc_eio_c")
        _, init_eio_c = self.run_cli("init", "--state-root", s_eio_c, "--scratch-root", sc_eio_c, "--min-verified-checkpoints", "2")
        reio_c = init_eio_c["run_id"]
        def mk_ckdir(n: str, st: str, d: bytes) -> tuple[str, dict[str, Any], str]:
            _, a = self.run_cli("allocate", "--state-root", s_eio_c, "--run-id", reio_c, "--kind", "dir", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st)
            _, rp = self.run_cli("run-producer", "--state-root", s_eio_c, "--run-id", reio_c, "--artifact-id", a["artifact_id"], "--", sys.executable, "-c", f"import os; os.makedirs('sub', exist_ok=True); open('sub/state.bin','wb').write({d!r})")
            self.assertEqual(rp["state"], "SEALED", rp)
            return a["artifact_id"], rp, a["path"]
        ec1, ec1_s, ec1_p = mk_ckdir("ec1", "s1", b"CK111")
        ec2, ec2_s, _ = mk_ckdir("ec2", "s2", b"CK222")
        ec3, ec3_s, _ = mk_ckdir("ec3", "s3", b"CK333")
        for eid, es in ((ec1, ec1_s), (ec2, ec2_s), (ec3, ec3_s)):
            rc_ev, ev_r = self.run_cli("event", "--state-root", s_eio_c, "--run-id", reio_c, "--op", "verify", "--artifact-id", eid, "--evidence-file", self._make_bound_receipt(eid, es, filename=f"eio_{eid}.json"))
            self.assertEqual(rc_ev, 0, ev_r)
        _, p_eio_old = self.run_cli("plan", "--state-root", s_eio_c, "--run-id", reio_c)
        self.assertEqual(p_eio_old["delete_count"], 1, p_eio_old)
        ev_ec3_re = self._make_bound_receipt(ec3, ec3_s, filename="eio_ec3_re.json")
        v_args_ec3 = reclaim.build_parser().parse_args(["event", "--state-root", s_eio_c, "--run-id", reio_c, "--op", "verify", "--artifact-id", ec3, "--evidence-file", ev_ec3_re])
        with mock.patch.object(reclaim, "sha256_fd", side_effect=OSError(errno.EIO, "I/O error")):
            rc_e3, res_e3 = reclaim.cmd_event(v_args_ec3)
        self.assertEqual(rc_e3, reclaim.EXIT_BLOCKED, res_e3)
        self.assertEqual(res_e3["state"], "FROZEN", res_e3)
        rc_eo, ap_eo = self.run_cli("apply", "--state-root", s_eio_c, "--run-id", reio_c, "--plan-digest", p_eio_old["plan_digest"], "--commit")
        self.assertEqual(rc_eo, reclaim.EXIT_BLOCKED, ap_eo)
        _, p_eio_new = self.run_cli("plan", "--state-root", s_eio_c, "--run-id", reio_c)
        self.assertEqual(p_eio_new["delete_count"], 0, p_eio_new)
        self.assertTrue(os.path.isdir(ec1_p))

        for rel_kind in ("consumed_by", "superseded_by"):
            s_ed, sc_ed = os.path.join(self.tmp, f"s_ed_{rel_kind}"), os.path.join(self.tmp, f"sc_ed_{rel_kind}")
            _, init_ed = self.run_cli("init", "--state-root", s_ed, "--scratch-root", sc_ed)
            red = init_ed["run_id"]
            _, orig_d = self.run_cli("allocate", "--state-root", s_ed, "--run-id", red, "--kind", "file", "--name", "orig.bin", "--class", "intermediate", "--tier", "0", "--stage", "s1")
            with open(orig_d["path"], "wb") as fh:
                fh.write(b"ORIG5")
            self.run_cli("event", "--state-root", s_ed, "--run-id", red, "--op", "seal", "--artifact-id", orig_d["artifact_id"], "--producer-exit-code", "0")
            _, succ_d = self.run_cli("allocate", "--state-root", s_ed, "--run-id", red, "--kind", "dir", "--name", "succ_dir", "--class", "intermediate", "--tier", "0", "--stage", "s2")
            _, succ_rp = self.run_cli("run-producer", "--state-root", s_ed, "--run-id", red, "--artifact-id", succ_d["artifact_id"], "--", sys.executable, "-c", "import os; os.makedirs('nested', exist_ok=True); open('nested/out.bin','wb').write(b'OUT55')")
            ev_sd = self._make_bound_receipt(succ_d["artifact_id"], succ_rp, restart_verified=False, filename=f"ev_sd_{rel_kind}.json")
            if rel_kind == "consumed_by":
                self.run_cli("event", "--state-root", s_ed, "--run-id", red, "--op", "verify", "--artifact-id", succ_d["artifact_id"], "--evidence-file", ev_sd)
                self.run_cli("event", "--state-root", s_ed, "--run-id", red, "--op", "consume", "--artifact-id", orig_d["artifact_id"], "--consumed-by", succ_d["artifact_id"])
            else:
                self.run_cli("event", "--state-root", s_ed, "--run-id", red, "--op", "verify", "--artifact-id", succ_d["artifact_id"], "--evidence-file", ev_sd, "--supersedes", orig_d["artifact_id"])
            _, old_pd = self.run_cli("plan", "--state-root", s_ed, "--run-id", red)
            self.assertEqual(old_pd["delete_count"], 1, (rel_kind, old_pd))
            v_args_sd = reclaim.build_parser().parse_args(["event", "--state-root", s_ed, "--run-id", red, "--op", "verify", "--artifact-id", succ_d["artifact_id"], "--evidence-file", ev_sd])
            with mock.patch.object(reclaim, "sha256_fd", side_effect=OSError(errno.EIO, "I/O error")):
                rc_sd, res_sd = reclaim.cmd_event(v_args_sd)
            self.assertEqual(rc_sd, reclaim.EXIT_BLOCKED, (rel_kind, res_sd))
            self.assertEqual(res_sd["state"], "FROZEN", (rel_kind, res_sd))
            rc_apd, apd = self.run_cli("apply", "--state-root", s_ed, "--run-id", red, "--plan-digest", old_pd["plan_digest"], "--commit")
            self.assertEqual(rc_apd, reclaim.EXIT_BLOCKED, (rel_kind, apd))
            _, new_pd = self.run_cli("plan", "--state-root", s_ed, "--run-id", red)
            self.assertEqual(new_pd["delete_count"], 0, (rel_kind, new_pd))
            self.assertTrue(os.path.exists(orig_d["path"]), rel_kind)

        # v6 P0: malformed validator quoting AND oversized JSON integer both freeze C3 & revoke C1
        big_int_script = (
            "import json, os, sys; "
            "aid = os.environ['RECLAIM_VERIFY_ARTIFACT_ID']; "
            "sys.stdout.write('{\"artifact_id\": ' + json.dumps(aid) + ', \"verified\": true, \"restartable\": true, \"sha256\": \"sha256:00\", \"big\": ' + '9'*5000 + '}')"
        )
        for label, vcmd in (
            ("bad_quote", '"unclosed'),
            ("oversized_int", f'{sys.executable} -B -c "{big_int_script}"'),
        ):
            s_m, sc_m = os.path.join(self.tmp, f"s_m_{label}"), os.path.join(self.tmp, f"sc_m_{label}")
            _, init_m = self.run_cli("init", "--state-root", s_m, "--scratch-root", sc_m, "--min-verified-checkpoints", "2")
            rm = init_m["run_id"]
            def mkm(n: str, st: str, d: bytes) -> tuple[str, dict[str, Any], str]:
                _, a = self.run_cli("allocate", "--state-root", s_m, "--run-id", rm, "--kind", "file", "--name", n, "--class", "checkpoint", "--tier", "0", "--stage", st)
                with open(a["path"], "wb") as fh:
                    fh.write(d)
                _, s = self.run_cli("event", "--state-root", s_m, "--run-id", rm, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
                return a["artifact_id"], s, a["path"]
            m1, m1s, m1p = mkm("m1.bin", "s1", b"M1")
            m2, m2s, _ = mkm("m2.bin", "s2", b"M2")
            m3, m3s, _ = mkm("m3.bin", "s3", b"M3")
            for mid, ms in ((m1, m1s), (m2, m2s), (m3, m3s)):
                rc_mv, _ = self.run_cli("event", "--state-root", s_m, "--run-id", rm, "--op", "verify", "--artifact-id", mid, "--evidence-file", self._make_bound_receipt(mid, ms, filename=f"m_{label}_{mid}.json"))
                self.assertEqual(rc_mv, 0)
            _, pm_old = self.run_cli("plan", "--state-root", s_m, "--run-id", rm)
            self.assertEqual(pm_old["delete_count"], 1, (label, pm_old))
            rc_fm, fm_res = self.run_cli("event", "--state-root", s_m, "--run-id", rm, "--op", "verify", "--artifact-id", m3, "--validator-cmd", vcmd)
            self.assertEqual(rc_fm, reclaim.EXIT_BLOCKED, (label, fm_res))
            self.assertEqual(fm_res["state"], "FROZEN", (label, fm_res))
            rc_apm, apm = self.run_cli("apply", "--state-root", s_m, "--run-id", rm, "--plan-digest", pm_old["plan_digest"], "--commit")
            self.assertEqual(rc_apm, reclaim.EXIT_BLOCKED, (label, apm))
            _, pm_new = self.run_cli("plan", "--state-root", s_m, "--run-id", rm)
            self.assertEqual(pm_new["delete_count"], 0, (label, pm_new))
            self.assertTrue(os.path.exists(m1p), label)

        # Freeze & pin cannot be unilaterally removed without operator approval (P0-07 regression!)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "pin", "--artifact-id", c2_id)
        self.assertEqual(rc, 0)
        rc, up = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "unpin", "--artifact-id", c2_id)
        self.assertEqual(rc, reclaim.EXIT_APPROVAL, up)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "freeze", "--artifact-id", c2_id, "--reason", "debug")
        self.assertEqual(rc, 0)
        rc, uf = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "unfreeze", "--artifact-id", c2_id)
        self.assertEqual(rc, reclaim.EXIT_APPROVAL, uf)

    # ------------------------------------------------------------------
    # T07: Crash reconciliation with UNKNOWN (MUST return ok=False / exit 5)
    #      & atomic RENAME_EXCL collision on restore
    # ------------------------------------------------------------------
    def test_t07_crash_unknown_blocks_and_atomic_restore(self) -> None:
        run_id, init_res = self.init_run()
        rc, q = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", "q.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        self.assertEqual(rc, 0)
        with open(q["path"], "wb") as fh:
            fh.write(b"Q_PAYLOAD")
        rc, q_s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", q["artifact_id"], "--producer-exit-code", "0")
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", q["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(q["artifact_id"], q_s, restart_verified=False))
        self.assertEqual(rc, 0)
        rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id)
        rc, app = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", plan["plan_digest"], "--commit")
        self.assertEqual(rc, 0, app)

        # Fixes #9 & #10: corrupt quarantined file detected by audit AND rejected BEFORE restore!
        conn = sqlite3.connect(init_res["ledger_path"])
        qpath = conn.execute("SELECT quarantine_path FROM artifacts WHERE artifact_id = ?", (q["artifact_id"],)).fetchone()[0]
        conn.close()
        with open(qpath, "wb") as fh:
            fh.write(b"TAINTED_X")
        rc, aud_badq = self.run_cli("audit", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, aud_badq)
        self.assertIn(q["artifact_id"], aud_badq["intact_failures"])
        rc, rst_badq = self.run_cli("restore", "--state-root", self.state_root, "--run-id", run_id, "--artifact-id", q["artifact_id"], "--commit")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, rst_badq)
        self.assertIn("quarantine_integrity_failed", rst_badq["reason_codes"])
        self.assertFalse(os.path.exists(q["path"]), "corrupted file must NOT be moved back to destination")
        # Restore original clean content & verify atomic RENAME_EXCL collision test works
        # (re-run on clean run for exact identity match)
        s_q2, sc_q2 = os.path.join(self.tmp, "s_q2"), os.path.join(self.tmp, "sc_q2")
        _, init_q2 = self.run_cli("init", "--state-root", s_q2, "--scratch-root", sc_q2)
        rq2 = init_q2["run_id"]
        _, q2 = self.run_cli("allocate", "--state-root", s_q2, "--run-id", rq2, "--kind", "file", "--name", "q2.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(q2["path"], "wb") as fh:
            fh.write(b"Q_PAYLOAD")
        _, q2_s = self.run_cli("event", "--state-root", s_q2, "--run-id", rq2, "--op", "seal", "--artifact-id", q2["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_q2, "--run-id", rq2, "--op", "consume", "--artifact-id", q2["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(q2["artifact_id"], q2_s, restart_verified=False, filename="ev_q2.json"))
        _, p_q2 = self.run_cli("plan", "--state-root", s_q2, "--run-id", rq2)
        # Fix #8: post-INTENT Tier 1 quarantine swap aborts BEFORE rename!
        saved_q2 = os.path.join(self.tmp, "saved_q2")
        def swap_q2(phase: str, path: str) -> None:
            if phase == "after_intent" and path == q2["path"]:
                os.rename(path, saved_q2)
                with open(path, "wb") as fh:
                    fh.write(b"UNPLANNED_SWAP")
        a_q2 = reclaim.build_parser().parse_args(["apply", "--state-root", s_q2, "--run-id", rq2, "--plan-digest", p_q2["plan_digest"], "--commit"])
        rc, res_swap = reclaim.cmd_apply(a_q2, handle_probe=self.clear_probe, mutation_hook=swap_q2)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, res_swap)
        self.assertIn("identity_drift_at_quarantine", res_swap["reason_codes"])
        self.assertFalse(os.path.exists(p_q2["quarantine_manifest"][0]["dest_path"]), "unplanned swap must NOT enter quarantine")

        # Clean Tier 1 quarantine -> collision refuses overwrite -> clean restore works!
        s_q3, sc_q3 = os.path.join(self.tmp, "s_q3"), os.path.join(self.tmp, "sc_q3")
        _, init_q3 = self.run_cli("init", "--state-root", s_q3, "--scratch-root", sc_q3)
        rq3 = init_q3["run_id"]
        _, q3 = self.run_cli("allocate", "--state-root", s_q3, "--run-id", rq3, "--kind", "file", "--name", "q3.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(q3["path"], "wb") as fh:
            fh.write(b"Q_PAYLOAD")
        _, q3_s = self.run_cli("event", "--state-root", s_q3, "--run-id", rq3, "--op", "seal", "--artifact-id", q3["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_q3, "--run-id", rq3, "--op", "consume", "--artifact-id", q3["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(q3["artifact_id"], q3_s, restart_verified=False, filename="ev_q3.json"))
        _, p_q3 = self.run_cli("plan", "--state-root", s_q3, "--run-id", rq3)
        rc, _ = self.run_cli("apply", "--state-root", s_q3, "--run-id", rq3, "--plan-digest", p_q3["plan_digest"], "--commit")
        self.assertEqual(rc, 0)
        with open(q3["path"], "wb") as fh:
            fh.write(b"COLLIDER")
        rc, rst_b = self.run_cli("restore", "--state-root", s_q3, "--run-id", rq3, "--artifact-id", q3["artifact_id"], "--commit")
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, rst_b)
        with open(q3["path"], "rb") as fh:
            self.assertEqual(fh.read(), b"COLLIDER")
        os.unlink(q3["path"])
        rc, rst_ok = self.run_cli("restore", "--state-root", s_q3, "--run-id", rq3, "--artifact-id", q3["artifact_id"], "--commit")
        self.assertEqual(rc, 0, rst_ok)
        with open(q3["path"], "rb") as fh:
            self.assertEqual(fh.read(), b"Q_PAYLOAD")

        # Inject interrupted quarantine with BOTH endpoints absent -> UNKNOWN -> audit MUST fail (exit 5, ok=False)!
        conn = sqlite3.connect(init_q3["ledger_path"])
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_q_lost', ?, 'p1', ?, 'quarantine', '.', '/nonexistent/src', 'file', 1, 1, 1, 1, 1, NULL, '/nonexistent/dst', 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rq3, q3["artifact_id"]),
        )
        conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (q3["artifact_id"],))
        conn.commit()
        conn.close()

        rc, aud = self.run_cli("audit", "--state-root", s_q3, "--run-id", rq3, "--reconcile")
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, aud)
        self.assertFalse(aud["ok"])
        self.assertEqual(aud["unresolved_unknown_ops"], 1)
        self.assertEqual(aud["unresolved_artifacts"], 1)

        rc, refused = self.run_cli("apply", "--state-root", s_q3, "--run-id", rq3, "--plan-digest", p_q3["plan_digest"], "--commit")
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, refused)
        req_fields_v6 = {
            "logical_bytes_deleted", "logical_bytes_quarantined",
            "available_bytes_before", "available_bytes_after",
            "observed_free_space_delta", "filesystem_accounting",
            "attributable_physical_reclamation", "retained_count",
            "blocked_count", "reason_codes",
        }
        self.assertTrue(req_fields_v6.issubset(set(refused.keys())), req_fields_v6 - set(refused.keys()))

        # R3a: Tier 1 dir quarantine post-INTENT child modification aborts BEFORE rename!
        s_r3, sc_r3 = os.path.join(self.tmp, "s_r3"), os.path.join(self.tmp, "sc_r3")
        _, init_r3 = self.run_cli("init", "--state-root", s_r3, "--scratch-root", sc_r3)
        rr3 = init_r3["run_id"]
        _, qdir = self.run_cli("allocate", "--state-root", s_r3, "--run-id", rr3, "--kind", "dir", "--name", "qdir", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        _, qd_rp = self.run_cli("run-producer", "--state-root", s_r3, "--run-id", rr3, "--artifact-id", qdir["artifact_id"], "--", sys.executable, "-c", "open('part.bin','wb').write(b'VALID')")
        self.assertEqual(qd_rp["state"], "SEALED")
        self.run_cli("event", "--state-root", s_r3, "--run-id", rr3, "--op", "consume", "--artifact-id", qdir["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qdir["artifact_id"], qd_rp, restart_verified=False, filename="ev_r3.json"))
        _, p_r3 = self.run_cli("plan", "--state-root", s_r3, "--run-id", rr3)
        def tamper_child(phase: str, path: str) -> None:
            if phase == "after_intent" and path == qdir["path"]:
                with open(os.path.join(path, "part.bin"), "wb") as fh:
                    fh.write(b"DRIFT")
        a_r3 = reclaim.build_parser().parse_args(["apply", "--state-root", s_r3, "--run-id", rr3, "--plan-digest", p_r3["plan_digest"], "--commit"])
        rc, r3_res = reclaim.cmd_apply(a_r3, handle_probe=self.clear_probe, mutation_hook=tamper_child)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, r3_res)
        self.assertFalse(os.path.exists(p_r3["quarantine_manifest"][0]["dest_path"]))

        # v5 R3c: same-length child modification in after_rename hook MUST return EXIT_PARTIAL, op FAILED (not DONE)!
        s_r3c, sc_r3c = os.path.join(self.tmp, "s_r3c"), os.path.join(self.tmp, "sc_r3c")
        _, init_r3c = self.run_cli("init", "--state-root", s_r3c, "--scratch-root", sc_r3c)
        rr3c = init_r3c["run_id"]
        _, qdir_c = self.run_cli("allocate", "--state-root", s_r3c, "--run-id", rr3c, "--kind", "dir", "--name", "qdirc", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        _, qdc_rp = self.run_cli("run-producer", "--state-root", s_r3c, "--run-id", rr3c, "--artifact-id", qdir_c["artifact_id"], "--", sys.executable, "-c", "open('part.bin','wb').write(b'VALID')")
        self.run_cli("event", "--state-root", s_r3c, "--run-id", rr3c, "--op", "consume", "--artifact-id", qdir_c["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qdir_c["artifact_id"], qdc_rp, restart_verified=False, filename="ev_r3c.json"))
        _, p_r3c = self.run_cli("plan", "--state-root", s_r3c, "--run-id", rr3c)
        def tamper_after_rename(phase: str, path: str) -> None:
            if phase == "after_rename":
                with open(os.path.join(path, "part.bin"), "wb") as fh:
                    fh.write(b"XXXXX")  # exact same length!
        a_r3c = reclaim.build_parser().parse_args(["apply", "--state-root", s_r3c, "--run-id", rr3c, "--plan-digest", p_r3c["plan_digest"], "--commit"])
        rc_c, r3c_res = reclaim.cmd_apply(a_r3c, handle_probe=self.clear_probe, mutation_hook=tamper_after_rename)
        self.assertEqual(rc_c, reclaim.EXIT_PARTIAL, r3c_res)
        self.assertIn("quarantine_postcheck_failed", r3c_res["reason_codes"])
        conn = sqlite3.connect(init_r3c["ledger_path"])
        op_st = conn.execute("SELECT status FROM operations WHERE action='quarantine'").fetchone()[0]
        art_st = conn.execute("SELECT state FROM artifacts WHERE artifact_id=?", (qdir_c["artifact_id"],)).fetchone()[0]
        conn.close()
        self.assertEqual(op_st, "FAILED")
        self.assertEqual(art_st, "PARTIAL")

        # v5 R4: repeated Tier 2 quarantine of same path interrupted after rename -> audit recovers QUARANTINED -> restore succeeds!
        # Plus modified-source-only INTENT -> audit marks UNKNOWN (exit 5)!
        s_r4, sc_r4 = os.path.join(self.tmp, "s_r4"), os.path.join(self.tmp, "sc_r4")
        proj_r4 = os.path.join(self.tmp, "proj_r4")
        os.makedirs(proj_r4, exist_ok=True)
        h_r4 = os.path.join(proj_r4, "repeat_hist.bin")
        with open(h_r4, "wb") as fh:
            fh.write(b"REPEAT_HIST_4096" * 256)
        old_t4 = time.time() - 10 * 86400
        os.utime(h_r4, (old_t4, old_t4))
        _, init_r4 = self.run_cli("init", "--state-root", s_r4, "--scratch-root", sc_r4, "--authorized-root", proj_r4)
        rr4 = init_r4["run_id"]
        _, d1 = self.run_cli("discover", "--state-root", s_r4, "--run-id", rr4, "--root", proj_r4)
        _, p1 = self.run_cli("plan", "--state-root", s_r4, "--run-id", rr4, "--include-discovery", d1["discovery_id"], "--tier2-action", "quarantine")
        tok1 = write_json(os.path.join(self.tmp, "t4_1.json"), sign_approval_token(self.priv_key, run_id=rr4, plan_digest=p1["plan_digest"], action="quarantine"))
        a1 = reclaim.build_parser().parse_args(["apply", "--state-root", s_r4, "--run-id", rr4, "--plan-digest", p1["plan_digest"], "--commit", "--approval-file", tok1])
        rc1, _ = reclaim.cmd_apply(a1, handle_probe=self.clear_probe, approval_verifier=self.verifier)
        self.assertEqual(rc1, 0)
        cid4 = p1["approval_required_manifest"][0]["candidate_id"]
        rc_rs, rs_res = self.run_cli("restore", "--state-root", s_r4, "--run-id", rr4, "--artifact-id", cid4, "--commit")
        self.assertEqual(rc_rs, 0, rs_res)
        self.assertEqual(rs_res["state"], "RESTORED_UNTRUSTED")
        # Simulate second signed quarantine interrupted AFTER rename (leaves old RESTORED_UNTRUSTED row + new INTENT op)
        _, d2 = self.run_cli("discover", "--state-root", s_r4, "--run-id", rr4, "--root", proj_r4)
        _, p2 = self.run_cli("plan", "--state-root", s_r4, "--run-id", rr4, "--include-discovery", d2["discovery_id"], "--tier2-action", "quarantine")
        cand2 = p2["approval_required_manifest"][0]
        os.makedirs(os.path.dirname(cand2["dest_path"]), mode=0o700, exist_ok=True)
        os.rename(h_r4, cand2["dest_path"])
        dst_st4 = os.lstat(cand2["dest_path"])
        conn = sqlite3.connect(init_r4["ledger_path"])
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_rep_q2', ?, ?, ?, 'quarantine_tier2', '.', ?, 'file', ?, ?, ?, ?, ?, ?, ?, 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rr4, p2["plan_digest"], cid4, cand2["path"], int(dst_st4.st_dev), int(dst_st4.st_ino), int(dst_st4.st_size), int(dst_st4.st_mtime_ns), int(dst_st4.st_ctime_ns), cand2["sha256"], cand2["dest_path"]),
        )
        conn.commit()
        conn.close()
        rc_a4, aud4 = self.run_cli("audit", "--state-root", s_r4, "--run-id", rr4, "--reconcile")
        self.assertEqual(rc_a4, 0, aud4)
        self.assertTrue(aud4["ok"])
        rc_rs2, rs2_res = self.run_cli("restore", "--state-root", s_r4, "--run-id", rr4, "--artifact-id", cid4, "--commit")
        self.assertEqual(rc_rs2, 0, rs2_res)
        self.assertEqual(os.lstat(h_r4).st_size, 4096)
        # Source-only modified INTENT MUST reconcile to UNKNOWN (exit 5), NOT RECONCILED_PRESENT
        with open(h_r4, "wb") as fh:
            fh.write(b"M" * 4096)
        hst_m = os.lstat(h_r4)
        conn = sqlite3.connect(init_r4["ledger_path"])
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_src_mod', ?, ?, ?, 'quarantine_tier2', '.', ?, 'file', ?, ?, ?, ?, ?, ?, ?, 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rr4, p2["plan_digest"], cid4, os.path.realpath(h_r4), int(hst_m.st_dev), int(hst_m.st_ino), int(hst_m.st_size), int(hst_m.st_mtime_ns), int(hst_m.st_ctime_ns), "sha256:0000000000000000000000000000000000000000000000000000000000000000", cand2["dest_path"]),
        )
        conn.commit()
        conn.close()
        rc_sm, aud_sm = self.run_cli("audit", "--state-root", s_r4, "--run-id", rr4, "--reconcile")
        self.assertEqual(rc_sm, reclaim.EXIT_PARTIAL, aud_sm)
        self.assertEqual(aud_sm["unresolved_unknown_ops"], 1)

        # R3b: post-INTENT restore corruption aborts BEFORE rename (tainted bytes never hit destination, op != DONE!)
        s_r3b, sc_r3b = os.path.join(self.tmp, "s_r3b"), os.path.join(self.tmp, "sc_r3b")
        _, init_r3b = self.run_cli("init", "--state-root", s_r3b, "--scratch-root", sc_r3b)
        rr3b = init_r3b["run_id"]
        _, rf = self.run_cli("allocate", "--state-root", s_r3b, "--run-id", rr3b, "--kind", "file", "--name", "rf.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(rf["path"], "wb") as fh:
            fh.write(b"CLEAN")
        _, rf_s = self.run_cli("event", "--state-root", s_r3b, "--run-id", rr3b, "--op", "seal", "--artifact-id", rf["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_r3b, "--run-id", rr3b, "--op", "consume", "--artifact-id", rf["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(rf["artifact_id"], rf_s, restart_verified=False, filename="ev_r3b.json"))
        _, p_r3b = self.run_cli("plan", "--state-root", s_r3b, "--run-id", rr3b)
        self.run_cli("apply", "--state-root", s_r3b, "--run-id", rr3b, "--plan-digest", p_r3b["plan_digest"], "--commit")
        def corrupt_q(phase: str, path: str) -> None:
            if phase == "after_intent":
                with open(path, "wb") as fh:
                    fh.write(b"TAINT")
        rst_args = reclaim.build_parser().parse_args(["restore", "--state-root", s_r3b, "--run-id", rr3b, "--artifact-id", rf["artifact_id"], "--commit"])
        rc, rst_r3b = reclaim.cmd_restore(rst_args, handle_probe=self.clear_probe, mutation_hook=corrupt_q)
        self.assertEqual(rc, reclaim.EXIT_BLOCKED, rst_r3b)
        self.assertFalse(os.path.exists(rf["path"]), "corrupted file must never reach destination")
        conn = sqlite3.connect(init_r3b["ledger_path"])
        rst_status = conn.execute("SELECT status FROM operations WHERE action='restore'").fetchone()[0]
        conn.close()
        self.assertEqual(rst_status, "FAILED")

        # R4: orphan DONE quarantine_tier2 without artifacts row fails audit (exit 5)!
        conn = sqlite3.connect(init_r3b["ledger_path"])
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_orphan_t2', ?, 'p_t2', 'hist_missing', 'quarantine_tier2', '.', '/x/src', 'file', 1, 1, 5, 1, 1, 'sha256:abc', '/x/dst', 'DONE', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', 'tier2_quarantined')
            """,
            (rr3b,),
        )
        conn.commit()
        conn.close()
        rc, aud_r4 = self.run_cli("audit", "--state-root", s_r3b, "--run-id", rr3b)
        self.assertEqual(rc, reclaim.EXIT_PARTIAL, aud_r4)
        self.assertFalse(aud_r4["ok"])
        self.assertIn("orphan_tier2_quarantine_missing_artifact", aud_r4["reason_codes"])

        # R6: verify normalized reporting fields on BOTH dry-run apply AND audit!
        req_fields = {
            "logical_bytes_deleted", "logical_bytes_quarantined",
            "available_bytes_before", "available_bytes_after",
            "observed_free_space_delta", "filesystem_accounting",
            "attributable_physical_reclamation", "retained_count",
            "blocked_count", "reason_codes",
        }
        rc, dry_r6 = self.run_cli("apply", "--state-root", s_r3b, "--run-id", rr3b, "--plan-digest", p_r3b["plan_digest"])
        self.assertTrue(req_fields.issubset(set(dry_r6.keys())), req_fields - set(dry_r6.keys()))
        self.assertTrue(req_fields.issubset(set(aud_r4.keys())), req_fields - set(aud_r4.keys()))

        # v6 P0: atomic RELEASING+INTENT — failure inside _journal_intent rolls back RELEASING
        s_at, sc_at = os.path.join(self.tmp, "s_at"), os.path.join(self.tmp, "sc_at")
        _, init_at = self.run_cli("init", "--state-root", s_at, "--scratch-root", sc_at)
        rat = init_at["run_id"]
        _, qa = self.run_cli("allocate", "--state-root", s_at, "--run-id", rat, "--kind", "file", "--name", "qa.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(qa["path"], "wb") as fh:
            fh.write(b"ATOM1")
        _, qa_s = self.run_cli("event", "--state-root", s_at, "--run-id", rat, "--op", "seal", "--artifact-id", qa["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_at, "--run-id", rat, "--op", "consume", "--artifact-id", qa["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qa["artifact_id"], qa_s, restart_verified=False, filename="ev_qa.json"))
        _, p_at = self.run_cli("plan", "--state-root", s_at, "--run-id", rat)
        a_at = reclaim.build_parser().parse_args(["apply", "--state-root", s_at, "--run-id", rat, "--plan-digest", p_at["plan_digest"], "--commit"])
        with mock.patch.object(reclaim, "_journal_intent", side_effect=OSError(errno.ENOSPC, "disk full")):
            rc_at, res_at = reclaim.cmd_apply(a_at, handle_probe=self.clear_probe)
        self.assertEqual(rc_at, reclaim.EXIT_PARTIAL, res_at)
        conn = sqlite3.connect(init_at["ledger_path"])
        qa_state = conn.execute("SELECT state FROM artifacts WHERE artifact_id = ?", (qa["artifact_id"],)).fetchone()[0]
        qa_ops = conn.execute("SELECT COUNT(*) FROM operations WHERE artifact_id = ?", (qa["artifact_id"],)).fetchone()[0]
        conn.close()
        self.assertEqual(qa_state, "RELEASE_ELIGIBLE")
        self.assertEqual(qa_ops, 0)

        # v6 P0: interrupted Tier 1 restore reconciles cleanly to SEALED and stays OK on second audit
        rc_qa_ok, _ = self.run_cli("apply", "--state-root", s_at, "--run-id", rat, "--plan-digest", p_at["plan_digest"], "--commit")
        self.assertEqual(rc_qa_ok, 0)
        conn = sqlite3.connect(init_at["ledger_path"])
        conn.row_factory = sqlite3.Row
        qa_row = dict(conn.execute("SELECT * FROM artifacts WHERE artifact_id = ?", (qa["artifact_id"],)).fetchone())
        qa_sha = conn.execute("SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.'", (qa["artifact_id"],)).fetchone()[0]
        q_src = qa_row["quarantine_path"]
        os.rename(q_src, qa["path"])
        st_rest = os.lstat(qa["path"])
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_int_rest', ?, 'restore', ?, 'restore', '.', ?, 'file', ?, ?, ?, ?, ?, ?, ?, 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rat, qa["artifact_id"], q_src, int(st_rest.st_dev), int(st_rest.st_ino), int(st_rest.st_size), int(st_rest.st_mtime_ns), int(st_rest.st_ctime_ns), qa_sha, qa["path"]),
        )
        conn.commit()
        conn.close()
        rc_ar1, aud_r1 = self.run_cli("audit", "--state-root", s_at, "--run-id", rat, "--reconcile")
        self.assertEqual(rc_ar1, 0, aud_r1)
        self.assertTrue(aud_r1["ok"])
        conn = sqlite3.connect(init_at["ledger_path"])
        st_after_rec, qp_after_rec = conn.execute("SELECT state, quarantine_path FROM artifacts WHERE artifact_id = ?", (qa["artifact_id"],)).fetchone()
        conn.close()
        self.assertEqual(st_after_rec, "SEALED")
        self.assertIsNone(qp_after_rec)
        rc_ar2, aud_r2 = self.run_cli("audit", "--state-root", s_at, "--run-id", rat)
        self.assertEqual(rc_ar2, 0, aud_r2)

        # v6 P0: same-size corrupted Tier 1 quarantine during interrupted move MUST become UNKNOWN,
        # count 0 quarantined bytes, and block unrelated pending deletion with all 10 reporting fields!
        s_t1c, sc_t1c = os.path.join(self.tmp, "s_t1c"), os.path.join(self.tmp, "sc_t1c")
        _, init_t1c = self.run_cli("init", "--state-root", s_t1c, "--scratch-root", sc_t1c)
        rt1c = init_t1c["run_id"]
        _, qb = self.run_cli("allocate", "--state-root", s_t1c, "--run-id", rt1c, "--kind", "file", "--name", "qb.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(qb["path"], "wb") as fh:
            fh.write(b"CLEAN")
        _, qb_s = self.run_cli("event", "--state-root", s_t1c, "--run-id", rt1c, "--op", "seal", "--artifact-id", qb["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_t1c, "--run-id", rt1c, "--op", "consume", "--artifact-id", qb["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qb["artifact_id"], qb_s, restart_verified=False, filename="ev_qb.json"))
        _, p_qb = self.run_cli("plan", "--state-root", s_t1c, "--run-id", rt1c)
        q_dst = p_qb["quarantine_manifest"][0]["dest_path"]
        # Unrelated pending Tier 0 delete
        _, del_unrel = self.run_cli("allocate", "--state-root", s_t1c, "--run-id", rt1c, "--kind", "file", "--name", "unrel.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2")
        with open(del_unrel["path"], "wb") as fh:
            fh.write(b"UNREL")
        _, du_s = self.run_cli("event", "--state-root", s_t1c, "--run-id", rt1c, "--op", "seal", "--artifact-id", del_unrel["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_t1c, "--run-id", rt1c, "--op", "consume", "--artifact-id", del_unrel["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(del_unrel["artifact_id"], du_s, restart_verified=False, filename="ev_du.json"))
        _, p_unrel = self.run_cli("plan", "--state-root", s_t1c, "--run-id", rt1c)
        # Simulate interrupted quarantine with same-length in-place corruption at destination
        os.makedirs(os.path.dirname(q_dst), mode=0o700, exist_ok=True)
        os.rename(qb["path"], q_dst)
        with open(q_dst, "wb") as fh:
            fh.write(b"BADXX")
        st_qdst = os.lstat(q_dst)
        conn = sqlite3.connect(init_t1c["ledger_path"])
        qb_sha = conn.execute("SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.'", (qb["artifact_id"],)).fetchone()[0]
        conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (qb["artifact_id"],))
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_corrupt_q', ?, ?, ?, 'quarantine', '.', ?, 'file', ?, ?, ?, ?, ?, ?, ?, 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rt1c, p_qb["plan_digest"], qb["artifact_id"], qb["path"], int(st_qdst.st_dev), int(st_qdst.st_ino), int(st_qdst.st_size), int(st_qdst.st_mtime_ns), int(st_qdst.st_ctime_ns), qb_sha, q_dst),
        )
        conn.commit()
        conn.close()
        rc_t1c, aud_t1c = self.run_cli("audit", "--state-root", s_t1c, "--run-id", rt1c, "--reconcile")
        self.assertEqual(rc_t1c, reclaim.EXIT_PARTIAL, aud_t1c)
        self.assertEqual(aud_t1c["logical_bytes_quarantined"], 0, aud_t1c)
        self.assertEqual(aud_t1c["unresolved_unknown_ops"], 1, aud_t1c)
        rc_u1, ap_u1 = self.run_cli("apply", "--state-root", s_t1c, "--run-id", rt1c, "--plan-digest", p_unrel["plan_digest"], "--commit")
        self.assertEqual(rc_u1, reclaim.EXIT_PARTIAL, ap_u1)
        self.assertIn("unresolved_recovery_state", ap_u1["reason_codes"])
        self.assertTrue(req_fields.issubset(set(ap_u1.keys())), req_fields - set(ap_u1.keys()))
        self.assertTrue(os.path.exists(del_unrel["path"]))

        # v6 P0: failed integrity audit persists blocker -> blocks unrelated pending deletion with 10 fields!
        s_ib, sc_ib = os.path.join(self.tmp, "s_ib"), os.path.join(self.tmp, "sc_ib")
        _, init_ib = self.run_cli("init", "--state-root", s_ib, "--scratch-root", sc_ib)
        rib = init_ib["run_id"]
        _, ret_k = self.run_cli("allocate", "--state-root", s_ib, "--run-id", rib, "--kind", "file", "--name", "retk.bin", "--class", "checkpoint", "--tier", "0", "--stage", "s1")
        with open(ret_k["path"], "wb") as fh:
            fh.write(b"KEEP_ME")
        _, rk_s = self.run_cli("event", "--state-root", s_ib, "--run-id", rib, "--op", "seal", "--artifact-id", ret_k["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_ib, "--run-id", rib, "--op", "verify", "--artifact-id", ret_k["artifact_id"], "--evidence-file", self._make_bound_receipt(ret_k["artifact_id"], rk_s, filename="ev_rk.json"))
        _, pend_d = self.run_cli("allocate", "--state-root", s_ib, "--run-id", rib, "--kind", "file", "--name", "pend.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2")
        with open(pend_d["path"], "wb") as fh:
            fh.write(b"PEND5")
        _, pd_s = self.run_cli("event", "--state-root", s_ib, "--run-id", rib, "--op", "seal", "--artifact-id", pend_d["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_ib, "--run-id", rib, "--op", "consume", "--artifact-id", pend_d["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(pend_d["artifact_id"], pd_s, restart_verified=False, filename="ev_pd.json"))
        _, p_ib = self.run_cli("plan", "--state-root", s_ib, "--run-id", rib)
        with open(ret_k["path"], "wb") as fh:
            fh.write(b"CORRUPT")
        rc_aib, aud_ib = self.run_cli("audit", "--state-root", s_ib, "--run-id", rib)
        self.assertEqual(rc_aib, reclaim.EXIT_PARTIAL, aud_ib)
        self.assertEqual(aud_ib["unresolved_integrity_failures"], 1, aud_ib)
        rc_pib, ap_ib = self.run_cli("apply", "--state-root", s_ib, "--run-id", rib, "--plan-digest", p_ib["plan_digest"], "--commit")
        self.assertEqual(rc_pib, reclaim.EXIT_PARTIAL, ap_ib)
        self.assertIn("unresolved_recovery_state", ap_ib["reason_codes"])
        self.assertTrue(req_fields.issubset(set(ap_ib.keys())), req_fields - set(ap_ib.keys()))
        self.assertTrue(os.path.exists(pend_d["path"]))

        # v7 P0: audit report export failure MUST preserve committed integrity blocker and block unrelated apply!
        s_ib2, sc_ib2 = os.path.join(self.tmp, "s_ib2"), os.path.join(self.tmp, "sc_ib2")
        _, init_ib2 = self.run_cli("init", "--state-root", s_ib2, "--scratch-root", sc_ib2)
        rib2 = init_ib2["run_id"]
        _, ret_k2 = self.run_cli("allocate", "--state-root", s_ib2, "--run-id", rib2, "--kind", "file", "--name", "retk2.bin", "--class", "checkpoint", "--tier", "0", "--stage", "s1")
        with open(ret_k2["path"], "wb") as fh:
            fh.write(b"KEEP_ME_2")
        _, rk2_s = self.run_cli("event", "--state-root", s_ib2, "--run-id", rib2, "--op", "seal", "--artifact-id", ret_k2["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_ib2, "--run-id", rib2, "--op", "verify", "--artifact-id", ret_k2["artifact_id"], "--evidence-file", self._make_bound_receipt(ret_k2["artifact_id"], rk2_s, filename="ev_rk2.json"))
        _, pend_d2 = self.run_cli("allocate", "--state-root", s_ib2, "--run-id", rib2, "--kind", "file", "--name", "pend2.bin", "--class", "intermediate", "--tier", "0", "--stage", "s2")
        with open(pend_d2["path"], "wb") as fh:
            fh.write(b"PEND_TWELVE!")
        _, pd2_s = self.run_cli("event", "--state-root", s_ib2, "--run-id", rib2, "--op", "seal", "--artifact-id", pend_d2["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_ib2, "--run-id", rib2, "--op", "consume", "--artifact-id", pend_d2["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(pend_d2["artifact_id"], pd2_s, restart_verified=False, filename="ev_pd2.json"))
        _, p_ib2 = self.run_cli("plan", "--state-root", s_ib2, "--run-id", rib2)
        with open(ret_k2["path"], "wb") as fh:
            fh.write(b"CORRUPT_2")
        shutil.rmtree(os.path.join(s_ib2, rib2, "reports"))
        rc_aib2, aud_ib2 = self.run_cli("audit", "--state-root", s_ib2, "--run-id", rib2)
        self.assertEqual(rc_aib2, reclaim.EXIT_PARTIAL, aud_ib2)
        self.assertFalse(aud_ib2["ok"])
        self.assertIn("audit_report_write_failed", aud_ib2["reason_codes"])
        conn = sqlite3.connect(init_ib2["ledger_path"])
        persisted_if = json.loads(conn.execute("SELECT unresolved_integrity_failures_json FROM runs WHERE run_id = ?", (rib2,)).fetchone()[0])
        conn.close()
        self.assertIn(ret_k2["artifact_id"], persisted_if)
        rc_pib2, ap_ib2 = self.run_cli("apply", "--state-root", s_ib2, "--run-id", rib2, "--plan-digest", p_ib2["plan_digest"], "--commit")
        self.assertEqual(rc_pib2, reclaim.EXIT_PARTIAL, ap_ib2)
        self.assertIn("unresolved_recovery_state", ap_ib2["reason_codes"])
        self.assertTrue(req_fields.issubset(set(ap_ib2.keys())), req_fields - set(ap_ib2.keys()))
        self.assertTrue(os.path.exists(pend_d2["path"]))

        # v7 P1 + Polish #1: repeated Tier 1 quarantine interrupted pre-rename recovers cleanly to SEALED;
        # restore clears quarantine_original_parent & quarantine_original_name
        s_rq, sc_rq = os.path.join(self.tmp, "s_rq"), os.path.join(self.tmp, "sc_rq")
        _, init_rq = self.run_cli("init", "--state-root", s_rq, "--scratch-root", sc_rq)
        rrq = init_rq["run_id"]
        _, qt = self.run_cli("allocate", "--state-root", s_rq, "--run-id", rrq, "--kind", "file", "--name", "qt.bin", "--class", "intermediate", "--tier", "1", "--stage", "s1")
        with open(qt["path"], "wb") as fh:
            fh.write(b"REPEATT1")
        _, qt_s = self.run_cli("event", "--state-root", s_rq, "--run-id", rrq, "--op", "seal", "--artifact-id", qt["artifact_id"], "--producer-exit-code", "0")
        self.run_cli("event", "--state-root", s_rq, "--run-id", rrq, "--op", "consume", "--artifact-id", qt["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qt["artifact_id"], qt_s, restart_verified=False, filename="ev_qt.json"))
        _, p_qt1 = self.run_cli("plan", "--state-root", s_rq, "--run-id", rrq)
        rc_qt1, _ = self.run_cli("apply", "--state-root", s_rq, "--run-id", rrq, "--plan-digest", p_qt1["plan_digest"], "--commit")
        self.assertEqual(rc_qt1, 0)
        rc_qtr, _ = self.run_cli("restore", "--state-root", s_rq, "--run-id", rrq, "--artifact-id", qt["artifact_id"], "--commit")
        self.assertEqual(rc_qtr, 0)
        conn = sqlite3.connect(init_rq["ledger_path"])
        qop, qon = conn.execute("SELECT quarantine_original_parent, quarantine_original_name FROM artifacts WHERE artifact_id = ?", (qt["artifact_id"],)).fetchone()
        qt_sha = conn.execute("SELECT sha256 FROM entries WHERE artifact_id = ? AND relpath = '.'", (qt["artifact_id"],)).fetchone()[0]
        conn.close()
        self.assertIsNone(qop)
        self.assertIsNone(qon)
        self.run_cli("event", "--state-root", s_rq, "--run-id", rrq, "--op", "consume", "--artifact-id", qt["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(qt["artifact_id"], qt_s, restart_verified=False, filename="ev_qt2.json"))
        _, p_qt2 = self.run_cli("plan", "--state-root", s_rq, "--run-id", rrq)
        qt_dst2 = p_qt2["quarantine_manifest"][0]["dest_path"]
        qt_st = os.lstat(qt["path"])
        conn = sqlite3.connect(init_rq["ledger_path"])
        conn.execute("UPDATE artifacts SET state = 'RELEASING' WHERE artifact_id = ?", (qt["artifact_id"],))
        conn.execute(
            """
            INSERT INTO operations (
                op_id, run_id, plan_digest, artifact_id, action, target_relpath, target_abs_path,
                entry_type, expected_dev, expected_ino, expected_size, expected_mtime_ns,
                expected_ctime_ns, expected_sha256, dest_path, status, created_at, updated_at, detail
            ) VALUES ('op_qt2_int', ?, ?, ?, 'quarantine', '.', ?, 'file', ?, ?, ?, ?, ?, ?, ?, 'INTENT', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z', NULL)
            """,
            (rrq, p_qt2["plan_digest"], qt["artifact_id"], qt["path"], int(qt_st.st_dev), int(qt_st.st_ino), int(qt_st.st_size), int(qt_st.st_mtime_ns), int(qt_st.st_ctime_ns), qt_sha, qt_dst2),
        )
        conn.commit()
        conn.close()
        rc_rq_a1, aud_rq1 = self.run_cli("audit", "--state-root", s_rq, "--run-id", rrq, "--reconcile")
        self.assertEqual(rc_rq_a1, 0, aud_rq1)
        self.assertTrue(aud_rq1["ok"])
        conn = sqlite3.connect(init_rq["ledger_path"])
        qt_state_after = conn.execute("SELECT state FROM artifacts WHERE artifact_id = ?", (qt["artifact_id"],)).fetchone()[0]
        conn.close()
        self.assertEqual(qt_state_after, "SEALED")
        rc_rq_a2, aud_rq2 = self.run_cli("audit", "--state-root", s_rq, "--run-id", rrq)
        self.assertEqual(rc_rq_a2, 0, aud_rq2)

        # v7 Polish #2: missing fcntl in cmd_apply returns EXIT_BLOCKED with all 10 reporting fields
        a_nf = reclaim.build_parser().parse_args(["apply", "--state-root", s_rq, "--run-id", rrq, "--plan-digest", p_qt2["plan_digest"], "--commit"])
        with mock.patch.object(reclaim, "fcntl", None):
            rc_nf, res_nf = reclaim.cmd_apply(a_nf, handle_probe=self.clear_probe)
        self.assertEqual(rc_nf, reclaim.EXIT_BLOCKED, res_nf)
        self.assertIn("platform_capability_unsupported", res_nf["reason_codes"])
        self.assertTrue(req_fields.issubset(set(res_nf.keys())), req_fields - set(res_nf.keys()))

    # ------------------------------------------------------------------
    # T08: 20-stage x 64 MiB continuous reclamation + hysteresis + accounting
    # ------------------------------------------------------------------
    def test_t08_continuous_20_stage_and_hysteresis(self) -> None:
        run_id, run_res = self.init_run(warning_gib=1.0, critical_gib=0.5)
        stage_bytes = 64 * 1024 * 1024
        chunk = b"\x00" * (1024 * 1024)
        ev = write_json(os.path.join(self.tmp, "ev_t08.done"), {"ok": True})

        peak_bytes = 0
        total_deleted = 0
        for i in range(1, 21):
            rc, a = self.run_cli("allocate", "--state-root", self.state_root, "--run-id", run_id, "--kind", "file", "--name", f"inter_{i:02d}.bin", "--class", "intermediate", "--tier", "0", "--stage", f"s{i:02d}")
            self.assertEqual(rc, 0)
            with open(a["path"], "wb") as fh:
                for _ in range(64):
                    fh.write(chunk)
            cur = sum(os.lstat(os.path.join(dp, fn)).st_size for dp, _, fns in os.walk(run_res["scratch_dir"]) for fn in fns)
            peak_bytes = max(peak_bytes, cur)
            rc, a_s = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "seal", "--artifact-id", a["artifact_id"], "--producer-exit-code", "0")
            self.assertEqual(rc, 0)
            rc, _ = self.run_cli("event", "--state-root", self.state_root, "--run-id", run_id, "--op", "consume", "--artifact-id", a["artifact_id"], "--consumed-by", "promoted", "--evidence-file", self._make_bound_receipt(a["artifact_id"], a_s, restart_verified=False))
            self.assertEqual(rc, 0)
            rc, plan = self.run_cli("plan", "--state-root", self.state_root, "--run-id", run_id, "--next-stage-bytes", str(stage_bytes))
            self.assertEqual(plan["delete_count"], 1)
            rc, app = self.run_cli("apply", "--state-root", self.state_root, "--run-id", run_id, "--plan-digest", plan["plan_digest"], "--commit")
            self.assertEqual(rc, 0, app)
            self.assertEqual(app["logical_bytes_deleted"], stage_bytes)
            self.assertEqual(app["attributable_physical_reclamation"], "UNKNOWN")
            self.assertIn("filesystem_accounting", app)
            total_deleted += app["logical_bytes_deleted"]

        self.assertEqual(total_deleted, 20 * stage_bytes)
        self.assertLess(peak_bytes, 2 * stage_bytes)

        # Persisted WARNING -> RECOVERY hysteresis check (P1 regression!)
        gib = 1024 ** 3
        p_args = reclaim.build_parser().parse_args(["plan", "--state-root", self.state_root, "--run-id", run_id])
        rc, pw = reclaim.cmd_plan(p_args, handle_probe=self.clear_probe, available_bytes_override=int(0.9 * gib))
        self.assertEqual(pw["capacity_assessment"]["pressure_state"], "WARNING")
        # Between warning (1.0 GiB) and recovery (1.2 GiB) -> MUST stay WARNING!
        rc, ph = reclaim.cmd_plan(p_args, handle_probe=self.clear_probe, available_bytes_override=int(1.1 * gib))
        self.assertEqual(ph["capacity_assessment"]["pressure_state"], "WARNING")
        # Above recovery (1.2 GiB) -> returns to NORMAL!
        rc, pn = reclaim.cmd_plan(p_args, handle_probe=self.clear_probe, available_bytes_override=int(1.3 * gib))
        self.assertEqual(pn["capacity_assessment"]["pressure_state"], "NORMAL")

        rc, aud = self.run_cli("audit", "--state-root", self.state_root, "--run-id", run_id)
        self.assertEqual(rc, 0, aud)
        self.assertEqual(aud["logical_bytes_deleted_total"], 20 * stage_bytes)
        self.assertEqual(aud["attributable_physical_reclamation"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
