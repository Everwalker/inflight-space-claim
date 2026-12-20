# Retention, Failure Freeze, Escalation & Host Hooks

Read this reference when managing rolling checkpoints, receipt-bound verification, stage crashes, asymmetric operator approval tokens, pressure hysteresis, or runner lifecycle hooks.

## Centralized Rolling Checkpoint Retention (`min_verified_checkpoints`, default `N=2`)

Only intact, unfrozen checkpoints in state `VERIFIED` (verified with artifact-bound restart evidence) count toward `N`. Unverified (`ALLOCATED`, `WRITING`, `SEALED`), corrupted, or `FROZEN` checkpoints never count as rollback coverage.

```text
C1 verified (restart receipt) ──► retain [C1]
C2 verified (restart receipt) ──► retain [C1, C2]
C3 sealed (not verified yet)  ──► retain [C1, C2, C3]
C3 verified (restart receipt) ──► retain [C2, C3]; C1 -> RELEASE_ELIGIBLE (if unpinned, unfrozen, dep-free)
C3 corrupted / C4 fails       ──► C1 REVOKED back to VERIFIED; retain [C1, C2, C3/C4]
```

Hard rules enforced in `scripts/reclaim.py`:
- Checkpoints **cannot** be released via `event --op consume`.
- Self-consumption, self-supersession, and cross-class `--supersedes` are rejected (exit `3`).
- Both `plan` and `apply --commit` re-check `_checkpoint_release_allowed` immediately before mutation; if fewer than `N` OTHER intact `VERIFIED` checkpoints exist right now, the release is blocked (`insufficient_verified_checkpoint_coverage`) and `RELEASE_ELIGIBLE` is revoked back to `VERIFIED`.
- Removing a failure freeze (`unfreeze`) or retention pin (`unpin`) requires an independent operator-signed approval file (exit `4` otherwise).

## Artifact-Bound Verification Receipts

Every `event --op verify` first runs internal sealed-tree hash verification (`verify_hash=True`) and checks `sealed_logical_bytes > 0`.

1. **JSON `--evidence-file` receipt:**
   ```json
   {
     "artifact_id": "art_...",
     "entries_sha256": "sha256:<manifest-digest>",
     "restart_verified": true
   }
   ```
   - Single-file artifacts may provide `"sha256"` matching the primary file's sealed SHA-256.
   - Checkpoints require `"restart_verified": true`. Arbitrary non-JSON or unbound files are rejected (`evidence_not_bound_to_artifact`).
2. **`--validator-cmd`:**
   - Executed with `shell=False`, receiving `RECLAIM_VERIFY_ARTIFACT_ID` and `RECLAIM_VERIFY_ARTIFACT_PATH` (and `{artifact_path}` / `{artifact_id}` substitution).
   - Must exit `0` and emit JSON on stdout with `"artifact_id": "<aid>"`, `"verified": true`, `"entries_sha256": "sha256:<manifest-digest>"` (or `"sha256"` for single-file artifacts), and `"restartable": true` for checkpoints.
3. **Promoted intermediate consumption (`consume --consumed-by promoted`):** requires an artifact-bound JSON `--evidence-file` receipt (matching `artifact_id` + hash, no explicit `"verified": false`).
4. Bare `--verified` is rejected (exit `2`). Bare `--reopen-check` alone is rejected for checkpoints (`checkpoint_requires_restart_evidence`). Any failed or malformed checkpoint verification freezes the checkpoint and revokes stale `RELEASE_ELIGIBLE` predecessors back to `VERIFIED`.

## Failure Freeze & Crash Reconciliation

Never wrap runs in unconditional `finally: shutil.rmtree(scratch)`.
- **Failure / timeout / interruption:** call `event --op fail-stage --stage <name> --reason <cause>` to freeze stage artifacts and active checkpoints. Retry in a **new isolated artifact/run ID**.
- **Complete journaling:** every file unlink, subdir `rmdir`, empty container `rmdir_container`, quarantine rename, and restore rename writes `INTENT` → single mutation → `DONE`/`FAILED` (after post-check verification). Tier 2 quarantine updates `operations.status='DONE'` and inserts the recoverable `historical` `artifacts`/`entries` rows in a single SQLite transaction.
- **Pre- & post-`INTENT` revalidation:** Tier 1 quarantine and `restore` revalidate the full sealed tree + SHA-256 both before and immediately after `INTENT` (before `RENAME_EXCL`/`RENAME_NOREPLACE`).
- **Fail-closed reconciliation:** `apply --commit` and `restore --commit` refuse (exit `5`) whenever ANY unresolved `INTENT` row, `UNKNOWN` operation row, or `RELEASING`/`PARTIAL` artifact exists. `audit --reconcile` verifies endpoint identity and SHA-256 on move ops, recovers valid orphan Tier 2 quarantine records transactionally, detects any completed `quarantine_tier2` op missing its `artifacts` row, verifies `QUARANTINED` artifact integrity, and returns `ok: false` (exit `5`) whenever any blocker or integrity failure remains.

## Disk-Pressure Watermarks & Hysteresis

Persisted in `runs.current_pressure_state` and evaluated on `plan --next-stage-bytes <bytes>`:
- `WARNING`: `available < max(warning, 1.25 × next_stage_bytes)`
- `CRITICAL`: `available < max(critical, next_stage_bytes)`
- `RECOVERY` hysteresis: once in `WARNING` or `CRITICAL`, state stays `WARNING` until `available >= 1.20 × warning_threshold` before returning to `NORMAL`.
- Never auto-kill a running solver or relax safety gates under pressure.

## Independent Asymmetric Approval Contract

Tier 2 historical release (`apply --commit --approval-file`), `event --op unfreeze`, and `event --op unpin` verify OpenSSL signatures against a **read-only host-provisioned public key** at `/etc/inflight-space-claim/operator_pubkey.pem`:
- If the file is missing, is a symlink, or either the file or its parent directory is writable by the current UID, verification fails closed (`approval_authority_unconfigured` / `approval_pubkey_agent_writable`, exit `4`).
- The invoking agent **cannot** choose an alternate key file during `init`.
- Approval JSON token:
  ```json
  {
    "schema_version": 2,
    "run_id": "<run-id>",
    "plan_digest": "sha256:<exact-plan-or-event-scope-digest>",
    "action": "quarantine",
    "expires_at": "2026-12-20T12:00:00Z",
    "nonce": "<unique-random-nonce>",
    "issuer": "human:<operator-id>",
    "signature_b64": "<base64-openssl-dgst-sha256-signature>"
  }
  ```
- **Mixed plans:** approval for Tier 2 items is validated and its nonce consumed **before** the first Tier 0/1 mutation. If approval fails, zero files are modified (exit `4`).
- **Stored-plan integrity:** `apply` (both dry-run and `--commit`) recomputes the SHA-256 digest of BOTH the SQLite plan JSON and the on-disk plan file and requires exact equality with `--plan-digest` (`plan_integrity_mismatch`, exit `3`).
- **Protected-inventory blocking:** when `protected_inventory_incomplete=1`, both Tier 0/1 and Tier 2 plan candidates and commits are blocked (`protected_inventory_incomplete`). Protected inode membership is enforced on both Tier 0/1 descendants (including empty directories) and Tier 2 discovery/apply.
- **Incomplete discoveries:** a `discover` snapshot with `incomplete_inventory=true` emits **zero** actionable approval candidates in `plan`.
- **Restorable Tier 2 quarantine:** quarantined historical files are persisted atomically as `historical` `QUARANTINED` records so `restore --artifact-id <candidate_id> --commit` can restore them safely without overwriting existing paths.

## Host Integration Note

Skill activation is model-driven. For guaranteed in-flight execution, wire `scripts/reclaim.py` into job runner hooks (`init` → `plan --next-stage-bytes` → `run-producer` → `verify` → `consume` → `apply --commit` / `fail-stage` → `audit --reconcile`).
