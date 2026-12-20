---
name: inflight-space-claim
description: Use when running disk-intensive builds, simulations, experiments, benchmarks, conversions, or multi-stage engineering tasks that generate temporary files, accumulating intermediates, repeated checkpoints, or sustained disk-space pressure during active work.
---

# Inflight Space Claim

Bound peak disk usage during active engineering runs by establishing ownership at creation time and releasing verified-obsolete artifacts through the deterministic helper `scripts/reclaim.py`.

> Disk pressure may accelerate cleanup, but it never grants additional deletion authority. Unknown ownership, incomplete verification, uncertain active use, or unavailable safety checks require retention.

**Non-negotiable rule:** Never bypass `scripts/reclaim.py` using `rm -rf`, `find -delete`, `shutil.rmtree`, ad-hoc cleanup scripts, direct filesystem APIs, or self-issued approvals. Violating the letter of these rules violates their spirit.

## Scope Boundary

| Dimension | `inflight-space-claim` | `evidence-preserving-cleanup` |
|---|---|---|
| Trigger | Active disk-intensive workload | Explicit post-hoc cleanup request |
| Timing | Continuously during execution | Separate batch operation |
| Default authority | Current-run helper-owned disposables only | User-approved historical scope |
| Goal | Bound peak disk consumption | Reclaim accumulated storage |
| Historical files | `discover` read-only → Tier 2 approval | Archive, verify SHA-256, release |

For ordinary lightweight edits that do not generate large scratch, intermediates, or checkpoints, do not invoke this skill. For completed historical project cleanup, hand off to a separate post-hoc cleanup skill (such as `evidence-preserving-cleanup`) or use `discover` + independent operator approval.

## Core Invariant

Every autonomous deletion requires all nine predicates to hold simultaneously:

```text
AUTO_DELETE =
    trusted_creation_record
    AND explicitly_disposable
    AND unchanged_identity
    AND verified_release_condition
    AND no_live_dependencies
    AND no_active_handles (CLEAR_IN_SCOPE)
    AND outside_protected_set
    AND safe_filesystem_boundary
    AND durable_audit_ready
```

Any false or `UNKNOWN` condition means **retain (`BLOCKED`)**.

## Four-Tier Authority Matrix

| Tier | Action | Eligible Artifacts |
|---|---|---|
| **0 — Green** | Autonomous unlink via `scripts/reclaim.py` | Helper-allocated single files, dirs populated via `run-producer` or `allocate --parent`, or expired `checkpoint` artifacts (rolling `N=2` intact verified kept) after seal + artifact-bound verification + `CLEAR_IN_SCOPE` handle check |
| **1 — Reversible** | Atomic same-volume quarantine (`RENAME_EXCL` / `RENAME_NOREPLACE`) | Helper-allocated artifacts assigned `--tier 1` at allocation; **0 bytes** reclaimed immediately |
| **2 — Approval** | Frozen plan + independent public-key-signed approval | Pre-existing historical files (`discover`), stale caches/worktrees, foreign-run scratch, unproven/contaminated directories, unregistered files |
| **3 — Protected** | Forbidden in this skill | Source code, uncommitted git state, inputs, final deliverables, last-valid checkpoints, crash/failure logs, manifests/hashes, credentials, active files, symlinks/hardlinks/bind-mounts/reparse points |

Tier 3 overrides every other classification and cannot be unlocked by pressure or approval.

## Lifecycle Triggers

1. **Run init**: Create disjoint `--state-root` and `--scratch-root` (`0700`), record protected paths and `statvfs` baseline, check platform capabilities (`O_NOFOLLOW`, `dir_fd`, atomic no-overwrite rename, mount table, `lsof` self-visibility).
2. **Allocate & produce with ownership**:
   - Single files: `allocate --kind file` → write → `event --op seal --producer-exit-code 0`.
   - Directory intermediates: `allocate --kind dir` → run producer via `run-producer --artifact-id <DIR_ID> -- <cmd...>` (captures a filesystem-clock birthtime floor right before launch and seals atomically under `flock` on exit 0), **or** register each child via `allocate --kind file --parent <DIR_ID>` (must match parent stage, tier, and class; no `--pin`/`--depends-on`). Unregistered files or subdirectories dropped manually into a directory are rejected (`unproven_directory_contents`, `tier=2`). Protected paths and protected inodes block both Tier 0/1 and Tier 2.
3. **Pre-stage headroom check**: Before any heavy stage, run `plan --next-stage-bytes <bytes>`. Per-filesystem thresholds use hysteresis (`WARNING`: `< max(warning, 1.25× next)`; `CRITICAL`: `< max(critical, next)`; returns to `NORMAL` only when `>= 1.20× warning`). Never auto-kill a running solver.
4. **Verify with artifact-bound receipts**: Call `event --op verify` with an artifact-bound JSON `--evidence-file` (matching `artifact_id` + `entries_sha256`/`sha256`; `restart_verified: true` required for checkpoints) or a `--validator-cmd` emitting a bound JSON receipt (`verified: true` + `entries_sha256`/`sha256`; `restartable: true` for checkpoints). Bare `--verified` is rejected; bare `--reopen-check` alone is rejected for checkpoints. Any failed or malformed checkpoint verification freezes that checkpoint and revokes stale `RELEASE_ELIGIBLE` predecessors.
5. **Release & rolling checkpoints**:
   - Intermediates: `event --op consume --consumed-by <verified-id|promoted>`. When `--consumed-by promoted`, an artifact-bound JSON `--evidence-file` receipt is mandatory. Self-consumption, checkpoint `consume`, and cross-class `--supersedes` are forbidden; freezing or corrupting a `consumed_by`/`superseded_by` successor revokes eligibility.
   - Checkpoints: rolling retention keeps at least `N=2` intact `VERIFIED` checkpoints (checking recursive `depends_on` chains) plus pinned/frozen/depended-on predecessors. If coverage drops, `RELEASE_ELIGIBLE` is revoked back to `VERIFIED`. `unfreeze` and `unpin` require operator-signed approval.
6. **Failure or cancellation**: Call `event --op fail-stage --stage <name>` immediately to freeze stage artifacts and checkpoints; **never** use unconditional `finally: rmtree`.
7. **Success teardown**: Seal/verify deliverables, run `plan` → dry-run `apply` → `apply --commit`, then `audit` to verify retained integrity and report accounting.

## CLI Quick Reference

Always invoke through `python3` using `<SKILL_DIR>` relative to this `SKILL.md`. Flag abbreviations are disabled (`--c` is rejected); `apply` and `restore` are **dry-run by default**.

```sh
# 1. Initialize run (state-root MUST be outside scratch-root)
python3 "<SKILL_DIR>/scripts/reclaim.py" init \
  --state-root <STATE_ROOT> --scratch-root <SCRATCH_ROOT> \
  --authorized-root <PROJECT_ROOT> --protected <PROTECTED_PATH>

# 2. Allocate dir and run producer with custody lock (seals on exit 0)
python3 "<SKILL_DIR>/scripts/reclaim.py" allocate \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --kind dir --name trial_01 --class intermediate --tier 0 --stage s1
python3 "<SKILL_DIR>/scripts/reclaim.py" run-producer \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --artifact-id <DIR_ID> \
  -- <solver_cmd> <args...>

# 3. Alternative: single file or helper-registered child file + manual seal
python3 "<SKILL_DIR>/scripts/reclaim.py" allocate \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --kind file --name stage.bin --class scratch --tier 0 --stage s1
python3 "<SKILL_DIR>/scripts/reclaim.py" event \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --op seal --artifact-id <ART_ID> --producer-exit-code 0

# 4. Verify with artifact-bound receipt (checkpoints require restart proof)
python3 "<SKILL_DIR>/scripts/reclaim.py" event \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --op verify --artifact-id <CKPT_ID> --evidence-file <BOUND_RECEIPT_JSON>

# 5. Release consumed intermediate or freeze failed stage
python3 "<SKILL_DIR>/scripts/reclaim.py" event \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --op consume --artifact-id <INT_ID> --consumed-by <VERIFIED_ID>
python3 "<SKILL_DIR>/scripts/reclaim.py" event \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --op fail-stage --stage s12 --reason solver_crash

# 6. Tier 2 historical workflow (disabled unless host-provisioned read-only pubkey exists)
python3 "<SKILL_DIR>/scripts/reclaim.py" discover \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --root <PROJECT_ROOT> --min-size 500MiB --older-than 7d
python3 "<SKILL_DIR>/scripts/reclaim.py" plan \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --include-discovery <DISCOVERY_ID> --tier2-action quarantine
python3 "<SKILL_DIR>/scripts/reclaim.py" apply \
  --state-root <STATE_ROOT> --run-id <RUN_ID> \
  --plan-digest <SHA256> --commit --approval-file <OPERATOR_SIGNED_JSON>

# 7. Tier 0 plan -> dry-run apply -> commit
python3 "<SKILL_DIR>/scripts/reclaim.py" plan \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --next-stage-bytes 536870912
python3 "<SKILL_DIR>/scripts/reclaim.py" apply \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --plan-digest <SHA256>
python3 "<SKILL_DIR>/scripts/reclaim.py" apply \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --plan-digest <SHA256> --commit

# 8. Restore quarantined item (Tier 1 or Tier 2) or reconcile crash journal
python3 "<SKILL_DIR>/scripts/reclaim.py" restore \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --artifact-id <ART_ID> --commit
python3 "<SKILL_DIR>/scripts/reclaim.py" audit \
  --state-root <STATE_ROOT> --run-id <RUN_ID> --reconcile
```

**Exit codes:** `0` ok / dry-run · `1` error · `2` invalid args/schema · `3` safety `BLOCKED` · `4` approval required/invalid · `5` `PARTIAL` / unresolved recovery.

**Trust boundary note:** Tier 2 approval verifies an OpenSSL signature against the read-only system public key `/etc/inflight-space-claim/operator_pubkey.pem`; if absent or agent-writable, Tier 2 mutation fails closed (exit `4`) and the frozen plan is exported for human review. `lsof` + `flock` verify cooperating custody and same-UID open handles only — not universal cross-namespace visibility.

## Anti-Rationalization Table

| Rationalization | Reality |
|---|---|
| “I'll clean everything when all 20 stages finish.” | Peak disk grows linearly and hits `ENOSPC`. Allocate, seal, verify, and release between every stage. |
| “Disk is nearly full, so delete `.tmp` / old runs now.” | Disk pressure never grants extra authority. Release eligible Tier 0 only; run `discover` for Tier 2 approval. |
| “The newest checkpoint finished writing; delete older ones.” | Write completion is not recoverability. Verify restartability with bound receipts and keep `N=2` intact verified checkpoints. |
| “The solver crashed; wipe the failed folder and retry.” | Crashes destroy diagnostics. Call `fail-stage` to freeze evidence and retry in a new isolated directory. |
| “`lsof` returned nothing / failed; proceed with `rm -rf`.” | Failed, malformed, or unverified probes are `UNKNOWN` → `BLOCKED`. Never fall back to `rm -rf`. |
| “The helper blocked; I'll run a quick `rm` / `unlink`.” | Bypassing `reclaim.py` breaks identity checks, provenance, and crash journaling. Fix the blocker or retain. |
| “We deleted 10 GB, so we freed 10 GB on disk.” | Logical bytes ≠ `df`/`statvfs` delta. Report both separately with `attributable_physical_reclamation: "UNKNOWN"`. |
| “I'll generate my own key or approval JSON.” | Agent-writable trust roots and agent issuers are rejected. Present the frozen plan for human authorization. |

## Red Flags — STOP and Retain

- Planning `rm -rf`, `rm -f`, `find -delete`, `shutil.rmtree`, or globs on workspace/scratch paths
- Dropping unregistered files into an allocated directory expecting auto-deletion
- Bypassing exit `3` (`BLOCKED`), `4` (`APPROVAL`), or `5` (`PARTIAL` / unresolved `UNKNOWN` or `INTENT`)
- Trying to `unfreeze`/`unpin` without independent operator approval or `consume` a checkpoint
- Claiming immediate disk reclamation from same-volume quarantine or Trash moves
- Expecting autonomous mutation on Windows (disabled/`UNVERIFIED` until native checks exist)

## Reporting Requirements

After `apply` (dry-run or `--commit`) or `audit`, report verbatim from JSON output:
- `logical_bytes_deleted` and `logical_bytes_quarantined`
- `available_bytes_before`, `available_bytes_after`, signed `observed_free_space_delta`, and `filesystem_accounting`
- `attributable_physical_reclamation: "UNKNOWN"`
- `retained_count`, `blocked_count`, and exact `reason_codes`

## Supporting References

- Read [references/filesystem-accounting.md](references/filesystem-accounting.md) when interpreting `du` vs `df`, APFS clones/snapshots, atomic rename, `lsof` scope limits, bind mounts, or Windows boundaries.
- Read [references/retention-and-escalation.md](references/retention-and-escalation.md) when managing rolling checkpoints, receipt-bound verification, failure freezes, public-key approvals, pressure hysteresis, or host hook integration.
