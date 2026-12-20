# Inflight Space Claim

> **Safe, deterministic, fail-closed in-flight disk space reclamation for AI coding & engineering agents.**  
> 面向 AI Agent 的运行时即时空间回收 Skill：在长周期构建、仿真、实验或批处理过程中，安全释放中间产物与滚动过期 checkpoint，严守数据安全与故障现场保留。

Portable [Agent Skills](https://agentskills.io) package (`SKILL.md` + stdlib-only Python helper `scripts/reclaim.py`), designed for **Codex**, **Antigravity**, **Hermes**, and any compatible agent harness.

---

## Why This Exists

Long-running builds, simulations, benchmarks, and multi-stage pipelines often exhaust disk space mid-run because agents either:
- Wait until the end to clean up (peak disk grows linearly until `ENOSPC`), or
- Run `rm -rf` aggressively under disk pressure (accidentally deleting active files, last valid checkpoints, or crash diagnostics).

**Inflight Space Claim** enforces creation-time ownership, artifact-bound verification, rolling checkpoint retention (`N=2`), failure freezing, SQLite WAL crash journaling, and fail-closed handle/mount checks — so agents reclaim space **between stages** without guessing.

> **Core rule:** Disk pressure may accelerate cleanup, but it **never** grants additional deletion authority. Unknown ownership, incomplete verification, uncertain active use, or unavailable safety checks require retention.

## Repository Layout

```text
inflight-space-claim/
├── SKILL.md                               # Agent skill entrypoint & rules
├── agents/
│   └── openai.yaml                        # Host metadata / display prompt
├── references/
│   ├── filesystem-accounting.md           # du vs df, APFS clones/snapshots, OS boundaries
│   └── retention-and-escalation.md        # Checkpoints, receipts, approvals, hooks
├── scripts/
│   └── reclaim.py                         # Deterministic stdlib-only helper (Python 3.10+)
├── tests/
│   └── test_reclaim.py                    # Adversarial acceptance test suite (T01–T08)
├── README.md
├── LICENSE
└── .gitignore
```

For clean host deployment, copy only the 5 runtime files (`SKILL.md`, `agents/`, `references/`, `scripts/`).

## Installation

### Option 1: Copy into your agent's skills directory

Clone the repository once:

```sh
git clone https://github.com/Everwalker/inflight-space-claim.git
cd inflight-space-claim
```

Then copy the 5 runtime files into your host's skill directory:

- **Shared / Codex (`~/.agents/skills/`):**
  ```sh
  DEST="$HOME/.agents/skills/inflight-space-claim"
  mkdir -p "$DEST/agents" "$DEST/references" "$DEST/scripts"
  cp SKILL.md "$DEST/"
  cp agents/openai.yaml "$DEST/agents/"
  cp references/*.md "$DEST/references/"
  cp scripts/reclaim.py "$DEST/scripts/"
  ```
- **Antigravity (`~/.gemini/config/skills/`):**
  Replace `DEST` with `$HOME/.gemini/config/skills/inflight-space-claim`.
- **Hermes (`~/.hermes/skills/`):**
  Replace `DEST` with `$HOME/.hermes/skills/inflight-space-claim`.

> Avoid installing duplicate copies in overlapping discovery directories (for example, do not place the same skill in both `~/.agents/skills/` and `~/.codex/skills/`).

### Requirements

- **Python 3.10+** (standard library only; zero `pip` dependencies)
- **macOS arm64** (natively verified) or **Linux** (inspected; native execution unverified)
- Standard POSIX tools: `lsof` (for open-handle checks) and `openssl` (only required for Tier 2 operator-signed approvals)

## Four-Tier Authority Matrix

| Tier | Action | Scope |
|---|---|---|
| **0 — Green** | Autonomous unlink via `scripts/reclaim.py` | Helper-allocated files, directories populated via `run-producer` or `allocate --parent`, or expired checkpoints (`N=2` intact verified kept) after seal + bound receipt + `CLEAR_IN_SCOPE` handle check |
| **1 — Reversible** | Atomic same-volume quarantine (`RENAME_EXCL` / `RENAME_NOREPLACE`) | Helper-allocated artifacts with `--tier 1` (**0 bytes** reclaimed immediately) |
| **2 — Approval** | Frozen plan + independent public-key-signed approval | Pre-existing historical files (`discover`), foreign-run scratch, unproven directories |
| **3 — Protected** | Forbidden | Source code, uncommitted git state, inputs, final deliverables, last-valid checkpoints, crash logs, credentials, symlinks/hardlinks/bind-mounts |

## Quick Start

`apply` and `restore` are **dry-run by default**; pass `--commit` to execute.

```sh
# 1. Initialize run (state-root must be outside scratch-root)
python3 scripts/reclaim.py init \
  --state-root /path/to/state \
  --scratch-root /path/to/scratch \
  --authorized-root /path/to/project \
  --protected /path/to/project/inputs

# 2. Allocate directory intermediate & run producer under custody lock
python3 scripts/reclaim.py allocate \
  --state-root /path/to/state --run-id <RUN_ID> \
  --kind dir --name trial_01 --class intermediate --tier 0 --stage s1

python3 scripts/reclaim.py run-producer \
  --state-root /path/to/state --run-id <RUN_ID> --artifact-id <DIR_ID> \
  -- <your_command> <args...>

# 3. Verify with an artifact-bound JSON receipt
python3 scripts/reclaim.py event \
  --state-root /path/to/state --run-id <RUN_ID> \
  --op verify --artifact-id <ART_ID> --evidence-file receipt.json

# 4. Release consumed intermediate (or freeze a failed stage)
python3 scripts/reclaim.py event \
  --state-root /path/to/state --run-id <RUN_ID> \
  --op consume --artifact-id <INT_ID> --consumed-by <VERIFIED_ID>

# On failure/crash: freeze diagnostics instead of deleting
python3 scripts/reclaim.py event \
  --state-root /path/to/state --run-id <RUN_ID> \
  --op fail-stage --stage s1 --reason solver_crash

# 5. Plan -> dry-run apply -> commit -> audit
python3 scripts/reclaim.py plan \
  --state-root /path/to/state --run-id <RUN_ID> --next-stage-bytes 536870912
python3 scripts/reclaim.py apply \
  --state-root /path/to/state --run-id <RUN_ID> --plan-digest <SHA256>
python3 scripts/reclaim.py apply \
  --state-root /path/to/state --run-id <RUN_ID> --plan-digest <SHA256> --commit
python3 scripts/reclaim.py audit \
  --state-root /path/to/state --run-id <RUN_ID> --reconcile
```

### Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success / dry-run completed |
| `1` | Unexpected error |
| `2` | Invalid arguments or schema |
| `3` | Safety `BLOCKED` (retained) |
| `4` | Operator approval required or invalid |
| `5` | `PARTIAL` / unresolved recovery or integrity failure |

### Optional: Tier 2 Historical Approval Setup

Tier 2 operations (`discover` → `plan --include-discovery` → `apply --commit --approval-file`), `unfreeze`, and `unpin` verify OpenSSL signatures against a **read-only host-provisioned public key**:

```text
/etc/inflight-space-claim/operator_pubkey.pem
```

If this file is missing, is a symlink, or is writable (or its parent directory is writable) by the running UID, Tier 2 mutation fails closed with exit `4`.

## Platform Support & Known Scope Limits

| Platform | Status | Notes |
|---|---|---|
| **macOS (arm64)** | Natively verified | Verified on macOS with Python 3.14, `renameatx_np(RENAME_EXCL)`, `lsof`, `mount`, `openssl`. |
| **Linux** | Inspected / unverified | Uses `/proc/self/mountinfo` and `renameat2(RENAME_NOREPLACE)`. Native execution has not been tested in this repo's verification suite. |
| **Windows** | Disabled / unverified | Autonomous mutation is disabled (`BLOCKED`, exit `3`). Native execution for both mutation and read-only `discover`/`plan` is unverified (POSIX `O_NOFOLLOW`/`O_DIRECTORY`/`dir_fd` prerequisites). |

Additional honest boundaries:
- `attributable_physical_reclamation` is always reported as `"UNKNOWN"` because logical unlink bytes do not equal physical disk free-space deltas on shared/CoW/snapshot filesystems (e.g., APFS clones & Time Machine snapshots).
- `flock` coordinates cooperating `reclaim.py` processes only; `lsof` self-visibility checks same-UID open handles only.
- On refusal paths for missing `fcntl` (multi-candidate plan) and tampered on-disk plan files (`plan_integrity_mismatch`), mutation is safely refused while certain summary reporting fields are omitted or fixed.

## Running Tests

```sh
python3 -B -m unittest discover -s tests -v
```

The test suite (`T01`–`T08`) covers ownership & provenance, symlink/hardlink/mount escapes, integrity races, active handle probes, ECDSA P-256 Tier 2 approvals & plan tampering, rolling checkpoint retention & verification failure freezes, crash reconciliation & atomic restore, and a 20-stage × 64 MiB continuous reclamation workload with pressure hysteresis.

## 中文简介

**Inflight Space Claim** 是一个面向 Codex、Antigravity、Hermes 等 Agent 宿主的跨平台空间回收 Skill。它只在**运行中**通过 `scripts/reclaim.py`（纯 Python 标准库）回收由当前运行创建、已封存、已绑定校验回执且无活动句柄/依赖的产物，并自动保留至少 `N=2` 个已验证 checkpoint 以及全部失败现场。磁盘压力只加速合规回收，绝不扩大删除权限。已完成历史项目的批量清理应交由独立的历史清理流程，或走本工具的只读 `discover` + 独立公钥签名 Tier 2 审批。

## License

[MIT](LICENSE)
