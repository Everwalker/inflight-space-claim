# Filesystem Accounting & OS Boundaries

Read this reference when diagnosing discrepancies between deleted file sizes and `df` free space, handling macOS APFS clones/snapshots, checking atomic rename and `lsof` scope guarantees, or assessing Windows support.

## Logical Bytes vs. Physical Reclamation

Never report `logical_bytes_deleted` as "physical disk space freed."

| Metric | Source | Meaning |
|---|---|---|
| `logical_bytes_deleted` | Sum of sealed `st_size` of unlinked files | Apparent bytes removed from directory entries |
| `logical_bytes_quarantined` | Sum of sealed `st_size` moved via atomic rename | Reversible move on same volume (**0 bytes** reclaimed immediately) |
| `available_bytes_before` / `after` | `os.statvfs()` (`f_bavail * f_frsize`) | Volume free space available to unprivileged callers |
| `observed_free_space_delta` | `after - before` (**signed**) | Net volume change; can be zero or **negative** under concurrent writers |
| `filesystem_accounting` | Per-`st_dev` snapshot map on `apply --commit` | Tracks before/after/signed delta per affected filesystem separately |
| `attributable_physical_reclamation` | Always `"UNKNOWN"` | Cannot prove causal attribution on shared multi-writer filesystems |

In `audit`, cumulative `logical_bytes_deleted_total` and `logical_bytes_quarantined_total` are summed from durable `operations` rows in status `DONE` or `RECONCILED_ABSENT` — never from failed or `UNKNOWN` rows.

## Why `df` May Not Jump After `unlink`

1. **macOS APFS Copy-on-Write clones (`clonefile`, `cp -c`, Finder duplicate, `pnpm`/`bun`):**
   - Multiple files share physical extents while `du` reports full apparent size per copy; deleting one clone frees **0 physical blocks** until the last clone reference disappears.
2. **APFS local snapshots (Time Machine / macOS updates):**
   - Snapshots pin deleted blocks inside System Data. Read-only inspection only (never auto-thin without explicit human authorization):
     ```sh
     df -k /System/Volumes/Data
     tmutil listlocalsnapshotdates /
     diskutil apfs listSnapshots /System/Volumes/Data
     ```
3. **Open unlinked file descriptors:**
   - On POSIX, unlinking an open file removes its name while blocks remain allocated until the last FD closes (`lsof +L1` for read-only inspection).
4. **Hardlinks (`st_nlink > 1`):**
   - `reclaim.py` rejects regular files with `st_nlink != 1` (directories legitimately have `st_nlink >= 2`).
5. **Same-volume quarantine and OS Trash:**
   - Atomic `rename` within one filesystem frees 0 physical bytes immediately. Never auto-empty OS Trash / Recycle Bin.
6. **Concurrent writers and sparse files:**
   - Sparse files report large logical sizes with fewer physical blocks; concurrent writes can make `observed_free_space_delta` negative.

## Platform Safety Boundaries & Honest Scope Limits

### macOS (APFS / POSIX)
- Enforces `O_NOFOLLOW`, `O_DIRECTORY`, `dir_fd` operations, `flock` exclusive helper custody (`run.lock`), kernel-atomic no-overwrite rename via `renameatx_np(..., RENAME_EXCL=0x00000004)`, strict `mount` output parsing (unparseable/empty/`/`-missing output fails closed), and `lsof` self-visibility verification.
- `/tmp` and `/var` canonicalize once to `/private/tmp` and `/private/var`; all subsequent traversals walk strictly from trusted canonical roots via `open_dir_chain_nofollow_checked`, verifying device equality and submount boundaries on every component.
- **Scope limit:** `flock` coordinates cooperating `reclaim.py` processes only, and `lsof` self-visibility confirms same-UID observation — not universal cross-namespace or unprivileged-other-process absence.
- **Fail-closed `lsof` parsing:** missing inspection targets (`target_missing`), exit `0` with empty stdout or missing PID records, any field before `p<pid>`, stderr warnings, timeouts, or missing binary all return `UNKNOWN` (`BLOCKED`, exit `3`).

### Linux
- Parses `/proc/self/mountinfo` strictly to detect same-filesystem bind mounts (unparseable/incomplete output fails closed).
- Uses `renameat2(..., RENAME_NOREPLACE=1)` for atomic no-overwrite quarantine/restore.
- Same `flock` + `lsof` scope limitations apply; restricted PID namespaces return `UNKNOWN` (`BLOCKED`).

### Windows
- **Autonomous mutation is disabled (`UNVERIFIED` / `BLOCKED`, exit `3`).**
- `fcntl` is imported conditionally so non-POSIX hosts fail closed cleanly instead of failing at module import; generic Python filesystem calls cannot guarantee race-free reparse-point/junction defense, POSIX `dir_fd` semantics, atomic `RENAME_NOREPLACE`, or complete native handle inspection.
- Native Windows execution is **unverified** for both mutation and read-only discovery/planning (which still depend on POSIX `O_NOFOLLOW`, `O_DIRECTORY`, and `dir_fd` primitives). Use a separate native-Windows historical cleanup workflow (such as `evidence-preserving-cleanup`).
