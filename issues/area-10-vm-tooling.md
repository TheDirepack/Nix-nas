# Issue: VM Tooling — Unfixed CodeRabbit Findings

**Area:** `scripts/qemu-test.sh`, `scripts/vm-*.sh`, `scripts/lib/nas-vm-*.sh`
**Status:** Open — no PR opened (findings #106, #115 have PRs #181, #178 but CI not passed)
**Related findings:** #101, #102, #103, #104, #105, #107, #108, #109, #110, #111, #112, #113, #114 (unfixed); #105 (FIXED); #106 (PR #181), #115 (PR #178)

## P0 Findings

### #104 — Major — Dependency directories claimed before exclusive creation
**File:** `scripts/lib/nas-vm-js-deps.sh:45`
**Description:** Two invocations can race; one's cleanup removes the other's dependencies. Use exclusive directory creation (e.g., `mkdir -p` with `flock` or `mktemp -d`).

### #105 — Major — PID zero not rejected before sending signals — **FIXED**
**File:** `scripts/lib/nas-vm-process-cleanup.sh:5`
**Fix:** Changed regex from `^0*[1-9][0-9]*$` to `^[1-9][0-9]*$` to explicitly reject PID 0 and leading zeros.

### #112 — Major — Disposable runs not refused when shared pidfile records live QEMU VM
**File:** `scripts/qemu-test.sh:599`
**Description:** Disposable runs start alongside a live persistent VM, causing state corruption. Check shared pidfile before starting disposable runs.

## Other Findings

### #101 — Minor — `probe_not_5xx` passes when curl fails to connect (returns `000`)
**File:** `scripts/qemu-final-browser.sh:224`

### #102 — Minor — Different host used for QEMU forwarding vs client connections
**File:** `scripts/qemu-final-browser.sh:161`

### #103 — Major — Cleanup failure from EXIT trap not propagated
**File:** `scripts/lib/nas-vm-cleanup.sh:56`

### #107 — Minor — Tracked file deleted from worktree stops source staging
**File:** `scripts/qemu-test.sh:292`

### #108 — Minor — Script prints "VM ready" even when Console probe never succeeds
**File:** `scripts/vm-dev.sh:54`

### #109 — Minor — SIGKILL sent even after QEMU exited; no wait for KILL
**File:** `scripts/lib/nas-qemu-process.sh:33`

### #110 — Minor — `KEY` ignores `NAS_QEMU_CACHE_DIR`
**File:** `scripts/vm-dev.sh:32`

### #111 — Minor — Outer timeout for `persistent-test` equals inner suite timeout
**File:** `scripts/qemu-test.sh:796`

### #113 — Major — Failed `nix eval` silently ignored, producing empty/partial cache key
**File:** `scripts/vm-bundles.sh:87`

### #114 — Major — `vm-drivers` key omits application bundle roots
**File:** `scripts/vm-bundles.sh:98`

---

## Additional findings from PR #181 (QEMU shared state, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | High | QEMU shell lacks `flock` in PATH | `scripts/lib/nas-qemu-process.sh:8` | Development shell without `flock` causes lock acquisition failure for all QEMU operations. |
| [ADD] | Minor | Acquire shared lock before initializing cache | `scripts/qemu-test.sh:557` | `run_installer` creates `CACHE_DIR` before acquiring the lock; `clean` can remove it in the gap. |
| [ADD] | Major | Match line breaks in source-order assertion | `tests/test_qemu_shared_state_guard.py:125` | `'\\n'` matches literal backslash-n, not newline; test fails even when lock is correctly positioned. |
| [ADD] | Minor | Apply Ruff formatting | `tests/test_qemu_shared_state_guard.py:123` | `check_ruff_format` CI job fails due to unformatted code. |
| [ADD] | Trivial | Assert lock ordering in reset and clean branches | `tests/test_qemu_shared_state_guard.py:136` | Assertions check error text only; would pass even if lock acquired after `rm -rf`. |
| [ADD] | Trivial | Check positions of repeated installer guards | `tests/test_qemu_shared_state_guard.py:147` | Count of three guard calls passes even if post-staging guard moves after disk replacement. |
| [ADD] | Major | Lock the `stage-source` mutation | `scripts/qemu-test.sh:855-859` | `stage-source` branch doesn't acquire the shared lock; can race with installer fingerprinting/copying. |
| [ADD] | Major | Normalize cache path before deriving shared paths | `scripts/qemu-test.sh:864-865` | Trailing slash in `NAS_QEMU_CACHE_DIR` causes different lock paths; `clean` can unlink the lock file during `rm -rf`. |
| [ADD] | Trivial | Bound the holder readiness wait | `scripts/lib/nas-qemu-process.sh:99-101` | `readline()` can block indefinitely if holder stops before writing newline. |

---

## Additional findings from PR #178 (system handoff, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Trivial | Reject interior stream markers in fake importer | `tests/test_system_handoff.py:94` | Concatenated archives pass the fake importer; no check for exactly one start/end marker per import. |
| [ADD] | Trivial | Pin expected dependency-first export order | `tests/test_system_handoff.py:213` | `assertEqual(exported, order)` compares code-under-test outputs to each other; no independent fixture order assertion. |

---

## Additional findings from PR #180 (ZAP add-ons, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Medium | Corrupt add-on runs before rejection | `scripts/lib/zap-addons.py:329` | `zap.sh -addonlist` loads installation add-on before `verify_artifacts` checks its hash. |
| [ADD] | Minor | Give pre-existing installed copy distinct bytes | `tests/test_zap_source_build.py:126` | Test writes same bytes to both paths; overwrite-detection not exercised. |

---

**Suggested fix order:**
1. P0: #104, #112
2. `scripts/lib/nas-vm-process-cleanup.sh`: [ADD] holder readiness wait
3. `scripts/lib/nas-vm-cleanup.sh`: #103
4. `scripts/qemu-test.sh`: #101, #102, #107, #111 + [ADD] from #181 (cache path, lock before cache, stage-source lock)
5. `scripts/vm-dev.sh`: #108, #110
6. `scripts/lib/nas-qemu-process.sh`: #109 + [ADD] flock in PATH
7. `scripts/lib/nas-vm-js-deps.sh`: #104 (P0)
8. `scripts/vm-bundles.sh`: #113, #114
9. `scripts/lib/zap-addons.py`: [ADD] from #180
