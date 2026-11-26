# Issue: Validation Tooling — Unfixed CodeRabbit Findings

**Area:** `scripts/live-validation.sh`, `scripts/check-*.py`, `scripts/preflight.sh`, `scripts/run-*.py`, `scripts/security-static-scan.py`, `scripts/test-matrix.py`, `scripts/evaluate-reference-configurations.sh`
**Status:** Partially fixed — #127, #128, #130, #132 FIXED
**Related findings:** #116–#135 (main findings), plus [ADD] from PRs #172, #174

## FIXED Findings (this session)

| # | Severity | Title | File | Fix |
|---|----------|-------|------|-----|
| #127 | Major | `set +e` disables errexit for rest of script | `scripts/live-validation.sh:154` | Save/restore errexit state around `set +e` in `cleanup_syncoid()` |
| #128 | Major | Remote cleanup can't destroy dataset with snapshots | `scripts/live-validation.sh:49` | Changed `zfs destroy` to `zfs destroy -r` in remote_zfs destroy action |
| #130 | Major | `all` subcommand cannot complete | `scripts/live-validation.sh:282` | Added `_LIVE_ALL_MODE` flag and `confirm ALL` for `all` subcommand |
| #132 | Major | `install -d -m 0700` changes existing source dir mode | `scripts/live-validation.sh:217` | Only `install -d` if directory doesn't already exist |

## Remaining Findings

### #116 — Major — Failed `nix eval` not detected; script reports success
**File:** `scripts/evaluate-reference-configurations.sh:33`
**Description:** `nix eval` failure is swallowed; script exits 0. Check exit code and fail on error.

### #117 — Trivial — Captured output not printed on timeout
**File:** `scripts/run-security-tests.py:91`
**Description:** Diagnostic output lost when a test times out. Print captured output before exiting on timeout.

### #118 — Minor — Shell regexes don't cover eval evasion variants
**File:** `scripts/security-static-scan.py:27`
**Description:** `else eval`, `! eval`, `{ eval; }`, backtick eval not detected. Expand regex to cover these forms.

### #119 — Minor — `cleanuppreflight` trap replaced in manifest-verification mode
**File:** `scripts/preflight.sh:141`
**Description:** Trap is overridden, so cleanup doesn't run in manifest mode. Preserve or chain traps.

### #120 — Trivial — Listed generic path missing doesn't fail the scan
**File:** `scripts/check-architecture-boundary.py:41`
**Description:** Missing paths are warned but don't fail. Should fail the scan when a listed path is missing.

### #121 — Trivial — `PATTERN` regex only detects line-start assignments
**File:** `scripts/check-mkforce.py:12`
**Description:** Indented `MKFORCE` assignments are missed. Anchor regex to allow leading whitespace.

### #122 — Minor — Shape errors not caught; validator loses per-file diagnostics
**File:** `scripts/validate-repository-data.py:62`
**Description:** Structural validation errors aggregated away; per-file diagnostics lost. Preserve per-file diagnostics.

### #123 — Minor — Exit code 124 chosen by substring search
**File:** `scripts/run-unit-tests.py:493`
**Description:** `"exceeded"` matches ordinary failures, not just timeouts. Use more specific timeout detection.

### #124 — Minor — No per-run temporary state roots by default
**File:** `scripts/run-unit-tests.py:193`
**Description:** Parallel runs collide on shared temp state. Use per-run temporary directories.

### #125 — Minor — Staged processes survive interrupt of matrix runner
**File:** `scripts/test-matrix.py:106`
**Description:** Ctrl+C leaves child test processes running. Propagate SIGINT to child processes.

### #126 — Minor — Interrupt handling doesn't stop running/queued tests
**File:** `scripts/run-unit-tests.py:263`
**Description:** SIGINT doesn't propagate to in-flight tests. Forward interrupt to all child processes.

### #129 — Minor — `curl_config_escape` failure not detected
**File:** `scripts/live-validation.sh:82-83`
**Description:** Escaping failure silently produces empty token; curl proceeds unauthenticated. Check return value and return nonzero.

### #131 — Trivial — Scan doesn't fail when configured scan root is missing
**File:** `scripts/security-static-scan.py:241`
**Description:** Missing root is warned but scan exits 0. Should fail the scan.

### #133 — Minor — Replication target not validated before `syncoid` runs
**File:** `scripts/live-validation.sh:171`
**Description:** Invalid target causes cryptic syncoid failure mid-drill. Validate target before running syncoid.

### #134 — Major — Metric check fails under default 30-second query latency offset
**File:** `scripts/live-validation.sh:254`
**Description:** Normal metric latency causes false failure. Increase query window or use relative offset.

### #135 — Minor — No `EXIT` trap in subshell for cleanup-owning drills
**File:** `scripts/live-validation.sh:116`
**Description:** Cleanup doesn't run if the subshell exits early. Add EXIT trap in subshell.

---

## Additional findings from PR #172 (live-validation safety, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Major | Missing trailing backslash in remote ZFS script `printf` | `scripts/live-validation.sh:58` | Bash ends `printf` early; remote Syncoid drills fail dataset inventory. |
| [ADD] | High | Another dataset gets deleted | `scripts/live-validation.sh:222` | Another writer creates target after inventory; EXIT cleanup destroys foreign dataset. |
| [ADD] | Medium | Unowned child datasets are deleted | `scripts/live-validation.sh:204` | Recursive destroy removes foreign descendants. Restrict to drill-owned datasets. |
| [ADD] | High | CopyParty overwrites existing file | `scripts/live-validation.sh:138` | `copyparty` always uploads to `nas-live-validation.txt` then deletes it. |
| [ADD] | Medium | Snapshot names pass clone preflight | `scripts/live-validation.sh:186` | `validate_dataset` accepts `@snapshot`-qualified names; `zfs clone` rejects them later. |
| [ADD] | Medium | Poll misses final visibility window | `scripts/live-validation.sh:311` | Sample visible during final sleep reported as missing. |
| [ADD] | Low | Replicated target cleanup is undocumented | `scripts/live-validation.sh:204` | Runbook omits target cleanup. |
| [ADD] | Minor | Clean first temp file if second allocation fails | `scripts/live-validation.sh:129` | First `mktemp` leaks if second fails before trap registered. |
| [ADD] | Minor | Handle relative Restic source paths | `scripts/live-validation.sh:263` | Relative `NAS_RESTIC_SOURCE` concatenates without separator. |
| [ADD] | Minor | Return when credential escaping fails | `scripts/live-validation.sh:82-83` | `curl_config_escape` failure continues with empty token. |
| [ADD] | Minor | Reject identical local source and target | `scripts/live-validation.sh:163-186` | Same dataset as source and destination passes validation. |
| [ADD] | Minor | Document confirmation list authorizes each drill | `scripts/live-validation.sh:7-14` | Comma-separated list authorizes each drill individually. |

---

**Suggested fix order:**
1. `scripts/live-validation.sh`: #116, #129, #133, #134, #135 + [ADD] from #172 (12 items)
2. `scripts/security-static-scan.py`: #118, #131
3. `scripts/preflight.sh`: #119
4. `scripts/check-architecture-boundary.py`: #120
5. `scripts/check-mkforce.py`: #121
6. `scripts/validate-repository-data.py`: #122
7. `scripts/run-unit-tests.py`: #123, #124, #126
8. `scripts/test-matrix.py`: #125
9. `scripts/run-security-tests.py`: #117
10. `scripts/evaluate-reference-configurations.sh`: #116
