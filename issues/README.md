# Nix-nas CodeRabbit Findings — Issue Index

This directory contains issue files for all unfixed CodeRabbit findings, organized by file area.

## Files

| File | Area | Findings |
|------|------|----------|
| `area-01-setup-state.md` | Setup & State Restore | #1–#9 |
| `area-02-identity-operations.md` | Identity & Operations | #10, #12–#14, #16–#17, #19 + [ADD] from #163 |
| `area-03-service-model.md` | Service Model V2 | #21–#28 + [ADD] from #173 |
| `area-04-service-runtimes.md` | Service Runtimes | #29, #30, #31, #32, #34, #35 |
| `area-05-network-backup.md` | Network/Backup/Caddy | #37, #38, #39, #40, #44, #46, #49 |
| `area-06-nix-core.md` | NixOS Modules & Config | #51–#59, #61, #62, #64–#67 (P0: #54, #62, #67) |
| `area-07-nix-managed.md` | Nix Managed Services | #68, #70 |
| `area-08-browser-ui.md` | Browser UI | #73, #75, #76, #77, #79, #82, #83 + [ADD] from #175, #190 |
| `area-09-ci-security.md` | CI/CD, Release Security | #84–#87, #90, #91, #95–#97, #100 + [ADD] from #174, #184 |
| `area-10-vm-tooling.md` | VM Tooling | #101–#104, #107–#114 + [ADD] from #178, #180, #181 |
| `area-11-validation-tooling.md` | Validation Tooling | #116–#126, #129, #131, #133–#135 + [ADD] from #172 |

## Fixes Applied This Session

| Finding | File | Change |
|---------|------|--------|
| #105 | `scripts/lib/nas-vm-process-cleanup.sh:5` | Regex `^0*[1-9][0-9]*$` → `^[1-9][0-9]*$` (explicit PID 0 rejection) |
| #88 | `scripts/lib/nas-secret-transaction.sh:255` | `nas_secret_tx_remove_directory` moved inside `if ! "$failed"` |
| #127 | `scripts/live-validation.sh:154` | Save/restore errexit around `set +e` in `cleanup_syncoid()` |
| #128 | `scripts/live-validation.sh:49` | `zfs destroy` → `zfs destroy -r` in remote destroy action |
| #130 | `scripts/live-validation.sh:282` | Added `_LIVE_ALL_MODE` flag + `confirm ALL` for `all` subcommand |
| #132 | `scripts/live-validation.sh:217` | `install -d -m 0700` only if directory doesn't exist |

All edits validated with `bash -n` and `shellcheck` (zero warnings).

## Totals

| Category | Count |
|----------|-------|
| Main 135 findings — FIXED (merged PR) | 1 (#71) |
| Main 135 findings — FIXED (this session) | 6 (#88, #105, #127, #128, #130, #132) |
| Main 135 findings — IN PROGRESS (PR pushed) | 17 |
| Main 135 findings — UNFIXED (no PR) | 111 |
| Additional [ADD] findings — OPEN | 177 |
| **Total remaining actionable items** | **288** |

## Issue Files Location

`/home/max/Projects/issues/`

## Main Todo List

`/home/max/Projects/coderabbit-issues-todo.md`
