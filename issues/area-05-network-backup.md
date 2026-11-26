# Issue: Network, Backup, Caddy, Authentik — Unfixed CodeRabbit Findings

**Area:** `services/nas_v2_caddy.py`, `services/nas_v2_network.py`, `services/nas_v2_backup.py`, `services/nas_v2_authentik_blueprint.py`, `services/nas_v2_source_watch.py`, `services/nas_v2_platform_probe.py`
**Status:** Open — no PR opened (findings #41, #42, #43, #47 have PRs #189, #187, #179, #176 but CI not passed; #45, #48, #50 have PRs but unverified)
**Related findings:** #37, #38, #39, #40, #44, #46, #49 (unfixed); #41, #42, #43, #47 (in progress via PRs)

## Findings

### #37 — Minor — Staged manifest not validated beyond `schemaVersion`
**File:** `services/nas_v2_authentik_blueprint.py:316`
**Description:** Commit accepts any manifest with a valid schemaVersion, no deeper validation. Should validate the full manifest structure before committing.

### #38 — Minor — Routes not filtered before sorting; non-object route causes `AttributeError`
**File:** `services/nas_v2_authentik_blueprint.py:116`
**Description:** Non-object routes crash sorting with `AttributeError` instead of being filtered. Routes should be filtered to objects only before sorting.

### #39 — Minor — `_run` leaks `OSError`; prepare failure handler stops partway
**File:** `services/nas_v2_backup.py:359`
**Description:** Backup prepare failure handler exits before completing all cleanup steps. Should catch `OSError` and complete all cleanup steps.

### #40 — Major — Timed-out dump units not stopped before artifact cleanup
**File:** `services/nas_v2_backup.py:460`
**Description:** Staging artifacts are removed while a timed-out dump job may still be running. Timed-out dump units should be stopped before artifact cleanup.

### #44 — Minor — Missing `enabled` key treated as enabled
**File:** `services/nas_v2_caddy.py:407`
**Description:** Differs from `generate_caddyfile` behavior where missing `enabled` means disabled. Should treat missing `enabled` as disabled for consistency.

### #46 — Minor — Unit-verification warnings don't fail validation
**File:** `services/nas_v2_source_watch.py:135`
**Description:** `--recursive-errors` omitted, so warnings are surfaced but don't fail validation. Should add `--recursive-errors` or treat warnings as errors.

### #49 — Minor — Backslashes and control characters not rejected in portal link paths
**File:** `services/nas_v2_caddy.py:366`
**Description:** Unsafe characters in portal link paths are not rejected, enabling path injection. Should reject backslashes and control characters.

---

**Suggested fix order:**
1. `services/nas_v2_backup.py`: #39, #40 (P0 — data loss risk)
2. `services/nas_v2_authentik_blueprint.py`: #37, #38
3. `services/nas_v2_caddy.py`: #44, #49
4. `services/nas_v2_source_watch.py`: #46
