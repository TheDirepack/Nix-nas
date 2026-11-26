# Issue: Service Runtimes — Unfixed CodeRabbit Findings

**Area:** `services/nas_v2_session.py`, `services/nas_v2_systemd_*.py`, `services/nas_v2_accelerator.py`, `services/nas_v2_compose_import.py`, `services/nas_v2_activation.py`
**Status:** Open — no PR opened (findings #33, #36 have PRs #189, #186 but CI not passed)
**Related findings:** #29, #30, #31, #32, #34, #35 (unfixed); #33 (PR #189), #36 (PR #186)

## Findings

### #29 — Major — `--user` arguments land in container command instead of systemd-run
**File:** `services/nas_v2_session.py:316`
**Description:** User arguments are passed to the container command rather than to `systemd-run --user`. Should route `--user` args to systemd-run.

### #30 — Minor — Dangling runtime symlink makes reconcile fail instead of repair
**File:** `services/nas_v2_systemd_reconcile.py:236`
**Description:** Reconcile should repair dangling symlinks, not fail. Should detect and recreate missing symlink targets.

### #31 — Major — Disabled session targets not added to `ownedUnits`
**File:** `services/nas_v2_session.py:741`
**Description:** Disabled units are omitted from ownership tracking, so they aren't cleaned up on teardown. Disabled targets should still be tracked in `ownedUnits`.

### #32 — Minor — IPv6 hosts not bracketed in socket-proxyd backend address
**File:** `services/nas_v2_activation.py:59`
**Description:** IPv6 addresses without brackets break socket-proxyd configuration. IPv6 addresses should be bracketed (e.g., `[::1]:8080`).

### #34 — Minor — Unbraced `$VAR` interpolation not rejected
**File:** `services/nas_v2_compose_import.py:115`
**Description:** Only `${...}` is rejected; bare `$VAR` slips through and can be misinterpreted. Should reject both `$VAR` and `${VAR}` forms.

### #35 — Major — Unresolved-unit statuses not tolerated when stopping units
**File:** `services/nas_v2_systemd_reconcile.py:462`
**Description:** Stop fails when a unit's status is unresolved instead of treating it as already-stopped. Unresolved status should be treated as "not running" and skipped.

---

**Suggested fix order:**
1. `services/nas_v2_session.py`: #29, #31
2. `services/nas_v2_systemd_reconcile.py`: #30, #35
3. `services/nas_v2_activation.py`: #32
4. `services/nas_v2_compose_import.py`: #34
