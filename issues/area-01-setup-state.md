# Issue: Setup & State Restore — Unfixed CodeRabbit Findings

**Area:** `services/nas_state.py`, `services/nas_setup.py`
**Status:** Open — no PR opened
**Related findings:** #1–#9 (main CodeRabbit findings 1-9)

## Findings

### #1 — Major — Path verification runs after services restart, triggering false rollback
**File:** `services/nas_state.py:1654`
**Description:** `reapply_` path checks run after services have mutated state, causing false drift detection and rollback. Path verification should run before services restart, not after.

### #2 — Major — Rollback applies to running services even when nothing changed
**File:** `services/nas_state.py:1647`
**Description:** Rollback unconditionally applies, including `pg_restore --clean` on a running Authentik database. Should skip rollback when state is unchanged and should not target running services.

### #3 — Minor — Final-state postcondition not stable across resumes
**File:** `services/nas_setup.py:1628`
**Description:** Postcondition can flip between resume attempts, causing inconsistent setup state. Needs deterministic postcondition evaluation.

### #4 — Minor — No terminal status recorded for early restore failures
**File:** `services/nas_state.py:1615`
**Description:** Early restore failures leave no terminal status, making recovery unactionable. Should record a terminal status (e.g., "failed") for early restore failures.

### #5 — Major — Regular-file hashes not normalized before comparing authorities
**File:** `services/nas_state.py:311`
**Description:** Hash comparison without normalization causes false drift; false rollbacks on every setup. File hashes should be normalized (e.g., strip whitespace, consistent line endings) before comparison.

### #6 — Major — Restore payload not read through stdin
**File:** `services/nas_state.py:511`
**Description:** PostgreSQL cannot read `/run/nas-state` payload directly; restore fails. Payload should be piped through stdin to `pg_restore` or equivalent.

### #7 — Major — PostgreSQL not started before restoring database authorities
**File:** `services/nas_state.py:1640`
**Description:** `pg_restore` fails on a stopped PostgreSQL; database authority restore always fails. PostgreSQL must be started before attempting database restore.

### #8 — Major — Direct first-run execution not blocked after setup completes
**File:** `services/nas_setup.py:1387`
**Description:** First-run can execute again after setup is done, corrupting initialized state. Should check for existing completed state and refuse direct re-execution.

### #9 — Minor — 404 from first API base treated as "application not found"
**File:** `services/nas_setup.py:1104`
**Description:** A 404 during first API contact is misclassified, hiding real connectivity problems. Should distinguish "app not found" from network/connectivity failures.

---

**Suggested fix order:** Single PR touching `services/nas_state.py` and `services/nas_setup.py` — "State restore correctness" PR covering all 9 findings.
