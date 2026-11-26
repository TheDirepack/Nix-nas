# Issue: Identity & Operations — Unfixed CodeRabbit Findings

**Area:** `services/nas_identity_sync.py`, `services/nas_operation_lock.py`, `services/nas_doctor.py`, `services/nas_common.py`, `services/nas_identity_model.py`
**Status:** Open — no PR opened (findings #11, #15, #18, #20 have PRs but CI not passed)
**Related findings:** #10, #12, #13, #14, #16, #17, #19 (unfixed); #11, #15, #18, #20 (in progress via PRs)

## Unfixed Findings (no PR)

### #10 — Minor — `UnicodeDecodeError` not caught when loading journal
**File:** `services/nas_operation_journal.py:46`
**Description:** Corrupt journal bytes crash the doctor instead of being reported as a recoverable error. Should catch `UnicodeDecodeError` and report it gracefully.

### #12 — Minor — `OSError` from `path.lstat()` other than `FileNotFoundError` not handled
**File:** `services/nas_doctor.py:340`
**Description:** Unexpected `OSError` (permissions, etc.) crashes nas-doctor diagnostic. Should handle `OSError` broadly and report the specific error.

### #13 — Minor — `RuntimeError` from `operation_state()` crashes nas-doctor
**File:** `services/nas_doctor.py:392`
**Description:** Doctor diagnostic crashes instead of reporting the operation state problem. Should catch `RuntimeError` and surface it as a diagnostic finding.

### #14 — Major — `retire-bootstrap` can delete the only administrator (`akadmin`)
**File:** `services/nas_identity_sync.py:1491`
**Description:** No guard prevents removing the last enabled administrator, causing permanent Authentik lockout. Should refuse to retire the only remaining administrator.

### #16 — Major — Crash between state write and journal commit blocks Syncthing reconciliation permanently
**File:** `services/nas_identity_sync.py:1059`
**Description:** Non-atomic state/journal write leaves Syncthing in an unrecoverable state. Should make state write and journal commit atomic (write journal first, then state, or use a transaction marker).

### #17 — Major — One Authentik username outside regex blocks identity reconciliation for all users
**File:** `services/nas_identity_model.py:141`
**Description:** A single unsafe username fails `validate_uid` and halts reconciliation for every user. Unsafe usernames should be skipped/logged, not block the entire reconciliation.

### #19 — Major — Deleted Syncthing objects not observed; missing object causes every later sync to fail
**File:** `services/nas_identity_sync.py:1122`
**Description:** Deletion of Syncthing objects is invisible to current state; all subsequent syncs fail. Deleted objects should be observed in current state and handled gracefully.

---

## Additional findings from PR #163 (identity, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Major | Account-plan administrator check misaligned with model eligibility | `services/nas_identity_model.py:151` | `build_model` skips active users failing `validate_uid`, but `enabled_administrator_names` still counts them. Unsafe administrators counted as enabled. |
| [ADD] | Medium | Unsupported accounts vanish from reports | `services/nas_identity_model.py:155` | Active accounts with unsafe usernames are omitted from `model.users`, so administrators can't see them in identity/capability reports. |
| [ADD] | Trivial | Test missing valid user after incompatible account | `tests/test_identity_sync.py:412` | Test passes if processing stops at `[EMAIL]`; a regression dropping later valid users would not be caught. |
| [ADD] | Medium | Disabled accounts still reach validation | `tests/test_identity_sync.py:403` | If the inactive-account guard is removed, unsafe usernames on disabled accounts still trigger validation errors. |

---

**Suggested fix order:**
1. Single PR for `services/nas_identity_sync.py`: #14, #16, #19
2. Single PR for `services/nas_identity_model.py`: #17 + [ADD] findings
3. Single PR for `services/nas_doctor.py`: #12, #13
4. Single PR for `services/nas_operation_journal.py`: #10
5. Single PR for `services/nas_common.py`: (finding #18 has PR #166, needs CI fix)
