# Issue: Service Model V2 — Unfixed CodeRabbit Findings

**Area:** `services/nas_v2_*.py`
**Status:** Open — no PR opened
**Related findings:** #21–#28 (main CodeRabbit findings 21-28)

## Findings

### #21 — Minor — Failed systemd query reported as inactive service
**File:** `services/nas_v2_control.py:73`
**Description:** Query failures mask as "inactive" instead of being surfaced as errors. Failed queries should be reported as errors, not as inactive status.

### #22 — Minor — Bootstrap tree entry uses mode `100640` instead of `100644`
**File:** `services/nas_v2_history.py:126`
**Description:** Wrong file mode breaks reproducibility of bootstrap tree entries. Should use `100644` for regular files.

### #23 — Trivial — Duplicate `authoritylock` copy instead of shared helper
**File:** `services/nas_v2_bootstrap.py:189`
**Description:** Duplicated lock logic instead of a shared helper; divergence risk. Extract shared `authoritylock` helper.

### #24 — Minor — Structural errors from `normalize()` not converted in `status()`
**File:** `services/nas_v2_editor.py:341`
**Description:** `normalize()` structural errors leak through `status()` instead of becoming `ManagedServicesEditorError`. Should convert structural errors to the proper error type.

### #25 — Minor — Prune failure after publication treated as fatal
**File:** `services/nas_v2_entry.py:206`
**Description:** Post-publication prune failure should be deferred, not fatal. Should catch prune errors and defer them (log warning, return success).

### #26 — Minor — Sealed generations not removable before `shutil.rmtree` (mode `0o555`)
**File:** `services/nas_v2_generation.py:221`
**Description:** Read-only sealed directories can't be cleaned up without chmod. Should chmod to writable before removal.

### #27 — Minor — Sealed generation directory world-readable/traversable (`0o555`)
**File:** `services/nas_v2_generation.py:94`
**Description:** Every local user can read/traverse sealed generation directories. Should use more restrictive permissions.

### #28 — Minor — Fingerprint excludes storage/credential paths and resolved network refs
**File:** `services/nas_v2_session.py:757`
**Description:** Descriptor fingerprint doesn't include all inputs, so changes go undetected. Should include storage paths, credential paths, and resolved network references in fingerprint.

---

## Additional findings from PR #173 (v2 entry/generation, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Minor | Defer cleanup on `RuntimeError` from symlink loop | `services/nas_v2_entry.py:212` | `current_link.resolve(strict=True)` can raise `RuntimeError` on symlink loops; not caught, so reconciliation returns 1 instead of deferring. |
| [ADD] | Major | Update pruning-failure expectations in tests | `tests/test_v2_generation_recovery.py:99` | Tests still expect return code 1 for injected pruning failures, but code now returns 0 with a warning. |
| [ADD] | Trivial | Cover direct `OSError` pruning path | `tests/test_v2_generation_recovery.py:97-101` | Recovery tests cover only `GenerationError`; add `OSError` coverage. |

---

**Suggested fix order:** Single PR touching all `services/nas_v2_*.py` files — "V2 service model robustness" PR covering all 8 main findings + 3 additional from #173.
