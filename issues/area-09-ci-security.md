# Issue: CI/CD, Release Security & Scanner Tooling — Unfixed CodeRabbit Findings

**Area:** `.semgrep.yml`, `scripts/*.sh`, `scripts/lib/*.sh`, `authentik/`, `.github/workflows/`, `.github/ci-checks.sh`
**Status:** Open — no PR opened (findings #89, #92, #93, #94, #98, #99 have PRs but CI not passed)
**Related findings:** #84, #85, #86, #87, #90, #91, #95, #96, #97, #100 (unfixed); #89, #92, #93, #94, #98, #99 (in progress via PRs)

## P0 Findings

### #88 — Major — Transaction directory deleted when rollback incomplete — **FIXED**
**File:** `scripts/lib/nas-secret-transaction.sh:255`
**Fix:** Moved `nas_secret_tx_remove_directory` inside `if ! "$failed"` so directory is preserved when rollback fails.

## Other Findings

### #84 — Minor — SQL calls with parameters not matched by semgrep rule
**File:** `.semgrep.yml:24`
**Description:** Parameterized SQL calls evade the SQL injection rule. Update semgrep rule to match parameterized SQL calls.

### #85 — Minor — React `dangerouslySetInnerHTML` not in HTML rule
**File:** `.semgrep.yml:54`
**Description:** XSS sink not covered by the HTML scanning rule. Add `dangerouslySetInnerHTML` to the HTML rule.

### #86 — Minor — Event-attribute names not matched as whole argument
**File:** `.semgrep.yml:64`
**Description:** Partial matching misses event-handler attribute injections. Match event-attribute names as whole arguments.

### #87 — Minor — `mv` without `-T` can cause directory nesting
**File:** `scripts/lib/nas-secret-transaction.sh:200`
**Description:** `mv` into an existing directory nests instead of replacing. Use `mv -T` or check if target is a directory.

### #90 — Minor — Cross-origin SAML POST destinations not allowed in CSP
**File:** `authentik/patches/authentik-csp.patch:31`
**Description:** SAML responses from external IdPs are blocked by CSP. Add external IdP domains to CSP `form-action` or `frame-ancestors`.

### #91 — Major — Style bindings replaced with string-valued `.style` assignments
**File:** `authentik/patches/authentik-csp.patch:167`
**Description:** CSP nonce bypass via string style assignments. Replace string-valued `.style` assignments with proper style bindings.

### #95 — Trivial — Main coverage baseline cache rarely reused across PRs
**File:** `.github/workflows/ci.yml:466`
**Description:** Cache key too specific; baseline rarely hits across different PRs. Broaden cache key.

### #96 — Minor — Failed `ci_run` commands not reported before `set -e` exits
**File:** `.github/ci-checks.sh:32`
**Description:** Failure context lost; only exit code reported. Capture and report failure context before exiting.

### #97 — Minor — Default process deadline not derived from both scan budgets
**File:** `scripts/zap-automation-scan.sh:276`
**Description:** Single deadline doesn't account for both scan budget phases. Derive deadline from both scan budgets.

### #100 — Major — Qualified CI runs deleted after 7 days; release workflow can't find them
**File:** `.github/workflows/ci.yml:1032`
**Description:** Release process can't locate historical qualified CI runs for signing. Extend retention or create a separate qualified-run archive.

---

## Additional findings from PR #174 (security static scan, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Medium | Traced commands expose secrets | `scripts/security-static-scan.py:31` | `set -e -x`, `bash -o xtrace`, `set -x;` not matched; secret expansions logged. |
| [ADD] | Medium | Eval sinks escape the scan | `scripts/security-static-scan.py:27` | `command builtin eval`, `PAYLOAD=x command eval`, `! command -p eval` not matched. |
| [ADD] | Medium | Configured sources go unscanned | `scripts/security-static-scan.py:261` | Unreadable subtree or disappearing root suppresses traversal errors; scan passes without checking boundary. |
| [ADD] | Medium | Repeated terminators trigger false findings | `scripts/security-static-scan.py:27` | `command -- -- eval` reported as eval even though first `--` ends option parsing. |
| [ADD] | Major | Handle assignments before command-prefixed eval | `scripts/security-static-scan.py:27` | `IFS=: command -p eval "$payload"` not matched; assignment precedes `command`. |
| [ADD] | Minor | Exclude quoted strings from matching | `scripts/security-static-scan.py:28` | `'Use (command eval "$value") with care'` matches at `(` though not executed. |
| [ADD] | Minor | Match nested command wrappers | `scripts/security-static-scan.py:28` | `command builtin eval "$payload"` not matched; only one wrapper accepted. |

---

## Additional findings from PR #184 (VM bundles, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Trivial | Test each application dependency separately | `tests/test_vm_bundles.py:197` | All fake roots use same hash; a driver key dropping `observability`/`storage` with duplicate root passes. |
| [ADD] | Minor | Propagate closure failures during manifest reconstruction | `tests/test_vm_bundles.py:238` | `||` group disables errexit; failed app evaluation reuses empty closure cache. |
| [ADD] | Major | Do not reuse persisted closure for missing bundle | `scripts/vm-bundles.sh:189-198` | `save-missing` reuses stale `.paths` under new key when `.nar.gz` absent; stale manifest exported. |

---

**Suggested fix order:**
1. P0: #88 (already fixed), #91, #100
2. `.semgrep.yml`: #84, #85, #86
3. `scripts/security-static-scan.py`: [ADD] findings from #174 (7 items)
4. `scripts/lib/nas-secret-transaction.sh`: #87
5. `scripts/vm-bundles.sh`: [ADD] findings from #184 (3 items)
6. `authentik/patches/authentik-csp.patch`: #90, #91
7. `.github/workflows/ci.yml`: #95, #100
8. `.github/ci-checks.sh`: #96
9. `scripts/zap-automation-scan.sh`: #97
