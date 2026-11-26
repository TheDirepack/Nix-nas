# Issue: Browser UI — Cockpit & First-Run Wizard — Unfixed CodeRabbit Findings

**Area:** `cockpit/src/`, `setup/first-run-wizard/`, `web/portal/`, `docs/`
**Status:** Open — no PR opened (findings #72, #74, #78, #80, #81, #89 have PRs #190, #154, #175, #155 but CI not passed)
**Related findings:** #73, #75, #76, #77, #79, #82, #83 (unfixed); #72, #74, #80, #81, #89 (in progress via PRs)

## Findings

### #73 — Minor — Escaped user identifier compared instead of unescaped
**File:** `web/portal/index.html:42`
**Description:** Comparison uses escaped form, so membership checks fail for users with special characters. Compare unescaped identifiers.

### #75 — Minor — Setup-progress poll not bounded
**File:** `setup/first-run-wizard/src/steps/ConfirmStep.jsx:130`
**Description:** Polling loop has no timeout; a stuck setup hangs the UI forever. Add a maximum poll count or timeout.

### #76 — Minor — `Remote-Groups` entries not trimmed before membership checks
**File:** `web/portal/index.html:27`
**Description:** Whitespace in group entries causes false-negative membership results. Trim entries before comparison.

### #77 — Minor — Implicit form submission in backup remote form
**File:** `cockpit/src/pages/operations-page.jsx:104`
**Description:** Pressing Enter in a text field submits the form unintentionally. Prevent implicit form submission on Enter.

### #79 — Minor — No confirmation before `sync` and `apply`
**File:** `cockpit/src/pages/source-page.jsx:132`
**Description:** Destructive operations fire without user confirmation. Add confirmation dialog before sync/apply.

### #82 — Minor — Implicit form submission in unlock form
**File:** `cockpit/src/app.jsx:124`
**Description:** Enter key submits the unlock form accidentally. Prevent implicit form submission on Enter.

### #83 — Minor — Unstable React key for dynamic map entries
**File:** `cockpit/src/schema-editor.jsx:243`
**Description:** Row keys change on rename, causing React to remount rows and lose input focus. Use a stable local identifier as the React key.

---

## Additional findings from PR #175 (cockpit schema-editor, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Medium | Renamed entries lose their data (`__proto__`) | `cockpit/src/schema-editor.jsx:315` | `replaceObjectKey` assigns into a plain `{}`, invoking the prototype setter; renamed entry is omitted from saved document. |
| [ADD] | Medium | IME confirmation commits the key prematurely | `cockpit/src/schema-editor.jsx:191` | Safari reports `isComposing` as false around composition-end, so confirming an IME candidate renames the map key. |
| [ADD] | Medium | Removed keys remain retained | `cockpit/src/schema-editor.jsx:220` | `entryIds.current` keeps every assigned key; removing a row never deletes its ID. Memory leak across add/remove cycles. |
| [ADD] | Minor | Preserve `__proto__` as own map key | `cockpit/src/schema-editor.jsx:293-301` | `replaceObjectKey` should define copied properties explicitly to preserve `__proto__` as an enumerable own key. |
| [ADD] | Minor | Block form saving with invalid map-key draft | `cockpit/src/schema-editor.jsx:191-201` | Save can persist the previous `formValue` key while an invalid draft remains visible. |

---

## Additional findings from PR #190 (documentation, open)

| [ADD] | Severity | Title | File | Description |
|-------|----------|-------|------|-------------|
| [ADD] | Minor | Disabling a service retains its groups | `docs/src/admin/authentik.md:18` | Disabled services have no route, but their authorization group and memberships remain; re-enabling restores access. |
| [ADD] | Major | Migration guidance for existing volume ACLs | `docs/src/admin/copyparty.md:26` | Seed file is created only when absent; existing configs keep old ACLs. Assigning new group alone won't restore access. |
| [ADD] | Major | Document Cockpit capability group | `docs/src/permissions.md:24` | `application.cockpit.admin` is an alternative to `nas_admin` for `/console` route. Documentation missing this. |
| [ADD] | Minor | WebDAV requires `files` group for personal volume | `docs/src/users/applications.md:8` | WebDAV group alone doesn't grant access to personal volume; `application.copyparty.files` also required. |
| [ADD] | Major | Personal-directory prerequisite for Syncthing | `docs/src/users/applications.md:9` | Users created directly in Authentik need personal directory provisioned via `nas-setup account apply` before Syncthing reconciliation. |
| [ADD] | Minor | Check retired groups in all table columns | `tests/test_v2_operator_docs.py:55` | Test only checks first cell; rows recommending retired grants in other columns pass undetected. |

---

**Suggested fix order:**
1. `cockpit/src/schema-editor.jsx`: #83 + [ADD] findings (5 items)
2. `web/portal/index.html`: #73, #76
3. `cockpit/src/pages/operations-page.jsx`: #77
4. `cockpit/src/pages/source-page.jsx`: #79
5. `cockpit/src/app.jsx`: #82
6. `setup/first-run-wizard/src/steps/ConfirmStep.jsx`: #75
7. `docs/`: [ADD] documentation findings (6 items)
