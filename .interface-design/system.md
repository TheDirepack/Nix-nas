# Design System — Nix-nas Cockpit UI

## Direction
Personality: Utility & Function
Foundation: PatternFly 6 defaults (no custom tokens, no custom theme)
Depth: Stock PatternFly card borders and shadows only

## Authority
- `@patternfly/react-core` 6 IS the design system. This repo adds zero design
  tokens of its own; all colors, spacing, radii, and typography come from
  PatternFly global CSS variables (`--pf-t--global--*`).
- Cockpit shell integration follows the upstream starter kit's
  model, on newer releases: React 19 + PF 6 + esbuild/esbuild-sass-plugin.
- `src/index.jsx` imports `patternfly.css` and `patternfly-addons.css`;
  `cockpit-dark-theme.js` follows the dark mode of the Cockpit shell.
- Navigation is a single-page app with the stock PatternFly `<Nav>`.
  Deliberately NOT manifest multi-entry: sections share one overview
  payload and busy/error context; menu-entry iframes would refetch per click.

## Tokens
### Spacing / Color / Type
PatternFly global CSS vars only. No bespoke hex or px values.

## Component rules
- Forms: react-core `FormSelect`, `TextInput`, `Checkbox`, `TextArea` only;
  raw `<select>` / `<input>` are forbidden (already enforced for
  schema-editor.jsx by tests/js/react-patternfly-source.test.mjs).
- Card grids: `Gallery`/`GalleryItem`, not bespoke grid classes.
- Key-value facts: `DescriptionList`, not raw `<dl>` classes.
- Destructive/privileged confirmations: `Modal` variant="danger"
  (explicit verb button), never inline cards or window.confirm.
- JSON/output dumps: single `<pre className="nas-pre">` via OutputBlock.
- Status: `Label` via shared StatusLabel: green ok, orange warning, red failed,
  grey for an answer that is neither (stopped, not checked, unknown).
- Confirmations: `useConfirm`. The dialog stays open while the action runs and
  shows its error; an action of unknown outcome cannot be confirmed again.
- An application shows runtime state, policy, desired state and health as
  separate facts; never fold two of them into one label.

## Patterns
- Page header pattern: `Title h2` + muted hint line + action row
  (shared SectionHeader).
- Page registry: adding a section = one file in src/pages/ plus one entry
  in the PAGES array in app.jsx. Nothing else changes.

## Build/deps constraints
- Exact-pinned dependencies with reviewed lockfile; no new runtime deps
  (@patternfly/react-templates is beta — do not adopt).
- dist/ is generated output only, and Git ignores it.
