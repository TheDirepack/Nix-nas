---
name: version-bump-frontends
description: A version bump must also rebuild cockpit and the first-run wizard so their dist/build-meta.json source hashes match
metadata:
  type: feedback
---

When bumping the version, after editing `cockpit/package.json` and `setup/first-run-wizard/package.json` (and lockfiles), run `npm ci --ignore-scripts && npm run build` in both directories and commit the changed `dist/build-meta.json`.

**Why:** `build-meta.json` hashes `package.json`. A stale hash only fails in CI's "Prepare reusable build handoff" step (release packaging sees a dirty checkout), after the 45-minute Gobra shards. That cost a full CI cycle on #294 (2026-12-10).

**How to apply:** do it as part of every bump, before pushing.
