---
id: "2026-12-17-2026-10-04-frontend-validation-gotcha-host-prefl"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:54:05Z"
tags: ["prettier", "frontend", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-04 frontend-validation gotcha: host preflight does not run CI's Prettier gate. Run Prettier over the CI frontend/e2e/JavaScript globs before pushing browser changes; use the exact Nix toolchain in VM/CI or verify a temporary npm formatter without adding a repository dependency.
