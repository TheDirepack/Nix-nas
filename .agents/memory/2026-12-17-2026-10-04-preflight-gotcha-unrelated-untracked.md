---
id: "2026-12-17-2026-10-04-preflight-gotcha-unrelated-untracked"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:54:33Z"
tags: ["preflight", "worktrees", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-04 preflight gotcha: unrelated untracked files can block root preflight. Leave user work untouched and validate a detached worktree containing only the reviewed revision and scoped changes; record the original root-preflight blocker rather than calling it a pass.
