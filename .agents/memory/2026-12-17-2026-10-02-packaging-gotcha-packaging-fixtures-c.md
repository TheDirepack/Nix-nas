---
id: "2026-12-17-2026-10-02-packaging-gotcha-packaging-fixtures-c"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:52:15Z"
tags: ["packaging", "hypothesis", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-02 packaging gotcha: packaging fixtures copy the live tree including Hypothesis caches. Rebuild changed frontend sources before preflight and run only one Python suite at a time; concurrent fuzzing can remove cache entries while packaging tests copy them.
