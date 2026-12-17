---
id: "2026-12-17-2026-10-03-authentik-gotcha-shadow-dom-controls"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:53:51Z"
tags: ["authentik", "selenium", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 Authentik gotcha: shadow-DOM controls coexist with off-screen autofill helpers. Select login controls by exact accessible role/name, not input type/name; clear cookies between independent anonymous payloads and discover the installed `nas` Cockpit frame.
