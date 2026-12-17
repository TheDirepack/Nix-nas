---
id: "2026-12-17-2026-10-03-browser-qualification-gotcha-installe"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:53:37Z"
tags: ["browser", "authentik", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 browser-qualification gotcha: installed browser qualification must retain the real authorization plane. Overlay both installed disks, reactivate through the canonical reboot verifier, and test `/console/` through Caddy/Authentik. Never forward loopback Cockpit or fabricate a PAM browser identity.
