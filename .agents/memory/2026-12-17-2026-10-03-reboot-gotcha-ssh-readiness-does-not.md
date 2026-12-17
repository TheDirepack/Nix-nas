---
id: "2026-12-17-2026-10-03-reboot-gotcha-ssh-readiness-does-not"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:53:24Z"
tags: ["reboot", "secrets", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 reboot gotcha: SSH readiness does not mean an unlocked appliance. Use the canonical setup-reboot verifier to prove locked state and reactivate secrets before requiring healthy service or doctor results after a reboot.
