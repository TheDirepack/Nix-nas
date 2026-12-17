---
id: "2026-12-17-2026-10-03-upgrade-gotcha-native-databases-may-r"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:52:56Z"
tags: ["databases", "upgrades", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 upgrade gotcha: native databases may reject package downgrades. Install and initialize the pinned older packages first when qualifying an upgrade, then promote to the reviewed lock. Never downgrade current application state or reset it to make the rehearsal pass.
