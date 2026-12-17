---
id: "2026-12-17-2026-10-03-vm-gotcha-ssh-readiness-precedes-repo"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:52:29Z"
tags: ["vm", "ssh", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 VM gotcha: SSH readiness precedes repository materialization. Wait for `nas-vm-test-repository.service` before refreshing `/var/lib/nas-test/repo`; otherwise its boot-time copy can remove freshly created Git objects during Nix evaluation.
