---
id: "2026-12-17-2026-09-15-environment-gotcha-host-nix-is-unavai"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:52:01Z"
tags: ["nix", "vm", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-09-15 environment gotcha: host Nix is unavailable. Use the VM wrapper (`scripts/qemu-test.sh` / `scripts/vm-start.sh` plus `persistent-test`) or CI for Nix evaluation and full qualification.
