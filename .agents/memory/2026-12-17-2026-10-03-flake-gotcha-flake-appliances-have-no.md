---
id: "2026-12-17-2026-10-03-flake-gotcha-flake-appliances-have-no"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:52:42Z"
tags: ["flake", "nixos-rebuild", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 flake gotcha: flake appliances have no legacy nixos-config. Pass the reviewed `--flake` on every `nixos-rebuild` invocation, including rollback; rebuild self-selection can evaluate configuration even during a generation rollback.
