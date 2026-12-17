---
id: "2026-12-17-2026-10-03-shellcheck-gotcha-nix-shell-wrappers"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:53:10Z"
tags: ["shellcheck", "nix", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 ShellCheck gotcha: Nix shell wrappers lint without the guest source tree. Mark runtime-only dynamic sources with `shellcheck source=/dev/null`, independently lint the library, and test ShellCheck from an isolated working directory before building `writeShellApplication` wrappers.
