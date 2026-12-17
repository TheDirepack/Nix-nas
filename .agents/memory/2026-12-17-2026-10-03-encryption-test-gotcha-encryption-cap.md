---
id: "2026-12-17-2026-10-03-encryption-test-gotcha-encryption-cap"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:55:15Z"
tags: ["encryption", "zfs", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-03 encryption-test gotcha: encryption capability is not the wizard's storage choice. Test the dataset's actual encryption property after setup. Do not disable `nas.zfsEncryption.enable` to label the unencrypted VM leg; that also disables helper commands used to verify non-destructive refusals and unlock behavior.
