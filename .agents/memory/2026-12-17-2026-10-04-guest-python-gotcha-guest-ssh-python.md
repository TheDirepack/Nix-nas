---
id: "2026-12-17-2026-10-04-guest-python-gotcha-guest-ssh-python"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:54:19Z"
tags: ["python", "selenium", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-10-04 guest-Python gotcha: guest SSH Python differs from the VM test runtime. Reuse the installed `nas-vm-guest-test` wrapper's runtime PATH for Selenium probes; plain `sudo python3` lacks its Python packages and browser executables. Quote generated remote commands with `shlex.quote` and run `bash -n` before booting an overlay.
