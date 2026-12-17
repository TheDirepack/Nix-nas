---
id: "2026-12-17-2026-09-16-authentik-gotcha-proxy-providers-must"
type: "gotcha"
status: "active"
confidence: "inferred"
updated: "2026-12-17T16:55:01Z"
tags: ["authentik", "identity", "legacy-memory"]
supersedes: []
sources: [".opencode/archive/legacy-memory-2026-12-17/napkin.md"]
---

2026-09-16 Authentik gotcha: proxy providers must pin identity scope mappings. Wait for and explicitly assign `openid`, `email`, `profile`, `entitlements`, and `ak_proxy`; provider creation during asynchronous blueprint startup can otherwise retain only `ak_proxy` and emit opaque user IDs without group headers.
