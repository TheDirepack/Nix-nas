---
name: subagent-model-sonnet
description: "For the Python-to-Go port in Nix-nas, the user wants Sonnet 5.5 as the primary subagent model"
metadata:
  node_type: memory
  type: feedback
  originSessionId: a15c9aa2-bb23-4812-8afb-9b883fd3bd90
  modified: 2026-12-03T20:25:19.277Z
---

Use Sonnet 5.5 (`model: "sonnet"`) as the primary subagent model when delegating the Nix-nas Python→Go port work.

**Why:** User asked on 2026-12-03 ("use sonnet 5.5 primarily as your sub-agent"); earlier Opus Gobra agents repeatedly hit 5-hour rate limits.

**How to apply:** Spawn porting/implementation agents with `model: "sonnet"`; reserve Opus for coordination or hard verification only. Related: [[python-go-port-plan]].
