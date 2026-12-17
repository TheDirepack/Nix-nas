---
name: python-go-port-plan
description: "Nix-nas Python→Go port plan (waves, ownership, compatibility stance) on branch t3/c7e364fa / draft PR #285"
metadata:
  node_type: memory
  type: project
  originSessionId: a15c9aa2-bb23-4812-8afb-9b883fd3bd90
  modified: 2026-12-03T21:01:09.288Z
---

Goal (started 2026-12-03): replace installed Python `services/*.py` with Go under `go/`. Draft PR #285, branch `t3/c7e364fa`.

- User stance: Go need not interoperate with Python (no shared lock file / byte-identical JSON); keep behavior callers and tests rely on.
- User goals (2026-12-03): Go must be STRICTER than Python and use the type system (validated types, smart constructors, distinct named identifier types, typestate) so values are passed correctly; Gobra then proves no input breaks the code and common bug classes are absent. Write Gobra-friendly code (pure small validators separate from I/O); no Python-emulation helpers.
- Waves: (1) nascommon/naslog/opjournal/syncthing libs, oplock + `nas-operation-run`, backupstatus + `nas-backup-status` — done and wired via a `nasControl` buildNasGoModule in `modules/nas/internal/account-tools.nix`. (2) setupconfig lib, identity sync, state + doctor. (3) `nas_setup.py`, `nas_cockpit_api.py` worker.
- Subagents don't edit Nix/pyproject/go.mod; coordinator applies wiring. Delete a Python module once nothing imports it.

Related: [[subagent-model-sonnet]].
