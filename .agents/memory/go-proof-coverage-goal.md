---
name: go-proof-coverage-goal
description: Standing goal (2026-12-15) for Nix-nas — Go owns every security-critical component, Gobra proves all of it, Python replaced by Go is deleted, CI made faster by leaning on proofs
metadata:
  type: project
---

User directive 2026-12-15, to keep working on after PR #300 merges:
- Go should be most of the code and touch every security-critical component; remove Python that Go replaced.
- Everything that should be proved must be Gobra-verified (split into chunks/API boundaries as needed). Audit what the solver skips (trusted/assume/excluded files, unchecked packages).
- Focus security and reliability.
- Speed up CI without losing accuracy: drop tests made redundant by proofs; make sure Gobra is properly integrated in CI.

**Why:** the user wants proofs, not tests, to carry the security and reliability guarantees.
**How to apply:** for any Go/Python/CI change, ask "is this proved?" and "can a proof replace this test?". Related: [[python-go-port-plan]], [[gobra-seed-testing]].
