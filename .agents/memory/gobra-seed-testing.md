---
name: gobra-seed-testing
description: Flaky Gobra proof or "Interaction with prover yielded null" in CI - capture the SMT input of one function and replay it under hundreds of Z3 seeds
metadata:
  type: reference
---

Rerunning Gobra under a few seeds is too coarse: a 7% prover blow-up passed 10 of 10 whole-package runs (2026-12-10, `CutLine` in `internal/secret`).

What works: capture the Z3 stdin of one member and replay it (seconds per 100 seeds), with a memory cap. Scripts in `tools/` next to this file: `cap.sh <go dir> <pkg> <file@line> <outdir>` (expects `z3-capture-wrapper.sh` as `z3l/z3` beside it), then `cmp.sh <n> <dir>...` with `replay.sh` beside it. rc=101 is out of memory, 124 a timeout. Pass `EXTRA="--hyperMode extended"` for `internal/keepass`. The number of answered `check-sat`s identifies the diverging query.

Cause found there: sequence slices and `++` in a function that also holds several `Secret` predicates. Even a pure substitution query diverged while slice terms were in scope. Fix: hide the slice and the concatenation in `opaque` pure functions and prove the relation in a small ghost lemma. That took it to 0 of 300.

Do this for new proofs before pushing. See [[nix-build-in-podman]].
