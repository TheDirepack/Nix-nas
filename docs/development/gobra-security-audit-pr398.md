# Gobra security audit follow-up for PR 398

Reviewed [PR 398](https://github.com/TheDirepack/Nix-nas/pull/398) on `codex/gobra-audit-remediation` at [f4639767](https://github.com/TheDirepack/Nix-nas/tree/f463976718758318508e12927e3062db566568e9). This supplements the [original 17 findings](gobra-security-audit.md). Evidence links refer to that commit. Concurrent uncommitted work is outside the snapshot.

## Changes since the first review

The branch checks CI shard discovery, ordering and plan completeness, and narrows diagnostic matching. It adds selection and consistency checks, separates required directory flags from operational flags, validates ownership metadata before conversion and reports terminal restoration errors. See [scripts/gobra-check.sh L185–233](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L185-L233), [tests/test_go_tooling.py L181–272](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/tests/test_go_tooling.py#L181-L272), [go/internal/hostfs/hostfs.go L18–44](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/hostfs/hostfs.go#L18-L44), [go/internal/stateio/authority.go L85–96](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/stateio/authority.go#L85-L96) and [go/internal/lineio/lineio.go L121–149](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/lineio/lineio.go#L121-L149). The original shard failure is addressed in this path. The CI findings below cover different failures.

The branch advanced during review. [Cockpit now rejects unknown peer credentials](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/cockpitapi/auth.go#L20-L41) and [unlock rechecks setup and lock state after admission](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/unlockapi/server.go#L573-L586). These address parts of findings 5 and 11. Finding 19 concerns recovery after activation. The disposable tests ran at 6d33060c. The tested packages and runner were unchanged in the follow-up commit.

## P1 — Lock and recovery decisions

### 18. ZFS reports a successful lock on unknown states

**Confirmed with fake commands.** [go/cmd/nas-zfs/lifecycle.go L58–65](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/cmd/nas-zfs/lifecycle.go#L58-L65) accepts property output as a string. [go/cmd/nas-zfs/lifecycle.go L233–250](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/cmd/nas-zfs/lifecycle.go#L233-L250) only unmounts for `yes` and treats every key status except `available` as success. [go/cmd/nas-zfs/lifecycle.go L205–219](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/cmd/nas-zfs/lifecycle.go#L205-L219) then requests staged key removal and announces that the dataset is unmounted and the key unloaded.

In [go/cmd/nas-zfs/main_test.go L148–184](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/cmd/nas-zfs/main_test.go#L148-L184) both property queries were made to return `unknown` with exit status zero. The trace contained service stops, property reads and a removal request. It contained no unmount or unload command. The function returned nil. This establishes a handling defect under unexpected output. It does not establish that supported ZFS normally emits these values.

**Required rule.** Decode explicit states. Only a recognized negative state or successful transition can discharge each step. On unknown state, report an indeterminate lock and preserve recovery material. Verify final states before reporting success. Extend ZFS-05 at [docs/development/gobra-requirements.md L240–242](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/docs/development/gobra-requirements.md#L240-L242) with unknown, empty and multiline output for each property, already locked state and successful commands with unchanged state.

### 19. Unlock recovery continues outside the throttle slot

**Confirmed ordering, potential overlap.** [go/internal/unlockapi/server.go L590–600](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/unlockapi/server.go#L590-L600) releases the slot before restoring locked identity. [go/internal/unlockapi/server.go L264–277](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/unlockapi/server.go#L264-L277) allows the restart up to 180 seconds and discards its result and error. [go/internal/unlockapi/server.go L412–438](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/unlockapi/server.go#L412-L438) clears the running flag when setting the cooldown. The first delay is five seconds. Another attempt can become eligible during recovery. Rechecking readiness before activation addresses a different timing window.

**Required rule.** Serialize activation through recovery or prevent admission while recovery is pending. Surface restart failure separately. Use a blocking fake runner and controlled clock to test admission after cooldown but before recovery finishes, then timeout and nonzero restart exit. Live overlap was not tested.

### 20. Inherited operations do not retain their owner's lock

**Reproduced API behavior, deployment assumption.** [go/internal/oplock/oplock.go L312–345](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/oplock/oplock.go#L312-L345) probes the lock and reads metadata. [go/internal/oplock/oplock.go L450–463](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/oplock/oplock.go#L450-L463) returns an inherited handle without an owning descriptor. [go/internal/oplock/oplock.go L504–522](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/oplock/oplock.go#L504-L522) releases the owner independently. In a temporary operation root, a new storage operation acquired the lock after owner release while the nested storage handle remained live.

OP-04 checks admission at one instant. Full serialization depends on the owner outliving every child. [go/internal/oplock/oplock_test.go L107–145](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/oplock/oplock_test.go#L107-L145) explicitly clears the process-wide environment token to simulate an independent caller. Other goroutines otherwise see the same token.

**Required rule.** Define who may inherit ownership and when release is safe. Test a surviving child after cancellation, unrelated concurrent callers and owner failure. Require child termination before release or retain exclusion throughout the child lifetime. No production child escaping its coordinator was demonstrated.

## P1 — Verification integrity

### 21. A timed-out negative control can count as successful

**Reproduced with a fake verifier.** [scripts/gobra-check.sh L365–375](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L365-L375) recognizes timeout statuses 124 and 137. [scripts/gobra-check.sh L437–470](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L437-L470) treats every nonzero exit as a candidate expected failure. A matching diagnostic and count are sufficient.

A fake native verifier printed the expected single diagnostic for each hardening mutation and returned 124. Running `--check-negative --skip-baseline internal/hardening` printed two timeout messages and exited 0. The resulting successful unit status qualifies for caching under [scripts/gobra-check.sh L245–267](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L245-L267). This simulated exit status and output. No existing incorrect CI cache hit was established.

**Required rule.** Accept only documented, independently observed ordinary proof-rejection exits together with one complete targeted diagnostic. Reject timeouts, signals, launcher failures and contradictory summaries. Extend [tests/test_go_tooling.py L338–368](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/tests/test_go_tooling.py#L338-L368) to check the full process exit and absence of a cache marker on infrastructure failure.

## Remediation progress

- Finding 18 now has explicit lock-state checks, readback after unmount and key unload, and regression tests for unexpected or unchanged properties.
- Finding 19 now keeps the slot through locked-identity recovery and logs restart failures. A test blocks recovery in a fake runner and verifies the slot remains busy beyond the cooldown.
- Finding 21 now requires an ordinary verifier rejection and a single targeted diagnostic. The shard regression checks that timeouts and launcher failures leave no cache marker.
- Findings 22 and 23 now have a chunk-independent inclusive limit and consuming extraction, with boundary and reuse tests.
- Finding 24 now asserts erasure of the original backing bytes before releasing the slice and checks the assertion with a negative control.
- Finding 25 now reports staging cleanup failures alongside the primary error. The filesystem state and operation order still need a formal model.
- Finding 26 now checks the actual command and noninteractive prefix at execution. Tests cover direct commands, absolute sudo paths and both publishing paths.
- Finding 27 now includes imports from local Gobra files in dependency discovery. An interrupted scan fails before the cache can be read or written.
- Finding 20 remains open.

## P2 — Secret handling and proof coverage

### 22. A 64 KiB secret output has two verdicts

**Reproduced.** [go/internal/secret/collector.go L66–92](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/collector.go#L66-L92) accepts a full buffer when EOF arrives with the last bytes. If EOF would arrive on the next call, the loop reports oversized output. The same 65,536 synthetic bytes failed with `strings.NewReader` and succeeded with `iotest.DataErrReader`. [go/internal/secret/collector_test.go L12–38](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/collector_test.go#L12-L38) covers oversized input. SEC-12 at [docs/development/gobra-requirements.md L76–79](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/docs/development/gobra-requirements.md#L76-L79) describes longer output as the error.

**Required rule.** Enforce one limit independently of chunking. For an inclusive limit, distinguish EOF from an extra byte and wipe temporary storage. Test the limit and its two neighbors, split reads and non-EOF errors. Specify accepted length and content in ReadFrom's postcondition.

### 23. Extracting a secret wipes the bytes but leaves the old length

**Reproduced.** [go/internal/secret/collector.go L94–108](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/collector.go#L94-L108) passes its live slice to [go/internal/secret/secret.go L112–125](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/secret.go#L112-L125), which zeroes the input. The count stays unchanged. Reading synthetic `abc`, extracting, reading `d` and extracting again returned three zero bytes followed by `d`. The collector test appends after extraction without checking the second value. [go/internal/cmdexec/cmdexec.go L661–669](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/cmdexec/cmdexec.go#L661-L669) extracts only once on that path.

**Required rule.** Make extraction consuming and reset the count, or enforce one-shot use. Specify the resulting state and test repeated extraction, append after extraction and wipe after failure. No production corruption was demonstrated.

### 24. An empty view does not prove backing storage was erased

**Proof gap.** [go/internal/secret/secret.go L166–181](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/secret.go#L166-L181) currently zeroes the buffer, drops its reference and marks it destroyed. Its postcondition requires an empty view and memory ownership. Dropping the reference can satisfy that result even if erasure is omitted. [go/internal/secret/secret_test.go L195–208](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/secret_test.go#L195-L208) independently checks the previous bytes.

**Required rule.** Capture the original slice in ghost state and assert every byte is zero before relinquishing it. Mutate only the zeroing call in Destroy. Keep the runtime alias test. The grow and collector controls at [scripts/gobra-check.sh L578–580](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L578-L580) exercise different functions.

### 25. Private file cleanup is best effort despite an unconditional claim

**Confirmed mismatch.** SEC-11 at [docs/development/gobra-requirements.md L88–90](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/docs/development/gobra-requirements.md#L88-L90) promises removal on every error. [go/internal/secret/sink.go L210–248](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/sink.go#L210-L248) discards removal errors after an incomplete write, ownership or mode change, close or rename failure. [go/internal/secret/sink.go L300–341](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/secret/sink.go#L300-L341) also ignores deferred staging cleanup errors. The helper contracts do not establish final file state or successful operation order.

**Required rule.** Distinguish clean abort, incomplete cleanup and successful publication. Preserve the primary error and report cleanup failure without exposing contents. Model creation, complete write, ownership, mode, close and publication. Inject failed removal after failed write or rename. No residual production secret was observed.

### 26. The sudo precondition depends on a caller-supplied ghost flag

**Specification gap.** [docs/development/gobra-requirements.md L102–104](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/docs/development/gobra-requirements.md#L102-L104) describes the payload rule and acknowledges a direct-construction exception. [go/internal/cmdexec/cmdexec.go L575–586](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/cmdexec/cmdexec.go#L575-L586) additionally requires the ghost flag `prefixed` for that obligation to apply. Ordinary runners supply false at [go/internal/cmdexec/cmdexec.go L681–702](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/cmdexec/cmdexec.go#L681-L702). Specialized publishers currently insert the correct noninteractive prefix at [go/internal/cmdexec/cmdexec.go L739–768](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/internal/cmdexec/cmdexec.go#L739-L768).

**Required rule.** Bind the ghost fact to the actual command or check the final argument sequence independently. Cover both publishing paths, direct construction and approved absolute program paths. Changing only the ghost flag must not remove the obligation. No current caller passing secret input to interactive sudo was identified.

### 27. Cache discovery skips dependencies imported by local Gobra files

**Reproduced unchanged key for a synthetic dependency edit.** [scripts/gobra-check.sh L64–88](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/scripts/gobra-check.sh#L64-L88) hashes local Gobra files but scans only Go files for imports. Adding a local Gobra file referencing an otherwise unrelated internal package and then editing a Go file in that dependency left the unit key unchanged. This tested the key function only. No current stale proof was identified. The import-scan process substitution also leaves producer failures unchecked.

**Required rule.** Include dependencies of every supported input kind and fail on incomplete discovery, or hash the full first-party verification tree. Extend [tests/test_go_tooling.py L436–473](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/tests/test_go_tooling.py#L436-L473) with a verifier-accepted specification-only import, a transitive edit and interrupted dependency scanning.

## Qualification notes

The exact dataset guard spans [go/cmd/nas-zfs/lifecycle.go L190–200](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/go/cmd/nas-zfs/lifecycle.go#L190-L200) and [modules/nas/internal/zfs-tools.nix L105–128](https://github.com/TheDirepack/Nix-nas/blob/f463976718758318508e12927e3062db566568e9/modules/nas/internal/zfs-tools.nix#L105-L128). The latter checks source, filesystem type, target and ZFS properties. Keep a VM test proving protected services depend on the second check even when the first command succeeds.

Focused experiments used disposable copies, synthetic bytes, temporary locks and fake commands. No real storage operations, credentials or service changes were involved. The fixtures were temporary. This report changes documentation only. Full Gobra, CI and VM qualification were not run.
