# Gobra security audit

Reviewed [102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb](https://github.com/TheDirepack/Nix-nas/tree/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb). All evidence links point to that revision. The checkout used to write this report was older. This is a review of the proof boundary and selected security-critical implementations. It does not certify the appliance or establish a runtime compromise.

## Decision summary

Fix shard error handling first. A failed scheduling command can produce a green shard with no work. Next, protect destructive disk operations, root path traversal, authorization and secret delivery where an apparently successful check can establish less than a caller needs. Keep current behavioral tests while adding proof obligations at the point of use.

**Confirmed** means visible in the source or reproduced as stated. **Proof gap** means the cited contract permits behavior outside the intended rule. **Evidence gap** means a runtime or integration assumption needs independent validation. Proposed tests are acceptance criteria, including cases that may already have partial behavioral coverage. Priority reflects impact on assurance, not demonstrated exploitability.

## Remediation progress

The [follow-up audit](gobra-security-audit-pr398.md) tracks findings 18–27.

- Findings 1 and 15 have scheduler and file-selection regression tests.
- Findings 3, 5, 7 and 11 have implementation or proof changes. Filesystem identity, the Cockpit HTTP dispatch proof, terminal state modeling and a concurrent unlock integration test remain open.
- Findings 6, 14, 16 and 17 have narrower documented claims or additional checks. Caller provenance, per-obligation coverage, complete cache dependency discovery and the trust inventory remain open.
- Finding 13 now bounds consecutive zero-progress reads. A stream-position model and a public EOF contract remain open.
- Findings 2, 4, 8, 9, 10 and 12 still need implementation or independent evidence.

## P1 — Verification and privileged operations

### 1. A scheduler failure can silently skip proofs — confirmed and reproduced

[scripts/gobra-check.sh lines 168–235](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L168-L235) reads discovery and packing pipelines through process substitution. The consuming loops do not check the producers' exit codes. Empty assignments leave the failure flag at zero. The [CI matrix](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/.github/workflows/ci.yml#L210-L265) relies on the command result.

In an isolated archive of the reviewed revision, the six normal list operations yielded 74 distinct units. With a shell function simulating a failed sort, shard 0 returned status 0 and printed no proof executions. No verifier was required for this failure test.

```bash
# Run from the root of an isolated copy of the audited revision.
for i in {0..5}; do
  bash scripts/gobra-check.sh --list-shard "$i/6"
done | sort -u | wc -l
(
  sort() { return 1; }
  export -f sort
  bash scripts/gobra-check.sh --shard 0/6
)
echo "$?"
```

**Fix and test.** Check each producer's status before consuming its output. Compare the entire assignment multiset with independently discovered baseline and negative jobs. Require an execution or valid cache hit for every assigned unit. Inject failed discovery, failed sorting and truncated output. Each must fail qualification. Allow intentionally unused shards only when the complete assignment reconciles.

### 2. Disk checks need stronger evidence at the destructive operation — proof and evidence gaps

[go/cmd/nas-setup-storage/devices.go lines 15–27](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-setup-storage/devices.go#L15-L27) defines an abstract attestation. [go/cmd/nas-setup-storage/devices.go lines 78–148](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-setup-storage/devices.go#L78-L148) compares the observed device with the approved identity and closes the exclusive descriptor on return. [go/cmd/nas-setup-storage/main.go lines 114–143](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-setup-storage/main.go#L114-L143) subsequently invokes tools by path. The proof establishes a prior check. It cannot establish that the pathname still denotes the same unclaimed device when the tool opens it.

A second gap is independent of timing. The observation postcondition binds only the path and major/minor number. It does not relate the writable result to the kernel read-only attribute, or size, partition start and disk sequence to their sources. [scripts/gobra-check.sh lines 916–918](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L916-L918) checks the consumers of these facts.

**Missing rules.** Bind the observation to a typed kernel snapshot, derive writable status from a validated read-only value and require fresh identity for each destructive action. Explicitly record the stability assumption if the external tool cannot consume a pinned descriptor. Test changed identity, newly mounted devices, swap, backing parents and active holders with a fake host and disposable VM disks. Require zero destructive calls after a failed check. Mutate the producer of writable status as well as its consumer. See [docs/development/invariants.md lines 55–60](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L55-L60).

### 3. Directory flags and filesystem identity — proof gap

[go/internal/hostfs/hostfs.go lines 18–52](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/hostfs/hostfs.go#L18-L52) uses the same directoryFlags constant for the operation and its postcondition. [scripts/gobra-check.sh lines 486–494](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L486-L494) mutates a call site. A change to the shared definition can weaken both sides together. [go/verification/stubs-fs/golang.org/x/sys/unix/unix.gobra lines 164–180](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/verification/stubs-fs/golang.org/x/sys/unix/unix.gobra#L164-L180) records flags and a parameterless NonReplacing predicate. These facts do not identify the directory, child or rename endpoints.

**Missing rules.** Independently require the no-follow and directory bits. Track parent descriptor, validated single component and resulting object in the model. Bind successful moves to both endpoints and preservation of an existing destination. Test shared-constant changes, incorrect parent selection, symlink rejection, collisions and interrupted hard-link fallback against [go/internal/hostfs/hostfs.go lines 199–235](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/hostfs/hostfs.go#L199-L235) and [docs/development/invariants.md lines 48–52](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L48-L52).

### 4. Password-file trust depends on ancestor policy — evidence gap

[go/internal/setupconfig/config.go lines 237–246](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/setupconfig/config.go#L237-L246) requires an absolute account password path. [go/internal/setupconfig/secretinput.go lines 88–105](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/setupconfig/secretinput.go#L88-L105) delegates to [go/internal/privfile/privfile.go lines 60–104](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/privfile/privfile.go#L60-L104). The latter checks the resolved immediate parent and validates the opened leaf on its descriptor. Earlier components may follow symlinks to accommodate the activated secret tree. The helper itself also permits relative paths. Neither package has a Gobra job.

**Missing rule.** Distinguish approved activation links from arbitrary ancestor traversal. Carry an absolute validated path or trusted directory descriptor to the reader. Establish who controls every traversed component for root callers. Test a trusted activation link, a less-privileged intermediate directory, relative input at the reader boundary, a leaf symlink, wrong ownership and permission changes. The configuration check already covers relative account paths. No reachable bypass was demonstrated.

### 5. Cockpit peer authorization depends on an unverified validity bit — proof gap

[go/internal/cockpitapi/auth.go lines 5–33](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cockpitapi/auth.go#L5-L33) admits root or a configured Caddy UID. An unknown credential has a zero value indistinguishable from UID 0 within that policy. [go/internal/cockpitapi/server.go lines 128–136](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cockpitapi/server.go#L128-L136) correctly rejects unknown credentials separately. The zero value of Authorized also has UID 0. The claim that only Authorize can construct it is stronger than the Go type ensures. The contract does not bind the returned UID to the input.

**Missing rules.** Include credential provenance and successful lookup in the admission predicate. Require a valid witness for dispatch, bind it to the accepted connection and prove the result UID. Extend coverage to [go/internal/cockpitapi/server.go lines 409–435](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cockpitapi/server.go#L409-L435) and [go/internal/cockpitapi/server.go lines 464–497](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cockpitapi/server.go#L464-L497). Test failed peer lookup, missing context, expired or wrong-job capabilities, completed-plan reboot scope and unlisted commands. Rejection must precede any privileged action.

### 6. Argument confidentiality is conditional — documented assumption

[go/internal/cmdexec/cmdexec.go lines 139–155](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cmdexec/cmdexec.go#L139-L155) supplies public-command facts through bodiless ghost declarations at [go/internal/cmdexec/cmdexec.go lines 681–715](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cmdexec/cmdexec.go#L681-L715). @docs/development/gobra-requirements.md:104 and @docs/development/gobra-requirements.md:440 describe A-11. Removing the assumption in [scripts/gobra-check.sh lines 499–502](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L499-L502) establishes dependence on it.

**Missing rule.** Require a public provenance witness at construction and preserve it through dispatch. Until then, label EXEC-04 conditional at every summary. Inventory conversions to public strings, arguments, logging and environment values. Add a negative control at a caller that must reject a synthetic high value before the runner assumption. Check the no-secret invariant in [docs/development/invariants.md lines 41–47](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L41-L47).

### 7. Terminal restoration errors are discarded — confirmed implementation mismatch

[go/internal/lineio/lineio.go lines 113–147](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/lineio/lineio.go#L113-L147) defers restoration but ignores its result. [go/verification/stubs-fs/golang.org/x/sys/unix/unix.gobra lines 130–135](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/verification/stubs-fs/golang.org/x/sys/unix/unix.gobra#L130-L135) models no terminal state. LINE-04 in [docs/development/gobra-requirements.md lines 90–93](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/gobra-requirements.md#L90-L93) promises restoration on every return after disabling echo.

**Fix and test.** Distinguish attempting restoration from successful restoration. Surface a failed restore, wipe any secret that cannot be returned safely, and preserve the original read error. Extend [go/internal/lineio/lineio_test.go lines 54–76](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/lineio/lineio_test.go#L54-L76) with injected restore failure and read failure. Require a negative control for omitted restoration and a state predicate linking the saved settings to the same terminal.

## P2 — Security-critical integration and recovery

### 8. Process success and secret delivery have different meanings — confirmed behavior and proof gap

[go/internal/secret/sink.go lines 123–134](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/secret/sink.go#L123-L134) returns write and close errors. [go/internal/cmdexec/cmdexec.go lines 532–573](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cmdexec/cmdexec.go#L532-L573) discards the feeder result. [go/internal/cmdexec/cmdexec_test.go lines 14–33](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cmdexec/cmdexec_test.go#L14-L33) deliberately accepts successful child exit with unread input. This is intentional for generic commands. [go/internal/cmdexec/cmdexec.go lines 739–749](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cmdexec/cmdexec.go#L739-L749) uses the same runner for secret installation. A zero exit alone gives no independent evidence of exact delivery.

**Missing rules.** Preserve generic exit semantics. Define explicit delivery requirements for installation and publishing. Track start success, non-nil pipe endpoints, feeder completion, closure, cancellation and valid process-group identity before signaling. [go/verification/stubs-fs/os/os.gobra lines 129–130](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/verification/stubs-fs/os/os.gobra#L129-L130) gives no pipe success guarantees. Test early successful exit, partial input, failed start and cancellation with synthetic bytes. Check installed content and permissions independently. A completed pipe write alone does not establish consumption.

### 9. Restore verification and extraction use separate opens — evidence gap

[go/internal/nasstate/manifest.go lines 149–176](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/nasstate/manifest.go#L149-L176) closes the first archive and retains its path and checked manifest. [go/internal/nasstate/manifest.go lines 277–306](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/nasstate/manifest.go#L277-L306) extracts by path and then compares payload digests and layout against the original manifest. Those checks are meaningful safeguards. The type alone cannot guarantee that extraction read the same file.

**Missing rule.** Bind extraction to a stable archive or explicitly model the second read as untrusted until all checks pass. Test replacement between phases, mismatched layout, missing captured entries and interruption. Require no live-state changes before acceptance and cleanup of rejected staging. The nasstate orchestration package has no Gobra job.

### 10. Rollback needs observable recovery postconditions — proof gap

[go/internal/txn/txn.go lines 662–688](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/txn/txn.go#L662-L688) stops consumers and checks previous-tree safety before restoration. [go/internal/txn/txn.go lines 727–751](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/txn/txn.go#L727-L751) preserves commit state and rejects post-commit rollback. Its result contract does not say which trees remain, whether consumers can restart, or what the caller must report after a failed removal.

**Missing rule.** Track surviving recovery material and confirmed stop state through failures. Connect incomplete rollback to the required exit 125 at the command boundary under [docs/development/invariants.md lines 51–52](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L51-L52). Inject stop, remove, move and restart failures separately. Check retained paths, no premature restart and the final exit status.

### 11. Unlock admission spans multiple observations — evidence gap

[go/internal/unlockapi/server.go lines 513–567](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/unlockapi/server.go#L513-L567) checks authorization, reads the request, observes setup and lock state, then acquires a throttle slot. The assertion records earlier observations. A second request could have observed locked state before an earlier activation completed and acquire the slot after release. Concurrent activation was not demonstrated.

**Missing rule.** Revalidate admission under the slot or prove repeated activation harmless. Test two synchronized requests spanning completion, a disconnected browser, rejected origins, duplicate identity headers, cooldown and release on all outcomes. Extend [go/internal/unlockapi/unlockapi_test.go lines 18–51](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/unlockapi/unlockapi_test.go#L18-L51) beyond throttle primitives. Verify the locked front door and session invalidation separately against [docs/development/invariants.md lines 18–26](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L18-L26).

### 12. Identity approvals and rendered routes need end-to-end checks — evidence gaps

[go/internal/identity/client.go lines 480–518](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/identity/client.go#L480-L518) consumes approvals for a specific operation and derives the account URL from the target. The patch is a separate argument. Preserve the existing approval and freshness tests. Check that policy-sensitive body fields match the approved transition, including last enabled explicit administrator protection. Verify method, target, body and one-time consumption together with a recording transport. Include stale decisions and retries. This review did not establish an unauthorized mutation.

[go/cmd/nas-v2/caddy.go lines 167–235](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-v2/caddy.go#L167-L235) connects route policy to rendering outside the selected Gobra files. Check the final adapted configuration for identity header removal before forward-auth, capability matching, reserved Cockpit paths, socket ownership and locked-boot route restrictions. Test both accepted and refused routes through the VM. See [docs/development/invariants.md lines 28–39](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L28-L39).

### 13. Input consumption and EOF — proof gap

[go/internal/lineio/lineio.go lines 43–99](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/lineio/lineio.go#L43-L99) preserves memory and specifies the EOF helper. The public ExpectEOF method has no equivalent result contract. [go/verification/stubs-fs/os/os.gobra lines 61–65](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/verification/stubs-fs/os/os.gobra#L61-L65) bounds byte counts without describing stream position. [go/internal/lineio/lineio.go lines 190–210](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/lineio/lineio.go#L190-L210) bounds outer iterations, while ReadByte may retry zero-progress reads.

**Missing rule.** Model remaining input, consumption on success and the progress assumption. Distinguish parser iterations from underlying reads. Test extra bytes at the public boundary, empty input, maximum length, interrupted reads and repeated zero progress. Mutate the public EOF call independently of its helper.

## P2 — Proof coverage and CI maintenance

### 14. Negative controls account for files rather than individual claims — confirmed harness limitation

[scripts/gobra-check.sh lines 406–448](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L406-L448) and [tests/test_go_tooling.py lines 251–271](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/tests/test_go_tooling.py#L251-L271) count one mutation per source containing a line-style ensures annotation. Block contracts, predicates and additional obligations in the same file are not independently required. The diagnostic class and assertion text can match different parts of the log.

**Fix and test.** Map each security requirement to its function, obligation and expected diagnostic. Parse one diagnostic at a time. Reject a missing obligation, unrelated error with matching source text, timeout, or absent mutation. Preserve the current unchanged-source and single-error checks.

### 15. Header coverage can shrink — confirmed enforcement gap

[tests/test_go_tooling.py lines 181–215](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/tests/test_go_tooling.py#L181-L215) protects selected V2 files. The general scan skips unmarked files in header-only jobs. Pin the minimum approved selection for every partial job and reject unexpected input filters. At the audited revision the selections were as follows.

| Job | Selected production files |
| --- | --- |
| [go/cmd/nas-v2/gobra.json lines 1–3](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-v2/gobra.json#L1-L3) | cleanup.go, comparison.go, exec_runner.go |
| [go/cmd/nas-unlock-api/gobra.json lines 1–2](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/cmd/nas-unlock-api/gobra.json#L1-L2) | main.go, policy.go |
| [go/internal/cockpitapi/gobra.json lines 1–2](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/cockpitapi/gobra.json#L1-L2) | auth.go, ids.go |

Test deletion of a header and movement of a protected function into an excluded file. Review new privileged packages against the scope inventory. Job and control lists can agree even when a package disappears from both.

### 16. Cache dependency discovery is approximate — latent invalidation risk

[scripts/gobra-check.sh lines 58–85](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L58-L85) uses a hard-coded module path and text matching for double-quoted imports. It hashes Go source, job configuration, the verification tree, module configuration and runner. Raw-string imports and package-local Gobra specifications are outside parts of that model. [scripts/gobra-check.sh lines 211–245](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/gobra-check.sh#L211-L245) checks markers before resolving the automatic runtime. Native verifier identity is not independently hashed.

**Fix and test.** Use parsed dependencies or hash the complete relevant source tree. Fail on dependency enumeration errors. Test transitive edits, raw imports, local specifications, runtime changes and stubs. CI pins Docker in [scripts/ci-qualification.sh lines 134–140](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/scripts/ci-qualification.sh#L134-L140) and skips scheduled restoration in [.github/workflows/ci.yml lines 226–248](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/.github/workflows/ci.yml#L226-L248). No stale CI verdict was observed.

### 17. Consistency checks and trust inventory — evidence gap

[go/gobra-mod.json lines 1–16](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/gobra-mod.json#L1-L16) defaults consistency checking off. Of 37 jobs, 21 explicitly enable it. [tests/test_go_tooling.py lines 210–213](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/tests/test_go_tooling.py#L210-L213) explicitly protects two. [docs/development/gobra-requirements.md lines 465–476](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/gobra-requirements.md#L465-L476) records limitations. [go/internal/stateio/authority.go lines 85–95](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/go/internal/stateio/authority.go#L85-L95) assumes a non-nil Linux Stat_t and inhales access before a direct assertion. This assumption is documented in [docs/development/gobra-requirements.md lines 428–440](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/gobra-requirements.md#L428-L440).

**Fix and test.** Protect all enabled jobs from regression. Track exceptions with a reason and a reproducible probe. Compare trusted wrappers, semantic ghost declarations, assumptions, inhaled permissions and declassifications with the trust inventory. Prefer checked metadata conversion and test nil, typed-nil and unexpected metadata. Compare stub constants and supported platform behavior against the target Go dependencies. Keep overflow exclusions explicit and test arithmetic boundaries independently.

## Additional release checks

These are invariant-driven review targets. They are not findings that the implementation lacks every listed check.

| Boundary | Required independent evidence |
| --- | --- |
| [docs/development/invariants.md lines 43–46](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L43-L46) | Setup completion removes the journal verifier, activation retires bootstrap credentials and only permitted runtime credentials remain after reboot. Inspect permissions and locations without recording secret bytes. |
| [docs/development/invariants.md lines 35–39](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L35-L39) | Inspect effective listeners, Unix socket access, loopback policy and network isolation in a VM from allowed and disallowed identities. |
| [docs/development/invariants.md lines 57–63](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L57-L63) | Reject wrong dataset or mountpoint before starting consumers. Require safety snapshot creation before restore. Check backup staging confinement and cleanup after partial preparation. |
| [docs/development/invariants.md lines 69–73](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L69-L73) | Preserve local recovery independence, retained user data and explicit destructive installation opt-in. |

## Validation record

The review used Git objects and a disposable archive. It checked job counts, selected headers, consistency settings, shard enumeration and scheduler failure handling. The pinned image, separate negative jobs, targeted diagnostic checks, scheduled uncached runs and aggregate qualification gate at [.github/workflows/ci.yml lines 478–497](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/.github/workflows/ci.yml#L478-L497) are useful controls to preserve.

Gobra, the full test suites and QEMU were not run. No application files or workflow settings were changed. The recommended proof changes and integration tests remain proposed work. Follow [docs/development/invariants.md lines 65–67](https://github.com/TheDirepack/Nix-nas/blob/102c1f6bfc1fa03c5a24e46bef7be1c83e49acdb/docs/development/invariants.md#L65-L67) for behavioral and release qualification.
