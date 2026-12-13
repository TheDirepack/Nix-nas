# Managed Services V2 Go port

> Staged extraction: this document records the integration target of #285. The current split includes compiler, request guards, and projections; lifecycle/installed cutover and verification evidence are not yet qualified.

Build one Linux Go executable for the Managed Services V2 control plane. V2 uses the V3 document schema. The [V2 specification](managed-services-v2-spec.md) and [invariants](invariants.md) define the behavior of the port.

## Executable and authority

Use `nas-v2 <command>` for direct invocation and a fixed basename table for Nix-installed applet links where callers need distinct entry points. Dispatch selects a handler before opening input or initializing runtime dependencies. Nix pins the executable and tool paths and grants each caller only its intended entry point and arguments. In particular, a sudo or Cockpit allow-list entry for one applet must never authorize an arbitrary subcommand of the binary. The installed reconciler calls `internal/v2apply` within its own desired-state lock lifetime.

Keep the checked-in V3 JSON Schema and `/var/lib/nas-control/services.yaml` as the structural contract and mutable authority. Hash the exact YAML bytes for revisions and perform the compare-and-swap under the existing authority flock. Keep Nix's seed-once behavior, ownership, units, sandboxes, timers, listeners, and rollback orchestration. Caddy and Authentik continue to enforce browser policy. Systemd and the other native runtimes continue to own workload execution.

Port current V2 V3 behavior, including Compose import and comment-preserving mode edits. Historical document migrations and old CLI compatibility aliases are outside this port. Update active callers in the same change that switches an entry point. The rest of the appliance remains outside the port except for V2 call sites in Cockpit, diagnostics, state restore, setup, and packaging.

The multicall binary owns the compiler, desired-state editor and control surface, generation transactions, runtime projections and reconciliation, Compose import, and backup preparation, cleanup, and restore verification. The [code map](code-map.md) lists the implementations and test suites. Native Go tests cover CLI dispatch, Compose import, GPU and session projections, backup execution, network policy, and systemd rollback. Python integration fixtures invoke the Go binary. The compiler reference and selected apply fault-injection fixtures still exercise Python-specific oracles and setup. The private apply fixture worker exists only in the Go test executable.

Use `go.yaml.in/yaml/v3` for YAML nodes and `github.com/santhosh-tekuri/jsonschema/v6` for Draft 2020-12 validation. Qualify comment and anchor behavior for editor round trips, the real seed and reference documents, and limits before alias expansion. Use the checked-in schema at runtime. Update the Nix vendor hash with the Go module lock. Keep backup verification on the Nix-pinned `sqlite3 -readonly` CLI.

## Verification

Start with the pinned [Gobra runner](testing.md#gobra-verification). Verify annotated production functions. Keep parsing libraries, local filesystem operations, subprocess execution, and remote service behavior behind small interfaces with explicit assumptions. Use behavioral tests for the assumptions about real tools and the filesystem.

CI uses Gobra to prove the annotated Go predicates for every input in their stated domain. The appliance tests exercise how callers use those predicates and how native tools and filesystems behave.

| Boundary | Proved by Gobra | Tested or open |
|---|---|---|
| Input guards | The accepted and rejected inputs for session names, directive bytes, and systemd operands, and the YAML traversal counter | Alias, depth, compiler, and CLI tests. The counter starts after YAML decoding and measures traversal visits, including alias expansion. Decoder internals and merge-copy work remain outside the proof. |
| Managed policy | Cockpit route admission and the shape of names inside the firewall and Authentik namespaces | Caddy and browser authorization tests, mutation planning, and native runtime tests. Reserved namespaces and the root-owned previous manifest are trusted. Full route construction and object ownership remain open. |
| Rollback | The claim transitions an armed, matching record or creates a claim for a pinned recovery invocation when the record is absent. Execution requires a claim and successful persistence. | Filesystem locking, exact command comparison, and the durable record are checked at the call site. A failed claim write and competing recovery invocations have regression tests. The proof assumes root-owned guard state and the pinned timer and recovery callers. |
| Desired state | Exact digest comparison between a compiled snapshot and the current authority | CAS replacement through the control command uses the expected revision and the authority lock. Offline editor operations can omit the revision. Filesystem replacement and lock lifetime are covered by tests and remain open as proof obligations. |
| Generation | Unpublished installation can only add files. The authority digest must match before the installed apply path selects the candidate. | The reconciler holds the authority lock from snapshot read through publication. Projection validation, read-back, sealing, and selection ordering have behavioral coverage. An error after rename can leave the candidate visible with uncertain crash durability. The end-to-end filesystem proof remains open. |
| Backup | | Native reservation is persisted before native process execution. Staging setup, cleanup containment, and recovery use behavioral tests. |

Keep the recovery and generation fault tests alongside the contracts. Installed authorization and workflow behavior also require the NixOS, browser, and VM checks.
