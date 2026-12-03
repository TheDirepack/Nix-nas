# Managed Services V2 Go port

Build one Linux Go executable for the Managed Services V2 control plane. V2 uses the V3 document schema. The [V2 specification](managed-services-v2-spec.md) and [invariants](invariants.md) define the behavior of the port.

## Executable and authority

Use `nas-v2 <command>` for direct invocation and a fixed basename table for Nix-installed applet links where callers need distinct entry points. Dispatch selects a handler before opening input or initializing runtime dependencies. Nix pins the executable and tool paths and grants each caller only its intended entry point and arguments. In particular, a sudo or Cockpit allow-list entry for one applet must never authorize an arbitrary subcommand of the binary. The installed reconciler calls `internal/v2apply` within its own desired-state lock lifetime.

Keep the checked-in V3 JSON Schema and `/var/lib/nas-control/services.yaml` as the structural contract and mutable authority. Hash the exact YAML bytes for revisions and perform the compare-and-swap under the existing authority flock. Keep Nix's seed-once behavior, ownership, units, sandboxes, timers, listeners, and rollback orchestration. Caddy and Authentik continue to enforce browser policy. Systemd and the other native runtimes continue to own workload execution.

Port current V2 V3 behavior, including Compose import and comment-preserving mode edits. Historical document migrations and old CLI compatibility aliases are outside this port. Update active callers in the same change that switches an entry point. The rest of the appliance remains outside the port except for V2 call sites in Cockpit, diagnostics, state restore, setup, and packaging.

The multicall binary owns the compiler, desired-state editor and control surface, generation transactions, runtime projections and reconciliation, Compose import, and backup preparation, cleanup, and restore verification. The [code map](code-map.md) lists the implementations and test suites. Python references kept under `tests/` provide parity and fault-injection fixtures.

Use `go.yaml.in/yaml/v3` for YAML nodes and `github.com/santhosh-tekuri/jsonschema/v6` for Draft 2020-12 validation. Qualify comment and anchor behavior for editor round trips, the real seed and reference documents, and limits before alias expansion. Use the checked-in schema at runtime. Update the Nix vendor hash with the Go module lock. Keep backup verification on the Nix-pinned `sqlite3 -readonly` CLI.

## Verification

Start with the pinned [Gobra runner](testing.md#gobra-verification). Verify annotated production functions. Keep parsing libraries, local filesystem operations, subprocess execution, and remote service behavior behind small interfaces with explicit assumptions. Use behavioral tests for the assumptions about real tools and the filesystem.

CI verifies the production contracts in `internal/v2request`, including operation selection, systemd unit operands, session instance names, unpublished install selection, directive values, and rollback claims. JSON decoding, filesystem transactions, and native tool behavior still rely on implementation checks and behavioral tests.

| Boundary | Gobra obligation | Behavioral evidence |
|---|---|---|
| Ingress and dispatch | Unknown applets fail closed. A successful worker selection identifies exactly one operation. Bounded traversal consumes a decreasing budget before descending or expanding an alias. | CLI tests, malformed inputs, the YAML graph corpus, and tests that rejected requests produce zero adapter calls. |
| Policy | Accepted managed paths remain within their declared roots. Dependency order respects every edge. The reserved Cockpit path/socket is available only to the platform route and approved capability. Identity projections retain required capability checks and contain no human grants. | Symlink and malformed path tests, seed comparison, Caddy validation, and browser tests for spoofed headers, adjacent paths, and missing capabilities. |
| Native adapters | Authentik deletions, firewall changes, and systemd operations stay within V2-owned objects. Generated commands carry validated arguments and secret references. Backup state is persisted before mutating a native authority, and cleanup stays within its staging root. | Check generated inputs with the native tools and exercise stale manifests, readiness deadlines, disabled services, and interrupted backup preparation. |
| Desired state | Mutation requires ownership of the authority lock and the expected current revision. Failure before replacement leaves the previous document selected. | Two competing writers, failed validation and filesystem operations, and revision checks against exact bytes. |
| Apply and publication | A candidate becomes current only after successful projection validation and read-back. Failed unpublished work cannot replace current. Handled direct-output rollback restores earlier entries in reverse order or reports retained recovery material. | Inject failures across stage, apply, verify, publish, and rollback. Exercise interruption, subsequent reconcile, and a newer edit racing the rollback guard in QEMU. |

During the cutover, Gobra rejected mutations that accepted an overlong session name, used rename to install an unpublished file, admitted a leading hyphen in a systemd operand, or claimed a rollback with a different command. A passing job covers the assertions in that job under its listed assumptions. Installed authorization and recovery require the relevant NixOS, browser, and VM tests as well.
