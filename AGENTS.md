# Coding-agent guide

Use this as the compact handoff for making changes. Current requirements live in code, tests, and the documents linked below; historical release notes do not define desired behavior.

## Read in this order

1. [`docs/development/README.md`](docs/development/README.md) — repository shape and workflow.
2. [`docs/development/invariants.md`](docs/development/invariants.md) — authority, security, storage, and recovery rules that must not drift.
3. [`docs/development/architecture.md`](docs/development/architecture.md) — control-plane boundaries and data flow.
4. [`docs/development/code-map.md`](docs/development/code-map.md) — where each subsystem lives.
5. The tests covering the subsystem you intend to change.
6. [`docs/development/known-risks.md`](docs/development/known-risks.md) when touching setup, identity, secrets, state restore, updates, or other multi-step privileged workflows.

## Quality gates

```bash
./scripts/preflight.sh
./scripts/run-unit-tests.py --quiet
node --test tests/js/*.test.mjs
go -C go vet ./... && go -C go test ./...
nix develop .#qemu-test -c ./scripts/qemu-test.sh all
```

The last command needs Linux, Nix, KVM and the network. [`docs/development/testing.md`](docs/development/testing.md) describes the focused checks and when to write a proof, a test or a fuzz target.

> **Host without Nix:** the developer host has no usable Nix. Do not retry it. Use `scripts/vm-dev.sh` and `scripts/vm-pytest.sh`, which run Nix inside a VM, or a `nixos/nix` container for evaluation and builds.

## Change rules

- Preserve the authority boundaries in `docs/development/invariants.md`.
- Prefer an existing registry, schema, command, or upstream UI over creating another source of truth.
- Add behavioral coverage before changing authorization, storage, secrets, or root-privileged paths.
- Keep generated/runtime state, credentials, VM disks, and local installation configuration out of the repository.
- Put operator instructions in `docs/src/` and implementation guidance in `docs/development/`.
- Record stable external dependency constraints in `docs/development/dependencies.md`; do not add release-by-release prose beside executable code.
- Run `./scripts/preflight.sh` before packaging.

## Comment policy

Comments are for constraints that are not obvious from names, types, or control flow: security boundaries, concurrency rules, kernel behavior, upstream compatibility, or generated-file requirements. Keep them local and concise.

Do not use comments to narrate code, preserve review history, list rejected alternatives, or duplicate architecture documentation. Keep machine directives such as shebangs, `noqa`, schema hints, and Renovate annotations intact.

## Releases

`VERSION` is the only source of the version. Every published change of code, Nix, scripts, UI, tests or release tooling needs a new one; documentation does not. After a change of a frontend source or of the version, rebuild and commit both `dist` directories. See [`docs/development/releases.md`](docs/development/releases.md).
