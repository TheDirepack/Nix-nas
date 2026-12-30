# Development guide

This directory documents how the appliance is built and validated. It is intentionally separate from `docs/src/`, which is written for the person operating an installed NAS.

## Start here

- [Invariants](invariants.md): rules that every change must keep.
- [Architecture](architecture.md): components, trust boundaries and data flow.
- [Code map](code-map.md): where a change belongs.
- [Application presets](presets.md): how to add one.
- [Managed Services V2 specification](managed-services-v2-spec.md): the contract for applications.
- [Testing](testing.md) and [QEMU and installer tests](vm-testing.md); [CI pipeline and caches](../../.github/CI_CACHE_POLICY.md).
- [Gobra requirements](gobra-requirements.md): what is proved and what is trusted.
- [Locks](locks.md): their order, how a nested command proves its parent, and the exceptions.
- [Known risks](known-risks.md): failure boundaries that are still open.
- [Dependency policy](dependencies.md).
- [Releases](releases.md), the [checklist for an install-ready release](release-checklist.md), and [external validation](external-validation.md) on real hardware.
- [Operator command index](../operator/operations.md) (CLI cheat sheet) and [Recovery runbook](../operator/recovery.md).
- [ADR-0001: Authentik-only browser access](adr-0001-authentik-only-browser-access.md), [ADR-0002: NVIDIA CDI device names](adr-0002-nvidia-cdi-device-names.md), [ADR-0003: Nix builds the frontend bundles](adr-0003-frontend-bundles-built-by-nix.md), [ADR-0004: Names and package boundaries](adr-0004-names-and-package-boundaries.md), [ADR-0005: packages of the application control plane](adr-0005-application-packages.md), [ADR-0006: pools are described by capability](adr-0006-storage-backends.md), [ADR-0007: Hangar runs the backups](adr-0007-hangar.md) and [ADR-0008: applications declare their sign-in](adr-0008-application-sign-in.md).
- [Design system](../../.interface-design/system.md) of the Cockpit page.

## Repository shape

```text
modules/       NixOS options, implementation fragments, internal registries
services/      policy data shared between processes: identity headers and shared Caddy rules
go/            the control plane: every nas-* command and its proofs
cockpit/       Cockpit page (React, PatternFly)
setup/         first-start wizard and example setup files
web/           unlock page and the notice of a locked NAS
schemas/       JSON schemas; managed-services-v3.schema.json is the V2 contract
scripts/       validation, packaging, update, and VM tooling
tests/         unit, contract, browser, NixOS, and guest tests
docs/src/      deployed operator manual
docs/operator/ long-form recovery/operations runbooks
docs/development/ maintainer architecture and validation material
```

## Normal workflow

1. Identify the owning subsystem in [code-map.md](code-map.md).
2. Check [invariants.md](invariants.md) before changing an authority or privilege boundary.
3. Add the behavior/failure test that should protect the change.
4. Make the smallest coherent implementation change.
5. Update the operator manual when a user-visible workflow, default, or recovery path changes.
6. Run `./scripts/preflight.sh` and the focused tests.
7. Run the Nix/QEMU tiers required by [testing.md](testing.md).

## Documentation policy

Keep one current explanation of each concern:

- `README.md`: product overview and first-install entry point.
- `CONTRIBUTING.md`: contributor workflow and quality expectations.
- `AGENTS.md`: compact coding-agent handoff.
- `docs/src/`: installed operator/user manual.
- `docs/operator/`: detailed repository runbooks for recovery and command-oriented operation.
- `docs/development/`: architecture, risks, code map, dependency policy, validation, and release evidence.
- `CHANGELOG.md`: user-visible changes by release.

Delete a plan, an audit or a review when its work is done. Git keeps it.

Comments follow the policy in [AGENTS.md](../../AGENTS.md#comment-policy).
