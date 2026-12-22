# Development guide

This directory documents how the appliance is built and validated. It is intentionally separate from `docs/src/`, which is written for the person operating an installed NAS.

## Start here

- [Managed Services V2 specification](managed-services-v2-spec.md) — the V2 application-definition and provisioning contract.
- [Managed Services V2 Go port](managed-services-v2-go-port.md) — multicall layout and verification gates.
- [Architecture](architecture.md) — major components, trust boundaries, and data flow.
- [As-built architecture snapshot](architecture-model.md) and [later-change overlay](architecture-current-changes.md) — source-linked historical models and changes since their baseline.
- [Non-negotiable invariants](invariants.md) — rules that code and configuration must preserve.
- [Code map](code-map.md) — where a change belongs.
- [Testing and validation](testing.md) — local, NixOS, VM, browser, and hardware validation.
- [Testing work list](testing-worklist.md) — installed custom-app qualification and remaining workload/failure coverage.
- [Known risks](known-risks.md) — unresolved multi-step failure boundaries and recovery expectations.
- [State bundle scope](state-bundle-scope.md) — boundary between small control-configuration bundles and Restic/ZFS/native application recovery.
- [ADR-0001: Authentik-only browser access](adr-0001-authentik-only-browser-access.md) — browser authentication and recovery boundary.
- [ADR-0002: Keep index and UUID NVIDIA CDI device names](adr-0002-nvidia-cdi-device-names.md) — GPU CDI naming, probe preference, and quantity identity.
- [Dependency policy](dependencies.md) — immutable-input and upstream-update constraints.
- [Manually triggered source releases](automated-releases.md) — explicit operator dispatch, exact-main-CI qualification, release-only version stamping, Diceware bootstrap credentials, and safe reruns.
- [Release qualification checklist](release-checklist.md) — evidence required before an install-ready designation.
- [First release scope](release-scope.md) — GUI-first appliance acceptance and explicit qualification boundaries.
- [Design system](../../.interface-design/system.md) — Cockpit UI direction, PatternFly authority, and component rules.

Historical context lives in [decision history](history.md). Release-specific implementation records are evidence, not design documents.

## Repository shape

```text
modules/       NixOS options, implementation fragments, internal registries
services/      cross-process policy data (identity headers, Caddy probe policy); Go owns the control plane
go/            Cockpit CLI dispatch and KeePass activation, unlock API, and setup helper
cockpit/       React/PatternFly Cockpit package (build via `npm --prefix cockpit ci && npm --prefix cockpit run build`)
schemas/       cross-process JSON schemas (V3 at `schemas/managed-services-v3.schema.json`)
scripts/       validation, packaging, update, and VM tooling
tests/         unit, contract, browser, NixOS, and guest tests
./tmp/         local packaging/VM artifacts (inside project, not /tmp; ignored)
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

Do not keep raw audit transcripts, duplicated implementation plans, or stale review prose in active operator documentation.

## Comment policy

Executable comments explain only local constraints that would otherwise be easy to break: security, concurrency, kernel behavior, upstream compatibility, or generated-file semantics. Architecture and rationale belong here; user workflows belong in `docs/src/`.

Useful supporting records:

- [Gobra security audit](gobra-security-audit.md)
- [External validation](external-validation.md)
- [Privileged-service audit](root-service-audit.md)
- [Setup ownership](setup-simplification.md)
- [Headless GUI probe](headless-gui-probe.md): evidence for issue #104, not a V2 feature
- [QEMU and installer validation](vm-testing.md)
- [Artifact naming](artifact-naming.md)
- [Managed Services V2 spec](managed-services-v2-spec.md) is the single V2 authority; historical V2 drafts and superseded bootstrap plans have been removed.
