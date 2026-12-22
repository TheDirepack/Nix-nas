# Implementation language architecture

**Code baseline:** [99143764cf65dc72121f81db666bb14649030057](https://github.com/TheDirepack/Nix-nas/tree/99143764cf65dc72121f81db666bb14649030057), version 0.1.26. Derived from tracked executable sources, annotations and configuration, not design documentation. [Architecture model](architecture-model.md) · [State-machine atlas](state-machine-model.md).

## Layer and language graph

```mermaid
flowchart TB
    nix["Nix · host composition and service definitions"]
    shell["Shell · wrappers, update and native activation glue"]
    go["Go · privileged control plane and CLI commands"]
    py["Python · Authentik in-process blueprint importer"]
    native["Native packages · systemd, Caddy, Authentik, ZFS, Podman, libvirt"]
    js["JavaScript + JSX · Cockpit and setup wizard, unlock JS"]
    html["HTML/CSS · static and React presentation"]
    data["JSON/YAML · schema, desired state and policy registries"]
    gobra["Gobra · annotated Go and .gobra trusted models"]
    tests["Python/Go/JS/Shell/Nix · tests, CI and VM tooling"]
    nix -->|"build and pin wrappers/scripts"| shell
    nix -->|"buildGoModule"| go
    nix -->|"declare host units and packages"| native
    shell -->|"invoke binaries"| go
    shell -->|"systemctl / nixos-rebuild / ZFS"| native
    js -->|"Cockpit spawn / HTTP APIs"| go
    html -->|"browser UI"| js
    data -->|"validate and compile"| go
    go -->|"generate config / invoke / reconcile"| native
    nix -->|"ak shell blueprint script"| py
    py -->|"Authentik application database"| native
    gobra -->|"verify selected contracts"| go
    tests -->|"unit and black-box"| go
    tests -->|"VM and native qualification"| native
```


### Component ownership

- Nix packages Go binaries and supplies pinned runtime config and wrappers; Go is not the NixOS platform language. [`modules/nas/internal/secret-tools.nix:21`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix#L21).
- Go managed-service control and session adapter. [`modules/nas/internal/secret-tools.nix:45`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/secret-tools.nix#L45).
- Go first-run orchestration and account tools. [`modules/nas/internal/account-tools.nix:68`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/internal/account-tools.nix#L68).
- Go browser setup and unlock APIs, behind Nix-declared Unix sockets. [`modules/nas/config/application-services.nix:273`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/application-services.nix#L273).
- Go operations, state, identities, secrets, KeePass, ZFS, doctor, backup and managed services. [`go/go.mod:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/go.mod#L1).
- React/JSX cockpit UI, built to generated JavaScript. [`cockpit/build.js:92`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/cockpit/build.js#L92).
- React/JSX first-run wizard, built to generated JavaScript. [`setup/first-run-wizard/build.js:78`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/setup/first-run-wizard/build.js#L78).
- Vanilla JavaScript browser unlock. [`web/unlock/unlock.js:33`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/web/unlock/unlock.js#L33).
- Python runtime Authentik blueprint importer executed with ak shell (not the main control plane). [`modules/nas/config/managed-services-authentik-blueprint.nix:58`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/modules/nas/config/managed-services-authentik-blueprint.nix#L58).
- Bash appliance update workflow. [`scripts/update-nas.sh:657`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/update-nas.sh#L657).
- Gobra annotations in Go plus trusted verification model stubs. [`go/gobra-mod.json:6`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/gobra-mod.json#L6).
- Python / shell / Nix / JavaScript CI and VM tests including browser automation. [`scripts/ci-qualification.sh:134`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/scripts/ci-qualification.sh#L134).

### Go executable inventory

- `nas-alertmanager-ntfy-config` — 1 non-test Go files; [`go/cmd/nas-alertmanager-ntfy-config/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-alertmanager-ntfy-config/main.go#L1).
- `nas-backup-status` — 1 non-test Go files; [`go/cmd/nas-backup-status/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-backup-status/main.go#L1).
- `nas-cockpit-api` — 3 non-test Go files; [`go/cmd/nas-cockpit-api/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-cockpit-api/main.go#L1).
- `nas-doctor` — 1 non-test Go files; [`go/cmd/nas-doctor/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-doctor/main.go#L1).
- `nas-identity-sync` — 2 non-test Go files; [`go/cmd/nas-identity-sync/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-identity-sync/main.go#L1).
- `nas-keepass-setup` — 1 non-test Go files; [`go/cmd/nas-keepass-setup/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-keepass-setup/main.go#L1).
- `nas-operation-run` — 2 non-test Go files; [`go/cmd/nas-operation-run/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-operation-run/main.go#L1).
- `nas-secrets` — 2 non-test Go files; [`go/cmd/nas-secrets/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-secrets/main.go#L1).
- `nas-setup` — 1 non-test Go files; [`go/cmd/nas-setup/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup/main.go#L1).
- `nas-setup-storage` — 2 non-test Go files; [`go/cmd/nas-setup-storage/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-setup-storage/main.go#L1).
- `nas-state` — 1 non-test Go files; [`go/cmd/nas-state/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-state/main.go#L1).
- `nas-unlock-api` — 3 non-test Go files; [`go/cmd/nas-unlock-api/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-unlock-api/main.go#L1).
- `nas-v2` — 43 non-test Go files; [`go/cmd/nas-v2/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-v2/main.go#L1).
- `nas-zfs` — 3 non-test Go files; [`go/cmd/nas-zfs/main.go:1`](https://github.com/TheDirepack/Nix-nas/blob/99143764cf65dc72121f81db666bb14649030057/go/cmd/nas-zfs/main.go#L1).

## Tracked file inventory

Counts are tracked file suffixes, not lines of code or percent of runtime. Roles are path-based; implementation/config includes declarative source and data, and some maintenance configuration. Generated JS bundles count separately. Inline shell embedded in Nix and native dependencies do not appear as separate first-party files. Documentation, assets, fonts, package locks with nonlisted suffixes, patches and external dependency sources are not counted here.

- **Go — 366 files:** implementation / config: 229, test / fixture: 137.
- **Python — 242 files:** implementation / config: 1, tooling / CI: 27, test / fixture: 214.
- **Nix — 90 files:** implementation / config: 59, test / fixture: 31.
- **Gobra stubs — 68 files:** verification stubs: 68.
- **JSON — 66 files:** tooling / CI: 2, generated bundle: 3, implementation / config: 51, test / fixture: 10.
- **JavaScript/JSX — 61 files:** tooling / CI: 6, generated bundle: 2, test / fixture: 23, implementation / config: 30.
- **Shell — 45 files:** tooling / CI: 31, implementation / config: 1, test / fixture: 13.
- **YAML — 15 files:** tooling / CI: 4, implementation / config: 7, test / fixture: 4.
- **HTML — 6 files:** generated bundle: 2, implementation / config: 4.
- **CSS/SCSS — 5 files:** generated bundle: 2, implementation / config: 3.
- **TOML — 2 files:** implementation / config: 2.
- **Config — 2 files:** implementation / config: 1, tooling / CI: 1.
- **Caddyfile — 1 files:** implementation / config: 1.
- **Bats/Shell — 1 files:** test / fixture: 1.
- **C — 1 files:** test / fixture: 1.
- **Java — 1 files:** test / fixture: 1.
- **Expect/Tcl — 1 files:** test / fixture: 1.

Python is predominantly test/CI/release tooling, but the blueprint importer is an actual runtime exception. C and Java files are test fixtures, not the production backend. JSON/YAML are configuration/data languages; Gobra annotations are specifications, not a separate production executable.
