# Code map

Go tests are beside their package. Python tests in `tests/test_*.py` run the built commands and are named after the command or the subject. The proof requirements of a package are in [gobra-requirements.md](gobra-requirements.md).

## NixOS module (`modules/nas/`)

| Area | Files |
|---|---|
| Public options | `options/*.nix` |
| Checks during evaluation | `config/validation.nix`, `config/install-readiness.nix` |
| Units of the appliance | `config/systemd-services.nix`, `application-services.nix`, `schedules.nix`, `first-start-worker.nix` |
| V2: seed, reconcile, generations, networks, backup | `config/managed-services*.nix`, `internal/v2-tools.nix`, `internal/v2-ports.nix` |
| Proxy and pages of the appliance | `config/reverse-proxy.nix`, `config/caddy-bootstrap.nix`, `internal/caddy-helpers.nix`, `internal/setup-api-routes.nix`, `internal/appliance-pages.nix` |
| Firewall | `config/network-firewall.nix` |
| Storage, snapshots, Restic, replication | `config/storage-monitoring.nix`, `internal/zfs-tools.nix`, `internal/backup-policy.nix` |
| Metrics, alerts, notifications | `config/observability.nix`, `config/alertmanager-ntfy.nix` |
| Vaultwarden sign-in | `config/vaultwarden-identity.nix` |
| Packages of the commands | `internal/*-tools.nix` |

`caddy-bootstrap.nix` chooses what Caddy serves: the first-start pages before setup; Authentik sign-in and `/unlock/` while the secrets are locked, or a static notice when Authentik is down; and the managed configuration after activation.

`internal/default.nix` merges the internal files and refuses duplicate names. Keep a helper local until a second module needs it.

## Commands (`go/cmd/`)

| Command | Packages | Purpose |
|---|---|---|
| `nas-installer` | `installer`, `diskid` | The dialogue of the installer image: choice of the system disk, partitions, `local.nix`, installation |
| `nas-setup`, `nas-setup-storage` | `nassetup`, `setupconfig`, `setupkp` | First start with its journal, pool creation, accounts, KeePass database |
| `nas-secrets` | `nassecrets`, `txn`, `keepass`, `config` | Unlock, stop and replace the secrets, with rollback |
| `nas-unlock-api` | `unlockapi` | Backend of the `/unlock/` page on a Unix socket |
| `nas-zfs` | | Lock and unlock, encrypted datasets, export of the recovery key |
| `nas-identity-sync` | `identity`, `identityplan`, `syncthing` | Accounts and groups in Authentik, users and devices in Syncthing |
| `nas-cockpit-gate` | `cockpitgate` | Stands between Caddy and the root session of Cockpit; ends connections whose sign-in lost its right |
| `nas-cockpit-api` | `cockpitapi` | The only privileged commands of the Cockpit page and of the setup wizard |
| `nas-state` | `nasstate`, `stateio` | Authenticated export, comparison and restore of configuration |
| `nas-backup-status` | `backupstatus` | Where the backup is and how the last runs ended |
| `nas-doctor` | `nasdoctor` | Diagnosis of a running NAS, and the health areas that Cockpit shows |
| `nas-update` | `osupdate` | Build, activation, check and rollback of a new system, with its journal |
| `nas-operation-run` | `oplock`, `opjournal` | The lock and the journal of privileged operations |
| `nas-alertmanager-ntfy-config` | | Configuration of the alert bridge |
| `nas-v2` | `v2spec`, `v2store`, `v2apply`, `v2request` | Managed Services V2, see below |

Packages for all commands: `nascommon`, `naslog` (removes secrets from messages), `privfile` (reads private files), `hostfs` and `syspath` (paths and descriptors), `cmdexec` (starts programs), `secret`, `lineio` and `hardening` (secret input), `outcome` (a change that is in effect although a later step failed).

## Verified rules (`go/internal/*rule`, `v2policy`, `v2service`)

These packages take facts and return a decision. They do no I/O. Another package gathers the facts and acts on the answer. Put a new decision here and a new grammar for input in `inputrule`; do not write a regular expression.

| Package | Decides about |
|---|---|
| `inputrule` | names, numbers, hosts and image references from outside |
| `identityrule` | changes in Authentik and Syncthing |
| `installrule` | the disk that the installer may erase, and the answers that may enter `local.nix` |
| `setuprule`, `firststartrule`, `firstrunrule` | disks, setup steps, resume and recovery |
| `staterule`, `restorerule` | members of a state bundle and its restore |
| `backuprule` | location of the backup repository, names of its snapshots, and what the records prove |
| `healthrule` | whether a unit is in the state it must have, and the health of an area (`unitstate` supplies the facts from systemd) |
| `oplockrule`, `opjournalrule` | which operations may run together, and recovery of the journal |
| `osupdaterule` | steps of a system update, and what an interrupted one permits |
| `firewallrule`, `routerule` | ports of the management plane, the addresses that count as local, and the order and guards of Caddy routes |
| `v2policy`, `v2service` | paths, devices, networks, routes and units of applications |

## Managed Services V2 (`go/cmd/nas-v2/`)

| Files | Purpose |
|---|---|
| `main.go`, `control.go`, `editor*.go` | The names of the binary, the control commands, and edits with a revision |
| `bootstrap.go`, `history.go`, `source_watch.go` | First files, Git history, watched sources |
| `editor_status.go`, `milestones.go` | How far the desired state of each application got |
| `compile.go`, `apply*.go`, `guard.go`, `readiness.go` | Offline compile, apply with rollback, readiness gates |
| `generation.go`, `activation.go`, `cleanup.go` | Generations and their removal |
| `source_admission.go`, `native_validation.go` | What a Quadlet, Compose or VM source may contain |
| `systemd_*.go`, `quadlet_projection.go`, `python_projection.go`, `compose_*.go`, `libvirt*.go`, `session*.go` | One runtime each |
| `network_projection.go`, `podman_network.go`, `firewall.go`, `firewall_store.go`, `nmstate.go`, `platform_probe.go` | Networks, firewall and devices |
| `caddy.go`, `portal.go`, `blueprint*.go` | Routes, start page and Authentik objects |
| `backup_*.go` | Backup list, preparation, clean-up, recovery set and check |

`v2spec` parses, validates and normalizes the documents; `v2store` reads and replaces the files under a lock.

An apply takes the lock, compiles, prepares the storage, writes a new generation, and selects it. A failed candidate is discarded. A generation whose link was renamed but whose directory could not be synced stays selected, with a warning. `applied` names the last generation that was started completely; the next apply selects it again when an earlier one ended before that point. The links and generations are in `/run`, so a reboot starts without them and compiles the desired state anew. `apply` reports a failure as text on stderr with exit status 1; `validate`, `effective` and `plan` report JSON with exit status 2.

## Web pages

- `cockpit/src/`: the Cockpit page. `app.jsx` holds the shell and the list of sections, `pages/` one file for each section, `api.js` every call to a command, `view-model.js` the conversion for display, `schema-editor.jsx` and `schema-model.js` the editor from the JSON Schema. Decisions belong in `nas-cockpit-api`.
- `setup/first-run-wizard/`: the first-start wizard.
- `web/unlock/`, `web/locked/`: the unlock page and the static notice.

`dist/` directories are built files. Do not edit them; build and commit them with the source.

## Other directories

- `schemas/`: JSON schemas between processes.
- `services/nas_policy/`: data that Nix and Go share.
- `spec/managed-services/examples/`: example documents, used by the tests.
- `authentik/blueprints/`: our Authentik blueprints.
- `modules/installer/`: the installer image, `packages.x86_64-linux.installer-iso`. It carries this source, the flake inputs and `prebuiltPackages`, the packages that no binary cache has; the rest comes from cache.nixos.org during the installation.
- `installation/`: examples for disk layout.
- `go/verification/`: trusted stubs for Gobra.
- `scripts/`: checks, packaging, VM tools. `preflight.sh` runs the source checks, `gobra-check.sh` the proofs, `qemu-test.sh` the VM tests.
