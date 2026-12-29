# Code map

Go tests are beside their package. Python tests in `tests/test_*.py` run the built commands and are named after the command or the subject. The proof requirements of a package are in [gobra-requirements.md](gobra-requirements.md).

## NixOS module (`modules/nas/`)

| Area | Files |
|---|---|
| Public options | `options/*.nix` |
| Checks during evaluation | `config/validation.nix`, `config/install-readiness.nix` |
| Units of the appliance | `config/systemd-services.nix`, `application-services.nix`, `schedules.nix`, `first-start-worker.nix` |
| V2: seed, reconcile, generations, networks, backup | `config/managed-services*.nix`, `internal/v2-tools.nix`, `internal/v2-ports.nix` |
| Proxy and pages of the appliance | `config/reverse-proxy.nix`, `config/caddy-select.nix`, `internal/caddy-helpers.nix`, `internal/setup-api-routes.nix`, `internal/appliance-pages.nix` |
| Firewall | `config/network-firewall.nix` |
| Clients of Tailscale and NetBird | `config/remote-access.nix` |
| Names of the applications in the LAN | `config/application-names.nix` |
| Administration closed on the LAN | `config/lan-management.nix` |
| Storage, snapshots, replication | `config/storage-monitoring.nix`, `internal/storage-tools.nix` |
| Backups: Hangar, its secrets, the prepared data, the restore check | `config/backup.nix`, `internal/backup-policy.nix`, `packages/hangar` |
| Cloud sync | `config/cloud-sync.nix` |
| Page with previous versions | `config/old-versions.nix` |
| Metrics, alerts, notifications | `config/observability.nix`, `config/alertmanager-ntfy.nix` |
| Sign-in of an application that supports OIDC | `appspec/identity.go`, `authentik/signin.go` |
| Packages of the commands | `internal/*-tools.nix` |

`caddy-select.nix` chooses what Caddy serves: the first-start pages before setup; Authentik sign-in and `/unlock/` while the secrets are locked, or a static notice when Authentik is down; and the managed configuration after activation.

`internal/default.nix` merges the internal files and refuses duplicate names. Keep a helper local until a second module needs it.

## Commands (`go/cmd/`)

| Command | Packages | Purpose |
|---|---|---|
| `nas-installer` | `installer` | The dialogue of the installer image: choice of the system disk, partitions, `local.nix`, installation |
| `nas-setup`, `nas-setup-storage` | `nassetup`, `setupconfig`, `setupkp` | First start with its journal, pool creation, accounts, KeePass database |
| `nas-secrets` | `nassecrets`, `txn`, `keepass`, `config` | Unlock, stop and replace the secrets, with rollback |
| `nas-unlock-api` | `unlockapi` | Backend of the `/unlock/` page on a Unix socket |
| `nas-storage` | `storagelife`, `storage`, `storageplanrule` | Lock and unlock, encrypted datasets, datasets of another system in the share tree, export of the recovery key (`storagelife`, proven); mount guard, manual and due snapshots, scrub, replication and the checks of health, capacity and snapshots, through `storage.Backend` |
| `nas-identity-sync` | `identity`, `identityplan`, `syncthing` | Accounts and groups in Authentik, users and devices in Syncthing |
| `nas-cockpit-gate` | `cockpitgate` | Stands between Caddy and the root session of Cockpit; ends connections whose sign-in lost its right |
| `nas-preset` | `preset` | Installs ready applications from the catalogue, a link or a file. See [presets.md](presets.md). |
| `nas-mcp` | `mcp`, `agents` | Runs the operations of `cockpitapi` for agents over MCP, within the limits that `agents.json` sets for each |
| `nas-cockpit-api` | `cockpitapi` | The only privileged commands of the Cockpit page and of the setup wizard |
| `nas-state` | `nasstate`, `stateio` | Authenticated export, comparison and restore of configuration |
| `nas-backup-status` | `backupstatus` | Reads the jobs and records of Hangar: where the backups are and how the last runs ended |
| `nas-backup-secrets` | `backuprule`, `keepass` | File system for the secrets of Hangar and rclone, kept in a KeePass database |
| `nas-lan-management` | `lanmanagement`, `firewallrule` | Closes and opens SSH and the administration pages on the LAN |
| `nas-cloud-sync` | `cloudsync` | One cloud sync task with rclone, and the record of its result |
| `nas-disk-test` | `disks`, `diskcheck`, `storage` | Program of `nas-disk-test@.service`: erases and tests one new disk |
| `nas-power` | `power`, `storageplanrule` | Programs of `nas-disk-sleep.service`, which stops idle hard disks, and `nas-power-off.service`, which turns the NAS off until the morning |
| `nas-old-versions` | `oldversions`, `storage` | The page `/versions/` with older versions of files from snapshots |
| `nas-doctor` | `nasdoctor` | Diagnosis of a running NAS, and the health areas that Cockpit shows |
| `nas-update` | `osupdate` | Build, activation, check and rollback of a new system, with its journal |
| `nas-operation-run` | `oplock`, `opjournal`, `audit` | The lock and the journal of privileged operations, and the record of who started them |
| `nas-alertmanager-ntfy-config` | | Configuration of the alert bridge |
| `nas-v2` | see below | Managed Services V2 |

`storage` asks the storage backend (ZFS or Btrfs with optional per-disk LUKS2 encryption) about pools, datasets/subvolumes, snapshots, and LUKS2 header backups, and asks the kernel about disk zone models. `nas-setup`, `nas-doctor`, `nas-update`, `oldversions`, `preset`, and the backup of `nas-v2` use it instead of direct backend commands ([ADR-0006](adr-0006-storage-backends.md)). `nas-setup-storage` and `nas-storage` execute storage creation and lifecycle operations for both ZFS and Btrfs. `disks` replaces, adds, grows, and tests disks for the Cockpit Disks page; `diskcheck` reads a disk again directly before it is erased.

Packages for all commands: `nascommon`, `naslog` (removes secrets from messages), `privfile` (reads private files), `hostfs` and `syspath` (paths and descriptors), `cmdexec` (starts programs), `secret` and `lineio` (secret input), `hardening` (no memory dumps; the user at the other end of a socket), `outcome` (a change that is in effect although a later step failed).

## Verified rules (`go/internal/*rule`)

These packages take facts and return a decision. They do no I/O. Another package gathers the facts and acts on the answer. Put a new decision here and a new grammar for input in `inputrule`; do not write a regular expression.

| Package | Decides about |
|---|---|
| `inputrule` | names, numbers, hosts and image references from outside, and the names and size of the desired-state files |
| `identityrule` | changes in Authentik and Syncthing, who may use the root session of Cockpit, and what an outage of Authentik keeps open |
| `installrule` | the disk that the installer may erase, and the answers that may enter `local.nix` |
| `setuprule`, `storageplanrule`, `firststartrule` | what a storage backend can do and which disks it accepts, setup steps, resume and recovery |
| `staterule`, `restorerule` | members of a state bundle and its restore; the version of restored application data and which data is in use |
| `updaterule` | which image tag follows another, which application may be updated, what is copied for it, and which copy is no longer needed |
| `backuprule` | location of the backup repository, names of its snapshots, and what the records prove |
| `cloudsyncrule` | whether a cloud sync task may run, and how many files it may delete |
| `healthrule` | whether a unit is in the state it must have, and the health of an area, with the facts from `systemctl show` |
| `oplockrule`, `opjournalrule` | which operations may run together, which one the audit log gets and from whom, and recovery of the journal |
| `osupdaterule` | steps of a system update, and what an interrupted one permits |
| `firewallrule`, `routerule` | ports of the management plane, the networks beside the LAN, the addresses that count as local, and the order and guards of Caddy routes |
| `claimrule`, `workloadrule` | paths, devices, networks, connections, host users, routes and units of applications |
| `nativerule` | values and names in the configuration of systemd, Podman, Caddy, firewalld and Authentik |
| `agentrule` | what an agent may do: mode, tools, targets, approvals, and the ceiling below the administrators |
| `grantrule` | what an application may do with others: create from a template, manage its own, see or start one |
| `applyrule` | which edit is accepted, which generation is published, kept or restored, when a change is rolled back, what that does to each unit, and that one file defines a unit |

## Managed Services V2

`go/cmd/nas-v2/` parses the arguments of each command and writes its result. The work is in `go/internal`, in layers that `scripts/check-architecture-boundary.py` enforces ([ADR-0005](adr-0005-application-packages.md)).

| Foundation | Purpose |
|---|---|
| `appspec`, `compiler` | Parse, validate and normalize the documents; compile them for this host |
| `desiredstate` | Reads and replaces the desired-state files under a lock |
| `appmodel`, `unitplan` | Typed view of the compiled state; units, links and time limits of a generation |
| `appsource` | What a Quadlet, Compose or VM source may contain |
| `unittext` | Values, paths and sections of unit files |
| `generation`, `rootedfs`, `statefile` | Generations and their links, files beneath a root, state files |
| `nativetool`, `readiness` | Starts of native programs, probes of applications |

| Adapter | Native tool |
|---|---|
| `podman` | Containers, Compose projects, Python images, networks, sessions |
| `systemd` | Units, drop-ins, source watches |
| `libvirt` | Domain of a virtual machine, its start and stop |
| `firewalld`, `nmstate` | Zones and policies, the filter between connected applications; VLANs |
| `caddy`, `authentik` | Routes; the blueprint of the applications |
| `platform` | Accelerators of this host |

| Workflow | Purpose |
|---|---|
| `appbackup` | Backup list, preparation, clean-up, recovery set, check, and the copies for a data restore and for an update |
| `projection` | All files of one generation, and their check by the native tools |
| `reconcile` | Moves systemd from one generation to the next, and back |
| `guard` | Rollback of a change that is not confirmed in time |
| `history`, `editor` | Git history of the desired state; edits with a revision |
| `apply` | Compiles and publishes a generation |
| `control` | Status and control of the applications, the restore of their data, and the requests that applications send (`application_api.go`) |

An apply takes the lock, compiles, prepares the storage, writes a new generation, and selects it. A failed candidate is discarded. A generation whose link was renamed but whose directory could not be synced stays selected, with a warning. `applied` names the last generation that was started completely; the next apply selects it again when an earlier one ended before that point. The links and generations are in `/run`, so a reboot starts without them and compiles the desired state anew. `apply` reports a failure as text on stderr with exit status 1; `validate`, `effective` and `plan` report JSON with exit status 2.

## Web pages

- `cockpit/src/`: the Cockpit page. `app.jsx` holds the shell and the list of sections, `pages/` one file for each section, `api.js` every call to a command, `view-model.js` the conversion for display, `schema-editor.jsx` and `schema-model.js` the editor from the JSON Schema. Decisions belong in `nas-cockpit-api`.
- `setup/first-start-wizard/`: the first-start wizard.
- `web/unlock/`, `web/locked/`: the unlock page and the static notice.

`dist/` directories are built files that Git ignores.

## Other directories

- `schemas/`: JSON schemas between processes.
- `services/nas_policy/`: data that Nix and Go share.
- `spec/managed-services/examples/`: example documents, used by the tests.
- `authentik/blueprints/`: our Authentik blueprints.
- `modules/installer/`: the installer image, `packages.x86_64-linux.installer-iso`. It carries this source, the flake inputs and `prebuiltPackages`, the packages that no binary cache has; the rest comes from cache.nixos.org during the installation.
- `installation/`: examples for disk layout.
- `go/verification/`: trusted stubs for Gobra.
- `scripts/`: checks, packaging, VM tools. `preflight.sh` runs the source checks, `gobra-check.sh` the proofs, `qemu-test.sh` the VM tests.
