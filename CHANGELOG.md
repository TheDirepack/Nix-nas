# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Buddy Backup: two people keep an encrypted copy for each other, over a VPN. A pairing code connects the machines, each buddy has a place of a limited size, and files that a sender removes are held for 30 days. Hangar has a page for it. It listens only on the VPNs, only while the NAS is unlocked, and only after you added a buddy.
- Btrfs storage backend with optional per-disk LUKS2 encryption (#314): supports `single`, `raid1`, `raid1c3`, `raid1c4` (plus `raid10` and `raid0` under **Advanced**), mixed disk sizes, Gobra-proved layout/usable-space/degraded-mount rules (refusing `raid5`, `raid6`, and host-managed SMR disks, and mounting a 2-disk `raid1` missing a disk `degraded,ro` until replacement), KeePassXC-backed stdin-only LUKS2 key staging, compressed LUKS2 header backups with `nas-doctor` verification, scheduled read-only `.snapshots` with retention pruning and freshness checks, incremental `btrfs send/receive` replication, V2 `snapshot` backups, `/versions/` discovery, encrypted disk replacement/widening/grow with post-replace `single`-chunk rebalance, mixed-size setup wizard presets, and NixOS QEMU VM test coverage (`nas-vm-btrfs`).
- An application can take its accounts from Authentik through SCIM (`identity.provisioning: scim`). Authentik creates the accounts of the members of `application.<service>.access` and of `nas_admin` before their first sign-in, sends no group, and removes an account when its user leaves both groups. The application checks a token that the NAS derives for it alone. Authentik reaches it over `127.0.0.1:1017`, which no other local user and no other computer can open.
- An application can authenticate users through Authentik's LDAP outpost (`identity.sso: ldap`). Each application gets its own provider (`ldap.<service>`, base DN `dc=<service>,dc=nas`) bound only to `application.<service>.access` and `nas_admin` with direct live bind and search. The outpost listens only on `127.0.0.1:1018` (and `192.0.2.1:1018` over the internal sign-in bridge for isolated containers), never on the LAN, and stops when no enabled application uses LDAP.
- An application can receive per-user HTTP Basic credentials from Authentik (`identity.sso: proxy-basic` with `basicRoute`). Each application binds one single-hostname route to a proxy provider (`proxy.<service>`) with explicit OAuth2/proxy scope mappings, per-service user attributes (`nas.basic.<service>.username` / `nas.basic.<service>.password`), and a dedicated loopback-only outpost on `127.0.0.1:1019` (guarded to `root` and `caddy`). Caddy fails closed with `403` when the password attribute is missing, strips Authentik headers and cookies, and stops the outpost when no enabled application uses `proxy-basic`.

- A preset can let the NAS create the first administrator of an application, so that nobody else in the network can do it first. `nas-preset administrator NAME` shows the account.

- Cockpit has a page **Monitoring** with charts of the processor, the memory, the space in use and the disk temperatures, over 6 hours to 30 days. With a UPS it also shows its state, its battery and its load.
- An alert says when the UPS does not answer for five minutes.

### Removed

- Grafana, its option `nas.observability.grafana` and the address `/metrics/`. The new page of Cockpit replaces it.
- VictoriaMetrics, Telegraf, vmalert and Alertmanager, with their ports, the pages `/victoriametrics/` and `/alerts/`, the options `nas.memoryProfile`, `nas.observability.retentionTime`, `victoriaMetricsPort`, `vmalertPort`, `alertmanagerPort`, `serviceUid`, `serviceGid` and `diagnosticsWeb`, and the `sudo` rule for `smartctl`. `nas-alert` measures the NAS once a minute, keeps 31 days, and sends alerts straight to ntfy. The page Monitoring lists the open alerts. `nas-doctor` reports when alerts themselves fail, and the request to `nas.alerting.heartbeatUrl` then stops. Alerts can no longer be silenced one by one, and only the values of the charts are kept.
- The UPS web interface (`/ups/`), its container and its options `nas.power.ups.web`. The page Monitoring shows the UPS instead; it reads the server of `nas.power.ups.monitorSystem`, and the NAS itself listens on port 3493. A UPS can no longer be controlled in the browser.
- The command `nas-state` and the signed state bundles. An update now copies the settings before it starts and puts them back when it fails; the backups hold the same files as before.

### Changed

- Setup no longer needs a sign-in to Authentik. The browser asks for a setup code, which the NAS shows on its console. Authentik starts during setup and not before.
- The unlock opens the KeePassXC database once instead of once for each secret, and no longer waits up to 25 seconds for Authentik to finish its tasks.
- A change of applications that hangs is ended by the time limit of its unit and then rolled back. The second timer for this is gone.
- A pull request that changes only text does not run the VM tests.
- The programs of the NAS are built in one step instead of nine, so an update needs about a fifth of the processor time for them. The installer image now carries `nas-preset` as well; a new NAS compiled it during the installation.
- The licence is GPL version 2 or later. It said neither "only" nor "or later" before. `/etc/nix-nas/licenses` holds the licence texts of the libraries in the programs and pages.
- The unlock page no longer says "The unlock service does not answer" after an update that restarted the service.
- After a VPN or another network was added to the configuration or removed from it, the firewall no longer keeps rules that belonged to another network. They could open SSH on the wrong network until the next unlock, or keep the NAS from being reached. A network whose place in the list moved is closed until the NAS is unlocked.
- In a browser, the addresses of applications without their last slash, such as `/syncthing` and `/vault`, open the application. The start page led to them, and the pages stayed empty.
- Cockpit keeps its connection while an application is installed, changed or removed, so it shows the result.
- An unlock no longer fails when it meets the start of the hourly snapshots. Their timer now stops and starts with the other services of the NAS, and an hour that was missed while the NAS was locked is made up.
- An unlock no longer reports that `caddy.service` failed. CopyParty and ntfy start again after a crash.
- `nas-doctor` rates a pool that is 90% full as critical and warns from 80%.
- Files shuts out an address for ten minutes after 60 refused folders in two minutes, and no longer for a day after ten.
- With encryption, protected services do not start while a ZFS dataset below the one of the NAS is not encrypted. The message names the dataset. Setup is proved never to create unencrypted storage after you chose encryption, and the VM tests look for files and the key on the raw disks.
- A disk that fails or disappears from a ZFS pool sends an alert at once. Until now only the hourly check of the pool noticed it.
- **Breaking:** the units, commands, settings and API of the storage no longer name ZFS. `nas-zfs` and its entry points are the one command `nas-storage` (`lock`, `unlock`, `mount-check`, `create-volume`, `export-recovery-key`, and the new `snapshot`, `snapshot-due`, `scrub`, `replicate` and `check`); `nas-zfs-*` units are `nas-storage-*`, `sanoid.service` is `nas-storage-snapshots.service` and `nas-syncoid` is `nas-storage-replication`; `nas.zfsRoot` is `nas.storageRoot`; the staged key `zfs/dataset-key` is `storage/key`; Managed Services V2 backup consistency `zfs-snapshot` is `snapshot`; `--zfs` and `NAS_V2_ZFS` are `--storage-tools` and `NAS_V2_STORAGE_TOOLS`. Every storage-using unit loads `/var/lib/nas-storage/choice.env`, the health, capacity and snapshot checks, manual snapshot, scrub and replication run in Go through `storage.Backend`, and Cockpit offers only operations the chosen backend supports. **Upgrade:** `nas-update` refuses this version on a NAS with an encrypted pool, because the names of the key changed. Set up a new NAS, or do it by hand: copy the KeePassXC entry `zfs-dataset-key` to `storage-key`, run `nixos-rebuild switch`, set the `keylocation` of the dataset to `file:///run/nas-secret-runtime/live/storage/key`, give the user `authentik` and its files the ID 399, write the route of Vaultwarden as `/vault/`, and restart. `nas.zfsRoot` and `zfs-snapshot` still work under their old names.
- A link to a preset, and each redirect behind it, must lead to a server on the internet. Only the address in `nas.presets.catalogue` may be in the LAN. Downloads of presets no longer use an HTTP proxy.
- Hangar is updated to 1.1.2, with Buddy Backup from our fork. It warns when another machine with the same host name has a job with the same name in one repository, because each would remove the backups of the other. A busy backup server no longer counts as damaged data during the regular check of a repository, and old snapshots are still thinned after the folders of a job change. A restore brings back exactly the chosen files; a name with `*`, `[` or `\` could bring back others and report success. A restore into a path with `..` no longer writes over the running system. **Back up now** runs the commands of the job and uses all of its exclude files. The sign-in for S3, B2, Azure and Google Cloud reaches Restic in every run.
- A backup repository with the name `buddy` keeps its password. It disappeared after the next unlock.
- The NAS records how its pool is built, with the model and serial number of each disk, in `/var/lib/nas-storage`, in the backup and in the KeePassXC database. The record is only for a recovery; `nas-doctor` warns when it differs from the pool.
- The setup wizard proposes pools for the empty disks, with their space and the number of disks that may fail. Under **Advanced** you change the disks, the layout, the name of the pool, its dataset and the cipher, and any pool on the disks can be imported.
- **Breaking:** the pool is no Nix setting. The options `nas.zfsPool`, `nas.zfsDataset`, `nas.zfsImportAtBoot` and `nas.zfsEncryption` are gone; setup keeps its choice in `/var/lib/nas-storage`. The pool is imported by the unlock and never at boot.
- The rollback of an update restores the Authentik database when the new version changed its tables.
- The backup holds SQLite copies of the Grafana and ntfy databases and the identities of the VPN clients.
- Cockpit offers the encrypted password database and the CA certificate of the NAS as downloads. `nas-doctor` warns while no copy outside the NAS is known and after every change of the database.
- An update without `nas.update.externalProbeCommand` waits 15 minutes for an administrator to select **Keep the new version** in Cockpit (or to run `nas-update --keep`), and returns to the previous system without an answer. Before, it needed a second machine.
- `nas.alerting.heartbeatUrl` lets a service outside the NAS send a message when the NAS is off or locked.
- The storage card of Cockpit names the pool, its file system, its health and its free space, and no longer shows the output of ZFS commands. A disk with errors or damaged data counts as a problem also while the pool is online.
- On Btrfs, btrbk takes, expires and replicates the snapshots, as Sanoid and Syncoid do on ZFS. It replaces code of our own, and also removes old copies on the target, which filled up before. The copies have other names: `nas.<time>`, and `nas@apps@photos.<time>` for a subvolume.
- An application cannot route to a port of another service of the NAS. After a boot, an application that needs a left-out one is left out too, instead of stopping all applications.
- Alerts are on by default, through the ntfy server of the NAS. Cockpit can send a test alert, and `nas-doctor` warns while alerts are off. A NAS without any backup or replica for eight days is a critical finding.
- **Breaking:** the settings of a machine live in `/etc/nixos/machine` (`nas.machineDir`) and not in the project checkout, which stays unchanged. `nas-update --sync` therefore works on an installed NAS; before, the edited `local.nix` stopped it. The installer makes the checkout a clone of the project at the version of the image. `nas-rebuild switch` applies changed settings. The default password file of the UPS monitor is `/etc/nixos/secrets/nut-monitor-password`.
- **Breaking:** Vaultwarden signs its users in itself on all pages except `/vault/admin`; the NAS no longer asks first. `application.vaultwarden.access` still decides who may sign in. The KeePassXC entry `vaultwarden-oidc-client-secret` is replaced by `application-sign-in-key`, which `nas-secrets init` creates.
- CI no longer breaks the Go code on purpose to see whether Gobra notices. The proofs stay, and the proof jobs need about half the time.
- ZFS no longer mounts every dataset of an imported pool at boot. The NAS mounts its own dataset and `nas.existingDatasets`; mount another pool through `fileSystems` or with `zfs mount`.
- **Breaking:** Hangar in Cockpit now manages the backups: repositories, jobs, schedules, retention and restores. The ready job "NAS" needs only a repository and a schedule. The options `nas.backup.repositoryFile`, `localRepository`, `passwordFile`, `rcloneConfigFile`, `prune` and `allowSamePoolRepository` are gone.
- Repository passwords and rclone remotes are kept in a KeePass database of their own and are readable only while the NAS is unlocked.
- A backup and an update, a state restore or a rollback of a dataset no longer run at the same time. `nas-update` waits up to two hours for a running backup.
- **Breaking:** every container application runs with its own host users and without capabilities. Set `sandbox.userNamespace: host` for one that cannot; the review then says that root in its container is the root user of the NAS (#141).
- Managed Services V2 has one file per application in `/var/lib/nas-control/services/`. One revision, one Git commit and one rollback cover all files, and a change of several files is published in one step. A new appliance starts with separate files.
- The Cockpit editor edits and adds one application at a time. `replace-document` takes the application name, and `remove-application` removes one.
- **Breaking:** the Managed Services V2 runtime `python` runs in a container. V2 builds an image for each application from its source directory (default `/var/lib/nas-control/apps/<id>/src`) and installs the dependencies from `uv.lock` or `requirements.txt`. The base image is the latest stable Python unless `image` names another. The fields `interpreter`, `dependencies`, `identity` and `workingDirectory` are gone; `uid` and `gid` name the user. The first build of an application needs a network.
- **Breaking:** the Managed Services V2 runtime `exec` is removed. Use `oci` or `python`, or package the program as a NixOS unit and adopt it with `systemd`. `nas-update` stops before it activates anything if the desired state still uses `exec` or an old `python` field.
- **Breaking:** V2 translates a Compose file to Quadlet itself. Podman Compose, Podlet and the import cache are gone. The containers share one isolated network by default and find each other by their Compose service name. `depends_on` conditions, health checks, `restart` and stop times keep their meaning. `networks`, `network_mode`, `container_name`, `extends` and resource limits in the source are now refused; the V2 document has them.
- Go is updated to 1.27.5 (#421) and the `golang.org/x` modules to their latest releases (#422). CopyParty is updated to 1.20.29 (#424).
- The Cockpit page and the first-run wizard use React 19.3.1 and are built with Node 26. TypeScript and the separate JSX check are gone; the bundle build already rejects invalid JSX.
- NUT Web GUI is updated to 0.11.0. Its new entrypoint cannot start in a read-only container without capabilities, so the unit starts the program directly.
- Cockpit and Authentik run as nixpkgs builds them; the four Cockpit patches and the changed Authentik launcher are gone.
- The appliance is built from NixOS 26.11. NixOS 26.05 gets no security fixes after 2026-12-31 (#420). `system.stateVersion` stays as it is. This moves Authentik from 2025.12 to 2026.5; an existing database is not upgraded or tested across that step.
- **Breaking:** Managed Services V2 holds only applications: CopyParty, Syncthing, Vaultwarden, the UPS web interface and what an administrator adds. Metrics, Grafana, alerts, notifications, backups, replication, ZFS jobs, identity synchronization and Cockpit are plain NixOS services with native timers. The options `nas.scheduler.*` are gone. V2 refuses units and paths of the appliance.
- **Breaking:** `/cockpit` admits only `nas_admin`. The group `application.cockpit.admin` no longer exists.
- The options `nas.hostPolicy.mutableLocalPasswords` and `nas.hostPolicy.directCockpitRecovery`, which had no effect, are gone.
- **Breaking:** the options `nas.identity.userGroup`, `guestGroup`, `disabledGroup`, `nas.webdav.adminEnable` and `nas.networking.firewall.seedDefaults` are gone. Nothing read the first four, and the managed firewall always sets its baseline.
- A release is the tested `main` commit itself: the tag `v<VERSION>` names it. The workflow no longer changes the version or the console password in a separate commit.
- Authentik gets the "NAS Setup" application only from `nas-identity-sync`; the second definition in a blueprint had no effect.
- **Breaking:** the command `nas-preflight`, the setup option `runPreflight`, the flag `--skip-preflight` and the status `complete-unverified` are gone. The installed command skipped nearly every check. Setup still checks the storage and the identity state; use `nas-doctor` for a running NAS.
- **Breaking:** ntfy has its own address, `https://<nas-hostname>:2443/`. It cannot run below a path, so `/notifications` never worked and now redirects. The option is `nas.observability.ntfy.publicPort`.
- **Breaking:** `nas.autoUpdate.apply` requires `nas.update.allowedSigners`.
- **Breaking:** `nas-v2 --admin-group`, `nas-cockpit-api first-start` and `managed-service`, and the name `nas-identity-sync sync` are gone. Use `sync-syncthing` for the last.
- A container of the runtimes `oci`, `python` and `compose` gets `Restart=on-failure` unless `runtime.restart` or the Compose file says otherwise, and has 15 minutes for its first start, which downloads the image. A virtual machine that ignores the shutdown request is powered off after three minutes.
- The runtime `systemd` admits only services, sockets and targets, and service IDs that start with `nas-` are reserved.
- Browsers remember for one day instead of one year that the NAS uses HTTPS, so a lost certificate does not lock them out.
- **Breaking:** the account journal is gone, with `nas-identity-sync account-journal`, `review-account-recovery` and `cancel-failed-accounts` and the option `--confirm-password-reapply`. `nas-keepass-setup` is gone too; `nas-setup` creates the database.
- A job of an application is not started again after a failure unless it sets `restart`. A Compose service that another one waits for with `service_completed_successfully` runs once.
- `nas-v2 apply` needs the history repository.
- The installed zone guard only warns about other active firewall zones; it no longer stops the NAS.
- **Breaking:** the setup file is read until setup is complete and has no effect afterwards. The states `configuration-changed` and `state-drift`, the service `nas-first-start-refresh`, the setting `deactivateMissingManagedAccounts` and the command `nas-identity-sync plan-accounts` are gone. `nas-doctor` checks a running NAS.
- The setup page follows its job in one place, keeps its authorization while it is open, and signs in again when the session ended.
- `nas-update` no longer runs a script of the fetched revision as `root`, and refuses an `http://` or `git://` upstream (#240).
- **Breaking:** the setup file has no `services`. Applications are added after setup, each in its own file.
- The first administrator's Linux login can be recreated on a new system disk with `nas-setup account apply`. `--disabled` refuses an unknown account.
- **Breaking:** a route with a `hostname` exposure cannot use `mode: identity`. Authentik signs users in only on the name of the NAS, so such a route never worked.
- Container images and storage are on the data pool with or without `nas.virtualization.enable`, and unused images are removed in both cases.
- `nas-setup` accepts `root`. After the loss of the system disk, the administrator that it asked for no longer exists.
- CI has one job matrix for the source checks, one build of both web pages, six proof shards, and two VM jobs that no longer repeat the same suite. It tests what this repository owns; the scans of Authentik and Cockpit pages are gone (#349). Every proof job checks the consistency of its encoding, except five that the pinned verifier cannot encode (#413).
- `run-unit-tests.py --group` is gone; the runner starts one process for each test file.
- The development documents describe the current state only. Finished plans and audits are removed.
- A change of a bundle, a restore or an application configuration that took effect but could not finish its clean-up is reported as such and no longer rolled back.
- `nas-state` calls the check of a bundle authentication by a shared key, not a signature. The manual explains the key and how to replace it.
- Grafana listens on a Unix socket, and the option `nas.observability.grafana.port` is gone.
- The NUT web interface runs as its own unprivileged user.
- Setup keeps the existing KeePassXC database in place until the new one is complete, and reports where it kept the former one.
- **Breaking:** `target.port` of an application is the port inside its container. Applications on isolated networks can use the same one (#140).
- **Breaking:** `sandbox.addCapabilities` takes named classes instead of `CAP_*` names (#328).
- An isolated application without outbound access is reachable through its route.
- Applications reach the internet again when the NAS has one network port. `lanAccess: false` still keeps them away from the home network.
- Image builds and containers started by hand reach the internet, and nothing else.
- A failed firewall or VLAN change returns to the previous state (#369).
- The services page makes every change through one checked command and says when the outcome of a change is unknown (#357).
- The operation journal refuses illegal state changes (#385).
- **Breaking:** the setup of a new NAS is called first start everywhere: `nas-setup first-start`, `reconcile-first-start` and `abandon-first-start`, the journal, the schema and the example file (#378).
- The code of the application control plane is split into packages with one subject each, in layers that a check enforces (#378, #386). Small packages are merged: the decisions of an apply share one package.
- Nix alone builds the web pages; Git holds no bundles. The Sass compiler, two icon and style packages that nothing used and the Unicode library are no longer direct dependencies, which halves the npm packages of both pages.
- An attribute of a Syncthing device has one form; `nasSyncthingDevice` and the key `id` are gone.
- `nas-setup account apply` refuses roles for a disabled account instead of dropping them.
- Failed confirmations in Cockpit stay open with their error, and the setup wizard checks for a running setup when a submission gets no answer (#388).
- A failed first-start preparation no longer stops Cockpit, and Cockpit no longer says "Setup is not finished" when the NAS is only locked (#383).
- Applications with a GPU no longer show "Status unavailable".
- **Breaking:** share links of CopyParty are at `/shares/s/…` instead of `/share/…`. The pages of CopyParty and of share links load their scripts and styles (#283).
- **Breaking:** volumes in the CopyParty configuration are named without `/shares`, for example `[/users]`. The administration area over WebDAV is `/shares/dav/admin`.
- WebDAV can rename and copy files at `/shares/dav/`.
- `nas-update` builds exactly the verified commit and activates only that build. A failed rollback blocks the next `--apply` until it is acknowledged (#382).
- Syncthing stays off after you turn it off, and its declared discovery settings take effect (#384).
- Only Authentik 2026.5 is accepted (#366).

### Added

- `nas.power.spinDown` stops hard disks that nobody uses. Cockpit shows which disks sleep and how often they woke up (#329).
- `nas.power.night` turns the NAS off at night and on again in the morning, but not while a backup, an update or a scrub runs. `nas.power.saving` and `nas.power.wakeOnLan` set the hardware (#329).
- An AI assistant can manage the NAS over MCP (`nas.mcp.enable`), with the sign-in of an administrator. The page **Agents** sets the tools, applications, accounts, hours and number of changes of each one, and asks you before the risky calls. It is off by default (#338).
- An application can create other applications from templates that you allow, manage those, and start or see others that you name (`grants`). It never gets access to Podman or to the settings of the NAS (#139).
- The page **Changes** in Cockpit shows who changed the NAS, what, and when, with the Authentik user. It joins the actions of Cockpit, unlocks, commands of administrators, automatic updates and the events of Authentik. State bundles contain the log; `nas.auditLog.keepDays` (730) limits it (#336).
- Cockpit and `nas-preset` install ready applications, at first Immich, Jellyfin and Home Assistant, and import your own from a link or a file. They show what a preset asks for before anything changes. The presets live in a [repository of their own](https://github.com/TheDirepack/Nix-nas-presets); the NAS downloads only the list and the one that you choose (#318). `nas-preset diff` shows how a newer preset differs from the installed copy.
- The NAS announces the names in `.local` that applications use, so `https://immich.local/` works without a DNS server.
- Cockpit shows newer versions of the applications and installs them on a copy of their data. If the new version does not pass its readiness check, the previous one returns with its own data. Automatic updates within the same major version are a choice of each application (#333).
- An application that supports OpenID Connect can sign users in with the accounts of the NAS. A block `identity` in its file is enough: the NAS creates the entry in Authentik, the client secret and the variables. A container reaches only Authentik for this, also without access to other networks (#339).
- The page **Disks** in Cockpit replaces a failed disk, adds disks to a pool or a group, and uses the whole size of larger disks. A review shows the result first, the serial number confirms each disk that is erased, and a change that leaves less redundancy is refused (#331).
- **Erase and test** checks a new disk before it holds data: its own long self-test, then a write and a read of every place (#331).
- Users get older versions of their files, and deleted files and folders, back at `/versions/`. The page reads the ZFS snapshots, is read-only and follows the access rules that CopyParty has now (#330).
- The NAS can join a Tailscale, Headscale or NetBird network (`nas.remoteAccess`). It connects only while it is unlocked, and nothing is open there until an application or `management` names the network (#319).
- `nas-lan-management close` closes SSH, Cockpit and the monitoring pages on the LAN, so that only a VPN and the console have them. The closure ends after ten minutes unless an administrator keeps it from a new SSH session over the VPN (#319).
- `nas.networking.overlays` names networks beside the LAN, such as a VPN. An application is reachable there only on the routes and listeners that list the network under `networks`, and SSH and Cockpit only if `management` opens them (#327).
- Setup can use a ZFS pool that TrueNAS or another system made. The wizard shows what the pool holds without writing to it and imports it without an upgrade. `nas.existingDatasets` shows its datasets in the share tree. The guide is `docs/src/admin/existing-pool.md` (#332).
- Each release has an installer image for a USB stick. It asks a few questions and installs the NAS without editing Nix files, with UEFI or legacy BIOS. It erases only the disk whose serial number you type, refuses its own stick, disks in use and unsuitable disks, and asks a second time for a disk that belongs to a storage pool. The manual installation is still described (#322).
- Cloud sync tasks: `nas.cloudSync.tasks` copies a folder of the shares to a cloud, or from one, with rclone and on a schedule. The credentials stay in KeePassXC (`nas-secrets set-cloud-sync-config`). A mirror refuses to run when the folder is empty or on the wrong dataset, or when it would delete more files than permitted. It is not a backup; the manual has a page on it (#334).
- An application can offer a port to other applications (`interfaces`) and use one (`connections`), at `<interface>.<application>.internal`. Everything else between applications stays closed (#142).
- The capability class `nested-sandbox` is for programs such as Chromium that bring their own sandbox (#141).
- Setup refuses disks that ZFS cannot use (host-managed SMR, or different sizes in a mirror or RAIDZ) before it erases anything, and says why. `nas-doctor` describes the pool: backend, capabilities, redundancy, encryption and disks (#311).
- The option `nas.storageBackend` names what stores the data; `zfs` is the only value for now (#311).
- An application does not start with a missing or empty credential. The status, Cockpit and `nas-doctor` name the credential and the next step, never the value (#143).
- `nas-managed-services-control restore-data` puts the data of a backup in use beside the present data, and `review-data` compares it with the running version first. Each backup records which image wrote the data; data of another or an unknown version needs `--accept-mismatch`. After an interruption the NAS says which data the application uses (#143).
- `nas.update.allowedSigners`: SSH keys that may sign an update. `nas-update --sync` then accepts a fetched revision only with a signature of one of them on the commit or a tag (#408).
- `nas-update` records each step. After a power cut or a failed rollback it says what runs and what to do; `nas-update --acknowledge-recovery` closes such an update (#382).
- Releases have a software bill of materials (SBOM) and signed attestations (#366).
- An application route can put a prefix in front of the path with `proxy.addPrefix`.
- `nas-setup abandon-first-run` ends an unfinished first run that created no storage or accounts, so that another one can use other disks or passwords. The wizard can replace a storage plan until setup starts.
- Vaultwarden can be used. Nothing created its sign-in in Authentik before, and the Bitwarden apps were stopped by the browser sign-in in front of it.
- `nas.observability.ntfy.upstreamBaseUrl` enables push messages to iPhones. It is off by default, because it sends a hash of the topic to an outside server.
- SMART monitoring of the disks with alerts, and alerts for a UPS on battery.
- The Backup card says when the shares and personal folders have no second copy. Restic does not save them.
- `nas-doctor` reports failed units, unhealthy ZFS pools, a missing NAS dataset, a full system disk, unfinished updates, and backups that failed, never ran or are too old. It runs every day while the NAS is unlocked and sends an alert for a critical finding.
- Images that a newer pull replaced are removed every week.
- The unlock page keeps the password when another operation is running, and says why the last attempt failed.
- Cockpit shows when updates were last checked, and which application file cannot be read.
- `nas.backup.prune`: set it to `false` for an append-only backup repository, which another machine prunes (#409).
- Each backup contains the control configuration and a description of itself, which the restore verification checks. The recovery runbook lists what each failure needs (#376).
- The backup card shows separately whether a backup is recent, independent and cleaned up. Alerts report a stopped schedule, a result that was not recorded and a blocked clean-up (#374).
- `nas-doctor` reports whether the data is encrypted, and the manual has a page on protection profiles and credentials (#361).
- Cockpit and `nas-doctor` show one health answer each for access, secrets, storage, services, configuration, identity, backup and recovery (#373).
- Each application shows runtime, policy, settings and health separately, and names units that were skipped, failed or ran out of start attempts (#365).
- Cockpit shows new public access, network access and extra rights of an application and asks for a confirmation before it saves them (#364).

### Security

- Published ports of applications are closed on interfaces outside the LAN zone, and a listener with `firewall: false` is closed everywhere. firewalld accepted both, because Podman redirects such connections before a zone sees them (#327).
- Caddy closes a WebSocket of a route with sign-in after eight hours, so a user whose access was revoked cannot keep a session open for longer (#407).
- Signing out, disabling an account or removing it from `nas_admin` ends open Cockpit connections within one minute, or eleven while Authentik is down (#407).
- Firewall rules of applications apply from the moment a container starts.
- `outboundDefault: deny` with `lanAccess: true` no longer opens the internet.
- Containers no longer reach ports that other containers publish.
- The identity and Syncthing reconcilers run in a systemd sandbox (#279).
- The operation lock file no longer contains the coordination token (#375).
- The private folder of a user who never signed in was readable by every file user. Only administrators can open it now.
- ZFS replication sends encrypted datasets as raw streams, so the target never sees plain data.
- `Remote_User` and similar headers with an underscore are removed from requests like their hyphenated forms.
- Two desired-state documents that define the same entry are rejected. The offline commands used the last one without a message.
- Managed Services V2 checks what an application source may say, in every sandbox mode. `nas-update` checks all files with the new version before it activates anything, and stops with the list of refused services. `nas-v2 validate --sources` does the same check:
  - Quadlet: only listed keys. Commands in `[Service]`, `PodmanArgs`, `GlobalArgs`, `ContainersConfModule`, `Pod`, `ContainerName`, devices, added capabilities, environment files and host paths in `Volume=` are refused (#244).
  - Compose: only listed fields. Ports, host networking, bind mounts, devices, added capabilities, `privileged`, driver options, `secrets` and `configs` are refused (#243).
  - VM: the domain name must be the service ID or `nas-v2-<id>`. Host devices, block devices, host directories, QEMU arguments, emulators, scripts and security labels are refused (#245).
  - Storage in or above `/boot`, `/dev`, `/etc`, `/nix`, `/proc`, `/root`, `/run`, `/sys` and the control plane cannot be attached to an application, and a service cannot run as `root` (#246).
  - `image` must be an image reference; it could add Podman options before (#247).
- `sandbox.addCapabilities` takes only capabilities that stay inside the application. `CAP_SYS_ADMIN` and others that own the host are refused, `CAP_NET_ADMIN` and `CAP_NET_RAW` need `isolated` networking, and file capabilities need a container (#328).
- The proxy that starts an on-demand service connects to it as `caddy` instead of `root` (#264).
- Names, numbers and selectors from requests, configuration files and system output are admitted by grammars proved with Gobra instead of regular expressions. Some values are now refused: device paths with `//`, `.` or a trailing `/`; dataset names with a `.` or `..` component; interface names that start with `-`; account names that do not start with a letter, and names or addresses with control characters; host names longer than 253 characters. Refused keys in an imported Quadlet file are found with any letter case and any white space.

- Keep browser unlock disabled until its submit handler is ready and block native form submissions so the KeePass password stays in the activation request body.
- CopyParty opens the administrators' share only to `nas_admin`. Every file user could read it.

- Serve uploaded CopyParty HTML as plain text, including files reached through existing volumes or share links.
- While the NAS is locked, Authentik answers only what a sign-in needs (#254).
- Applications no longer receive the Authentik session cookies or forwarding headers that a client made up (#241, #281), and Vaultwarden sees the real client address (#260).
- Local monitoring and application ports without a login admit only the services that need them (#258). Use `sudo` for `curl` to them.
- The administration area of CopyParty needs the administrator capability over WebDAV too (#261).
- Caddy logs no longer contain the setup capability or the ntfy login (#362).
- The console login of the first start has a random password, shown only on the local console, instead of a published one (#256).
- Unauthenticated clients can no longer block the setup API, and setup requests have size and time limits (#257).
- Guessing passwords from an interrupted setup journal is much more expensive (#268).
- `nas-secrets stop` and activation remove secrets that an interrupted activation left, and name the trees kept for recovery (#269).

### Fixed

- Devices in the LAN find the names `*.local` of applications. Avahi refused to announce every one of them.
- The status calls Compose, native and virtual-machine applications and manual jobs healthy after their check passed. systemd had forgotten the result, so it stayed unknown.
- The first setup waits until Authentik has created its first token. On a slow machine it failed with HTTP 403 a few seconds after Authentik was ready.
- The migration of the Authentik database waits until its database exists. At the first boot it could start too early, and Authentik then stayed off.
- Authentik gets the access rules and sign-ins of an application right after its apply. The NAS did not notice most applies and imported them only by chance or after a restart.
- `restore-data` no longer deletes the copy of an earlier completed restore. An application may have written to it before somebody went back to the previous data.
- A page that is only for a network beside the LAN no longer appears on the LAN after the last such network is removed.
- When an apply fails at its last steps, the rollback starts the applied version again instead of leaving the new one running.
- Cockpit closes when any browser session from the time of the sign-in ends, also when it expires.
- Applications cannot use a port of any service of the NAS, also when the configuration changes it. Before, those of ntfy, the NUT server, the monitoring and a public address with a port were free.
- An application gets the new address of Authentik when `nas.identity.authentikPath` changes.
- The backup reports a file system below the storage of an application that is missing in its snapshot.
- A firewall that is active is no longer reported as failed because old files could not be removed.
- Every rejected edit of an application is kept. A second one replaced the first.
- The recovery runbook gives the recovery account its password. It restored the file too late.
- Locking the NAS stops a running replication. The import of a large pool in the setup is not cut off after three minutes. The unlock page follows a restart that answers with an error page.
- Two containers can no longer share a network because an application is called `ifc-` and the ID of another one.
- A new user could read and upload files but not delete them until CopyParty was restarted, because its indexing can crash when a user arrives. The NAS now notices the crash and restarts CopyParty.
- The setup no longer fails when Authentik creates the entry for Cockpit at the same moment, and it no longer removes that entry and its limit to administrators.
- The daily `nas-doctor` run waits until an unlock or another privileged operation is finished. After an unlock in the morning it reported the units that were still starting as critical.
- The daily snapshot check first takes the snapshots that are due, and looks at the NAS dataset only. It sent an alert after a time off, and for months after a new application volume, which has no yearly snapshot yet.
- Cockpit refuses a disabled account at the first request, not up to one minute later.
- A failed replacement of the secrets puts the live tree back also when its move was interrupted after the rename.
- `nas-v2 generation prune` keeps the generations that running units use, and stops when it cannot read which ones they are.
- Two applications whose generated units have the same name are refused. Before, one of them never started.
- An application cannot get write access to a directory that contains the control plane, such as `/var/lib`.
- A backup set reports a plan that it cannot read instead of looking complete without it.
- The scheduled restore verification of the backup works. restic stopped because it had no cache directory.
- An application that is off no longer blocks a local port of another application.
- Vaultwarden reaches Authentik when `nas.identity.publicHost` names a port.
- A locked NAS no longer reports the container storage check as failed.
- `allowedEgress` also reaches addresses in the LAN. The rule for the LAN dropped them first.
- A job that runs no longer blocks an edit of the applications; a changed job starts again with its new definition.
- A document that cannot be read is rolled back like any other bad edit. The run stopped before its rollback was armed.
- An edit that cannot be applied is kept beside the restored version as `<name>.rejected`.
- A file in `/var/lib/nas-control/services/` that is not an application file, such as `notes.yml`, is ignored with a warning. It stopped every application.
- The recovery guide restores the Authentik database with its owner; Authentik could not use it otherwise. It also says how to unlock a replica in a new pool.
- A backup job of the runtime `python`, or of an image with its own user, can write its dump.
- Attachments in Vaultwarden can be downloaded with the Bitwarden apps.
- An update on an unlocked NAS no longer gives Authentik the credentials of a locked one.
- The proxy starts when the applications could not be applied but the previous ones still run.
- The shipped example setup files are valid.
- Setup finishes while somebody is still logged in on the console as `akadmin`. It stopped near the end for manual recovery.
- `nas-setup status` says why setup stopped, also when ZFS does not answer.
- An alert about a ZFS pool names the pool and the disk, and comes once a day instead of every hour.
- The application editor sets the right type after a change of the variant.
- An update of the NAS no longer restarts every virtual machine.
- `nas-update` removes the record of an interrupted run when the requested version is already active.
- Syncthing objects of two interrupted synchronizations in a row stay under management.
- `nas-update` rolls back when a check after the activation fails, restores the application, CopyParty and network settings with the system, and keeps a record while it runs. A power cut during an update is reported instead of forgotten.
- The recovery guide restores the Authentik database before the first unlock. In the old order nobody could sign in at `/unlock/`.
- An application that cannot start after a boot stays off and is named; the others run. An edit of a source outside the YAML files is applied when it changes, and a refused source is refused when you save.
- A version of the applications that is still in use is not pruned, and restoring an older version from the history can be repeated when it did not finish.
- A state restore checks the rollback too before it starts the services again, keeps the bundle that it restores, and an interruption before it changed anything needs no recovery.
- Setup stops when it cannot tell whether a pool or dataset exists, and records its job before it starts it.
- A ZFS rollback in Cockpit waits for no other operation: it is refused while an update, a backup or a restore runs.
- Cockpit reports "outcome unknown" only when an operation may have run, asks before it turns an application off, and starts no job of an application that is off.
- A message that ntfy refuses no longer blocks the messages after it, and a full alert queue keeps the oldest and the newest alerts.
- Applications on their own hostname get the `X-Content-Type-Options` header, and the administration endpoints of VictoriaMetrics that delete data are closed.
- Stopping the secrets (`nas-secrets stop`, `nas-zfs-lock`) leaves the unlock page reachable. It took down Caddy and Authentik, so only the console could unlock the NAS again.
- The setup wizard refuses a pool that is on the disks but not imported, as after a new installation of the system disk. It offered those disks for erasure.
- Unlocking mounts the child datasets too. Applications wrote into the empty directories of unmounted ones.
- One application that cannot be backed up no longer stops the backup of everything else. The run names it and ends as failed.
- The system backup also contains the first-start records, the KeePassXC key file, and the list of applications that the restore check compares with. A local repository on a disk that is not mounted is no longer created on the system disk.
- An interrupted `nas-update --apply` rolls back, and an applied update restarts the applications once instead of twice.
- An application that crashes again and again no longer blocks the edit that repairs it, and a desired state that does not apply no longer takes the other applications offline.
- Alerts raised while the NAS is locked are kept and sent after the next unlock.
- An unplugged trusted port no longer fails the firewall setup, and a port that is plugged in later is checked.
- Cockpit starts the jobs of the appliance under names of their own. An application with a job named `backups` started the system backup instead.
- A mistyped Syncthing device ID is refused for that user. It stopped the synchronization of all users before.
- The buttons under **Source & updates** work without `nas.installationReady`.
- Hidden files of an editor in the desired-state directory survive a change made in Cockpit.
- First-run setup survives a reboot. It imports the pool that it created, does not ask for the disks again, and repeats what the reboot removed. It stopped with a changed plan before.
- The first-run wizard names each disk with model, serial number and size, stores its `/dev/disk/by-id/` path, recommends a layout, checks each answer while you type, and shows the encryption choice as fixed when the build or existing storage already decides it.
- Setup refuses an administrator name that a system account or group already has. It refused only after the storage was created.
- ZFS replication counts as an independent backup copy only when its last run succeeded. A target in the pool that it copies is refused.
- Unlocking: only a refused password delays the next attempt, a finished unlock whose cleanup failed is reported as unlocked, a long ntfy password no longer blocks it, and the page follows an unlock that already runs. A user who is not an administrator sees that the NAS is locked instead of an empty error.
- Changes in Authentik's web interface work again: the proxy removed its CSRF header and Authentik refused each one.
- Cockpit no longer shows "Disconnected" after some page changes: its session has a user bus.
- Cockpit can write files again: service edits, Terminal and Files ran with a read-only system.
- Services editor: a refused change keeps the edits, edits are discarded only on request and survive other pages, comments in the YAML stay, a broken file can be repaired, and an application can be deleted. Changes wait their turn: they are refused while an update, setup or restore runs.
- Cockpit shows applications on their own hostname, opens applications in a new tab, refreshes while work runs, reports failed updates and the reason of a failed operation, and shows a service that is off as "Off".
- An account plan that failed halfway is repeated with the same command. An interrupted one blocked every later plan.
- A failed state restore is rolled back even when the disk is too full to update its journal.
- A secret activation fails when the protected services start again while the files are exchanged.
- Looking at the operation status no longer makes a simultaneous job fail with "Another privileged operation conflicts".
- Enabling a disabled account needs a role. It became an ordinary user without a message.
- When Cockpit's shared session ends, Cockpit starts again. It showed a password page that nobody could use until the service was restarted by hand.
- A backup whose password or repository file is missing fails and raises an alert. It was skipped without a message. The shipped paths are in `/var/lib/nas-backup` instead of `/run/secrets`, which is empty after every boot (#405).
- The UPS web interface can start. Its image tag did not exist in the registry; the image is now pinned by digest (#410).
- `nas.hostPolicy.mutableLocalPasswords` and `directCockpitRecovery` never had an effect. They are ignored with a warning (#411).
- Backups work: `nas.backup` no longer fails on a path that does not exist on this appliance, keeps its runtime state across a restart, and also stores what symbolic links in the recovery paths point to. The restore verification checks the size and the Authentik data. A last success older than three days is shown as out of date.
- A broken backup or UPS setting no longer keeps the whole NAS offline; it is reported and the unit that needs it fails.
- After a power cut the NAS waits for the network and then starts Caddy, and one unplugged trusted port does not close the others.
- At boot, one application that cannot start no longer stops all others.
- `nas-update` rolls back to the generation that ran before, reports "already deployed" when nothing changed, and accepts a degraded but working pool with a warning.
- An application route cannot take over `/`, sign-in, setup, settings or unlock pages. A route at the root of its own hostname can have other routes below it. A disabled application no longer blocks its paths and ports.
- An edit made while an update of the applications is rolled back is kept and applied afterwards.
- CopyParty starts when one of its folders is missing, and a new user gets the personal share in Syncthing too.
- `runtime.restart` works for `oci`, and a virtual machine can keep its disks in `/var/lib/libvirt/images`.
- The setup page shows why setup failed. It kept saying that the status was unavailable.
- `targetPort` works for isolated applications, as documented.
- Isolated containers can resolve names. The firewall blocked Podman's resolver on the bridge.
- A LAN port of an application no longer closes the ports that only the appliance zone opens, such as NUT.
- Applying unchanged Managed Services writes nothing. Files beside the YAML files are kept, and an edit made while a new version is published is not lost.
- First-run setup keeps a KeePassXC database that opens with the given password, and puts the old one back when it cannot create a new one.
- A state restore replaces each file or directory in one step. A failed clean-up of old snapshots no longer reports a finished restore as failed.
- A command that succeeds but leaves a process behind is no longer reported as failed.
- The setup capability no longer appears in the Caddy access log.
- Failures of the identity synchronization raise an alert.
- The recovery password hash is part of the backup.
- A `$` in a storage, credential or device path of a container is kept. systemd expanded it as a variable.
- Stage Vaultwarden's native backup in the configured private Restic staging directory, including on appliances with the older Vaultwarden seed.
- Backups remove temporary snapshots that an interrupted run left behind, also after a power cut (#267).

## 0.1.27 — 2026-12-19

### Security

- `nas-setup` creates the share directories and chowns the KeePass directory and database through descriptor walks with `O_NOFOLLOW` (new hidden `nas-setup root-fs` helper when run through sudo), and empties the regenerated identity directories the same way, so a symlink planted by a service account is refused instead of being chowned, chmodded or deleted as root.
- A root process ignores `NAS_OPERATION_ROOT` outside the explicit unprivileged-test mode; the production lock directory must be `root:nas-operations` with mode `2770` (`oplockrule.TrustedRoot`, `OverrideAllowed`). `nas-secrets` takes the coordinator only from its pinned settings, and the `nas-state` wrapper unsets the database command, test-mode, registry and lock-root variables and pins the rollback root, restore journal and quiesce switch.
- `nas-v2 vm-stop` treats only a missing libvirt domain as stopped; a libvirtd outage is an error.
- Capability and service identifiers share one grammar, the verified `routerule.ValidID`; capability ids no longer accept `.`.
- A network backup backend served by this host (loopback, local address or hostname, `rclone:local:`) is classified `this-host` and never counts as an independent copy (`backuprule.NetworkLocation`).
- First-start job requests, setup password files and the ntfy credential files are read through one checked reader (`internal/privfile`): `O_NOFOLLOW`, regular file, no group or other access, owned by the invoking user (root for a root worker), in a directory owned by root or that user and not group- or other-writable; symlinked parent components are allowed.
- The offline V2 editor refuses to replace an existing authority file without its expected revision.

## 0.1.25 — 2026-12-18

### Changed

- V2 `runtime.type: systemd` refuses reserved appliance units (`sshd`, `caddy`, `firewalld`, `systemd-*`, the unlock, setup, bootstrap, protected-services and managed-services units, and others) and the generated `nas-v2-` namespace; the projection and the reconciler refuse to link, start or stop them as well (GOBRA-V2P-12).
- `nas-v2 apply` refuses to run without a platform capability inventory, so `--no-platform` or a missing inventory can no longer skip every `requiresCapabilities` check; `validate` stays lenient.
- `caddy-project` re-applies the route-path policy (encoding, outpost and Cockpit prefixes) to the paths it renders.
- The rollback guard claims a rollback without a record only when invoked as `nas-v2 guard fired --recovery-hook` (the failure hook); a stale timer firing after collection no longer re-runs the rollback.
- Gobra specs now state what the register claims: `syspath.Overlaps` is characterised exactly (and no longer trusts `strings.HasPrefix`), `Join`, `Dir` and `Base` relate their result to their input, `hostfs.RemoveAll`/`Unlink` reject root and zero paths (`CheckDir` zero), `secret.ReadLine` states UTF-8 validity and zeroised discards, and `lineio.PlainLine` states `utf8.ValidString`. `utf8.Valid` and `utf8.ValidString` stubs are now defined by `ValidSeq` (A-13).

## 0.1.24 — 2026-12-18

### Changed

- Gobra negative controls are complete: every package with a `gobra.json` (now including `cmd/nas-keepass-setup`, `cmd/nas-secrets` and `cmd/nas-unlock-api`) has controls, a negative run fails when any verified file with a postcondition has no mutation, the shard builder fails on a control without a job, and the requirements register lists every requirement without a control with its reason.
## 0.1.23 — 2026-12-16

### Changed

- Gobra: Managed Services V2 policy decisions are verified in the new `internal/v2policy` and `internal/v2service`: host paths stay under their root with no traversal, storage, attachment and credential shape, runtime command and unit rules, listener ranges that never claim management ports, network and isolation rules, route path encoding, reserved prefixes, overlap and authentication, capability, credential and GPU references, and dependency edges (GOBRA-V2P-01..11).
- V2 route paths refuse `{` and `}` (raw or percent-encoded), so an application route cannot inject a Caddy placeholder into a path matcher.

## 0.1.22 — 2026-12-18

### Changed

- Gobra: state-bundle restore decisions are verified in the new `internal/restorerule`: archive member admission (only regular files and directories; links, devices, FIFOs, sparse and extended headers refused), registry authority resolution with no default, exact manifest-to-payload coverage, per-payload digest equality before commit, the schema/registry/producer version gate, and rollback pruning that never removes a pinned bundle (GOBRA-STATE-09..13).
- State restore refuses a manifest entry for an authority missing from the registry instead of resolving it to an empty authority.

## 0.1.21 — 2026-12-18

### Changed

- Gobra: the privileged-operation lock's admission decisions are verified in the new `internal/oplockrule`: class normalization, coordination-token shape, class coverage, and the decision to admit a child under a parent's lock (GOBRA-OP-01..04). `nas-operation-run`'s launch plan, single coordination-token environment entry and command lookup are verified (GOBRA-OP-05..07).
- Gobra: the operation journal's resume/replace/refuse and manual-recovery guards are verified in the new `internal/opjournalrule` (GOBRA-OP-08..09).
- `nas-operation-run` forwards exactly one coordination-token environment entry on both the new-lock and inherited-token paths.

## 0.1.20 — 2026-12-18

### Changed

- Identity: five reconciliation decisions used stale reads and are fixed: the automation role could go to a replaced account, an account update dropped groups assigned mid-run, an account that lost its managed mark could be deactivated, and Syncthing folders or devices created after the read were overwritten.
- Gobra: every mutating Authentik and Syncthing request now needs a single-use approval minted from the state just read by the new verified package `internal/identityplan` (GOBRA-IDN-09..12); the identity HTTP clients accept nothing else (GOBRA-IDN-13, type-checker enforced).

## 0.1.19 — 2026-12-18

### Changed

- Security: the managed-apply path now enforces the same identity admission as `caddy-project`. `nas-v2 apply` refuses an empty or `|`-containing `NAS_IDENTITY_ADMIN_GROUP` instead of rendering a Caddy matcher that admits users with no groups or spans two group entries, and it refuses a trusted identity-header registry that omits any of the ten headers an identity route writes or copies instead of leaving a client-supplied identity header unstripped. The portal projection refuses the same administrator-group values, so `portal.json` cannot expose identity-protected entries through an empty-group ACL.

## 0.1.18 — 2026-12-18

### Changed

- Security: `caddy-project` accepted an empty `--admin-group`, which made every identity route admit any authenticated user without groups, and an administrator group containing `|`, which could match across two group entries. Both now exit 2, and an identity-header registry that omits a header identity routes write is refused.
- Gobra: new verified package `internal/routerule` (GOBRA-RT-01..06): the closed auth-mode set, a directive plan that strips client identity headers first and proxies last and once with the Authentik gates in order, static and trusted header admission against the registry, no upstream auth on on-demand routes, and the whole-entry capability gate. The Caddy renderer emits each route from that plan; output is otherwise byte-identical.

## 0.1.17 — 2026-12-18

### Changed

- Cleanup: the Python service modules replaced by the Go control plane (`nas_common`, `nas_logging`, `nas_operation_journal`, `nas_operation_lock`, `nas_setup_config`, `nas_setup_first_start`, `nas_syncthing_devices`) and the tests that only exercised them are deleted; behaviour they covered without a Go equivalent is now covered by new Go unit and fuzz tests.
- CI: the Python coverage gate and the `coverage-diff` job are removed because no Python service code remains to measure; Go coverage floors stay enforced by `scripts/go-coverage.py`.

## 0.1.16 — 2026-12-18

### Changed

- ZFS: `nas-zfs-unlock` treats a concurrent pool import as success. If `zpool import -N` fails because another process imported the pool after `zpool list` reported it absent, unlock re-checks `zpool list` and continues instead of failing; a genuinely failed import still fails.
- Docs: the install guide now requires installing the Caddy internal-CA certificate before entering any password instead of accepting the browser warning, declares the recovery user's password hash through a root-only `hashedPasswordFile` instead of an inline store-visible `hashedPassword`, extracts the release archive's single top-level directory into place, points the optional Disko run at `installation/disko-os-disk-example.nix`, and adds the tested swap-file and password-file commands to the install phase.

## 0.1.15 — 2026-12-16

### Changed

- Setup: unlocking now imports the ZFS pool (`zpool import -N`, never forced) when it is not imported; with the default `nas.zfsImportAtBoot = false` nothing imported it after a reboot, so `/unlock/` failed until the operator ran the import by hand.
- Docs: the install guide now follows the tested sequence: install with `installationReady` and `zfsImportAtBoot` off, partition and mount before generating the hardware configuration, the exact `nixos-install` command, the recovery user, finding the address and host name, the internal CA warning, the password rules, and a separate final hardening phase.

## 0.1.14 — 2026-12-16

### Changed

- Runtime: the appliance's own control-plane code no longer runs Python; upstream packages that are Python applications (Authentik, CopyParty, `nixos-rebuild-ng`) still bring their own interpreter. The alertmanager-ntfy credential renderer is the Go command `nas-alertmanager-ntfy-config` (final component opened with `O_NOFOLLOW` in a directory only root can modify, private-mode check, verified secret types, atomic 0400 publish); libvirt pool parsing uses xmllint, the update probe decoder uses jq, and `pkgs.python3` left the setup, Cockpit API, preflight and update runtimes. `nas-update` now runs the candidate's installed-safe preflight (`NAS_PREFLIGHT_INSTALLED=1`) instead of the maintainer preflight, which needs Python and Node, and installed preflight skips the opt-in fuzz step.
- Reliability: 28 shell pipelines of the form `producer | grep -q` raced with SIGPIPE under pipefail and could fail, or under `!` pass, at random, including the guest check that the root Cockpit TCP listener is absent. They now read their whole input, and a contract test refuses the pattern.

## 0.1.13 — 2026-12-16

### Changed

- Firewall: the remote-admin policy now keeps every port the appliance zone owns (SSH, HTTP, HTTPS, HTTP/3 and mDNS) reachable from the LAN once host listeners exist; previously HTTP, HTTP/3 and mDNS were dropped.
- Firewall: listeners, forwards and applied manifests can no longer claim or redirect an appliance management port. `nas-v2 validate` refuses such a listener (`listener-reserved`), the projection refuses it again, and `firewalld-reconcile` refuses a manifest without exactly one correct management policy before calling `firewall-cmd`.
- Firewall: `firewalld-reconcile` takes the configured LAN zone (`--lan-zone`) and refuses a management policy from any other ingress zone or with rich rules. Other policies with egress `HOST` cannot open a management port from the LAN, and V2 zones cannot reach SSH or mDNS on the host; forward targets and rich-rule ports count, and a portless rich rule counts as every port. V2 zones can still reach HTTP and HTTPS on the host, so the single sign-on proxy keeps working.
- Managed services V2: a host-network listener whose `targetPort` is a management port, and `allowedHostPorts` naming SSH or mDNS, are refused at validation and again at projection.
- Gobra: new verified package `internal/firewallrule` (GOBRA-FW-01..05) with negative controls.

## 0.1.12 — 2026-12-16

### Changed

- Reuse a Gobra verdict only when every verifier input (package, imported packages, stubs, configuration, checker and pinned image) is byte-identical; the nightly schedule proves everything from scratch.
- Pack Gobra shards longest-first from measured unit costs and stop gating VM preparation on proofs; the pipeline summary still requires every proof shard.

## 0.1.11 — 2026-12-13

### Changed

- Complete the installed runtime cutover to the Go control plane (`nas-v2`, `nas-cockpit-api`, `nas-doctor`, `nas-setup`, `nas-secrets`, `nas-unlock-api`, `nas-zfs`, `nas-identity-sync`, `nas-operation-run`, and `nas-state`) and remove legacy Python runtime/apply workers.
- Enforce per-package Go statement coverage floors across all 45 Go packages alongside full VM and Gobra verification.
- Keep the remote-admin firewalld policy in the applied manifest, so SSH and HTTPS stay reachable once host listeners exist.
- Give Authentik up to 8 minutes to become ready: its server and worker serialize their startup migration check on a database lock, which took three minutes on slow CPUs and failed setup.
- The installed adversarial command test retries a command that reports a busy privileged-operation lock (exit 75) for up to two minutes instead of failing when a background reconcile holds the lock.
- The installer VM test no longer attaches the deleted host Nix cache when it reboots the switched generation, which failed the package-upgrade job.
- Fix the Cockpit Managed services editor and mode selectors on installed systems: the Cockpit bridge PATH now includes `nas-managed-services-control`, and a failure to load the services document is shown instead of silently ignored.

## 0.1.10 — 2026-12-13

### Added

- Add the Go `internal/cockpitapi` HTTP API and `internal/nasdoctor` / `nas-doctor` diagnostics implementation with reworked `cmd/nas-cockpit-api` worker dispatch.
- Verify `cmd/nas-cockpit-api` and `internal/cockpitapi` (`auth.go` and `ids.go`) with Gobra and enforce all 13 CI negative controls.

## 0.1.9 — 2026-12-13

### Added

- Add the Go `nas-v2` apply, lifecycle, systemd, network, backup, and storage execution paths along with `internal/v2apply` and `internal/v2request` Gobra verification and negative controls.
- Scope `cmd/nas-v2` Gobra verification (`comparison.go`, `cleanup.go`, and `exec_runner.go`) and enforce all `cmd/nas-v2` and `internal/v2apply` negative controls in CI.

## 0.1.8 — 2026-12-12

### Added

- Add the Go Managed Services compiler and projections for Caddy, Authentik, systemd, containers, virtual machines, networking and backups. The installed lifecycle commands still use Python.
- Preserve legacy seeded routes and track pending Authentik objects across interrupted blueprint applications in the Go implementation.
- Verify request header placeholders with Gobra and test generated configurations through the Go command interface.

## 0.1.7 — 2026-12-10

### Added

- Port `nas-state` bundles and `nas-backup-status` to Go (`go/internal/nasstate`, `go/internal/backupstatus`). The binaries are built and tested but the installed commands are still the Python ones.

### Changed

- The Go `nas-state` extracts a bundle in process and streams database dumps to the restore command instead of reading them into memory.
- The Go `nas-backup-status` accepts only `schemaVersion` 1 as an integer, refuses unknown policy and record fields and option abbreviations, and writes UTC timestamps.

### Security

- Verify with Gobra the bundle member names, digests and authority names, the size and free-space arithmetic, extraction (one write per clean relative name), the bundle signature, and the backup repository location and readiness rules.
- Refuse out-of-range `nas-state` limits instead of clamping them, so a negative or oversized value cannot overflow a size total or the rollback retention time.
- Refuse quiesce owner units from the effective configuration that are not valid unit names before they reach `systemctl`.
- Decode `\ooo` escapes in the mount table as one byte, as the kernel writes them.

## 0.1.6 — 2026-12-10

### Added

- Port Authentik and Syncthing reconciliation and account plans to Go (`nas-identity-sync`). The binary is built and tested but the installed command is still the Python one.

### Changed

- The Go `nas-identity-sync bootstrap-runtime-token` prints the runtime and outpost tokens as two plain lines instead of JSON, and Go setup reads them into memory that is wiped.
- Account plans refuse the automation account and every Authentik outpost account, not only `akadmin`.
- The Go reconciler skips and reports Syncthing settings that are invalid or claim a device in use, instead of stopping for every user.
- Syncthing device addresses must be `dynamic` or a `tcp://` or `quic://` address of another machine. The Authentik settings form now refuses anything else, and device names with control characters.

### Security

- Verify with Gobra the rules for identity names and keys, credential endpoints, retries, administrator retention, group names, and Syncthing ownership and addresses.
- Ignore and report Authentik groups whose name could pass for another group in a group header, such as `x|nas_admin`, in the Go port.
- Withdraw Syncthing access before anything is added, so that a failed addition cannot keep it.
- Send Authentik and Syncthing credentials only to `127.0.0.1`, never through a proxy from the environment.
- Issue the runtime token only for a token and an enabled service account that belong to the appliance.
- Treat every unclear answer to a change as uncertain, including redirects, so it needs recovery instead of being repeated.
- Refuse to count disabled accounts as administrators when the base roles are repaired.
- Remove devices that were added to a managed Syncthing folder by someone else.
- Read the Syncthing API key in a child process that runs as the Syncthing account and returns only the key.

## 0.1.5 — 2026-12-09

### Added

- Port first start, account provisioning, the operation journal and the operation lock to Go (`nas-setup`, `nas-operation-run`). The binaries are built and tested but the installed commands are still the Python ones.

### Changed

- The unlock page sends the KeePass password as the raw request body, and a wrong password is its own exit status. Neither is parsed out of JSON or matched in error text any more.
- Usernames start with a letter, and first-start administrators must also be valid Linux account names. Out-of-range limits in the environment are refused instead of adjusted.
- The first-start journal verifier hashes length-prefixed fields instead of a JSON document. A first start that an older release left unfinished cannot be resumed, and an interrupted journal without a verifier is refused once a step has run.
- Administrator passwords may contain a colon.
- Setup sends the storage plan to `nas-setup-storage` as plain lines instead of JSON.

### Removed

- The unsalted password authenticators of older first-start journals, their migration, and `nas-keepass-setup verifier legacy`.

### Security

- Require a fresh, proven device check for every `wipefs` and `zpool create` in the first-start storage helper. Gobra rejects any code path that overwrites a disk without one.
- Verify with Gobra the Go first-start rules for accepted names, disk approval, limits, secret lines and interrupted storage work. Approved disks must match the reviewed ones by identity, not only by path.
- Refuse any path that is not already clean, any name that could be read as an option, and pool names that ZFS reserves. The Go code no longer repairs paths or relies on regular expressions for these checks; Gobra proves them character by character.
- Refuse a disk that is listed twice under different paths, and keep a private copy of the approved disks.
- Zeroise every buffer that a growing secret leaves behind, and refuse a password with control characters before it reaches `chpasswd` or the identity service.
- Require write access in the Gobra contracts of every library call that fills a buffer. Proofs could otherwise treat a random salt or a received password as zeros.
- Match the unlock API's origin and administrator group exactly, and prove its connection limit.
- Claim each disk exclusively from the kernel during the device check instead of parsing `lsblk` and the swap table, and prove that the checked device is the reviewed one. Device mappings, software RAID devices and optical drives are refused.
- Read secret command output into one fixed buffer that is wiped, so a growing buffer leaves no copies.
- Open the `nas-secrets` lock without following a link or truncating the file, and refuse unknown ZFS helper settings.
- Prove that the bootstrap email cannot leave its quotes in the environment file.
- Verify that the ZFS helpers compare the stored key fingerprint before loading or exporting a key.

## 0.1.4 — 2026-12-09

### Changed

- Verify the Go secrets, KeePass setup, unlock API, activation and transaction packages with Gobra. The proofs cover secret redaction and zeroisation, bounded and validated input, the unlock API's origin, group and body checks, and explicit range bounds on its length and backoff arithmetic.
- Prove with Gobra's information-flow mode that every `keepassxc-cli` argument list is independent of the KeePass password and stored values, which reach the child only on stdin.
- Run Gobra in a dedicated sharded CI job that discovers every opted-in package, limits the time of each proof, and checks that deliberate violations of the security contracts are rejected.

## 0.1.3 — 2026-12-05

### Changed

- Use the locked, unmodified nixpkgs Authentik package instead of a custom source build, and import managed blueprints through a small checked adapter around the native importer in the packaged `ak shell`. Blueprint validation and application failures now fail closed instead of being silently discarded, and the V2 object manifest advances only after a successful import.
- Keep generated Authentik blueprints outside the native blueprint discovery root, retire the previously discoverable file before the worker starts, and persist a recovery manifest of possibly-applied objects across failed retries and reboots so an interrupted import cannot orphan objects. Reconciliation retries transient failures up to three times and re-checks the published generation.
- Confine Authentik cookie handling to proxy responses: the remembered-device cookie gains `Secure` and `HttpOnly`, native session `SameSite` behavior is preserved for cross-site SAML POST callbacks, and CSRF and other application cookies are unchanged. Cookie attributes are applied by the same proxy across bootstrap, locked and normal operation.
- Apply the upstream-compatible fallback Content-Security-Policy only to Authentik routes, and only when upstream sends no stricter policy of its own, with SAML form-action origins explicitly configured. This is a deliberate reduction in defense-in-depth relative to the previous nonce-only source patch; every other NAS route policy, authorization, CSRF and session check is unchanged, and the scanner still fails on security findings.
- Treat upstream Authentik login accessibility findings as informational evidence rather than an appliance-owned regression, while continuing to assert that login controls and the submit button stay inside the viewport at every tested size and 200 percent text.

### Removed

- Retired the Authentik accessibility, CSP, known-device-cookie, blueprint-apply-failure and blueprint-transaction-lock source patches together with their patch-only fixtures; the corresponding behavioral checks now run against the unmodified upstream package.

## 0.1.2 — 2026-12-05

### Changed

- Use Nix's native signed binary substitution for individual packages in CI and release preparation; retain content-keyed grouped closure caches and the verified per-run/release handoff, and remove the per-store-path cache action and its GitHub API traffic.
- Avoid invalidating the existing cache schema, avoid recompressing already gzipped NAR streams, and retain recently used source archives so a cached VM-driver delta can restore its missing application roots instead of importing an incomplete closure.
- Complete the older generation's first locked reboot and unlock before hashing persistent state during package-upgrade qualification, and keep Authentik's rotated first-boot key and byte-for-byte KeePass verification intact.
- Keep the authenticated Cockpit page alive while Authentik's CSP is exercised in a second tab of the same browser context, preserving every page-error and CSP assertion across both tabs.
- Prepare the exact-main coverage baseline from a corrected, pinned revision without skipping tests, weakening the coverage threshold, or changing production behavior.

## 0.1.1 — 2026-12-04

### Changed

- Parallelize independent CI qualification, separate basic and merge check identities, and pin installer media per run.
- Limit package-upgrade qualification to the core OS transition and configuration/data preservation across reboot; keep full V2 lifecycle and browser qualification on their existing fresh-install and integration paths.
- Derive encrypted VM watchdog budgets from the phase manifest; serialize Authentik blueprint transactions and repair native scanner controls.

## 0.1.0 — 2026-08-25

### Added

- Consolidated appliance baseline: ZFS pools/datasets, CopyParty file sharing, Authentik identity and capability groups, Caddy forward-auth and landing portal, Cockpit host management, KeePassXC-backed secrets with locked-boot recovery, Syncthing user-device reconciliation, VictoriaMetrics/Telegraf/vmalert observability, and Restic/Syncoid backup paths.
- Managed Services V2: single `services.yaml` authority, `managed-services-v3.schema.json` contract, finite compilation into native systemd, Podman/Quadlet/Compose, libvirt, Caddy, Authentik, and firewalld, with seed-once bootstrap and transactional apply.
- Pi coding-agent integration as a transient `nas-code-agent` sandbox (workspace-allowlisted `nas-code` launcher, llama-swap as the sole model/provider authority, per-session credential isolation).
- Cockpit React/PatternFly 6 interface with Modular pages/components/hooks, schema-driven editor, and fixed privileged API allow-list.

### Changed

- Established `0.1.0` as the canonical SemVer baseline; previous `2.2.0-alpha.x` history has been archived in git history.
- Documentation audit: removed obsolete bootstrap plan and stale Pi design draft, corrected `code-map.md` to match the current module/service layout, aligned `SECURITY.md` locked-state boundary with ADR-0001 (out-of-band recovery only), and trimmed supporting records to one explanation per concern.
- Build/validation: made `validate-structure.py` ignore `.opencode` and other ignored cache directories so local agent artifacts do not fail preflight.

### Fixed

- Preflight now passes on hosts with `.opencode/node_modules` present.
- Security docs no longer claim browser Cockpit recovery while locked.
