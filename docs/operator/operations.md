# Operator command index

The installed manual under `docs/src/` is the canonical task guide. This page is a source-tree command index for console recovery and maintenance.

## Start with diagnostics

```bash
nas-doctor
nas-doctor --json
systemctl --failed
```

`nas-doctor` combines setup state, Managed Services V2 desired/effective-state validation, state-authority health, active privileged-operation status, failed units, storage pool and volume health (ZFS or Btrfs + LUKS2 headers), free space on the system disk, unfinished updates, and backups. It exits with 0, 1 for warnings, or 2 for a critical finding. A timer runs it every day while the NAS is unlocked and sends an alert for a critical finding, such as a backup that never ran. That run waits for up to 30 minutes while a privileged operation such as an unlock or an update runs (`--wait`). It starts with one answer for each area: access, secrets, storage, services, configuration, identity, backup and recovery. Each is `ok`, `attention`, `failed`, `stale` (the last answer is too old) or `unknown` (nothing answered, for example while the NAS is locked). The Overview page of Cockpit shows the same answers. Human output includes the next recovery action when one is known; use `--json` for automation.

## First installation

- [Install and set up](../src/admin/installation.md)
- [Administrator configuration](../src/admin/configuration.md)
- [First start](../src/admin/first-start.md)
- [Storage installation and recovery](../src/admin/storage-recovery.md)

```bash
nas-setup validate-config /path/to/first-start.json
nas-setup prepare-first-start --config /path/to/first-start.json
nas-setup status
```

Complete the workflow itself through the browser First start wizard; it confirms the plan digest and every storage device and runs the guarded job. New-pool creation additionally requires the wizard's destructive opt-in and one exact confirmed device per configured disk.

## Locked boot and secrets

- [Locked-state unlock](../src/locked-unlock.md)
- [Recovery runbook](recovery.md)

A `nas_admin` member can sign in and unlock at `/unlock/`. Otherwise use the local console, SSH with a provisioned recovery key, or hardware KVM. Locked boot has no browser management path.

```bash
sudo nas-secrets activate
sudo nas-secrets stop
```

## Accounts and access

- [Accounts and access](../src/admin/accounts.md)
- [Permission model](../src/permissions.md)
- [Trusted superusers](../src/admin/superusers.md)

```bash
nas-setup account apply --username alice --password-stdin
nas-setup account disable alice
nas-identity-sync status
nas-identity-sync sync-syncthing
```

Authentik owns human identities, groups, and capability assignments. Managed Services V2 only ensures the `application.<service>.<capability>` objects referenced by the desired state.

## Managed Services V2 policy

`/var/lib/nas-control/services/` is the only mutable application desired-state authority. Each application has its own file, for example `photos.yaml`. Use the finite V2 operator commands; there is no resident feature controller or feature database.

```bash
nas-managed-services-control status
nas-managed-services-control document
nas-managed-services-control set syncthing always
nas-managed-services-control set syncthing on-demand
nas-managed-services-control reconcile
systemctl status nas-managed-services-reconcile.service
```

For larger edits, get the revision and the application files with `document`. Then edit one file and replace it. The revision covers all files:

```bash
nas-managed-services-control document | jq -r .revision
nas-managed-services-control document | jq -r '.files[] | select(.application == "photos").yaml' > photos.yaml
nas-managed-services-control replace-document photos.yaml <revision> photos
```

The same command adds an application if it has no file yet. `remove-application <revision> photos` removes the file.

You can also edit the files in `/var/lib/nas-control/services/` directly. Reconciliation starts when a file changes.

An appliance from before the split has all applications in one document. Give each service its own file with `nas-managed-services-control split <revision>`, or with the button in the Cockpit editor. The split does not change the services.

If the authority changed after it was retrieved, fetch the latest document, reconcile the edits, and retry with its revision.

See [Configuration and management map](../src/admin/service-map.md) before changing mutable application settings from the command line.

## Storage and backup

- [Maintenance and service policy](../src/admin/maintenance.md)
- [Observability and alerts](../src/admin/observability.md)
- [Snapshots, replication, and backups](../src/admin/backups.md)

For direct diagnosis:

```bash
# ZFS:
zpool status
zfs list
# Btrfs:
btrfs filesystem show
btrfs device stats /tank

systemctl list-timers
journalctl -b
```

State-bundle operations:

```bash
sudo nas-state export /path/to/nas-state.tar.gz --include-sensitive
sudo nas-state validate /path/to/nas-state.tar.gz
sudo nas-state diff /path/to/nas-state.tar.gz
sudo nas-state restore /path/to/nas-state.tar.gz --apply --confirm-host "$(hostname)" --include-sensitive
```

The scheduled restore verifier is as important as the backup job itself; inspect its result before relying on a backup for recovery.

## Deployment and validation

```bash
nas-update --status --json
./scripts/preflight.sh
nix develop .#qemu-test -c ./scripts/qemu-test.sh all
```

The full QEMU/installer matrix, environment overrides, and failure artifacts are documented in [QEMU and installer validation](../development/vm-testing.md).
