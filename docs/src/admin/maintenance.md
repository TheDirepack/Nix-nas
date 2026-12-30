# Maintenance, service policy, and updates

Use the NAS Cockpit page for routine maintenance. It exposes only fixed, reviewed backend operations; it is not a general root shell.

## Service policy

Managed Services V2 applications can expose one or more runtime modes:

- **Off** — keep the managed workload stopped and remove its V2-owned active exposure policy.
- **On demand** — acquire the native V2 systemd lease after authorized access and release it after the configured idle period.
- **Always on** — keep the managed daemon resident.

`/var/lib/nas-control/services/` is the only mutable application desired-state authority. Each application has its own YAML file. The finite V2 compiler validates dependencies/readiness and projects lifecycle into native systemd units, timers, targets, and drop-ins; there is no resident feature controller or idle reaper. Caddy + Authentik perform request-time authorization before the socket-activated wake helper acquires an on-demand lease.

NixOS still decides which native platform services and packages are installed. Metrics, dashboards, alerts, notifications, backups and the ZFS jobs belong to the appliance: Nix options turn them on or off, not Managed Services.

## Maintenance actions

Depending on installed services, Cockpit can start a ZFS snapshot, scrub or replication, a backup or its restore verification, the jobs of the applications, a restart of the protected services, and the update workflows.

For direct diagnosis, use the generated command reference and systemd journal rather than bypassing the fixed action boundary. Use `nas-managed-services-control status` to compare V2 requested/effective lifecycle state with native unit state.

For offline checks before installation or while debugging, use `nas-v2 validate`, `nas-v2 effective`, and `nas-v2 plan` with `--spec`, `--schema`, and `--platform` overrides as needed. `nas-v2 apply` delegates to the same finite reconciliation entry point used by systemd.

## Rejected application updates

Saving an always-on application's definition in Cockpit under **Managed services** runs its declared
readiness probes after activating an affected runtime. Persistent-daemon
readiness budgets are limited to 150 seconds; longer budgets are rejected during
projection validation before runtime activation. The generated gate includes
a finite startup allowance for probe and process overhead. Affected gates run
together in one systemd job. Before arming rollback, the command derives a finite
budget from the desired dependency graph, declared readiness deadlines and prior
owned units. It includes allowances for ordered dependency startup, sequential
owner activation, compensation and other projections. The CLI and Cockpit wait
beyond that same transaction budget so they can report its result. Large service
graphs can therefore take longer before the rollback guard fires. A desired edit
after budgeting rejects the transaction before compilation and runtime mutation;
retry the edit after the current operation finishes. A probe failure rejects
the apply. The controller attempts to restore the previous generation's runtime
links, previously active owners, and recorded state. It reports failed or
uncertain recovery explicitly; a rejected update must not be treated as healthy
merely because the previous definition is visible again. Transient sessions
that were terminated may need operator recovery.

Generated applications stop with the protected-service target when secrets are
locked. This covers OCI, Python, VM and Compose applications.
`nas-secrets stop` removes runtime secrets only after every protected unit has
finished stopping. It then starts Authentik and Caddy again with the locked
routes, so the NAS can be unlocked in the browser as after a reboot. To also
unmount the ZFS datasets and unload their encryption keys, run
`nas-storage lock`. A generated application owner can only start when the runtime
secret-ready marker is present. When the target starts again after secret
activation, a failed activation's rollback, or a protected restart, Managed
Services queues every enabled application that is stopped. Applications set to
`off`, completed jobs and idle on-demand applications stay stopped. An
application that was already failed keeps its failed state for diagnosis.

Queued is not the same as healthy: check the application's [state](applications.md#read-the-state-of-an-application) and journal.
An application that fails to start does not make secret activation fail.

Use the error on that page and read-only status and journal information to identify
the failed gate. Replace `APP` with the service identifier:

```bash
sudo nas-managed-services-control status
sudo journalctl -b -u nas-v2-ready-APP.service -u nas-managed-services-reconcile.service
```

Check the declared endpoint, path or native-unit probe and the workload's own
logs. Correct the application definition or its dependency, then retry on
that page. An affected unit that is starting, stopping or reloading must settle
before a safe snapshot can be taken. A unit that fails and is restarted again and again
counts as failed and does not block the edit that repairs it. A changed state detected immediately before
mutation also rejects the apply. Keep lifecycle changes on the coordinated
Cockpit/CLI path; avoid direct concurrent `systemctl` changes during an apply.
The final state recheck narrows the race but cannot lock arbitrary root actions. If the error reports manual recovery,
inspect the named units before retrying. Do not clear a readiness failure just
to make an update appear successful; earlier probe failures remain in the
journal even when a later probe succeeds.

## Missing applied configuration history

If reconciliation reports `history has desired revisions but no applied revision`,
stop and inspect the history through console or SSH recovery access. Preserve
`/var/lib/nas-control/config-history.git` and `/var/lib/nas-control/services/` before any repair.
A desired history that was never applied leaves this state. Even an empty first
document does not prove what runtime state was applied.

Reconciliation refuses to invent a rollback target and cannot repair this state. Restore verified matching history from backup or have
an administrator establish the actual last-applied state before repairing the
refs. Do not delete the repository or mark the desired revision applied merely
to bypass the error.

## Updates

`nas-update` separates review/validation from deployment. Without `--apply` it only builds the candidate. With `--apply` it runs these steps and writes each one to `/var/lib/nas-update/journal.json` before it starts:

1. `validate`: build the reviewed commit and check the application files against it;
2. `capture`: save the settings of applications, CopyParty and the network, and copy the Authentik database;
3. `apply`: activate the candidate until the next reboot;
4. `verify`: check the NAS from inside and from outside;
5. `persist`: make the candidate the system of the next boot;
6. `confirm`: check again.

A failure in the first two steps changes nothing. A failure after that starts the `rollback`. The exit status is 70 when the rollback was incomplete. The [Recovery runbook](../reference/project-RECOVERY.md) says what to do then, and after a power cut.

The checkout in `/etc/nixos/nixos-nas` follows the main branch of the project, and
your settings are in `/etc/nixos/machine`. Never edit the checkout: `--sync` only
accepts a clean one that it can fast-forward. `sudo nas-rebuild switch` applies a
change of your settings and keeps the version that runs, also when the checkout
already holds a newer one that was only fetched or that was rolled back.

If the installer could not clone the project, `--sync` reports that it requires a
Git checkout. Replace the files with a clone; your settings stay:

```bash
sudo mv /etc/nixos/nixos-nas /etc/nixos/nixos-nas.old
sudo git clone --branch main https://github.com/TheDirepack/Nix-nas.git /etc/nixos/nixos-nas
```

Use `sudo nas-update --status --json` to inspect the source checkout and current
generation link without requiring deployment tools. Status does not build,
activate a generation, or establish appliance health.

Use the preview on the **Source & updates** page before deployment. After applying an update, verify Cockpit, storage, authentication, and protected-service readiness before considering the deployment complete.

By default, `nas-update --sync` accepts any fast-forward of the upstream branch, so
everyone who can push to that branch can change this appliance. To accept only
revisions from a maintainer, name the SSH keys that may sign them:

```nix
nas.update.allowedSigners = [ "maintainer@example.org ssh-ed25519 AAAA..." ];
```

The commit at the head of the branch, or a tag on it, must carry a signature of
one of these keys. The list comes from the running system, so an update cannot
change it for itself. Nix then builds this commit from the Git objects, not from
the working tree, and only the system that was built is activated. An `http://`
or `git://` upstream is always refused, and `nas-update` runs no script of the
fetched revision before activation.

The checks from inside cannot see whether you still reach the NAS. So the update
waits up to 15 minutes for you after the activation: open Cockpit from another
device and select **Keep the new version** on the **Source & updates** page, or
run `sudo nas-update --keep` over SSH. Without an answer the previous system
returns. Your browser may have to sign in again, because the update can restart
Cockpit.

An independent management probe replaces this answer, and automatic updates
require one. Declare it in the NixOS configuration as an argument vector whose
first element is an absolute executable path:

```nix
nas.update.externalProbeCommand = [
  "${pkgs.openssh}/bin/ssh" "-o" "BatchMode=yes" "probe@monitor.lan" "check-nas-reachability"
];
```

The command must confirm from outside the NAS that its management path is
reachable; a check that only contacts the NAS from itself is not independent.
The arguments are stored in the Nix store, so let the probe read any credential
from its own private file. The installed `nas-update` takes the probe only from
this option and runs it without a shell after local health checks pass. A failing
probe rolls the update back.

`nas-update --status --json` lists every reason `--apply` would refuse in
`applyBlockers`:

- the configured probe is invalid, including a first element that is not an
  existing executable;
- protected services are stopped;
- a Managed Services reconciliation is pending or running, or its state cannot
  be read;
- the list of applications cannot be read;
- an earlier update left the NAS in a mixed state.

**Source & updates** shows these reasons and disables Apply, and
`nas.autoUpdate.apply` cannot be enabled without a probe and
`nas.update.allowedSigners`. Validation and fetching
remain available. Status never launches the probe or contacts applications.
`--allow-local-health-only` skips the answer of an administrator. It is no
permission to ignore an invalid probe, and Cockpit never passes it.

### Health checks after activation

After activating a candidate, `nas-update` checks fixed infrastructure: SSH,
storage, trusted interfaces, PostgreSQL, Authentik, Caddy, Cockpit and the
management route. It also checks every unit that Managed Services V2 last
committed to start. An application turned off in Managed Services is not
required to run. Restarted applications may still be starting, so the check
waits up to five minutes in total, one shared deadline, for Managed Services
reconciliation to settle and for each unit to become active. A unit that fails,
or is still not active at the deadline, fails the check. A readiness gate, which runs once and then stops,
only has to finish without failing.
The same application check runs before building. An application that is already
down then gives a warning, and the check after the update leaves it out. If a
Managed Services reconciliation is still pending or running, `--apply` refuses
before any snapshot or activation; wait until it settles. If the V2 start state is missing or invalid
while protected services run, `--apply` refuses rather than guessing.

## Schedules

The appliance's own jobs run from native systemd timers. They run only while the NAS is unlocked; a run missed while it was off or locked follows after the next unlock. The schedules of application jobs in Managed Services V2 compile to native timers as well.

Common scheduled work includes:

- Sanoid snapshots;
- a scrub of the managed ZFS or Btrfs pool and optional ZFS trim;
- Syncoid replication;
- a backup with Hangar and the restore verification;
- SMART monitoring of the disks;
- identity reconciliation;
- the daily check with `nas-doctor`;
- the weekly removal of unused container images, and of system generations older than 30 days; and
- optional update validation/application.

The scheduled scrub checks only the pool that holds the data of the NAS (`nas.storageRoot`). A ZFS root pool and pools that you added yourself need a schedule of their own, for example a systemd timer that runs `zpool scrub <pool>` or `btrfs scrub start <path>`.

Check the schedules in Cockpit or `systemctl list-timers` when troubleshooting missed work.
