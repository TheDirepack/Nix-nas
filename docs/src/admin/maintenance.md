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

Saving an always-on application's definition in Cockpit Services runs its declared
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
locked. This covers OCI, executable, Python, VM and Compose applications.
`nas-secrets stop` removes runtime secrets only after every protected unit has
finished stopping. It then starts Authentik and Caddy again with the locked
routes, so the NAS can be unlocked in the browser as after a reboot. A generated application owner cannot start without the
runtime secret-ready marker. When the target starts again after secret
activation, a failed activation's rollback, or a protected restart, Managed
Services queues every enabled application that is stopped. Applications set to
`off`, completed jobs and idle on-demand applications stay stopped. An
application that was already failed keeps its failed state for diagnosis.

Queued is not the same as healthy: check the application's status and journal.
An application that fails to start does not make secret activation fail.

Use the Services error and read-only status and journal information to identify
the failed gate. Replace `APP` with the service identifier:

```bash
sudo nas-managed-services-control status
sudo journalctl -b -u nas-v2-ready-APP.service -u nas-managed-services-reconcile.service
```

Check the declared endpoint, path or native-unit probe and the workload's own
logs. Correct the application definition or its dependency, then retry through
Services. An affected unit that is starting, stopping or reloading must settle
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
An interrupted bootstrap from an older installation can leave this state, but
so can a genuine desired history that was never successfully applied. Even an
empty bootstrap document does not prove what runtime state was applied.

Bootstrap refuses to invent a rollback target and cannot automatically repair
this preexisting state. Restore verified matching history from backup or have
an administrator establish the actual last-applied state before repairing the
refs. Do not delete the repository or mark the desired revision applied merely
to bypass the error.

## Replication drill cleanup

`./scripts/live-validation.sh syncoid` creates a disposable child dataset under `NAS_SYNCOID_SOURCE` and claims `<NAS_SYNCOID_TARGET>/nas-live-<timestamp>` on the receiving host. A successful drill destroys the source child and its snapshot, the clone, the replicated `@validation` snapshot, the replica, and the claim, all non-recursively. No replicated target dataset remains after a successful drill.

A failed replication or verification is deliberately left in place for inspection: the claim dataset and any replica, complete or partial, beneath it remain on the receiving host. Review the Syncoid error or the failed marker check before destroying them manually; the drill does not retry or clean a failed target.

## Failed identity account-plan recovery

An interrupted `nas-identity-sync apply-accounts` can leave the durable
account-plan journal in `failed` status. A corrected plan with a different
fingerprint is intentionally blocked until the operator reviews the partial
changes: some earlier Authentik user or password operations may already have
succeeded, even when the entire plan failed.

Inspect the password-free journal summary, the live identity model, and every
account the failed plan touched. `nas-identity-sync status` lists usernames
only; it does not show an account's active state, email, or group membership:

```bash
sudo nas-identity-sync account-journal
sudo nas-identity-sync status
sudo nas-identity-sync export-account USERNAME
```

For a read-only recovery review against the original transient plan, run
`sudo nas-identity-sync review-account-recovery /secure/path/to/plan.json` (or
use `-` to supply the plan on stdin). The result includes the exact journal
revision, recorded step progress, a provider preview, and active/managed status
without account details or passwords. Provider state can change after the
review. The plan fingerprint identifies its non-password fields and whether a
password was supplied; it does not verify password values.

Run `export-account` for each username named in the journal steps and compare
its active state, email, and base identity roles against the intended plan.
The journal and exports never return passwords. If the failed plan included a
password change, verify the account's actual credential in Authentik (Users >
account > set or reset password) before assuming the old or new password is in
effect, and record what you verified in the cancellation note.

Resuming the same plan rechecks completed account updates and deactivations
against live Authentik state before continuing. The retry stops before further
account changes if a completed update has drifted or a completed deactivation
no longer matches its expected inactive, setup-managed state and disabled role.
Reconcile that account with the intended plan, or review and
cancel the failed plan before submitting a corrected one. Application capability
memberships are preserved. Repeating password changes on an incomplete plan
still requires `--confirm-password-reapply`.

Only after reviewing the completed and failed steps, explicitly abandon the
unfinished journal using the exact fingerprint and journal revision reported
above, plus a note:

```bash
sudo nas-identity-sync cancel-failed-accounts \
  --fingerprint FINGERPRINT_FROM_ACCOUNT_JOURNAL \
  --revision REVISION_FROM_ACCOUNT_JOURNAL \
  --note "Reviewed partial account changes and prepared a corrected plan"
```

The revision covers the whole journal state, not just the plan. If another
operator resumes the same plan and it fails after further steps, the previous
revision no longer matches and cancellation is refused until the new state is
inspected.

Cancellation preserves an owner-private verbatim copy of the cancelled journal
under `/var/lib/nas-identity-sync/account-plan-history/`, together with a
separate `-cancellation.json` record holding the fingerprint, journal revision,
timestamp, note, and archive path. The record survives a later corrected
`apply-accounts`, which replaces only the active journal. Cancellation does
**not** undo any Authentik changes, restore passwords, delete identities, or
automatically replay the plan. Any unfinished journal can be cancelled, also one
that a crash or a lost reply interrupted; the command refuses while another
identity operation runs. After cancellation, preview the corrected plan and
apply it deliberately using the
normal workflow.

## Updates

`nas-update` separates review/validation from deployment. It validates the candidate checkout, tests and builds the target generation, records update state, and retains NixOS rollback behavior.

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
change it for itself. An `http://` or `git://` upstream is always refused, and
`nas-update` runs no script of the fetched revision before activation.

Persistent deployment requires an independent management probe. Declare it in
the NixOS configuration as an argument vector whose first element is an absolute
executable path:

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

- no probe is configured;
- the configured probe is invalid, including a first element that is not an
  existing executable;
- protected services are stopped;
- a Managed Services reconciliation is pending or running;
- an application that Managed Services expects to run is down.

**Source & updates** shows these reasons and disables Apply, and
`nas.autoUpdate.apply` cannot be enabled without a probe and
`nas.update.allowedSigners`. Validation and fetching
remain available. Status never launches the probe or contacts applications.
`--allow-local-health-only` is a recovery-plane override for an absent probe, not
permission to ignore an invalid one; Cockpit never passes it.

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
The same application check runs before building. If an enabled application is
already down, or a Managed Services reconciliation is still pending or running,
`--apply` refuses before any snapshot or activation. Repair the application,
turn it off, or wait for reconciliation to settle first. If the V2 start state is missing or invalid
while protected services run, `--apply` refuses rather than guessing.

## Schedules

The appliance's own jobs run from native systemd timers. They run only while the NAS is unlocked; a run missed while it was off or locked follows after the next unlock. The schedules of application jobs in Managed Services V2 compile to native timers as well.

Common scheduled work includes:

- Sanoid snapshots;
- ZFS scrub and trim;
- Syncoid replication;
- Restic backup and restore verification;
- SMART monitoring of the disks;
- identity reconciliation and health checks; and
- optional update validation/application.

Check the schedules in Cockpit or `systemctl list-timers` when troubleshooting missed work.
