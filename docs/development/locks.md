# Locks

Four locks coordinate changes of the appliance. Each has one purpose, and they are always taken in this order:

| Order | Lock | Protects | Taken by |
|---|---|---|---|
| 1 | operation: `/run/nas-operations/operation.lock` | one privileged change of the appliance at a time | `oplock.Acquire`; `nas-operation-run` for shell and Nix callers |
| 2 | backup: `/run/nas-operations/backup.lock` | a running backup from an update, a state restore and a setup, and these from a backup that starts | shared by `nas-operation-run --backup`; exclusively by `oplock.Acquire` for the classes of `oplockrule.ExcludesBackup` |
| 3 | secrets: `/run/lock/nas-secrets.lock` | the tree `/run/nas-secrets` and its `ready` marker | `nas-secrets`; the units that queue a V2 reconcile |
| 4 | desired state: `/var/lib/nas-control/.services.lock` | the V2 desired state and what is compiled from it | `desiredstate.Lock` in `nas-v2`; the Caddy selector |

All are kernel `flock` locks. They end with the process that holds them, so a crash leaves none behind.

Other locks guard one file inside one command (`/run/nas-control/caddy-select.lock`, the guard file of an apply, the state of the backup runtime, the alert queue, the setup capabilities and submissions). Take one only as the innermost lock, with one exception: the Caddy selector holds its own lock while it takes the lock of the desired state, and nothing takes them the other way round.

## Rules

- **The command that changes something takes the lock, for as long as it changes something.** A caller that starts a systemd unit does not hold the operation lock around the start, because the unit has no token and would find the lock busy. `nas-cockpit-api` therefore holds no lock. For a protected restart and for first start it asks `oplock.CheckFree`, which holds nothing. It spares the caller work that would fail; the worker can still lose the lock to another operation and then reports it.
- **Do not wait for a later lock's owner to take an earlier lock.** A change of the desired state holds the operation lock and waits for `nas-managed-services-reconcile.service`. A unit that an apply starts must therefore never take the operation lock.
- **Classes describe, they do not separate.** There is one operation lock. The classes (`storage`, `identity`, ...) are shown to the operator and limit what a nested command may do.
- **Nothing waits for a backup while it holds the operation lock.** The export of the control state inside the backup needs that lock. `oplock.Acquire` releases it, waits, and takes both again.
- **A backup and an update wait for each other.** `nas-update` waits up to two hours for a running backup, then it exits with status 75. A backup that comes due during an update waits for its end. A rollback of a ZFS dataset, a state restore and a setup fail at once while a backup runs.
- **`Blocking` is for work that may start later.** The nightly `nas-state export --wait` and `nas-setup account apply` and `disable` wait for their turn. Everything else fails at once with a message that names the conflict; `nas-operation-run` exits with status 75.

## Nesting and delegation

A command that runs inside an operation does not take the lock again. It proves that its parent holds it, with the coordination token:

1. `Acquire` creates a random token and puts it in its environment (`NAS_OPERATION_COORDINATION_TOKEN`), from which children inherit it. The record in the lock file holds only the SHA-256 digest of the token.
2. A child finds the token. `ValidateCoordinationToken` admits it when the lock is held now, the digest matches, and the classes of the parent cover those of the child. The class `appliance` covers all.
3. The delegation ends when the parent releases the lock or dies. The token then matches nothing, also when a child still runs. A parent must therefore wait for its children.

Never put the token in an argument, a file or a log: every local user can read the arguments of a process. `sudo` keeps it only for the group `wheel` (`security.sudo.extraConfig` in `modules/nas/config/system.nix`). A systemd unit does not inherit it.

## Exceptions

| Code | Why it does not take the operation lock |
|---|---|
| `nas-zfs-unlock` | Activation holds the lock and waits for this unit. The unit runs in the start-up sequence of `nas-secrets activate`; do not start it by hand. |
| `nas-zfs-create-encrypted-dataset`, as root with `NAS_SETUP_ALLOW_ROOT=1` | The first-start worker holds the lock and runs it in a transient unit, which cannot inherit the token. |
| `nas-managed-services-reconcile.service` and its rollback | The command that changed the desired state holds the lock and waits for them. They also start by themselves after an edit of a file. The lock of the desired state serializes them. |
| Backup, replication, scrub and snapshot jobs | They can run for hours and only read or add. A backup holds the backup lock instead. The `zfs rollback` wrapper refuses while a replication runs. |
| Cloud sync tasks | They can run for hours, and change only a remote or add files to one folder. The `zfs rollback` wrapper refuses while one runs. |
| Read-only commands (`status`, `document`, `validate`, `diff`) | They read files that are replaced by a rename. `desiredstate.Read` notices a directory that was exchanged while it read, and reads again. |

A state restore replaces the desired state by exchanging the directory. It holds the operation lock with class `appliance`, and every command that edits the desired state needs that lock too. Someone who edits a file with an editor takes no lock: `Snapshot.Replace` compares the files again before it writes, and refuses when they changed.
