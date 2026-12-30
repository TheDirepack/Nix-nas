# First start

`nas-first-start.service` runs automatically at each installed boot when
`nas.firstStart.enable` is true. It inspects the configured setup file and
publishes a password-free state document. It prepares the resumable workflow;
after setup, Cockpit stays closed until the NAS is unlocked.

The service does not silently create a pool, read a KeePassXC password, or make
identity changes. It prepares the resumable workflow and shows one of these
states in `nas-setup status`:

- `configuration-missing`: create the storage plan in the wizard or supply a reviewed JSON file;
- `configuration-invalid`: correct the reported schema or policy error;
- `state-invalid`: `/var/lib/nas-setup/state.json` is damaged; restore it;
- `journal-invalid` or `journal-unreadable`: the setup journal is damaged or
  could not be read; repair it from the console. `journal-invalid` also reports
  an interrupted run that recorded no password verifier, so no password can
  resume it; start over with `sudo nas-setup abandon-first-start`;
- `manual-recovery-required`: a step stopped where only an operator can decide;
- `ready`: review the exact non-secret storage and account plan and the plan
  digest, then enter the KeePassXC database password;
- `complete`: setup has finished. This state stays; use `sudo nas-doctor` for the
  health of the running NAS.

If the protected services do not start after provisioning, run the same reviewed
plan and digest again from the console or SSH. That only starts the services; it
does not repeat storage or account work.

An installation-ready system requires matching installer records in
`/etc/nas-setup` and `/var/lib/nas-setup` to start provisioning. Setup records
the start in both locations and in its journal before making provisioning
changes. If all setup evidence disappears or the enrollment copies disagree,
first start stops and directs you to [Recover missing setup evidence](storage-recovery.md#recover-missing-setup-evidence).

The defaults are:

```nix
nas.firstStart.enable = true;
nas.firstStart.configFile = "/var/lib/nas-first-start/first-start.json";
```

Installation readiness permits the default plan to be absent before setup starts,
so the wizard can create it. An explicit custom path must already contain a
root-owned plan. After setup starts, the original plan remains required for recovery.

`nas-setup` performs the actual appliance workflow by calling the existing
component authorities in their required order. It does not replace NixOS,
KeePassXC, Authentik, CopyParty, or ZFS.

## First-boot Authentik access

The setup wizard and its submission and resume APIs require an authenticated
member of `nas_admin`, including when a failed Managed Services reconciliation
returns the appliance to its setup pages. Job polling and the completed-job
reboot action use the wizard's temporary capability so setup can finish while
Authentik's bootstrap identity is being replaced.

Group names are case sensitive. Cockpit admits only members of
`nas_admin`, before and after setup.

The first-boot Authentik setup identity is `akadmin`. Its **Authentik password is
randomly generated on first boot**, independently of the first Linux login.
It is kept in a private, root-owned boot-side environment file rather than in the
Nix store, release notes, or the installer image. From a trusted local console or
a previously authorized SSH recovery session, retrieve only the password:

```bash
sudo sed -n 's/^AUTHENTIK_BOOTSTRAP_PASSWORD=//p' /var/lib/nas-control-plane/authentik-credentials/environment
```

Do not share the full environment file: it also contains the signing secret and
bootstrap API token. Setup replaces this password while it runs. If setup stops
and asks you to sign in again, read the password again with the same command.
Setup retires the bootstrap identity at the end.

The separate **first Linux login** also uses username `akadmin`. Its
password is random and appears only on the local console (monitor or serial
line), above the login prompt. Linux requires a new password at that first
login. Until you choose one, every start of the NAS replaces the random password,
so read it from the screen again after a restart. It is not in the release, the
Nix store, the journal or a file on the disk; root can read it in
`/run/issue.d/90-nas-first-login.issue`, which is in memory. Do not use the Linux
password to sign in to Authentik.

The setup workflow creates the administrator you choose, verifies that account
as the first permanent Linux recovery administrator and as an enabled
Authentik `nas_admin` member. Its Linux home is
`<nas.storageRoot>/homes/<username>`, never `/home/<username>`. Setup then removes
the disposable local account and retires the bootstrap Authentik
identity. Do not use either `akadmin` for normal administration.

The first Linux login and the Authentik bootstrap identity have separate passwords. The
wizard asks separately for the KeePassXC database password because it only
unlocks the appliance secret database; it is not an account credential.
KeePassXC, Authentik, and PostgreSQL remain under
`/var/lib/nas-control-plane` on the system partition so they are available at
the unlock boundary. If a `NAS.kdbx` already exists and opens with the password
entered in the wizard, setup keeps using it. Otherwise setup first creates a
fresh database as `NAS.kdbx.new`, and only when that one opens does it take the
place of the existing one, which stays in the same directory as
`NAS.kdbx.replaced-<UTC timestamp>`. An interruption or a failure before that
moment leaves the existing database as it was; run setup again. Setup never
deletes a database. Its completion report in `/var/lib/nas-setup/state.json`
names the kept file as `database.preserved`. To go back to it, move it to
`NAS.kdbx` again with `sudo mv --no-clobber`, after you moved the new database
to a name of its own. If the managed ZFS dataset is already encrypted, as after an
interrupted run, setup keeps the existing database because it holds the only
copy of the dataset key, and refuses to continue unless you enter that
database's password. Setup also discards the temporary Authentik/PostgreSQL
state and regenerates clean databases there; it never moves them onto ZFS.

The KeePassXC database password is the only protection for the storage
encryption key and every service secret, and the database is part of
each backup. The wizard and setup backend therefore require at least 16 characters
and at least 6 different characters, and reject a password equal to the
administrator password. A passphrase of several unrelated words works well.
The Storage step includes an explicit storage encryption toggle, enabled by
default. When enabled, setup creates the KeePassXC database first and uses its
new storage key to create either an encrypted ZFS dataset or per-disk LUKS2
encryption beneath Btrfs (with compressed LUKS2 header backups saved in
`/var/lib/nas-storage/luks-headers/`). Turning the toggle off is an explicit
choice for that installation and is recorded in setup state.

The browser wizard keeps this boundary out of the setup form: Authentik is the
temporary access gate, not a separate configuration step. The wizard focuses
on the administrator account, storage plan, and final confirmation. Host locale
remains declarative NixOS configuration rather than a second mutable setup
authority.

On a fresh appliance, choose from the proposed ZFS or Btrfs pool presets (including
mixed-size Btrfs RAID1 presets when empty disks differ in size) or expand
**Advanced** to choose the backend (`zfs` or `btrfs`), data disks, layout, pool
name, dataset, and cipher, then choose **Review storage plan**. Btrfs refuses
RAID5, RAID6, and host-managed SMR disks. The CLI validates device use and creates
the missing root-owned plan without formatting disks. Until setup has started,
**Change storage plan** replaces the storage part of the plan and keeps its
accounts. The destructive confirmation remains a separate step.

For advanced preconfigured installations, copy `setup/first-start.example.json`
and edit it outside the Nix store. The file
may define storage creation, Authentik accounts and reserved NAS groups. Turn
applications on or off in Cockpit after setup.

Do not place plaintext passwords in the JSON file. Each account can reference a
private password file:

```bash
install -m 0600 /dev/null /run/keys/nas-alice-password
read -r -s -p 'Alice password: ' password
printf '%s\n' "$password" > /run/keys/nas-alice-password
unset password
```

`nas-setup` rejects password files with group or other permissions, rejects
symlinks, requires a regular UTF-8 file containing exactly one non-empty line,
and opens each file exactly once. Passwords are retained only in a transient
in-memory Authentik plan, sent over stdin to `nas-identity-sync`, removed from
the plan on every exit path, and omitted from
`/var/lib/nas-setup/state.json`.

The schema is strict: unknown top-level, storage, or account fields are
rejected so a misspelled safety or account field cannot silently fall back to a
default. Password-file paths must be absolute.

Validate the file before making changes:

```bash
sudo nas-setup validate-config /var/lib/nas-first-start/first-start.json
```

## Complete first start

On the first installed boot, complete setup through the browser wizard: sign
in at the appliance address with the bootstrap Authentik identity above and
open the First start wizard. The wizard shows the exact pool, dataset,
topology, and stable device paths prepared from the
configuration file; it collects the KeePassXC database password and the
administrator account, submits the guarded first-start job, and reports
progress until the appliance is complete.

Only one first-start submission can own the wizard's active-job tracking at a
time. A second submission returns HTTP 409 while the matching systemd worker
or detached storage-host work is still active, without replacing the tracked
job or its capability. Submission, resume and reboot requests also return
HTTP 409 while another tracking transition is in progress.

If the browser gets no answer after **Run setup**, the wizard says that setup may
have started and looks for the running job. It offers **Run setup** again only
when the appliance confirms that no job exists.

Refresh and resume through the reauthorized wizard after an interruption.
If systemd confirms the worker stopped and no detached storage-host work
remains, resume reports the interrupted job as failed instead of polling a
stale `pending` or `running` record forever. The original durable progress
and diagnostics are retained. Review the setup journal before choosing
**Retry setup**; this does not acknowledge or bypass a `manual-recovery-required` journal. An unavailable or
ambiguous systemd query returns HTTP 503 and preserves the existing job and
capability; repair the query failure rather than deleting tracking files.

The setup API gives clients 30 seconds to send the complete request headers and
body. After a valid request arrives, status preparation and job submission use
their existing command timeouts; the request-read deadline does not discard a
legitimate processing response. A disconnected browser still does not cancel
the detached worker. Refresh and resume to recover its progress.

The browser wizard is the primary first-start interface. Cockpit links to this
same wizard instead of maintaining a second setup form. CLI commands own plan,
identity and storage validation, authorization, locking, journal and execution.
For trusted backend/recovery integrations, `nas-setup first-start` also accepts
`--secret-payload-stdin`: one bounded JSON line containing `keepass` and the
administrator's `username`, `name`, `email`, and `password`. The same secret
validator runs in the API and detached worker. This input does not bypass the
configured local recovery administrator, plan digest or exact disk confirmations.
Keep secrets out of arguments, environment variables and persistent JSON files.

When the plan creates a pool, the wizard requires the destructive-storage
confirmation before it will submit. It includes the SHA-256 digest of the plan
you reviewed in that request. The backend re-reads and normalizes the root-owned
configuration, recomputes the digest, copies the exact device list into the guarded
invocation, and rejects a stale digest or mismatched device confirmation.

Setup is resumable. Completed stages are reused only after their live
postcondition probes still pass. A `manual-recovery-required` journal never
automatically resumes; repair the reported authority and run
`sudo nas-setup reconcile-first-start --note 'what was repaired'`, or use Cockpit's
First start page, before retrying. The wizard shows this state, and the step
that stopped, before you enter passwords, and it does not offer a retry until a
refreshed plan shows the acknowledgement. An interrupted journal that can resume
is also shown; resume it with the same administrator and KeePassXC passwords.
If setup stops during storage mutation, review the host storage unit and the
actual pool and dataset state from the console or SSH before acknowledging
recovery. If pool creation was interrupted, recover or import the intended
pool first. Setup will only resume against an existing pool after a recorded
creation attempt.
Keep the recovery terminal available until the protected stack is ready.

A reboot during setup does not need the disks again. When the journal shows that
storage work had started, setup imports the configured pool, does not ask for a
second erasure, and repeats the steps whose effect the reboot removed.

To start over with other disks, another encryption choice, or other names and
passwords, run this on the console or over SSH:

```bash
sudo nas-setup abandon-first-start
```

It deletes nothing. It refuses while a pool that the unfinished run created
exists, and after setup has created an account. Then finish the run, or destroy
the new pool yourself before you try again. A pool that existed before the run
stays as it is, and the next run can use it.

An encrypted dataset opens only with the KeePassXC database of the system that
created it. Setup refuses such a pool until you copy that database to the path
it names.

Identity database regeneration pauses the timers that trigger identity and
Syncthing synchronization and drains their pending jobs before stopping
Authentik/PostgreSQL. Previously active timers resume only after regeneration
succeeds. If this stage fails, leave those timers stopped while repairing the
identity stack; their names are logged in the first-start worker's journal.
After recovery and successful setup, use `sudo systemctl start EXACT.timer`
for each previously active timer still paused. Do not start synchronization
against partially regenerated databases.

The workflow prompts once for the KeePass database password. It then:

1. creates the setup KeePass database or verifies the database from a resumable setup stage;
2. runs `nas-secrets init` idempotently;
3. verifies existing ZFS storage or creates the explicitly confirmed pool and
   managed dataset;
4. creates the permanent local recovery administrator with a private home on
   that ZFS dataset and removes the disposable local account;
5. activates secrets and starts the protected service target;
6. bootstraps reserved Authentik groups;
7. creates or updates configured accounts and passwords, including the chosen
   administrator;
8. creates only the ZFS-backed personal directories required by file-enabled
   accounts, leaving CopyParty ACLs and volumes authoritative;
9. reconciles managed Syncthing objects when enabled;
10. checks the mounts and the identity state; and
11. writes a password-free completion report to
    `/var/lib/nas-setup/state.json`.

## First-start commands and automation

Review the prepared plan from the recovery plane as the configured local
administrator (`akadmin` until setup completes, then the administrator you
created). `prepare-first-start` writes the published status and needs `root`:

```bash
sudo nas-setup prepare-first-start --config /var/lib/nas-first-start/first-start.json
sudo nas-setup status
```

Submit the workflow through the browser wizard. The submission path validates
`sudo` authorization, re-reads the root-owned configuration, confirms the plan
digest and every storage device, and runs the guarded first-start job as an
authorized root operation without exposing the KeePass or administrator
passwords to a shell. Any account `passwordFile` referenced by the JSON must
exist when the job runs.

## Browser access before setup and while locked

Open the wizard directly on the appliance's HTTPS origin. Browser submissions
from another origin are rejected, including a sibling application hostname.
Authorized nonbrowser recovery clients can continue sending requests without an
`Origin` header; they still require the normal authenticated or capability path.

Before setup completes, the Authentik gate protects every management route.
The setup wizard is reachable only after signing in with the bootstrap
Authentik identity. After setup, a locked boot serves Authentik sign-in and the
`nas_admin`-only `/unlock/` page; see [Locked-state unlock](../locked-unlock.md).

The Storage step can import a [pool of another system](existing-pool.md). It also
links to Cockpit Storage for disk partitioning and to the Cockpit terminal for advanced ZFS work. Return to the wizard and
refresh the plan after changing the disk layout; the destructive operation
still uses the reviewed device list and plan digest.

## New-pool safeguards

Pool creation supports `single`, `stripe`, `mirror`, `raidz1`, `raidz2`, and
`raidz3`. The wizard records stable `/dev/disk/by-id/...` paths; use them in a
plan that you write yourself too. The CLI sets `ashift=12` by
default, enables `compression=zstd`, disables `atime`, uses `xattr=sa` and
`acltype=posixacl`, leaves the pool root unmounted, and enables pool autotrim.
The `ashift` value can be changed in the setup file before creation.

Example mirror configuration:

```json
{
  "storage": {
    "createPool": true,
    "devices": [
      "/dev/disk/by-id/ata-EXACT_DISK_0",
      "/dev/disk/by-id/ata-EXACT_DISK_1"
    ],
    "topology": "mirror",
    "wipeDevices": true,
    "ashift": 12
  }
}
```

Every configured device must be confirmed individually, and all new-pool
creation requires the destructive opt-in in the wizard. Before writing, the
setup backend verifies that each path resolves to a block device and rejects
traversal paths or multiple aliases for the same underlying disk.

Setup also refuses disks that ZFS cannot use, before it erases anything. The
wizard shows the reason beside the disk or under the plan, and
`sudo nas-setup storage-options` lists it as `refusal`:

- a host-managed SMR disk, because ZFS cannot write to it;
- a disk for which the kernel reports an unknown zone model;
- in a mirror or RAIDZ, disks whose sizes differ by more than 16 MiB. Use disks of
  the same size, or partitions of the same size.

Many cheaper SMR disks hide what they are ("drive-managed" or "device-managed").
Setup cannot detect them. Check the data sheet: they are slow when a pool is
rebuilt.

After setup, `sudo nas-doctor --json` describes the pool under `pool`: its backend
and what that can do, the redundancy, the encryption and the disks. The check
`storage.layout` warns about an unsuitable disk and says when the pool has no
redundancy.

The NAS also records how the pool is built, with the model and serial number of each
disk: in `/var/lib/nas-storage/layout.json`, in the backup and, from the next unlock
on, in the entry `storage-layout` of the KeePassXC database. The record is only for a
recovery. The check `storage.record` warns when it differs from the pool, and the
record keeps what it knows about a disk that no longer answers.

`wipeDevices` controls whether `wipefs` runs first; the destructive flag is
required even when wiping is disabled because creating a pool writes ZFS labels.
Existing pools and datasets are never destroyed or recreated by an idempotent
rerun.

The short `/dev/vdb` form is used only by the disposable QEMU tests.

## Account management after setup

After first-start, manage individual accounts with the runtime account commands described in [Accounts and access](accounts.md). Authentik remains authoritative; the NAS command is a guarded convenience for reserved NAS groups, password changes, and Syncthing reconciliation.

## After setup

The setup file is a one-time input. After setup is complete, a changed file has
no effect; use the account commands above and the NixOS configuration.

Successful setup provisions and verifies a scoped runtime Authentik token and
retires the bootstrap authority. Routine post-setup token replacement is not
required. If an incomplete or older setup leaves a runtime-token warning, use
the [Authentik service-token recovery guidance](authentik.md#service-token).
