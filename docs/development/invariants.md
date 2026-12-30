# Non-negotiable invariants

## Sources of truth

- NixOS owns packages, units, listeners, sandboxes, defaults, and evaluation-time validation.
- Authentik owns human identities, passwords, MFA, groups, application access, and user-editable Syncthing device attributes.
- KeePassXC owns machine secrets. Its database password is operator input and is never persisted by the project.
- CopyParty owns volumes, paths, ACLs, flags, quotas, share links, WebDAV, and file policy.
- Syncthing owns its runtime configuration; the reconciler modifies only reserved `nas-*` objects.
- Only applications are V2 services. The appliance's own services, timers and administrator pages are plain NixOS configuration; V2 refuses to adopt their units or claim their paths.
- The V2 desired state, one YAML file per application in `/var/lib/nas-control/services/`, owns application lifecycle mode and on-demand idle timestamps (seed-once, then YAML/Cockpit is authority; Nix never regenerates it).

Do not introduce another account database, share database, secret database, or mutable desired-state database. `JSON Schema` at `/etc/nas-control/managed-services-v3.schema.json` is the sole structural/UI contract.

## Mutable appliance state

Runtime-managed upstream state is authoritative in appliance-managed mode. `nas-state` is the versioned export, diff, validation, and guarded restore boundary. Sensitive authorities require explicit inclusion; restore creates and validates a rollback bundle before applying changes. Nix remains authoritative for packages, units, listeners, and immutable defaults.

A bundle is authenticated with a key shared by the maker and the reader. Text for operators must not call that a signature or claim that it names the maker.

A change that is in effect and then fails a directory sync or its clean-up is an `outcome.Error`, not an ordinary failure. A caller reports it and goes on; it must not undo the change. An ordinary failure means that this step changed nothing. No restore or apply is atomic across several authorities, and none may claim it.

## Locked boot

Local console, SSH, or hardware KVM and a local PAM administrator are the recovery plane. CopyParty, Cockpit, and protected services remain stopped until secret activation and storage validation succeed.

After setup, a locked boot runs Authentik in a reduced mode as the first layer in front of unlock. Its secret key is generated per boot under `/run/nas-authentik` and never written to disk. Its only boot-side credential is the least-privilege embedded-outpost token. Caddy serves only Authentik sign-in paths plus the `/unlock/` page and API; `/unlock/` and its API both sit behind forward-auth and an explicit `nas_admin` check (Authentik sign-in itself does not sit behind forward-auth). Authentik answers only on the paths a sign-in needs (`signInMatcher` in `modules/nas/config/caddy-select.nix`): the flow pages and their executor, static files, branding, the entry and exit of the sign-in flow, and the two addresses the outpost sends the browser to. Every other path, its user and admin interfaces and the rest of its API included, redirects to `/unlock/`. Extend that list only after checking the Authentik source of the pinned version.

`nas-unlock-api` accepts one bounded password as the raw request body, requires a same-origin request, serializes attempts, backs off after failures, and passes the password to `nas-secrets activate-stdin` on stdin. Activation layers the KeePass environment over the boot key and restarts Authentik, which ends every pre-unlock session. If Authentik or the outpost is unavailable, Caddy falls back to the static notice that points to the recovery console.

`nas-unlock-api` trusts Caddy for the identity. It accepts connections only from UID 0 and the user of Caddy (`SO_PEERCRED`), on a socket that only root and the group of Caddy can open. The headers `Remote-User` and `Remote-Groups` carry no signature, so whoever controls Caddy or root can claim any administrator. Such an attacker could also read the password, because Caddy ends the TLS connection. The checks of `nas_admin`, of `Origin` and of the body limit hold against a browser and against every other local user. `nas-cockpit-api` checks its peer in the same way.

The unlock body, cookies and credentials must not reach a log. Caddy logs no bodies and redacts `Cookie` and `Authorization`; `caddyLogFormat` removes the setup capability and the ntfy login from every log of Caddy, its error log included. `nas-unlock-api` logs the name of the Authentik user, the outcome and the error lines of `nas-secrets`, never the request.

An Authentik administrator is not automatically a Linux/PAM administrator. Browser unlock lets `nas_admin` members supply the KeePass password; it grants no PAM or shell authority.

## Authorization

- `nas_admin` is the only Authentik superuser group and must retain at least one enabled explicit member.
- Identity-protected V2 routes require `application.<service>.<capability>` membership or `nas_admin`; the compiler never assigns membership.
- Authentik and the identity synchronizer own disabled-account enforcement; retired allow/deny groups are not V2 route grants.
- Caddy strips client-supplied identity headers before trusted forward-auth headers are used. It also strips what a client says about the original request (`Forwarded`, `X-Forwarded-*`, `X-Original-*`, `X-Real-IP`); a backend gets those values from Caddy alone.
- The page `/versions/` has no access rules of its own. It asks CopyParty as the requesting user about every folder before it opens that folder in a snapshot, and shows nothing when the answer is not clear. It never follows a symbolic link in a snapshot and writes nothing.
- Share links of CopyParty (`/shares/s`) and the static files of their page (`/shares/.cpr`) are the only addresses of CopyParty without a sign-in. Their route carries no identity, so CopyParty sees an anonymous client there. The path that CopyParty receives must begin with `/shares/`: it compares no separator, and would read `/sharesXadmin` as its volume `/admin`.
- A document never names a group, a redirect address or a secret for the sign-in of an application. V2 derives them: the bindings from the service ID, the addresses from the routes of the same service, the client secret from `application-sign-in-key`. An application learns only its own capabilities.
- The cookies of Authentik (`authentik_*`) reach only Authentik and its outpost. Every route to another backend removes them after forward-auth, because a backend that sees them can act as the user everywhere.
- The rules shared by all sites are in `services/nas_policy/proxy-policy.caddy`. A rule that must run before the routes needs a directive that Caddy sorts before `handle`; the order in the file does not decide it.
- Cockpit privileged actions use a fixed allow-list and validated arguments. The page **NAS Overview** starts one command, `nas-cockpit-api`; its function `lookupAction` lists everything the page can do. An operation that needs another command gets an entry there, never a second `cockpit.spawn` target.
- `nas-v2` is one binary with several names. Nix grants each caller one name with fixed arguments; a sudo or Cockpit entry for one of them must never allow another subcommand.
- Caddy's admin API listens only on a Unix socket in a caddy-only runtime directory, never on TCP.
- The browser front door is one hostname (`nas.identity.publicHost`) with each interface under its own path. Additional names exist only as explicit V2 `hostname` routes.
- The hooks of a Hangar job are shell commands that run as `root`. Whoever can edit a job already has the root session of Cockpit, so the page adds no privilege. Nothing outside that session may write to `/etc/hangar`.
- Cockpit's root bridge is reachable only through the appliance's own Caddy page at `/cockpit`, for members of `nas_admin`. Caddy reaches only `nas-cockpit-gate`, and only the gate reaches the bridge.
- A Cockpit connection ends within one minute after its sign-in ended, its account was disabled or its user left `nas_admin`, and within eleven minutes when Authentik does not answer. `nas-cockpit-gate` asks Authentik for the user and their sessions; the headers of forward-auth do not count, because they repeat the groups from the time of the sign-in. The gate removes the token before Cockpit sees the request.
- Every operation that takes the lock of the appliance can appear in the audit log, and every action of `nas-cockpit-api` that `changes` does not name as reading does. An entry never holds the text of a document or an error message, because both can quote a secret. The log is not an authority: nothing decides by it, and a failure to write it stops no operation.
- A preset is untrusted input, wherever it comes from. The NAS downloads one only when an administrator asks, over `https`. It installs only the text whose review the administrator saw, as one application with storage in its own folder or in the shares, and only through `nas-managed-services-control`.
- An agent works only through `nas-mcp`, with a token that Authentik gave to the client of this agent for an administrator. Each request reads the settings and asks Authentik again, so a revoked agent, a removed administrator and a new limit count at the next call. The token of an agent opens nothing else, and `nas-mcp` never sends it anywhere but to Authentik.
- `nas-mcp` has no operation of its own: a tool calls `cockpitapi` or a command of the appliance. No tool changes the settings of an agent, answers a waiting call, touches a disk or hands out a secret. A new tool is a change by default (`agentrule.Changes` is the zero value).
- An approval belongs to one call with exactly these arguments, for one person, and is used up before the call runs (GOBRA-V2P-20).
- The ID that `nas-cockpit-gate` gives a sign-in only names a user in the audit log. It grants nothing, and root can use the ID of someone else.
- The V2 compiler rejects every route to the sockets of Cockpit and its gate and every route under `/cockpit`; cockpit-ws accepts only the site origin and never binds TCP.
- Setup routes that a capability alone authorizes (job status and reboot) have a socket and connection slots of their own, are decided from the request head, and take no body. Caddy forward-authenticates every other setup route and limits its body before the setup API sees the request.
- Listeners whose answers or clients are trusted by source address stay out of reach of other local users: forward-auth and Authentik bind ports below 1024, and the `nas-loopback-guard` nftables table admits only the listed service users to loopback listeners without a login. It admits only root and Caddy to the published route ports of isolated containers (`127.128.0.0/9` port 1000) and to the containers behind them. A new client of such a listener must be added there. Authentik believes the forwarding headers of `127.0.0.2` alone, an address only Caddy may use. Grafana listens on a Unix socket that only its group, which Caddy joins, can open.
- Direct OCI and Quadlet services default to an isolated Podman network; a host-network container is trusted like a local process and must be requested explicitly.
- Containers of applications have host users that nothing else uses, and no capability that their document does not name. Only `sandbox.userNamespace: host` makes root in a container the root user of the NAS, and the review shows it. A container never gets `--privileged`, a seccomp exception or `--no-sandbox`.
- The firewalld policies of an application apply through the zone of its bridge. No source binding may win over it, so Netavark must not find firewalld: it would move every container subnet to the `trusted` zone.
- `outboundDefault` decides about public addresses and `lanAccess` about all others, by destination and never by the port of the NAS, which is the same for both (`firewallrule.Reach`). IPv6 needs both, because the devices of a home network have public IPv6 addresses.
- Image builds and containers started by hand run on Podman's default network: the internet and Podman's resolver, nothing else. A build never uses the host network, where UID 0 passes the loopback guard.
- An application reaches another one only through a connection that both documents declare, in that direction and on that port (GOBRA-V2P-18). The nftables table `bridge nas-connections` drops everything else on the shared networks and is loaded before their containers start.
- An application changes, stops and restarts only those that it created, and starts or sees another one only through a usage grant (GOBRA-V2P-19). The path of its socket is its identity, so no other container may get the directory `/run/nas-application-api/ID`. A creation never inherits grants.
- Nothing is reachable on a network beside the LAN unless its `management` or an application names it. The interface decides, never the address of the client: firewalld marks the packets of a network, and Caddy serves it on a port of its own. The manifest cannot widen this, because `firewalld-reconcile` reads the networks from the configuration (GOBRA-FW-07).
- A VPN client changes no rule that decides what is open. The interface stays in its `nas-net` zone, Tailscale runs without its own netfilter rules, and NetBird runs without root and filters in its own process. NetBird routes no traffic, because it would open those connections as the NAS itself. Neither client runs while the NAS is locked, and their identities are on the pool.
- Administration closes on the LAN permanently only after an administrator logs in over another network with SSH while LAN administration is closed (GOBRA-FW-08). An unconfirmed trial, a restart during one, or a configuration without another management network opens it again. This state is not a Nix option, because a configuration can be applied without that proof.
- A connection to a published port requires the mark of an appliance network (`inet nas-published`), so untrusted interfaces cannot reach any container.
- No container opens a port that another container publishes. firewalld and Netavark accept redirected connections unseen, so `nas-loopback-guard` drops them.
- `nas-v2 firewalld-reconcile` exchanges the whole firewalld configuration at once and keeps the previous one until the running rules are verified. It changes only objects in the V2 namespace.
- An application asks for named classes of capabilities. No class may contain a capability that owns the host (GOBRA-V2P-16).
- The access that a change adds is computed by the compiler (`appspec.Review`) and shown before it is saved. JavaScript does not derive it.

## Secrets and privileged input

- Secrets must not appear in Nix store paths, command arguments, URLs, persistent JSON, browser storage, or environment variables. Upstream services that read secrets only from `EnvironmentFile=` (Authentik and its proxy outpost, Vaultwarden, ntfy) are the exception; their files are rendered under `/run` from KeePass, or per boot for the locked Authentik key.
- After setup, the only Authentik credential on the system partition is the embedded-outpost token. The superuser API token and the Authentik secret key resolve through the KeePass tree; activation retires the first-boot plaintext copies.
- The KeePass database password is at least 16 characters, uses at least 6 distinct characters, and differs from the administrator password. Setup never deletes an existing KDBX: it keeps it under another name, and refuses outright when the managed dataset is already encrypted.
- Resumable setup journals bind passwords only through a per-journal salted scrypt verifier (N = 2^17), which completion removes. The verifier always covers an account password as well, so it never helps to guess the KeePass password alone.
- The settings of a machine stay outside the project checkout, in `nas.machineDir`. Everything that builds the installed system passes that directory as the flake input `machine`; the files in `machine/` of the repository are only templates.
- An answer enters `local.nix` only as an `installrule.Literal`. `Quote` refuses a byte with a meaning in a Nix string; it does not escape it. The recovery password never enters the configuration, only its hash in a root-only file on the system disk.
- Secret stdin is one bounded nonempty line.
- Password files are absolute, private, regular, non-symlink files and are opened once.
- Root never follows a path inside a directory that a less-privileged service owns. Root-consumed credentials live in root-owned directories, and root reads of service-owned trees use descriptor walks with `O_NOFOLLOW` or drop to the owning account first.
- Long setup operations use pre-authorized, noninteractive sudo; payload stdin must never be consumed by sudo.
- Root activation opens transaction parents without following symlinks and swaps entries with `renameat2(RENAME_NOREPLACE)`. If rollback cannot remove the live tree, it preserves recovery material and exits 125.
- Activation and `nas-secrets stop` remove, under the activation lock, the staging and transaction trees that an interrupted activation left. A transaction directory that still holds the tree `previous` was kept for recovery: it stays, and both commands name it.
- No password is published or shared by installations. Until its owner chose a password, each start gives the disposable console login a new random one that must be changed at the first login. Only the local consoles show it; it is never on a disk, in the journal or in a process argument.
- Setup creates and opens a new KDBX as `NAS.kdbx.new` before it touches `NAS.kdbx`. It then links the existing database to its `.replaced-` name, which must be free, and renames the new one over `NAS.kdbx`. The name `NAS.kdbx` therefore always holds a complete database, whatever interrupts setup.
- The Go KeePass commands disable process dumps and set the soft and hard core limits to zero before reading secret input.

## Storage

- KeePassXC, Authentik, and PostgreSQL are unlock/control-plane authorities and remain on the system partition under `/var/lib/nas-control-plane`; they must never be promoted into the managed ZFS data root.
- Permanent human home directories and user/application data belong on the managed ZFS partition. Temporary first-start Linux home data is retired with the bootstrap identity.
- New pool creation requires explicit destructive opt-in and exact confirmation of every unique block device. Mounted devices, swap devices, and their backing parents or active holders must be rejected before wiping or pool creation.
- A pool of another system is inspected through a read-only import and imported only on request, never with an upgrade of its features. Import overrides that another system used the pool last only after the operator confirmed it.
- Of the datasets that came with a pool, the NAS mounts only those in `nas.existingDatasets`, without changing their properties. The mount goes to a descriptor that was opened without following links, because services own the share tree. The lock unmounts them and unloads their keys.
- A disk or layout that the backend cannot use is refused before anything is erased, and again directly before each erasure. `storageplanrule` decides it from what the kernel reports; an unknown zone model is refused.
- A disk is replaced, added or tested only after a review that names it and a confirmation with its serial number. `setuprule.Approve` compares the reviewed and the present disk, and `diskcheck.Verify` reads it again directly before the erasure and before the pool gets it. `storageplanrule` refuses a new group that survives fewer failed disks than the pool.
- No file stores what a pool can do or how it is built. The Nix options, `storageplanrule`, the kernel and the backend own these facts.
- The installer erases one disk: the one whose recorded identity was reviewed, that is not the installer medium, not in use and not read-only when it is read again directly before the first write, and whose serial number (or stable path) was typed. A member of a pool, array or volume group needs a second confirmation. `installrule.Authorize` alone permits it.
- The installer has no answers file, no kernel parameter and no other way to erase a disk without a person or a test that types on its console. It opens no network port.
- Dataset mount guards must verify the exact dataset and mountpoint before protected services start.
- When the administrator chose encryption, no path of setup may create unencrypted storage, and protected services may not start while a dataset under the volume is unencrypted.
- The backup destroys only snapshots that its runtime state lists, or that have the exact generated name on a dataset of the compiled backup inventory. It holds the backup lock and never uses a recursive or deferred `zfs destroy`.
- A snapshot rollback in Cockpit destroys newer data. Afterwards the `zfs` wrapper creates a snapshot that marks what was restored; it is not a copy of the lost data.
- The backup status answers configured, successful, current, independent, restore-verified and replacement-host-verified one by one. A missing observation is unknown, and no observation on this host may answer the last one.
- `recovery-set.json` describes the backup that contains it. A part that could not be made is recorded without a digest, fails the backup unit and never passes the restore check. Its digests detect damage, not an author.
- A restore of application data never writes into the present data. `restore-data` copies to a new place, syncs it, and then names that place in the desired state with one edit; the apply guard returns to the previous place. Data of another or an unproven version needs `--accept-mismatch`. The NAS never migrates a database.
- `restore-data` removes only an incomplete copy that its own record names, with the exact generated suffix, and only when neither the desired nor the applied state names it. It uses `zfs destroy -r` on that dataset, because a snapshot schedule can have added snapshots, and never `-R`. The previous data stays for the administrator.
- An update of an application changes the image and the place of its data in one edit. The new version works only on a copy that was made while the application was stopped, so a return needs no repair of data. An application whose readiness nothing checks is never updated.
- An update removes only places that an update or a restore made, and only when neither the desired nor the applied state names them (`updaterule.Superseded`).
- A backup repository on the same pool is boot/appliance recovery, not independent whole-pool backup.
- Hangar's page alone owns the files in `/etc/hangar`. Nix places the job `nas` there once and never changes it. Terms that hold for every job belong in the drop-in of `hangar-backup@`, not in a patch.
- A backup job never unlocks the NAS: it has `Requisite=` on the protected target, never `Requires=` or `Wants=`.
- The secrets of the backups exist as files only in the FUSE mounts of `nas-backup-secrets`. A write is acknowledged after the KeePass database is on the disk. While the mounts are gone, an empty read-only tmpfs refuses every write.
- `nas-backup-secrets` gets only the key of its own database. It must never get the password or the path of the main vault.
- The prepared tree is read-only and private to its mounts. It reaches a job through mount propagation, so the units that mount it must not get a mount namespace of their own.
- Native backup artifacts are confined to `nas.backup.stagingPath` in directories derived from resource identities. The backup runtime rejects paths outside that root and symlinked artifact directories. It removes stale artifacts before preparation, records each prepared directory in runtime state, and cleans it up on normal and partial-prepare failure paths.

## Health

- `nas-doctor` alone turns the reports of the owners into the health of the appliance. It is read-only. Cockpit and other callers show its answers and derive none.
- Unknown, stale and failed are different answers, and none of them counts as good. A process that runs does not prove that its application works.
- An essential unit fails when something it needs is missing: it uses `Assert…=`, not `Condition…=`. The exceptions are listed in `tests/nixos/unit-graph.nix`.
- Monitoring, an optional application or onboarding must not be able to fail file sharing, the protected target, Caddy or the way into Cockpit.
- A request that may have taken effect is never repeated without a look at the current state.

## Tests

Changes to authentication, root commands, storage destruction, secret activation, or feature lifecycle require behavioral tests. Nix/systemd/network changes also require the QEMU suite before release.

## Deployment boundaries

- Disko examples remain unimported and destructive only when invoked explicitly.
- Authentik superusers and local PAM recovery administrators remain separate authorities.
- Removing an identity does not delete CopyParty data; retained volumes require explicit administrator review.
