# Dependency policy

## Upstream packages stay unmodified

Use Authentik, Cockpit and every other service as nixpkgs builds them. Configure
them, or put the change in our own code. Do not patch, override or scan them:
their security and their interface are the work of their projects. When an
upstream defect blocks the appliance, report it there first; a patch is the last
resort and needs a removal condition here. The two exceptions change no code:

- `cockpitZfsPlugin` replaces one command on the plugin's `PATH` with the
  checkpoint wrapper;
- `nas-authentik-migrate` reuses the environment of Authentik's `ak` launcher to
  run `lifecycle.migrate`.

**Renovate updates the Nix side too.** `renovate.json` covers every version that a
Nix build uses:

| Version | How Renovate updates it |
|---|---|
| nixpkgs and CopyParty in `flake.lock` | One pull request each week with the newest commit of both branches. All packages of NixOS come with it. |
| Go compiler in `go/toolchain.nix`, together with `go.mod` | At each release |
| Go modules, npm packages, container images, GitHub Actions | At each release |
| Our fork of Hangar in `packages/hangar` | By hand, when its branch has a new commit |

Renovate cannot compute the hashes that belong to a version. The workflow
`nix-hashes.yml` runs `scripts/refresh-nix-hashes.py` on its branches, adds a commit
and starts the checks again. A new branch of NixOS, such as `nixos-27.05`, is a pull
request of its own; read the release notes of NixOS before you merge it.

**Hangar is our fork.** `packages/hangar` builds one commit of
[TheDirepack/hangar](https://github.com/TheDirepack/hangar), because Hangar assumes a
writable `/etc/systemd/system` and installs its own tools
([ADR-0007](adr-0007-hangar.md)). Its tests run in the build. `packages/hangar/contract.sh` checks what the NAS relies on, and `packages/hangar/shipped.sh` checks the installed files. For a new version
merge it into a new branch of the fork, name that commit in `packages/hangar`, raise the number of `<upstream version>-nas.<number>` there, compare the unit text of `js/core/schedule.js` and the state file
of `libexec/hangar-run` with `config/backup.nix` and `internal/backupstatus`, and
look at each new network request, program and secret file. Buddy Backup stays in the
fork, because upstream declined it.

CI tests what this repository owns: our commands, the Cockpit page, the setup
wizard, the generated configuration, and the routes and access rules of the proxy.

## Licences

Nix-nas is GPL-2.0-or-later. A library that is linked into our programs or bundled into our pages needs a licence that the GPL version 3 accepts, such as MIT, BSD, Apache-2.0, LGPL or MPL-2.0. Its licence text must reach `/etc/nix-nas/licenses`: the build takes it from the package, and [`licenses/`](../../licenses/README.md) holds those that a package lacks. A separate program may have any licence that allows its use here.

Before an installer image is published in a release, offer the source of its GPL programs, and get advice on shipping OpenZFS (CDDL-1.0) together with Linux.

## Libraries of our own code

Add a library only for a format or an algorithm that we should not write: YAML,
JSON Schema, password hashes, system calls, React and PatternFly. Use the standard
library for the rest, and delete a dependency with its last use. A library that
another one needs is not ours to list. The direct ones are:

| Library | Used for |
|---|---|
| `go.yaml.in/yaml/v4` | desired-state files, with their positions and comments |
| `santhosh-tekuri/jsonschema` | the check of those files against the schema |
| `golang.org/x/crypto` | Argon2, bcrypt and scrypt |
| `golang.org/x/sys` | system calls that `syscall` does not have |
| `hanwen/go-fuse/v2` | the kernel protocol of the file system for backup secrets |
| `react`, `react-dom`, `@patternfly/patternfly`, `@patternfly/react-core` | the Cockpit page and the setup wizard |
| `esbuild` | their bundles, at build time |
| `@playwright/test`, `@axe-core/playwright` | browser tests |

For FUSE the candidates were `hanwen/go-fuse` (maintained, no further dependency
except `x/sys`, a low-level interface where every request that we do not implement
answers `ENOSYS`), `jacobsa/fuse` (maintained for gcsfuse, whose needs decide its
interface) and `bazil.org/fuse` (no release for years). The protocol itself is about
forty message types that follow the kernel, so it is not code that we should write.

## Linux and OpenZFS

Use a maintained Linux release supported by the locked OpenZFS release. The
NixOS default kernel and OpenZFS package select the matching ZFS module through
the kernel package set. Keep that module and the utilities used by the initrd,
mount guards, and backup tools on the same OpenZFS release. Review the upstream
[Linux release status](https://www.kernel.org/) and the OpenZFS release's
[`Linux-Maximum`](https://github.com/openzfs/zfs/blob/zfs-2.4.5/META) when
refreshing the reviewed Nixpkgs lock.

The NixOS 26.11 release-branch revision in the lock provides Linux 6.18.70 and
OpenZFS 2.4.5. That OpenZFS release
supports Linux up to 7.3. Qualify both a fresh boot and a reboot, including ZFS import and protected service readiness.

The page for disks reads `zpool status -j --json-int` (OpenZFS 2.3): the fields
`vdev_type`, `guid`, `rep_dev_size`, `ex_dev_size`, `scan_stats` and
`raidz_expand_stats`. It adds a disk to a RAIDZ group with `zpool attach`, which also
needs OpenZFS 2.3. The test of a disk reads the JSON of `smartctl` 7.4 or later
(`ata_smart_data`, `nvme_self_test_log`, `scsi_self_test_0`) and the progress line of
`badblocks -s`.

Connections between applications need `host_interface_name` of Podman and Netavark
for a stable interface name, and connection tracking for bridges
(`nf_conntrack_bridge`, Linux 5.3).

Containers use idmapped mounts, which ZFS has since
[OpenZFS 2.2](https://github.com/openzfs/zfs/releases/tag/zfs-2.2.0) and `tmpfs`
since Linux 6.3. Podman passes them through the volume option `idmap`, which only
its rootful mode has. Its default seccomp filter allows `chroot` only with
`CAP_SYS_CHROOT`; the capability class `nested-sandbox` depends on that.

## CopyParty

The CopyParty flake is consumed as one reviewed upstream input and follows this repository's nixpkgs input. Nested lock nodes are not edited independently. A CopyParty update must include flake evaluation, closure builds, and the QEMU matrix.

`internal/oldversions` reads two answers of CopyParty: the JSON listing `?ls` with
`perms`, `dirs` and `files`, and the plain text of a 404, which differs between a
missing path and a hidden one. The VM test finds a change of either; an unknown text
hides the folder.

`nas-copyparty-watch.service` waits for the line `Exception in thread up2k-rescan` in the journal. Before each update, check whether `init_indexes` still crashes without the volume flag `dbd`. If it does not, remove the unit.

## Restic repositories

Hangar owns the repositories. Do not add a second setting for a destination.
`nas-backup-status` builds the address from Hangar's definition the way
`js/core/repos.js` does, classifies only the location and never prints it. When
Hangar adds a kind of repository, add it to `reference` in
`go/internal/backupstatus/hangar.go` and to `networkBackends` in `classify.go`, with
a test.

## rclone in cloud sync

`nas.cloudSync` names a remote of the operator's own rclone configuration and
adds no provider setting. `go/internal/cloudsync` relies on this behavior of
rclone, which the VM test exercises:

- `lsjson` ends with status 3 when the directory does not exist, and `sync`
  counts deletions as the difference of the two lists.
- `sync --delete-after --max-delete N` stops with an error before deletion N+1.
  0 permits none; a negative number turns the limit off.
- Without `--copy-links`, links are reported and skipped. CopyParty therefore
  runs with `reflink`, because its default for a duplicate is a link.

## Tailscale and NetBird

The clients come from nixpkgs with their own modules. `config/remote-access.nix`
relies on the behavior below. `tests/vm/remote-access.sh` checks NetBird against a
server inside the VM. Only one client can be enabled, so no VM test runs Tailscale:
`tests/nixos/valid/remote-access.nix` checks its evaluated units and flags, and its
login, firewall zone and locking need a manual check after an update of the package.

- `tailscale up --auth-key file:PATH` reads the key from a file. The module puts the
  content of `authKeyFile` on the command line, so that file holds only the path.
- With the kernel implementation of WireGuard, NetBird inserts `accept` rules into
  every input and forward chain that it finds, also into `inet nas-published`.
  `NB_FORCE_USERSPACE_FIREWALL` needs `NB_WG_KERNEL_DISABLED`; then it touches input
  chains only, where the owner flag protects those of firewalld.
- NetBird asks firewalld to move its interface into the zone `trusted`. firewalld
  refuses this for a user that is not root.
- The login scripts of both modules wait for the control server without an end.
  `enrolment` runs them again through `$0` with a time limit, and the script for
  Tailscale needs a notification socket although its unit no longer waits for it.
- Both clients ask the router for a port mapping unless `TS_DISABLE_PORTMAPPER` and
  `NB_DISABLE_NAT_MAPPER` are set.

## Updater runtime tools

`nas-update` declares its deployment tools in `maintenance-tools.nix` through
`writeShellApplication.runtimeInputs`. Include `config.services.firewalld.package`
for firewall zone checks, so package overrides match the configured service.
Do not rely on an interactive/system profile or another package's interpreter.
The inherited PATH remains available for administrator-supplied probe commands.

The activation needs `nixos-rebuild --store-path`, which only `nixos-rebuild-ng`
has, and the unit name `nixos-rebuild-switch-to-configuration` that it uses. The
build names the revision as `git+file://...?rev=<commit>&shallow=1` and compares
it with `.revision` of `nix flake metadata --json`.

## Cockpit frontend

The Cockpit UI is built with esbuild from React 19, PatternFly 6 and one plain stylesheet. Direct dependency versions are exact in `cockpit/package.json`. Nix builds Cockpit and the first-start wizard from their reviewed npm lockfiles with `importNpmLock` and `buildNpmPackage`. The build fails when a stylesheet names a missing asset or the bundle needs a module that a browser cannot load. CI, release builds and the Nix derivations (`nodejs_26`) use Node 26, the current LTS line, which is newer than the default `nodejs` of NixOS 26.11. Move them together. Local `node_modules` and generated `dist` trees are excluded from derivation inputs. Neither Git nor a release archive holds a bundle. `nas-cockpit-api` remains the single privileged boundary, and backend response schemas and pure view-model tests remain mandatory.

Cockpit process results are thenables whose callbacks let thrown exceptions escape
instead of rejecting the chained result. Assimilate them with the standard native
`Promise` before JSON decoding, so empty or malformed output reaches the caller's
error handling and clears loading/busy state. Do not replace malformed output with
success, retry privileged commands automatically, or change stdin-only payloads.

Cockpit menu paths are package-qualified components, not paths relative to the
declaring manifest. The shell normalizes a trailing `/index`, so NAS Help targets
the existing `nas/docs/admin/installation.html` chapter rather than a nested index
page. Keep that target in the book summary and qualify real shell navigation
after package/router changes. Direct documentation links still use the packaged
`nas/docs/index.html` home page.

## Unfree packages

The unfree-package predicate in `modules/nas/config/host-platform.nix` admits only NVIDIA/CUDA/CUDNN/Libcu/NCCL package names, and only when `nas.hardware.gpuVendors` declares `nvidia`. Keep that exception exact to those package-name prefixes; broader unfree enablement would bypass the appliance dependency review boundary.

## Firewalld readiness

The upstream unit may use implicit `Type=simple`, which does not guarantee that
`firewall-cmd` can connect when dependent units start. The NAS unit uses native
`Type=dbus` readiness with `BusName=org.fedoraproject.FirewallD1`. Firewalld
acquires that name after initializing firewall state; the baseline and guards
must remain ordered after this readiness boundary.

Netavark adds the subnet of each container network to firewalld's `trusted` zone
when it finds firewalld on the system bus, with every firewall driver and
without a setting to prevent it (2.1.0). A source binding wins over an
interface binding, so the policies of the applications would not apply until the
next reload. `network-firewall.nix` therefore starts Netavark with an unusable
bus address. Netavark's own nftables rules for NAT and port mapping stay.

## Supported Authentik version

This release supports **Authentik 2026.5**, with every patch release of it.
`modules/nas/config/validation.nix` refuses another major or minor version, so an
update of nixpkgs that brings one fails the evaluation in CI. Before you raise
the version there, read its release notes and check these assumptions, which the
documented API of Authentik does not cover:

- `scripts/authentik-apply-blueprint.py` runs in the process of `ak shell`. It
  needs `Importer.from_string`, `validate()` that returns a result and logs, and
  `apply()` that returns a boolean (`authentik.blueprints.v1.importer`).
- `validate()` leaves the database unchanged, and `apply()` writes all entries
  in one transaction or none.
- `Tenant.objects.filter(ready=True)` lists the tenants, and each is a context
  manager that selects its schema (`authentik.tenants.models`).
- The script uses the settings and the database role of the server. It therefore
  runs as the user `authentik`, after the migrations, and while PostgreSQL runs.
- The blueprints keep the format `version: 1`, and the models and fields that
  `authentik/blueprints/` and `go/internal/authentik` name.
- `nas-identity-sync` uses the REST API v3 (`go/internal/identity`).

The VM test is the qualification: sign-in, groups, routes, an applied blueprint
and an outpost. Raise the version, this section and the fixture
`tests/nixos/invalid/authentik-unqualified-version.nix` together.

## Authentik upstream-package migration

Use the locked upstream `pkgs.authentik`. Its `ak migrate` runs only the Django
migrations, and since Authentik 2026.5 those fail on a new database without the
tables that `lifecycle.migrate` creates first. The migration unit runs that
module instead. Return to `ak migrate` when it does both itself.

The dedicated outpost uses the identity of the embedded outpost. Since Authentik
2026.5 such an outpost redeems sign-in codes only over `$TMPDIR/authentik.sock`
of the server. The server therefore keeps its sockets in `/run/authentik-server`,
and the outpost links to that socket from its private `/tmp`.

NAS V2 calls
the native importer's validation and apply methods in the packaged Django shell
and requires success before committing its object manifest. Generated files live
outside native discovery; retire the old discoverable file before starting the
worker. Persist a recovery manifest of possibly applied objects across failures
and reboots. Retry transient errors or changed generations at most three times
per invocation. Native transactions remain unchanged.

Cookie changes are confined to Authentik proxy responses: the known-device
cookie receives Secure and HttpOnly; preserve native session SameSite behavior
for cross-site SAML POST callbacks.
CSRF cookies and other application cookies are untouched. The same policy is
used for setup, locked and normal operation. Recheck actual headers including
renewal, deletion, multiple Set-Cookie fields, and CSRF.

The proxy adds a Content-Security-Policy to Authentik responses that have none.
It follows the inline script and style requirements that Authentik documents and
leaves stricter upstream policies, such as the one of media uploads, alone. SAML
form-action origins are configured explicitly.

## Gobra verifier

`scripts/gobra-check.sh` pins `ghcr.io/viperproject/gobra` by tag and digest. The container fallback uses that image’s JVM and solver. Native `gobra` installations must match its version and provide compatible solver dependencies. Renovate tracks the image pin.

## KeePass Go module

The NAS Go packages use the official precompiled Go 1.27 toolchain pinned in `go/toolchain.nix`, with platform-specific SHA-256 hashes from https://go.dev/dl/. The derivation verifies the compiler version, GOROOT and a native CGO-disabled smoke build. The module retains Go 1.26 language compatibility for the analyzers in the pinned test shell. Run `scripts/refresh-nix-hashes.py` after you change `go.mod`, `go.sum` or the version of the compiler. The Go libraries are pinned in those files. The KDBX format and command behavior remain owned by the packaged KeePassXC CLI.

The unprivileged `nas-secrets` console path uses GNU Coreutils `mv -T --no-copy --update=none-fail` under sudo. Both options are required so a swap refuses an occupied destination or a move that would copy between filesystems.
