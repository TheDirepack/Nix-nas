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

CI tests what this repository owns: our commands, the Cockpit page, the setup
wizard, the generated configuration, and the routes and access rules of the proxy.

## Release inventory

Release automation publishes `dependencies-nas-ci-ready.json` and
`dependencies-nas-qemu.json` beside the source archive. Each records the stamped
release commit, exact system store path, recursive Nix closure, and repository
OCI pins. OCI entries describe source declarations, not proof that an image was
installed. Empty digest slots remain visible. This inventory is informational;
it is not a vulnerability scan or an install-ready qualification claim.

For an already built system, run:

```bash
python3 scripts/release-inventory.py --system /nix/store/EXACT-SYSTEM \
  --revision "$(git rev-parse HEAD)" --output /tmp/dependencies.json
```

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

## CopyParty

The CopyParty flake is consumed as one reviewed upstream input and follows this repository's nixpkgs input. Nested lock nodes are not edited independently. A CopyParty update must include flake evaluation, closure builds, and the QEMU matrix.

## Restic repositories

The appliance uses only Restic's own repository selection: `--repo` for the
acknowledged local repository and `--repository-file` for every off-pool backend,
including `rclone:`. Do not add a provider list, an rclone wrapper or a second
destination setting. `nas-backup-status` reads the repository file the way Restic
does: one trimmed line, a Restic backend scheme, or an absolute or `local:` path.
It classifies only the location and never prints the string. When Restic adds a
backend scheme, add it to `NETWORK_BACKENDS` and to `networkBackends` in
`go/internal/backupstatus/classify.go`, each with a classification test.

## Python runtime validation

The privileged control plane uses the Python standard library, immutable dataclasses at internal boundaries, and committed closed JSON Schemas for external payloads. A runtime framework such as Pydantic is not required for the current recovery plane and would add a new boot-critical dependency. Reconsider only when schema generation or cross-process model reuse clearly exceeds the existing validators.

## Updater runtime tools

`nas-update` declares its deployment tools in `maintenance-tools.nix` through
`writeShellApplication.runtimeInputs`. Include `config.services.firewalld.package`
for firewall zone checks, so package overrides match the configured service, and
`pkgs.python3` for the independent management probe's JSON-to-argv validation.
Do not rely on an interactive/system profile or another package's interpreter.
The inherited PATH remains available for administrator-supplied probe commands.
Source-derived PATH fixtures are not Nix wrapper, package or installed-deployment
qualification; changes still require those tiers before release.

## Test-only property and fuzz engines

Byte-level coverage-guided fuzzing may use Atheris/libFuzzer only for a target that actually consumes opaque or binary input. Do not add it merely to fuzz structured JSON, identifiers, paths, or configuration objects that property strategies can model more efficiently.

## Browser and HTTP test tools

Playwright is the browser-behavior layer for checks that require a browser engine: DOM execution/XSS regressions, layout, interaction, accessibility, and real login flows. Browser engines are allowed for generated tests when those semantics matter. Request/response-level behavior that only needs HTTP status, headers, paths, redirects, or authorization responses should use curl instead, because launching and rendering a browser adds cost without increasing fidelity for those invariants.

## Cockpit frontend

The Cockpit UI uses the same esbuild and Sass model as Cockpit Starter Kit, with React 19 and PatternFly 6. Direct dependency versions are exact in `cockpit/package.json`. Nix builds Cockpit and the first-run wizard from their reviewed npm lockfiles with `importNpmLock` and `buildNpmPackage`, then verifies their output with the existing build-integrity checks. CI, release builds and the Nix derivations (`nodejs_26`) use Node 26, the current LTS line, which is newer than the default `nodejs` of NixOS 26.11. Move them together. Local `node_modules` and generated `dist` trees are excluded from derivation inputs. Release archives retain the compiled payload and source-hash metadata for browser qualification and source consumers; they are not the inputs to the installed frontend build. `nas-cockpit-api` remains the single privileged boundary, and backend response schemas and pure view-model tests remain mandatory.

Cockpit process results are thenables whose callbacks let thrown exceptions escape
instead of rejecting the chained result. Assimilate them with the standard native
`Promise` before JSON decoding, so empty or malformed output reaches the caller's
error handling and clears loading/busy state. Do not replace malformed output with
success, retry privileged commands automatically, or change stdin-only payloads.

Systemd resource-accounting properties such as `MemoryCurrent` belong to the
unit-type interface (`Service`, `Scope`, `Slice`, etc.), not the generic `Unit`
interface. Derive that interface from the final unit-name suffix when reading
memory over Cockpit D-Bus; unavailable properties remain `null`.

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

The NAS Go packages use the official precompiled Go 1.27 toolchain pinned in `go/toolchain.nix`, with platform-specific SHA-256 hashes from https://go.dev/dl/. No compiler bootstrap is required. The derivation verifies the compiler version, GOROOT and a native CGO-disabled smoke build. The module retains Go 1.26 language compatibility for the analyzers in the pinned test shell. Refresh the fixed output hash with `scripts/go-vendor-hash.py` after updating `go.mod` or `go.sum`. The Go libraries are pinned in those files. The KDBX format and command behavior remain owned by the packaged KeePassXC CLI.

The unprivileged `nas-secrets` console path uses GNU Coreutils `mv -T --no-copy --update=none-fail` under sudo. Both options are required so a swap refuses an occupied destination or a move that would copy between filesystems.
