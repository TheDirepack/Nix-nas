# Dependency policy

## Patch retirement

Every retained patch needs its repaired boundary, focused regression and removal
condition documented here. Review these conditions on every pinned input update:

- Authentik: prefer the unmodified locked nixpkgs package. NAS uses the native
  importer through a checked local Django-shell adapter and route-scoped Caddy
  cookie/CSP configuration. Patch-specific fixtures are retired with the fork;
  real proxy and installed authentication/security tests remain authoritative.
- Cockpit D-Bus readiness/cache and framing/error-page CSP patches: retire each
  after the pinned upstream fixes the protected behavior and the existing native
  fixtures and installed login/error/framing tests pass unpatched.
- ZAP cookie-probe repair: remove only when the pinned scanner preserves deliberate
  cookie mutations on the wire while retaining the authenticated scan user and
  the vulnerable-session positive control still triggers rule 90027.

Prefer upstream fixes when qualified. An absent upstream resolution is an open
maintenance obligation, not permission to suppress the corresponding regression.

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
[`Linux-Maximum`](https://github.com/openzfs/zfs/blob/zfs-2.4.4/META) when
refreshing the reviewed Nixpkgs lock.

The NixOS 26.05 release-branch revision in the lock provides Linux 6.18.64 and
OpenZFS 2.4.4. Linux 7.3 is beyond that OpenZFS release's maximum. Linux 7.2 has
reached end of life. Qualify both a fresh boot and a reboot after the existing
package-upgrade rehearsal, including ZFS import and protected service readiness.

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

Structured Python fuzz/property testing uses **Hypothesis** from the pinned Nix test shell. Hypothesis is test-only and must not enter appliance runtime closures. Project-local RNG mutation engines are forbidden: tests define strategies and invariants while Hypothesis owns generation, shrinking, replay, and state-machine sequences.

JavaScript property testing uses **fast-check 4.10.3** in the isolated `tests/js-fuzz/` npm workspace. Its lockfile is intentionally separate from `cockpit/package-lock.json`, so adding or updating a fuzzing tool cannot change the production Cockpit dependency graph or source hash. Use fast-check directly for frontend value-space properties that do not require a browser; it may also drive browser-backed cases when the invariant genuinely depends on browser semantics.

Byte-level coverage-guided fuzzing may use Atheris/libFuzzer only for a target that actually consumes opaque or binary input. Do not add it merely to fuzz structured JSON, identifiers, paths, or configuration objects that property strategies can model more efficiently.

## Browser and HTTP test tools

Playwright is the browser-behavior layer for checks that require a browser engine: DOM execution/XSS regressions, layout, interaction, accessibility, and real login flows. Browser engines are allowed for generated tests when those semantics matter. Request/response-level behavior that only needs HTTP status, headers, paths, redirects, or authorization responses should use curl or a protocol-aware scanner instead, because launching and rendering a browser adds cost without increasing fidelity for those invariants. Installed web active scanning remains ZAP's responsibility.

CI defaults to the immutable upstream ZAP image declared in `.github/workflows/ci.yml`. The optional `NAS_ZAP_IMAGE` repository variable may override it with another reviewed digest; an absent variable must not prevent qualification. Both scanner wrappers reject floating tags.

`scripts/lib/zap-addons.lock.json` pins the native add-on inventory for packaged
and Automation Framework scans, including release and beta active/passive rules
and browser dependencies. The wrappers build one derived scanner image through
`scripts/lib/zap.Dockerfile`. The build verifies the upstream core JAR and add-on
archives, downloads five SHA256-locked Java sources at exact upstream revisions,
and applies `zap-cookie-probes.patch`. The pinned image's JDK compiles those
sources; the build replaces only their existing class entries and checks all
three rebuilt archive hashes. Other classes, rule metadata and dependencies stay
unchanged. A source, patch or output mismatch fails the build.

The shared entrypoint checks the rebuilt core and all add-on hashes, prepares a
private home, then asks ZAP to load its own dependencies. It rejects a missing,
extra or different runnable add-on before scanning. Scans use `-silent` with
that verified home to prevent live updates and run from it so the packaged
scanner can write its relative `zap.out` as the caller's UID. Each `.addons.json` report records
the base image digest, derived image ID, lock digest, source-build recipe and
complete runnable inventory.

For an image or add-on update, capture the native resolved inventory for baseline,
full, and browser automation modes, compare rule/dependency coverage, and refresh
the lock from the captured archive hashes. Run `tests/test_zap_addons.py`,
`tests/test_zap_source_build.py` and the scanner wrapper contracts. Run the native
transport and hardened/vulnerable authentication controls with
`NAS_ZAP_NATIVE_TEST=1 NAS_ZAP_IMAGE=<reviewed-digest> python3 -m unittest tests.slow_zap_native -v`,
then qualify installed scans and browsers on the combined revision. CI retains
the native-control and installed-scanner evidence on success and failure.
Disabling add-on updates without supplying the locked beta rules would remove
security coverage.

Authenticated active scans retain their configured user. ZAP's session layer
can overwrite deliberate cookie mutations before sending requests, as recorded
in [upstream issue 6506](https://github.com/zaproxy/zaproxy/issues/6506).
Native fixture wire traces reproduce this with both autodetected and explicit
cookie sessions: rule `90027` receives HTTP 200 because ZAP reinserted the removed
session cookie. The source repair adds an explicit per-request session-management
option and uses it only for that rule's cookie-removal probes. Those probes retain
the requesting user, scanner hooks, anti-CSRF handling and listeners, but cannot
inherit or update a shared cookie jar or trigger authentication retries. Normal
requests retain session refresh and response-cookie updates. Rule `90027` remains
fatal; a deliberately vulnerable session fixture must still trigger it. Removing
the active-scan user or suppressing the rule cannot qualify a scanner.

## Cockpit frontend

The Cockpit UI uses the same React 18, PatternFly 6, esbuild, and Sass model as Cockpit Starter Kit. Direct dependency versions are exact in `cockpit/package.json`. Nix builds Cockpit and the first-run wizard from their reviewed npm lockfiles with `importNpmLock` and `buildNpmPackage`, then verifies their output with the existing build-integrity checks. Local `node_modules` and generated `dist` trees are excluded from derivation inputs. Release archives retain the compiled payload and source-hash metadata for browser qualification and source consumers; they are not the inputs to the installed frontend build. `nas-cockpit-api` remains the single privileged boundary, and backend response schemas and pure view-model tests remain mandatory.

Cockpit process results are thenables whose callbacks let thrown exceptions escape
instead of rejecting the chained result. Assimilate them with the standard native
`Promise` before JSON decoding, so empty or malformed output reaches the caller's
error handling and clears loading/busy state. Do not replace malformed output with
success, retry privileged commands automatically, or change stdin-only payloads.

Systemd resource-accounting properties such as `MemoryCurrent` belong to the
unit-type interface (`Service`, `Scope`, `Slice`, etc.), not the generic `Unit`
interface. Derive that interface from the final unit-name suffix when reading
memory over Cockpit D-Bus; unavailable properties remain `null`.

The running Cockpit bridge applies `cockpit-frame-ancestors.patch` to the native
package policy generator. Its default HTML policy adds `frame-ancestors 'self'`
without replacing package-specific directives, nonces or WebSocket origins.
Explicit stricter package policies still win. Retain the patch until the pinned
upstream provides an equivalent default.

The same native package applies `cockpit-error-csp.patch` to the web response
handler. Only errors with no caller-supplied body receive its fallback policy;
explicit response policies and custom bodies keep their existing behavior.
The generated error page retains its native SAMEORIGIN framing and authorizes
only the exact SHA256 hashes of the script and style blocks in
`src/common/fail.html`, including whitespace. Keep `unsafe-inline` disabled.
On upstream updates, review the complete template, refresh the hashes if needed
and run `tests/test_cockpit_error_csp.py` against the pinned native fixtures.
Those tests compile the response handler using GLib/GIO and JSON-GLib from the
test shell and embed the unchanged HTML with upstream's `tools/escape-to-c`.
Source fixtures do not establish installed browser compatibility, complete
response coverage or finding-policy clearance; retain installed login,
framing/theme and all four security scans for the exact combined revision.

Cockpit menu paths are package-qualified components, not paths relative to the
declaring manifest. The shell normalizes a trailing `/index`, so NAS Help targets
the existing `nas/docs/admin/installation.html` chapter rather than a nested index
page. Keep that target in the book summary and qualify real shell navigation
after package/router changes. Direct documentation links still use the packaged
`nas/docs/index.html` home page.

The same running bridge applies `cockpit-dbus-readiness.patch` to the named
D-Bus channel's asynchronous readiness boundary. An `OSError` while installing
name-owner tracking must log the original traceback and close that channel with
`internal-error` and the native error message, rather than leave its frozen
endpoint routed without a readiness result. Keep native task draining, message
ordering, successful readiness, missing-owner behavior and programming-error
handling unchanged. Do not retry failed bus operations or treat EINVAL as
successful readiness. The pre-existing installed `attach_event` tolerance is a
separate boundary and is not evidence of the cause of an `add_match` failure.

`test_cockpit_dbus_readiness_patch.py` imports complete, hash-bound Cockpit and
vendored systemd sources, injecting errors only at Bus I/O. The test shell exposes
`libsystemd.so.0` for the native binding; fixtures never connect to a live bus.
Keep the patch until upstream provides equivalent readiness failure propagation.
This regression establishes neither the underlying native bus failure's cause
nor its relationship to browser login timeouts. Dependency updates still require
package, installed D-Bus and browser qualification.

The running bridge also applies `cockpit-default-bus-cache.patch` to Cockpit's
vendored systemd_ctypes source. Default system/user bus factories must publish
their Python cache only after the native open and requested event attachment
succeed. A failed initialization must preserve the original exception and leave
the cache unset, not return a cached null or incompletely initialized bus to a
later caller. Successful cache reuse and explicit `attach_event=False` behavior
remain native. Each explicit client request makes at most one open attempt;
there is no added retry loop, delay or fallback success.

`test_cockpit_default_bus_patch.py` imports the complete hash-bound vendor source
and injects failures only at native open/attachment boundaries. Its successful
I/O stand-in allocates a local `sd_bus_new` handle without connecting or starting
a bus. The test shell exposes libsystemd for the binding. Keep the patch until
the pinned upstream has equivalent failure-safe cache publication, and refresh
the fixture against Cockpit's exact vendor gitlink on updates. This source defect
does not establish the cause of installed `sd_bus_add_match` EINVAL or browser
login timeouts; package, installed-bus and browser qualification remain required.

## Unfree packages

The unfree-package predicate in `modules/nas/config/host-platform.nix` admits only NVIDIA/CUDA/CUDNN/Libcu/NCCL package names, and only when `nas.hardware.gpuVendors` declares `nvidia`. Keep that exception exact to those package-name prefixes; broader unfree enablement would bypass the appliance dependency review boundary.

## Firewalld readiness

The upstream unit may use implicit `Type=simple`, which does not guarantee that
`firewall-cmd` can connect when dependent units start. The NAS unit uses native
`Type=dbus` readiness with `BusName=org.fedoraproject.FirewallD1`. Firewalld
acquires that name after initializing firewall state; the baseline and guards
must remain ordered after this readiness boundary.

## Authentik upstream-package migration

Use the locked upstream `pkgs.authentik`, with no source override. NAS V2 calls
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

The fallback Authentik-only CSP follows the upstream UI's inline script/style
requirements and preserves stricter upstream response policies, particularly
media uploads. SAML form-action origins remain explicitly configured. This is
a reduction in defense-in-depth compared with the prior nonce-only patch.
The upstream-compatible policy is limited to Authentik routes; all other NAS
route policies, authenticated/anonymous access checks and scanner enforcement
remain unchanged. Browser tests check real login, private APIs, isolation and
native/fallback style behavior rather than requiring the retired nonce patch.
Upstream login accessibility findings are retained as informational evidence;
NAS-owned accessibility requirements are unchanged. The scanner still fails
on security warnings; classify any compatibility findings only from actual
installed-scan evidence, never by globally disabling rules.

## Upgrade qualification pin

The official-ISO upgrade rehearsal pins nixpkgs revision
`36f2e6c0b6b6de4e7269e8996cf2dbb9cb5a29ac` (NixOS 26.05, June 30,
2026). It provides Syncthing 2.0.15, older than the reviewed lock's package.
Keep the revision immutable so CI exercises the same old-to-new transition.
The shared test declaration lives in `tests/vm/package-upgrade-baseline.sh`.
Install and initialize that baseline before promoting to the reviewed lock;
downgrading an already-migrated native database is not an upgrade rehearsal.

## Gobra verifier

`scripts/gobra-check.sh` pins `ghcr.io/viperproject/gobra` by tag and digest. The container fallback uses that image’s JVM and solver. Native `gobra` installations must match its version and provide compatible solver dependencies. Renovate tracks the image pin.

## KeePass Go module

The NAS Go packages use the official precompiled Go 1.27 toolchain pinned in `go/toolchain.nix`, with platform-specific SHA-256 hashes from https://go.dev/dl/. No compiler bootstrap is required. The derivation verifies the compiler version, GOROOT and a native CGO-disabled smoke build. The module retains Go 1.26 language compatibility for the analyzers in the pinned test shell. Refresh the fixed output hash with `scripts/go-vendor-hash.py` after updating `go.mod` or `go.sum`. The Go libraries are pinned in those files. The KDBX format and command behavior remain owned by the packaged KeePassXC CLI.

The unprivileged `nas-secrets` console path uses GNU Coreutils `mv -T --no-copy --update=none-fail` under sudo. Both options are required so a swap refuses an occupied destination or a move that would copy between filesystems.
