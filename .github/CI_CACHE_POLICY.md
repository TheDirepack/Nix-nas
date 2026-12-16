# CI cache policy

CI caches reusable dependencies and immutable build inputs. It does not cache qualification pass markers, with one exception: Gobra proof verdicts.

## Gobra proof verdicts

A Gobra verdict is a deterministic function of what the verifier reads: the package, the in-module packages it imports, the trusted stubs under `go/verification`, the job configuration, `scripts/gobra-check.sh` (which carries the negative-control mutations) and the digest-pinned verifier image. `gobra-check.sh --shard` names a marker after a SHA-256 over exactly those inputs and writes it only after the unit passes. A marker with the same name therefore replays a proof of byte-identical inputs; any change to an input is a different name and is proved again. Tests are not verifier inputs and do not invalidate markers.

Each shard restores its latest markers and saves the set again under a run-unique key. Pull requests can read markers from `main`; `main` never reads a pull request's markers. The nightly schedule skips the restore and proves every unit from scratch, so verifier or solver drift still surfaces within a day.

## Qualification results are never pass-cached

Shared source/test contracts, static/configuration checks, unit/coverage checks, security/Caddy checks, unprivileged hermeticity, Cockpit qualification, browser qualification, QEMU integration, installer checks, and fuzz/security workloads execute on every applicable run. A cache can supply dependencies or an immutable build product, but it cannot replace the check that consumes it.

The qualification layer is split into one shared prerequisite job followed by independent parallel branches. Each branch uses `.github/ci-checks.sh` and `scripts/ci-check-report.py` to continue through its own subchecks, preserve complete logs, annotate exact failures, and fail once after reporting all failures found in that branch. The later qualification gate joins branch outcomes; it is not a cached pass marker.

`npm audit` always queries the current vulnerability database on applicable runs. Cached package-manager data may accelerate dependency installation, but no cached result replaces the audit.

## Shared source prerequisites

The shared prerequisite job runs source preflight using the runner's existing Python, Node and shell tools. Successful preflight already validates syntax and test inventory; separate diagnostic checks run only when preflight fails. The CI helper's shell syntax is checked independently. Nix-dependent branches retain their pinned toolchain and own setup.

Do not warm the complete test shell on the shared runner: that serializes otherwise independent work. Nix-dependent branches use the native Nix binary cache for individual public packages and build only unavailable derivations. Compare qualification wall time and actual local builds; cold cache behavior must not be inferred from warm timings.

## JavaScript dependency caches

CI does **not** cache executable `node_modules` trees. `actions/setup-node` caches npm's package-manager download cache, keyed through `cockpit/package-lock.json`, and every runner executes `npm ci` to reconstruct the exact dependency tree from the reviewed lockfile before running project JavaScript.

Playwright browser engines are cached by `package-lock.json`, runner operating system, and `CI_CACHE_SCHEMA`. Playwright operating-system packages installed by `playwright install-deps` are not cached; each runner that needs real browser engines installs those host packages locally.

## Cockpit build handoff

The parallel Cockpit qualification branch owns the exact Node dependency environment needed to validate the UI. It therefore runs source validation, JavaScript tests, the live vulnerability audit, the production build, and `cockpit/build.js --check` in one runner. If that branch qualifies, it publishes `cockpit-bundle`.

The later `prepare` stage downloads that reviewed artifact instead of restoring Node dependencies and compiling Cockpit again. Browser, integration, installer, and installed-system jobs consume the same artifact. Browser-capable consumers still run `npm ci` for their test tooling; they do not rebuild the production Cockpit bundle.

The artifact is not a pass marker. The Cockpit producer runs its own source/tests/audit/build checks, and every downstream consumer still runs the checks appropriate to its layer.

## Verified source archive reuse

The prepare stage caches the source-only archive by the exact commit SHA after package assembly and manifest verification have passed. A later run for the same SHA still checks the restored ZIP before publishing source evidence. A different commit always misses and must execute the producer path. Retain exact-revision archives for seven days after their last access, rather than deleting them immediately after the producing main run.

`prepare` never restores `node_modules`, because the production Cockpit bundle arrives as an artifact. This keeps generated dependencies out of the packaging checkout by construction.

This cache contains an immutable archive input, not a remembered qualification result.

## Main coverage baseline data

The unit branch always produces current-branch coverage when its test runner reaches coverage generation. On pull requests targeting `main`, the coverage comparison job depends only on the unit branch, so it can start immediately without waiting for unrelated static, security, nonroot, or Cockpit work.

The comparison checks out the exact main-branch revision. Before measuring an uncached baseline, `scripts/prepare-coverage-baseline.py` targets only the documented stale test-fixture assertions or values. It alters no production source and ignores no test failures.

Successful main-branch unit jobs publish their existing coverage report as a reusable baseline only when the baseline-preparation helper confirms no stale fixtures. PRs restore the same exact key: main revision, coverage helper/runner/qualification source hash, runner operating system, and `CI_CACHE_SCHEMA`. Unrelated workflow-only edits do not invalidate the key. A cache miss still measures the main baseline; stale-revision partial restores are not used. Both measurements require Go binaries and the same fast-test population. Current-branch unit tests and coverage always run.

## Immutable installer media

The prepare job resolves the official NixOS channel checksum to its immutable release URL once per applicable run and publishes the URL and SHA-256 as job outputs. Every installer and installed-security consumer uses those same values.

The installer media cache contains only the downloaded ISO, keyed by its SHA-256, runner operating system, media release, and `CI_CACHE_SCHEMA`. There is no weekly rotation, script-hash invalidation, or stale-media fallback. Each consumer independently verifies the ISO against the resolved checksum and re-extracts the kernel, initrd, and boot options from the verified image. Cold-cache consumers may download the same immutable image concurrently; no cache hit substitutes for installation or runtime qualification.

Never cache mutable VM runtime state, including disks, overlays, PID files, logs used as inputs, temporary users, or credentials.

## Nix outputs and per-run handoff

The full QEMU system closure contains thousands of store paths. Fetching those paths independently on every runner is both slow and capable of exhausting per-path cache traffic. CI therefore separates **cross-run acceleration** from the **authoritative per-run handoff**.

`.github/actions/prepare-vm-handoff/action.yml` is the only place that restores the five granular cross-run package/test-driver bundle caches:

- `core`;
- `identity`;
- `observability`;
- `storage`; and
- `vm-drivers`.

The action evaluates each of the seven bundle/driver roots once to compute the unchanged five cache keys. It imports restored fragments and builds/exports only missing roots with `scripts/vm-bundles.sh save-missing`. A cached driver delta depends on all four base bundles, so independently evicted application roots are realized before importing that delta. These five granular caches remain cross-run acceleration only.

After those reusable roots are available, `scripts/system-handoff.sh save` builds the exact `nas-ci-ready` and `nas-qemu` `system.build.toplevel` outputs, enumerates their complete Nix store closure, exports the closure as `system-closures.nar.gz`, and records both a path manifest and strict SHA-256 checksum. The producer verifies the package handoff and exact system handoff before publication.

The action then publishes one `vm-bundle-handoff` artifact for the current workflow run containing both the reusable bundle fragments and exact system closure export. The NAR streams are already compressed, so the artifact transport does not recompress them. Downstream integration, installer, and installed-security runners verify and import **both** layers before executing. They do not independently restore the five package caches or cold-build the full system closure again; their remaining Nix work is limited to the test/configuration delta needed by that consumer.

Downstream runners use `vm-bundles.sh import <dir> --consume`: verify the full
package checksums, import core first, and verify each bundle's promised store
paths before removing that bundle's compressed transport. This avoids retaining
the compressed and expanded package closures together until the system import
finishes. Failed imports or path verification retain the affected and subsequent
archives. The cache producer uses ordinary `import`, which preserves its
archives for cache saving and publication. Manifests and upstream artifacts are
not removed by consuming an archive.

The successful main CI run's handoff is also the immutable Nix input consumed by automated release preparation. Release stamping still rebuilds the configuration-dependent release delta after changing version/bootstrap source, but it does not refetch the qualified base closure cold.

This keeps granular caches where they are useful across runs while making a single verified artifact the source of truth inside one run. The artifact contains Nix store closures only; it does not contain mutable VM state and does not represent a passed test by itself.

## Qualification tiers

- Draft PR commits and explicit `fast` dispatches run source contracts, static/configuration checks, unit and coverage, security, hermeticity, Cockpit build, and the full deterministic browser suite. Main-targeting PRs also compare coverage against main. They do not prepare the Nix VM handoff or run appliance VMs.
- Mark a draft PR ready for review to trigger merge preparation automatically. Both integration and both installer legs must pass. Further commits to ready PRs repeat that qualification; converting back to draft resumes basic checks.
- Explicit `installer` dispatches run both VM matrices without installed-security or source fuzz.
- Main pushes and schedules retain both VM matrices and both installed-security jobs. Only explicit `full` dispatches additionally run the long source-fuzz suite. Release eligibility still requires the successful exact main push CI run and its handoff.

Basic success is not merge qualification. Draft and fast runs publish `Basic pipeline summary`; other manual dispatches publish `Dispatch pipeline summary`. Ready PRs and automatic main/scheduled runs publish `Pipeline summary`. Require the latter exact check in branch protection and the ready-for-review run for the current PR revision before merging; repository branch-protection configuration is separate from the workflow.

## Pipeline ordering

1. **Shared qualification prerequisites** — validate repository/test contracts without realizing a Nix test shell.
2. **Parallel qualification fan-out** — static/configuration, unit/coverage, security/Caddy, unprivileged hermeticity, and Cockpit qualification run independently. Each branch owns only prerequisites that do not benefit the others and reports all of its subcheck failures before failing.
3. **PR coverage drift** — when applicable, start as soon as the unit branch finishes and compare current coverage with the exact main baseline without waiting for unrelated qualification branches.
4. **Qualification gate** — join the shared prerequisites and every inexpensive parallel qualification result. Expensive product preparation starts only after that layer succeeds. Gobra proofs run in parallel with preparation and runtime qualification rather than in front of them; the pipeline summary requires every proof shard, so no run qualifies without them.
5. **Prepare reusable build handoff (merge preparation and release tiers only)** — consume the already-reviewed Cockpit artifact, restore/build the reusable Nix package set once, build/export the exact installable system closures once, publish the complete Nix handoff, and produce source-archive evidence.
6. **Independent runtime qualification** — the deterministic browser suite starts as soon as shared prerequisites and the Cockpit bundle producer pass, without waiting for Nix preparation. Both QEMU integration legs and both official-media installer legs (fresh installation and package upgrade) start after the prepared handoff, with independent runners and evidence. The fresh installer owns the full lifecycle and final browser/security checks; the package-upgrade leg initializes real state, switches the core OS, and verifies configuration and data preservation across reboot.
7. **Independent adversarial qualification** — on applicable runs, native scanner controls start after the qualification gate without importing a VM handoff. Installed-command and ZAP workloads start after preparation, share one separately provisioned appliance through disposable overlays, and report independent failures together. Both the native scanner controls and installed-security job must pass.
8. **Final qualification** — on explicit full dispatches, `scripts/run-fuzz.py` runs after deterministic integration, installer and browser qualification. The pipeline summary joins every required result; concurrency does not change event/tier selection or release eligibility.

Actual jobs use `!cancelled()` when they must run after dependency completion, so superseded/cancelled workflow runs terminate instead of spawning new work. `always()` is reserved for diagnostic/report/evidence steps inside an already-running job.

The workflow intentionally splits jobs where parallel execution shortens the critical path or isolation matters, while keeping common prerequisites before the fan-out and branch-only preparation inside the branch that consumes it. It does not create separate runners merely to label individual lint rules, browser greps, or fuzz suites.

## Cache transport policy

Use the native signed Nix binary substituters (normally `https://cache.nixos.org`) for individual packages. Do not install a GitHub Actions per-store-path cache proxy in CI or release preparation. GitHub Actions storage is reserved for reusable multi-path closure archives, immutable installer media, coverage reports, and package-manager download caches. The exact verified VM handoff remains authoritative inside each run and for release preparation.

Run 47545067279 spent 17m44s in post-job cleanup after the explicit bundle and source archive saves; the duplicate per-path cache uploads hit GitHub's rate limit. Subsequent qualification runs also reported HTTP 429 and disabled the local cache substituter. Removing the proxy eliminates this request amplification, including in runners that already import the complete handoff. Native substituters and signature verification remain enabled; uncached custom derivations still build normally.

Existing legacy per-path cache entries are not read by the new workflows and are left to GitHub's normal expiration policy. Do not invalidate the existing useful bundle cache schema merely because the proxy is removed. Measure warm/cold build time, transfer size, and actual substitution/build counts before adding any additional bulk cache.
