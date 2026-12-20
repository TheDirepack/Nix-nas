# Release qualification checklist

Use this checklist for an **install-ready** release. A source archive may be useful for development without satisfying these gates, but it must remain clearly labeled source-only/unverified.

The manual-release workflow described in [`automated-releases.md`](automated-releases.md) can publish **source-only development releases** before the install-ready qualification below is complete, but only after an operator explicitly dispatches it on `main`. Eligibility requires a successful push-triggered `main` CI run for the exact selected commit and independent verification that the commit is the recorded result of a merged pull request. Publication stamps and validates a release-only commit without modifying `main`. Successful publication is useful build evidence, not proof that this install-ready checklist is satisfied.

No checklist item may be satisfied with evidence from a different commit. If code, configuration, generated frontend bytes, lockfiles, or release tooling changes, rerun the affected qualification gates.

Complete packaging is currently disabled. The existing packaging path embeds its evidence in the archive before calculating the archive digest, so that evidence cannot identify the final archive without changing it. A future install-ready path must first produce an immutable candidate, qualify that exact candidate and commit, and verify externally retained evidence for every mandatory check before finalizing or publishing the same bytes. Commit-matched text files alone do not establish those results. Source-only development packaging remains available.

Apply the [first appliance release scope](release-scope.md) to the designation.
Retain a boot-device replacement drill with an intact data pool and restored
identity/secrets/application artifacts, plus independent backup restoration.
Record measured host resources separately from build/browser qualification tools.
Review the dependency patch removal conditions before freezing the release.

## 1. Freeze the source and frontend artifact

- Record the qualifying commit and `flake.lock` digest.
- Retain the exact `cockpit/package-lock.json`.
- Build Cockpit with the locked dependency graph (`npm ci`, then project checks/build).
- Retain the exact compiled `cockpit/dist/` bytes and build metadata.
- Make Nix evaluation, VM tests, installer tests, and release packaging consume that same frontend artifact.
- Run `python3 scripts/check-version.py` and require `VERSION`, the README heading, `flake.nix`, `CHANGELOG.md`, Cockpit/package metadata, and generated release metadata to agree before publication.

For a manually requested release, the selected main source commit first completes the full CI pipeline and produces the verified Cockpit/Nix handoffs. The published artifact is then built from a generated release-only commit whose first parent is that qualified `main` source commit. Version metadata and the release-specific bootstrap credential must be read from the tagged release commit, not reconstructed from the current `main` tree.

## 2. Run source validation

```bash
./scripts/test-matrix.py fast --require-all --report test-evidence/fast.json
./scripts/run-unit-tests.py --jobs 4
./scripts/run-security-tests.py
node --test tests/js/*.test.mjs
```

Also run the unprivileged/hermetic test job used by CI.

## 3. Prove Nix evaluation and closures

Retain results for:

```bash
./scripts/nix-config-matrix.sh
```

This must evaluate the appliance/reusable-profile matrix and prove every intentionally invalid fixture fails for its expected assertion. Then build the CI-ready and QEMU closures and run all native `runNixOSTest` checks.

Record Nix version, runner architecture, result paths, and check names with the source/frontend digests. The CI producer exports the exact `nas-ci-ready` and `nas-qemu` system closures into the per-run handoff; later runners must verify/import that artifact rather than independently reconstructing the full closure cold.

Before install-ready qualification, prove the target configuration itself evaluates with `nas.installationReady = true`. That evaluation must use the target's reviewed/generated `hardware-configuration.nix`, a unique non-placeholder `networking.hostId`, non-empty reviewed `nas.trustedInterfaces`, and either a configured administrator SSH key or an explicitly verified console/hardware-KVM recovery path. If ZFS encryption is disabled, retain the operator's explicit unencrypted-storage acknowledgement.

## 4. Run installation tests

Run the deterministic official-ISO installation harness through fresh install, repeated declarative installation, first boot, security/browser checks, dry-activate/test/switch, rejected bad candidate, explicit rollback, return to the reviewed generation, and a second reboot. Then require the independently provisioned installed-command and active-ZAP fuzz workloads. Confirm each installed generation uses the same reviewed source and Cockpit artifact and that unrelated persistence survives every deterministic stage.

## 5. Exercise recovery and destructive boundaries

Retain evidence for:

- locked boot and KeePass activation;
- initial static setup guidance, followed by Authentik-authorized browser access after activation;
- absence of direct Cockpit or local-PAM browser login on every network interface;
- firewall access from an independent client;
- ZFS import, encryption, snapshot, replication, and restore;
- Restic restore to independent storage;
- failed deployment rollback including mutable-state recovery;
- successful update promotion and post-promotion manageability;
- out-of-band recovery through NanoKVM or equivalent hardware access.

Do not remove the source-only/development warning or publish an install-ready release until the physical recovery and failure drills above have been performed on representative hardware.

## 6. Prove update provenance and dependency maintenance

- Exercise the guarded update flow against an exact reviewed commit and verify its provenance checks reject an unexpected checkout/artifact.
- Exercise both scheduled check/build mode (`nas.autoUpdate.enable = true`, `nas.autoUpdate.apply = false`) and an explicitly authorized promotion/rollback path.
- Confirm Renovate is enabled for the repository, its Dependency Dashboard is current, and dependency PR creation has been observed recently. A committed `renovate.json` alone is not evidence that the GitHub app/service is running.
- Review outstanding dependency/security update failures before release; unresolved security failures remain release-blocking where applicable.

## 7. Package and verify

- Enforce the version discipline before packaging:
  - documentation-only edits may keep the current development `VERSION`;
  - rebuilding/renaming an artifact from otherwise unchanged source may keep the current `VERSION`;
  - **every code/config/script/UI/test/release-tooling publication requires a distinct release version**;
  - for manually requested releases, `scripts/prepare_release.py` allocates the next patch from validated, contiguous generated release tags in the current `.github/release-version-epoch.json` series, then stamps that version only in the release commit; multiple qualified merges can precede one publication;
  - when intentionally establishing a new development `VERSION` series, update the release-version epoch with it;
  - changes to packaging or release tooling must be present in the exact qualified source selected for the next manual publication.
- Require `python3 scripts/check-version.py` to pass on the exact release checkout after stamping, including README status, both Cockpit lockfile version fields, flake description, and changelog heading.
- Use the artifact filename convention in [`artifact-naming.md`](artifact-naming.md).
- Regenerate `MANIFEST.sha256`.
- Package from a clean, reviewed tree.
- Run release preflight with manifest verification:

  ```bash
  NAS_PREFLIGHT_VERIFY_MANIFEST=1 ./scripts/preflight.sh
  ```

- Produce and retain the archive SHA-256 and provenance record.
- Confirm the archive contains no private or long-lived credentials, local configuration, caches, VM disks, installer ISOs, or unrelated build output.
- Manually published tagged releases intentionally contain one public first-boot credential: `akadmin` plus the release-specific five-word Diceware password embedded in the tagged release source. Verify that credential matches the GitHub Release notes exactly and that the development-only `nas-admin-first-boot` password is not the bootstrap password in the published release commit.
- Verify only the canonical bootstrap authority in `modules/nas/internal/base.nix` was credential-stamped; Linux, Authentik, and KeePass initialization must all consume it, while tests and documentation retain their development expectations.
- Verify the generated release commit was not pushed back onto `main`; the fixed development bootstrap credential must remain in the development tree for repeatable tests.
- Verify the release trigger graph remains loop-free: CI must not trigger on `v*` tags, and the release workflow must be triggered only by `workflow_dispatch` on `main`, never by push, tags, or `workflow_run`; eligibility still requires a successful exact-SHA main CI run.
- Verify repository-write permission exists only in the small publication job; release build/test jobs must use read-only contents access and checkout with persisted credentials disabled.
- Publish an install-ready GitHub Release only after the installable artifact, checksums/signatures, provenance, changelog, and same-commit qualification evidence are complete. Until then, source archives remain development artifacts rather than installable releases.

## Evidence rule

A release claim is bound to one source/frontend artifact pair. Evidence from a different commit, lockfile, compiled distribution, flake lock, or upstream CI run does not qualify the current release. For an interrupted manual publication, rerun/repair must reuse the existing tag's exact release commit, version, and bootstrap credential rather than minting a second identity for the same source commit.
