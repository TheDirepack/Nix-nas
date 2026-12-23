# Release qualification checklist

Use this checklist for an **install-ready** release. A source archive may be useful for development without satisfying these gates, but it must remain clearly labeled source-only/unverified.

The workflow in [`automated-releases.md`](automated-releases.md) publishes **source-only development releases** before the qualification below is complete. Such a release does not prove that this checklist is satisfied.

No checklist item may be satisfied with evidence from a different commit. If code, configuration, generated frontend bytes, lockfiles, or release tooling changes, rerun the affected qualification gates.

Only source archives can be packaged today. An install-ready path must first produce an immutable candidate, qualify those exact bytes, and keep the evidence outside the archive.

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

## 2. Run source validation

```bash
NAS_PREFLIGHT_REQUIRE_COMPLETE=1 ./scripts/preflight.sh
./scripts/run-unit-tests.py --jobs 4
node --test tests/js/*.test.mjs
```

## 3. Prove Nix evaluation and closures

Retain results for:

```bash
./scripts/nix-config-matrix.sh
```

This must evaluate the appliance/reusable-profile matrix and prove every intentionally invalid fixture fails for its expected assertion. Then build the CI-ready and QEMU closures and run all native `runNixOSTest` checks.

Record Nix version, runner architecture, result paths, and check names with the source/frontend digests. The CI producer exports the exact `nas-ci-ready` and `nas-qemu` system closures into the per-run handoff; later runners must verify/import that artifact rather than independently reconstructing the full closure cold.

Before install-ready qualification, prove the target configuration itself evaluates with `nas.installationReady = true`. That evaluation must use the target's reviewed/generated `hardware-configuration.nix`, a unique non-placeholder `networking.hostId`, non-empty reviewed `nas.trustedInterfaces`, and either a configured administrator SSH key or an explicitly verified console/hardware-KVM recovery path. If ZFS encryption is disabled, retain the operator's explicit unencrypted-storage acknowledgement.

## 4. Run installation tests

Run the deterministic official-ISO installation harness through fresh install, repeated declarative installation, first boot, security/browser checks, dry-activate/test/switch, rejected bad candidate, explicit rollback, return to the reviewed generation, and a second reboot. Confirm each installed generation uses the same reviewed source and Cockpit artifact and that unrelated persistence survives every deterministic stage.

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

- Give every code, configuration, script, UI or release-tooling publication its own version. Documentation-only edits and repackaging unchanged source may keep it.
- Require `python3 scripts/check-version.py` to pass.
- Use the artifact filename convention in [`artifact-naming.md`](artifact-naming.md).
- Package from a clean, reviewed tree with `./scripts/package-release.sh OUTPUT_DIR`, which generates the manifest, checksum and provenance and runs release preflight.
- Confirm the archive contains no private or long-lived credentials, local configuration, caches, VM disks, installer ISOs, or unrelated build output.
- Publish an install-ready GitHub Release only after the installable artifact, checksums/signatures, provenance, changelog, and same-commit qualification evidence are complete. Until then, source archives remain development artifacts rather than installable releases.

## Evidence rule

A release claim is bound to one source/frontend artifact pair. Evidence from a different commit, lockfile, compiled distribution, flake lock, or upstream CI run does not qualify the current release.
