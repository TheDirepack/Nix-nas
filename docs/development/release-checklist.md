# Release qualification checklist

Use this checklist for an **install-ready** release. A source archive may be useful for development without satisfying these gates, but it must remain clearly labeled source-only/unverified.

The [release workflow](releases.md) publishes **source-only development releases** before the qualification below is complete. Such a release does not prove that this checklist is satisfied.

No checklist item may be satisfied with evidence from a different commit. If code, configuration, generated frontend bytes, lockfiles, or release tooling changes, rerun the affected qualification gates.

A release also carries the installer image that the CI run of its commit built and installed. That run covers QEMU, not hardware, so the image does not make a release install-ready.

## Scope of the first install-ready release

One supported path for one administrator: installation on a reviewed host, guarded ZFS setup, administrators and ordinary users, file sharing, locked reboot and unlock, an independent backup with restore, guarded update and rollback, and one trusted OCI application. Not included: untrusted code in containers, rootless isolation, GPU and AI workloads, and a remote restore of network settings.

Acceptance by the operator:

- The whole setup works in the browser wizard, also after a lost connection. The API, the worker and the command refuse the same wrong input.
- Users cannot read each other's files, and a revoked permission takes effect.
- After a reboot and an unlock, the same data, accounts and applications are there without manual repair.
- After a replacement of the boot disk, the configuration, KeePass, Authentik, the applications and the files come back from their own backups, and users can sign in and open files.
- An unhealthy update is refused, and the previous system, applications and data run on.
- Cockpit shows a value that it cannot read as unavailable, never as good.

Known gaps in the automated tests:

- Creating an application only through the Cockpit form, and a reconnect during an apply.
- Routes of new applications: disabled accounts, open sessions, and probes from a second machine.
- Credential rotation, scheduled backups, and recovery onto an empty appliance.
- An update of a running VM: activation, rollback and a power cut in each step. The Go tests cover them with stand-ins for the tools.
- Installed Quadlet, VM and session applications; Python builds.
- Network policy seen from several peers, with IPv6.
- Load on limits, and simultaneous wake, stop and apply.
- A power cut or a full disk at selected points of an apply.
- Resource use on the smallest supported host.

## 1. Freeze the source and frontend artifact

- Record the qualifying commit and `flake.lock` digest.
- Retain the exact `cockpit/package-lock.json`.
- Build Cockpit with the locked dependency graph (`npm ci`, then project checks/build).
- Retain the exact compiled `cockpit/dist/` bytes and build metadata.
- Require the committed `dist` directories to equal a fresh build. CI fails on a difference.
- Run `python3 scripts/check-version.py` and require `VERSION`, the README heading, `flake.nix`, `CHANGELOG.md`, Cockpit/package metadata, and generated release metadata to agree before publication.

## 2. Run source validation

```bash
NAS_PREFLIGHT_REQUIRE_COMPLETE=1 ./scripts/preflight.sh
./scripts/run-unit-tests.py --quiet
node --test tests/js/*.test.mjs
```

## 3. Prove Nix evaluation and closures

Retain results for:

```bash
./scripts/nix-config-matrix.sh
```

This must evaluate the appliance/reusable-profile matrix and prove every intentionally invalid fixture fails for its expected assertion. Then build the CI-ready and QEMU closures and run all native `runNixOSTest` checks.

Record Nix version, runner architecture, result paths, and check names with the source/frontend digests. CI builds `nas-ci-ready` and `nas-qemu` once per run; the VM jobs import that build.

Before install-ready qualification, prove the target configuration itself evaluates with `nas.installationReady = true`. That evaluation must use the target's reviewed/generated `hardware-configuration.nix`, a unique non-placeholder `networking.hostId`, non-empty reviewed `nas.trustedInterfaces`, and either a configured administrator SSH key or an explicitly verified console/hardware-KVM recovery path. If ZFS encryption is disabled, retain the operator's explicit unencrypted-storage acknowledgement.

## 4. Run installation tests

Run the installation harness with the release's own installer image, in legacy BIOS mode through fresh install, first boot, security/browser checks, dry-activate/test/switch, rejected bad candidate, explicit rollback, return to the reviewed generation, and a final reboot. Confirm each installed generation uses the same reviewed source and Cockpit artifact and that unrelated persistence survives every deterministic stage.

Install with the same image in UEFI mode as well, to the first boot and its start page.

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
- Use the [file names](releases.md#files) of a release.
- Package from a clean, reviewed tree with `./scripts/package-release.sh OUTPUT_DIR`, which generates the manifest, checksum and provenance and runs release preflight.
- Confirm the archive contains no private or long-lived credentials, local configuration, caches, VM disks, installer images, or unrelated build output.
- Publish an install-ready GitHub Release only after the installable artifact, checksums/signatures, provenance, changelog, and same-commit qualification evidence are complete. Until then, source archives remain development artifacts rather than installable releases.

## Evidence rule

A release claim is bound to one source/frontend artifact pair. Evidence from a different commit, lockfile, compiled distribution, flake lock, or upstream CI run does not qualify the current release.
