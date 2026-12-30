# Releases

An operator publishes a release with **Actions → Publish release → Run workflow** on `main`. Nothing else starts one.

1. Raise `VERSION` and the metadata files that `scripts/check-version.py` verifies (`README.md` heading and release-status banner, `cockpit/package.json`, `cockpit/package-lock.json`, `setup/first-start-wizard/package.json`, `flake.nix` description, and the top release heading in `CHANGELOG.md`), and merge that change.
2. Wait for the CI run of the merge on `main`. The workflow refuses a commit without a successful run.
3. Run the workflow. It packages the commit with `scripts/package-release.sh` and creates the tag `v<VERSION>` on the same commit, so the release holds exactly what CI tested.

If the tag already names another commit, the workflow stops. A repeated run for the same commit replaces the files of the release. The job that runs repository scripts has read-only credentials; the job that can write runs no script of the repository.

No release contains a password. The console login of the first start gets a random one on the machine itself.

Releases publish the source archive alongside a CI-built, QEMU-tested installer ISO, and remain **development releases** (not yet hardware-qualified as install-ready appliance images) until the evidence in [the checklist](release-checklist.md) exists.

## Files

```text
Nix OS NAS 0.1.27 source.zip
Nix OS NAS 0.1.27 source.zip.sha256
Nix OS NAS 0.1.27 source.MANIFEST.sha256
Nix OS NAS 0.1.27 source.provenance.json
Nix OS NAS 0.1.27 source.cdx.json
nixos-nas-0.1.27-installer.iso
nixos-nas-0.1.27-installer.iso.sha256
nixos-nas-0.1.27-installer.cdx.json
```

The archive holds the committed files and `MANIFEST.sha256` under `nixos-nas-<VERSION>-source-only-unverified/`. The provenance names the commit, the tree, and the hashes. `flake.lock` pins every dependency.

The `.cdx.json` file is an SBOM in CycloneDX format. `scripts/lib/sbom.py` writes it from the lock files: Go modules, npm packages (`excluded` marks tools of the build) and flake inputs. The packages of the installed system are not in it, because the `nixpkgs` revision and the configuration of the host decide about them. For a host, ask Nix: `nix path-info --recursive /run/current-system`.

The installer image is not built again for a release: the workflow takes the file that the CI run of the commit built and installed in QEMU, so that run must be less than a day old: the image stays there no longer, because it holds GPL programs without the source that a release must offer. `scripts/build-installer-image.sh DIR` makes the image, its checksum and its SBOM, which lists the components of the source and every Nix package in the image. The script refuses an image of 2 GiB or more, the limit of GitHub for one file. This is why the image does not carry the whole system.

`VERSION` is the only source of the version. In a file name, `X.Y.0-alpha.N` becomes `X.Y.N`.

## Attestations

The workflow signs two statements with the identity of the workflow and stores them at GitHub: that it published each file from this commit, and the SBOM of the archive and of the image. No long-lived key exists. To check a download:

```bash
gh attestation verify <archive>.zip --repo TheDirepack/Nix-nas \
  --signer-workflow TheDirepack/Nix-nas/.github/workflows/release.yml --source-ref refs/heads/main
gh attestation verify <archive>.zip --repo TheDirepack/Nix-nas \
  --predicate-type https://cyclonedx.org/bom
```

The checksum file alone only finds a damaged download: whoever can replace the archive can replace it as well.

An installed NAS does not use the archive or its attestations. `nas-update` follows Git and checks the SSH signature of the commit against `nas.update.allowedSigners`; it then builds exactly that commit.

## Supported versions

- Only the newest release gets fixes. There are no maintenance branches: the fix is the next release.
- A release is supported until the next one appears. An administrator should install it within 30 days, and an emergency update at once.
- NixOS and the applications come from one stable NixOS channel. The project moves to the next channel before the present one loses its support, about seven months after its release.
- The supported Authentik version is in [dependencies.md](dependencies.md#supported-authentik-version).

## Emergency updates

An emergency update closes a hole that is exploited or public, in this project or in a component that the NAS exposes: Caddy, Authentik, Cockpit, OpenSSH, CopyParty or the kernel.

1. Raise the affected input alone, usually `nix flake update nixpkgs`, or commit the fix. Take nothing else into the change.
2. If the channel has no fixed package yet, turn the component off by default or restrict its access, and say so in the advisory. Do not patch upstream here.
3. Raise `VERSION` and publish as above. The full CI run stays mandatory: it is what keeps an urgent update from locking administrators out.
4. Publish a GitHub security advisory that names the affected versions, the release with the fix, and what to do until it is installed.

A NAS with `nas.autoUpdate.apply` installs the signed commit at its next scheduled run. Others run `nas-update --sync --apply`.

## When to raise the version

- Every published change of code, Nix, scripts, UI, tests or release tooling needs a new version.
- A change of documentation or a repeated packaging of the same source does not.
