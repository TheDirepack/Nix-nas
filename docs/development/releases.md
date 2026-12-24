# Releases

An operator publishes a release with **Actions → Publish release → Run workflow** on `main`. Nothing else starts one.

1. Raise `VERSION` and the metadata that `scripts/check-version.py` compares, rebuild both frontends, name the version in `CHANGELOG.md`, and merge that change.
2. Wait for the CI run of the merge on `main`. The workflow refuses a commit without a successful run.
3. Run the workflow. It packages the commit with `scripts/package-release.sh` and creates the tag `v<VERSION>` on the same commit, so the release holds exactly what CI tested.

If the tag already names another commit, the workflow stops. A repeated run for the same commit replaces the files of the release. The job that runs repository scripts has read-only credentials; the job that can write runs no script of the repository.

The public first-boot password of the console login is the same in every release: `bootstrapPassword` in `modules/nas/internal/base.nix`. It works only at the local console, must be changed at the first login, and setup retires the account.

Releases are **source-only development artifacts** until the evidence in [the checklist](release-checklist.md) exists.

## Files

```text
Nix OS NAS 0.1.27 source.zip
Nix OS NAS 0.1.27 source.zip.sha256
Nix OS NAS 0.1.27 source.MANIFEST.sha256
Nix OS NAS 0.1.27 source.provenance.json
```

The archive holds the committed files and `MANIFEST.sha256` below `nixos-nas-<VERSION>-source-only-unverified/`. The provenance names the commit, the tree and the hashes. `flake.lock` fixes every dependency.

`VERSION` is the only source of the version. In a file name, `X.Y.0-alpha.N` becomes `X.Y.N`.

## When to raise the version

- Every published change of code, Nix, scripts, UI, tests or release tooling needs a new version.
- A change of documentation or a repeated packaging of the same source does not.
