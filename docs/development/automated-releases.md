# Releases

An operator publishes a release with **Actions → Publish release → Run workflow** on `main`. Nothing else starts a release.

1. Raise `VERSION` and the metadata that `scripts/check-version.py` compares, name the version in `CHANGELOG.md`, and merge that change.
2. Wait for the CI run of the merge on `main`. The workflow refuses a commit without a successful run.
3. Run the workflow. It packages the commit with `scripts/package-release.sh` and creates the tag `v<VERSION>` on that same commit, so the release contains exactly what CI tested.

If the tag already names another commit, the workflow stops. A repeated run for the same commit replaces the files of the release.

The job that runs repository scripts has read-only credentials. The job that can write downloads its output and runs no script of the repository.

The archive holds the committed files and a `MANIFEST.sha256`. A checksum file and a provenance file with the commit, the tree and the hashes accompany it. `flake.lock` in the archive fixes every dependency.

The public first-boot password of the console login is the same in every release: `bootstrapPassword` in `modules/nas/internal/base.nix`. It works only at the local console, must be changed at the first login, and setup retires the account.

Releases are **source-only development artifacts** until the evidence in [release-checklist.md](release-checklist.md) exists.
