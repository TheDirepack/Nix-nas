# CI pipeline and caches

`.github/workflows/ci.yml` has these jobs:

| Job | What it does | Starts after |
|---|---|---|
| `scope` | Finds out whether a pull request changes only text: Markdown files in `docs/` and at the top, none removed. | |
| `checks` | `scripts/ci-qualification.sh` with the sections `source`, `code`, `nix` and `unit`. | |
| `gobra` | All proofs, in four shards. | |
| `proofs` | Fails when a package has no proof of the present sources, and keeps the proofs of all shards in one cache. | `gobra` |
| `frontend` | Builds both frontends, audits the npm packages, and runs the browser tests against a mocked backend. | |
| `prepare` | Builds the VM systems and the installer image, hands them to the VM jobs, and packages the source release as a test. | `checks`, `scope` |
| `integration` | The NixOS VM test `nas-vm`, with ZFS encryption. | `prepare` |
| `installer` | Installs from the installer image in legacy BIOS mode, reboots, updates, rolls back, and runs the browser tests against the installed system. | `prepare` |
| `installer-uefi` | Installs from the same image in UEFI mode and stops after the first boot. | `prepare` |
| `summary` | Fails when a job that this run needs failed or was skipped. | all |

A section runs all of its checks and fails once at the end. The job summary shows the end of each failed log, and the whole logs are an artifact.

## Which runs start the VM jobs

- A draft pull request and a dispatch with the tier `fast` stop before `prepare` and publish `Basic pipeline summary`.
- A pull request that changes only text stops before `prepare` too, and publishes `Pipeline summary`. The other jobs run, and `source` builds the handbook.
- Any other pull request that is ready for review, a push to `main` and the nightly schedule run everything and publish `Pipeline summary`. Only this check qualifies a merge.
- A dispatch with the tier `installer` runs everything and publishes `Dispatch pipeline summary`.

A new commit cancels the running checks of its pull request, and so does closing it (`cancel-closed.yml`). On `main` one run finishes while only the newest commit waits. A release needs the successful run of its exact commit.

## What a cache may do

A cache supplies downloads and build products. It never replaces a check, with one exception.

- **Gobra verdicts.** `gobra-check.sh --shard` names a marker after a hash of everything the verdict depends on: the package, the contracts of what it imports, the stubs that it uses, the job configuration, the pinned verifier image and `KEY_VERSION` in `scripts/gobra-key.py`. Raise `KEY_VERSION` when a change of the proof scripts could reject what they accepted before. The marker is written only after the proof passed, so the same name means the same proof. The weights in `scripts/gobra-weights` are no input: a new weight can only move a package to another shard, which finds its proof in the common cache. The marker says when, in which run and in how many seconds the package was proved. The job summary and the artifact `gobra-proofs-N` list for each package whether this run proved it or took it from the cache. The nightly run ignores the markers and proves everything again.
- **The last build of `main`** (`scripts/nix-handoff.sh`). `prepare` builds only what changed. Pull requests read this cache and never write it. The export holds only what the repository builds; every runner fetches the other paths from the signed cache of NixOS.
- **npm downloads, browser engines and their Ubuntu packages.** `npm ci` and `apt` check them again. Without the last one, a slow mirror turned one minute into 46.

Do not cache `node_modules`, VM disks, logs or credentials. Do not install a proxy that stores single store paths in the Actions cache: it once spent 17 minutes uploading them and hit the rate limit.

Keys start with `CI_CACHE_SCHEMA`. Raise it when the format of a cached directory changes. GitHub removes caches that nothing used for a week.
