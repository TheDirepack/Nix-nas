#!/usr/bin/env bash
# What the NAS relies on in hangar-run. The build runs this in the source of Hangar,
# so a new version that changes it fails here and not in a backup.
set -euo pipefail

printf '%s' '{"kind": "s3", "accessKeyId": "key", "secretAccessKey": "secret", "endpoint": "host", "bucket": "b", "credentials": {"AWS_SESSION_TOKEN": "session", "B2_ACCOUNT_KEY": "other-backend", "HANGAR_TEST_SETTING": "unrelated"}}' > repository.json
python3 libexec/repository-environment repository.json | tr '\0' '\n' | sort > environment
printf 'AWS_ACCESS_KEY_ID=key\nAWS_SECRET_ACCESS_KEY=secret\nAWS_SESSION_TOKEN=session\nRESTIC_REPOSITORY=s3:host/b\n' | cmp - environment
# The plan hides a login in the address, and the restore check needs it.
printf '%s' '{"kind": "rest", "url": "https://user:pass@backup.example/nas"}' > repository.json
python3 libexec/repository-environment repository.json | tr '\0' '\n' | cmp - <(printf 'RESTIC_REPOSITORY=rest:https://user:pass@backup.example/nas\n')
rm repository.json environment

# TestIdentityIsTheOneOfHangar of go/internal/backupstatus has the same value.
python3 - <<'PYTHON'
import runpy

identity = runpy.run_path("libexec/hangar-run")["repository_identity"]("cloud", "rest:https://user:pass@backup.example/nas")
assert identity == "cloud:75a65bd67beea1fab171338002402b777d5bfc491f06873208baf9f1a18bff7c", identity
PYTHON
