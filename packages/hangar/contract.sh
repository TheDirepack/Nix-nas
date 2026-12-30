#!/usr/bin/env bash
# What the NAS relies on in hangar-run. The build runs this in the source of Hangar,
# so a new version that changes it fails here and not in a backup.
set -euo pipefail

printf '%s' '{"kind": "s3", "accessKeyId": "key", "secretAccessKey": "secret", "endpoint": "host", "bucket": "b", "credentials": {"AWS_SESSION_TOKEN": "session", "B2_ACCOUNT_KEY": "other-backend", "HANGAR_TEST_SETTING": "unrelated"}}' > repository.json
python3 libexec/repository-environment repository.json | tr '\0' '\n' | sort > environment
printf 'AWS_ACCESS_KEY_ID=key\nAWS_SECRET_ACCESS_KEY=secret\nAWS_SESSION_TOKEN=session\nHANGAR_TEST_SETTING=unrelated\nRESTIC_REPOSITORY=s3:host/b\n' | cmp - environment
rm repository.json environment

# The sign-in of the restore check, with the real Restic: the server gets the password,
# and no command line or message shows it.
python3 - <<'PYTHON'
import base64
import http.server
import json
import os
import subprocess
import tempfile
import threading

seen = set()


class Server(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.add(self.headers.get("Authorization"))
        self.send_error(404)

    do_HEAD = do_POST = do_GET

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
threading.Thread(target=server.serve_forever, daemon=True).start()
place = "127.0.0.1:%d/nas@home/" % server.server_port


def load(url, **fields):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump({"kind": "rest", "url": url, **fields}, file)
        file.flush()
        return subprocess.run(["python3", "libexec/repository-environment", file.name], capture_output=True)


for url, fields, login in [
    ("http://user:s3cret%2F%40%25%E4@" + place, {}, b"user:s3cret/@%\xe4"),
    # What the form shows counts, and not what is left in the address.
    ("http://user:old@" + place, {"restUser": "user", "restPassword": "s3cret"}, b"user:s3cret"),
    ("http://" + place, {"restUser": "user", "restPassword": "s3cret %zz/"}, b"user:s3cret %zz/"),
]:
    loaded = load(url, **fields)
    assert loaded.returncode == 0, loaded.stderr
    values = dict(entry.split(b"=", 1) for entry in loaded.stdout.split(b"\0")[:-1])
    assert b"s3cret" not in values[b"RESTIC_REPOSITORY"]
    seen.clear()
    with tempfile.TemporaryDirectory() as cache:
        environment = {**os.environb, **values, b"RESTIC_PASSWORD": b"x", b"RESTIC_CACHE_DIR": cache.encode()}
        result = subprocess.run(["restic", "snapshots"], env=environment, capture_output=True, timeout=60)
    assert result.returncode == 10, result
    assert b"s3cret" not in result.stdout + result.stderr, "Restic shows the password"
    assert seen == {"Basic " + base64.b64encode(login).decode()}, "the server got another sign-in"

for url in ["https://user:s3cret%zz@host/", "https://user:s3cret/x@host/", "https://user:s3cret?x@host/",
            "https://user:s3cret#x@host/", "https://user:s3cret x@host/", "https://user:s3cret\n@host/",
            "https://user:s3cret%00@host/", "ftp://user:s3cret@host/"]:
    refused = load(url)
    assert refused.returncode == 1 and not refused.stdout, url
    assert b"not a valid URL" in refused.stderr and b"s3cret" not in refused.stderr, url
PYTHON

# TestIdentityIsTheOneOfHangar of go/internal/backupstatus has the same value.
python3 - <<'PYTHON'
import runpy

identity = runpy.run_path("libexec/hangar-run")["repository_identity"]("cloud", "rest:https://user:pass@backup.example/nas")
assert identity == "cloud:75a65bd67beea1fab171338002402b777d5bfc491f06873208baf9f1a18bff7c", identity
PYTHON
