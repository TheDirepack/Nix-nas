"""Serve images that `podman push IMAGE dir:DIRECTORY/TAG` wrote, as a registry without TLS."""

import hashlib
import json
import pathlib
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(sys.argv[2])


class Registry(BaseHTTPRequestHandler):
    def answer(self, status: int, body: bytes, kind: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        parts = self.path.split("?")[0].strip("/").split("/")
        tags = sorted(path for path in ROOT.iterdir() if path.is_dir())
        if parts == ["v2"]:
            return self.answer(200, b"{}")
        kind, reference = parts[-2:]
        if kind == "tags":
            names = [path.name for path in tags]
            return self.answer(200, json.dumps({"name": "/".join(parts[1:-2]), "tags": names}).encode())
        for tag in tags:
            manifest = (tag / "manifest.json").read_bytes()
            digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
            if kind == "manifests" and reference in (tag.name, digest):
                return self.answer(200, manifest, json.loads(manifest)["mediaType"])
            blob = tag / reference.removeprefix("sha256:")
            if kind == "blobs" and blob.is_file():
                return self.answer(200, blob.read_bytes(), "application/octet-stream")
        return self.answer(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')

    do_HEAD = do_GET


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Registry).serve_forever()
