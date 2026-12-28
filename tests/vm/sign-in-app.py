"""Application of the VM tests for the sign-in of V2 applications.

It takes the SCIM requests of Authentik and writes one JSON line for each to its
log, never a secret. The container image is built in tests/nixos/vm-common.nix.
"""

from __future__ import annotations

import hmac
import http.server
import json
import os
import sys
import uuid

PORT = 8080
SCIM_PREFIX = "/scim/v2"
SERVICE_CONFIG = {
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
    "patch": {"supported": False},
    "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
    "filter": {"supported": False, "maxResults": 0},
    "changePassword": {"supported": False},
    "sort": {"supported": False},
    "etag": {"supported": False},
    "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer", "description": "Token"}],
}


def log(**event: object) -> None:
    print(json.dumps(event, sort_keys=True), file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nas-vm-sign-in"
    users: dict[str, dict] = {}

    def log_message(self, *_args: object) -> None:
        return

    def reply(self, status: int, body: dict | None = None) -> None:
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/scim+json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def scim(self) -> None:
        token = os.environ.get("SCIM_TOKEN", "")
        if not token or not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
            log(event="refused", method=self.command, path=self.path)
            return self.reply(401, {"detail": "bad token"})
        path = self.path.split("?", 1)[0][len(SCIM_PREFIX) :]
        if path == "/ServiceProviderConfig" and self.command == "GET":
            return self.reply(200, SERVICE_CONFIG)
        if path == "/Users" and self.command == "POST":
            user = self.body()
            identifier = str(uuid.uuid4())
            self.users[identifier] = user
            log(event="created", userName=user.get("userName"), active=user.get("active"), id=identifier)
            return self.reply(201, {**user, "id": identifier})
        identifier = path.removeprefix("/Users/")
        if path.startswith("/Users/") and identifier in self.users:
            if self.command == "DELETE":
                user = self.users.pop(identifier)
                log(event="deleted", userName=user.get("userName"), id=identifier)
                return self.reply(204)
            if self.command in ("PUT", "PATCH"):
                user = self.body()
                self.users[identifier] = user
                log(event="updated", userName=user.get("userName"), active=user.get("active"), id=identifier)
                return self.reply(200, {**user, "id": identifier})
            if self.command == "GET":
                return self.reply(200, {**self.users[identifier], "id": identifier})
        log(event="unknown", method=self.command, path=self.path)
        self.reply(404, {"detail": "unknown"})

    def route(self) -> None:
        if self.path.startswith(SCIM_PREFIX + "/"):
            return self.scim()
        self.reply(404, {"detail": "unknown"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = route


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
