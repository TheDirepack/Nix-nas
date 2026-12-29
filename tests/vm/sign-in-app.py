"""Application of the VM tests for the sign-in of V2 applications.

It handles SCIM provisioning requests from Authentik, LDAP simple binds against
the Authentik LDAP outpost, and HTTP Basic verification behind the Authentik
proxy-basic outpost, writing one JSON line per event to stderr, never a secret.
The container image is built in tests/nixos/vm-common.nix.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.server
import json
import os
import socket
import sys
import urllib.parse
import uuid

PORT = 8080
SCIM_PREFIX = "/scim/v2"
LDAP_PATH = "/ldap/login"
BASIC_PATH = "/basic/whoami"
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


def _ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = data[offset]
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    return tag, data[pos : pos + length], pos + length


def ldap_simple_bind(ldap_url: str, dn: str, password: str) -> int:
    parsed = urllib.parse.urlparse(ldap_url)
    host = parsed.hostname or ""
    port = parsed.port or 389
    bind_op = _ber_tlv(
        0x60,
        _ber_tlv(0x02, b"\x03") + _ber_tlv(0x04, dn.encode()) + _ber_tlv(0x80, password.encode()),
    )
    message = _ber_tlv(0x30, _ber_tlv(0x02, b"\x01") + bind_op)
    with socket.create_connection((host, port), timeout=10) as conn:
        conn.sendall(message)
        response = conn.recv(4096)
    tag, seq, _ = _ber_read(response, 0)
    if tag != 0x30:
        return -1
    _, _, pos = _ber_read(seq, 0)
    op_tag, op_body, _ = _ber_read(seq, pos)
    if op_tag != 0x61:
        return -1
    res_tag, res_body, _ = _ber_read(op_body, 0)
    if res_tag != 0x0A or not res_body:
        return -1
    return int.from_bytes(res_body, "big")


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
        # A full sync of Authentik lists both before it writes an account, and
        # stops at a 404. This application has no groups; a write stays unknown.
        if path in ("/Users", "/Groups") and self.command == "GET":
            resources = [{**u, "id": uid} for uid, u in self.users.items()] if path == "/Users" else []
            return self.reply(
                200,
                {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": len(resources),
                    "startIndex": 1,
                    "itemsPerPage": len(resources),
                    "Resources": resources,
                },
            )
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

    def ldap_login(self) -> None:
        ldap_url = os.environ.get("LDAP_URL", "")
        base_dn = os.environ.get("LDAP_BASE_DN", "")
        if not ldap_url or not base_dn:
            return self.reply(503, {"detail": "ldap not configured"})
        payload = self.body()
        username = payload.get("username", "")
        password = payload.get("password", "")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username
            or not password
            or any(ch in username for ch in ',=+<>#;\\"\r\n\x00')
        ):
            return self.reply(400, {"detail": "invalid credentials payload"})
        dn = f"cn={username},ou=users,{base_dn}"
        try:
            code = ldap_simple_bind(ldap_url, dn, password)
        except OSError:
            log(event="ldap", userName=username, resultCode=-1)
            return self.reply(502, {"detail": "ldap unreachable"})
        log(event="ldap", userName=username, resultCode=code)
        if code == 0:
            return self.reply(200, {"user": username, "resultCode": code})
        if code == 50:
            return self.reply(403, {"resultCode": code})
        return self.reply(401, {"resultCode": code})

    def basic_whoami(self) -> None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            log(event="basic_refused", path=self.path)
            return self.reply(401, {"detail": "basic auth required"})
        try:
            decoded = base64.b64decode(header.removeprefix("Basic ").strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            log(event="basic_refused", path=self.path)
            return self.reply(401, {"detail": "invalid basic auth"})
        if ":" not in decoded:
            log(event="basic_refused", path=self.path)
            return self.reply(401, {"detail": "malformed basic auth"})
        username, password = decoded.split(":", 1)
        leaked_headers = sorted(
            name
            for name in self.headers
            if name.lower().startswith(("x-authentik-", "x_authentik_", "remote-", "remote_"))
        )
        leaked_cookies = sorted(
            part.split("=", 1)[0].strip()
            for part in self.headers.get("Cookie", "").split(";")
            if part.split("=", 1)[0].strip().startswith("authentik_")
        )
        log(event="basic", userName=username, leakedHeaders=leaked_headers, leakedCookies=leaked_cookies)
        if leaked_headers or leaked_cookies:
            return self.reply(
                500,
                {
                    "detail": "authentik state leaked",
                    "leakedHeaders": leaked_headers,
                    "leakedCookies": leaked_cookies,
                },
            )
        digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
        return self.reply(200, {"user": username, "passwordSha256": digest})

    def route(self) -> None:
        if self.path.startswith(SCIM_PREFIX + "/"):
            return self.scim()
        if self.path == LDAP_PATH and self.command == "POST":
            return self.ldap_login()
        if self.path == BASIC_PATH and self.command == "GET":
            return self.basic_whoami()
        self.reply(404, {"detail": "unknown"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = route


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
