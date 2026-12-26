#!/usr/bin/env python3
"""Uses the MCP server of the VM as an agent does: from the sign-in to a call."""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import json
import pathlib
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

AGENT = "vm-agent"
CALLBACK = "http://localhost:33418/callback"
VERSION = "2026-07-28"
TOOLS = ["status_overview", "accounts_list", "access_revoke", "storage_snapshot", "storage_scrub"]


def require(condition: object, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


class Connection(http.client.HTTPSConnection):
    """The VM has its public port only in front of the guest."""

    port_inside = 443

    def connect(self) -> None:
        plain = socket.create_connection(("127.0.0.1", self.port_inside), 30)
        self.sock = ssl._create_unverified_context().wrap_socket(plain, server_hostname=self.host)


class Handler(urllib.request.HTTPSHandler):
    def https_open(self, request: urllib.request.Request) -> Any:
        return self.do_open(Connection, request)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Client:
    def __init__(self, origin: str) -> None:
        self.origin = origin
        self.jar = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(rfc2965=True))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), Handler(), NoRedirect(), urllib.request.HTTPCookieProcessor(self.jar)
        )

    def request(
        self, url: str, body: bytes | None = None, headers: dict[str, str] | None = None
    ) -> tuple[int, Any, bytes]:
        request = urllib.request.Request(urllib.parse.urljoin(self.origin, url), data=body, headers=headers or {})
        try:
            with self.opener.open(request, timeout=120) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def document(self, url: str) -> dict[str, Any]:
        for _ in range(8):
            status, headers, body = self.request(url)
            if status != 302:
                break
            url = urllib.parse.urljoin(url, headers["Location"])
        require(status == 200, f"{url}: {status} {body[:300]!r}")
        return json.loads(body)

    def flow(self, address: str, user: str, password: str) -> str:
        """Answers each question of an Authentik flow and returns where it leads."""
        parsed = urllib.parse.urlsplit(address)
        found = re.search(r"/(?:if/flow|flows)/([^/]+)/", parsed.path)
        require(found, f"no flow of Authentik: {address}")
        assert found
        prefix = parsed.path[: found.start()]
        prefix = prefix if prefix.endswith("/identity") else "/identity"
        executor = f"{prefix}/api/v3/flows/executor/{found[1]}/?" + urllib.parse.urlencode({"query": parsed.query})
        challenge = self.document(executor)
        for _ in range(12):
            component = challenge["component"]
            if component == "xak-flow-redirect":
                return challenge["to"]
            answers: dict[str, dict[str, Any]] = {
                "ak-stage-identification": {"uid_field": user, "password": password},
                "ak-stage-password": {"password": password},
                "ak-stage-user-login": {"remember_me": False},
                "ak-stage-consent": {"token": challenge.get("token", "")},
            }
            require(component in answers, f"unknown question of Authentik: {challenge}")
            require(not challenge.get("response_errors"), f"Authentik refused an answer: {challenge}")
            csrf = next((cookie.value for cookie in self.jar if cookie.name == "authentik_csrf"), "")
            status, headers, body = self.request(
                executor,
                json.dumps(answers[component] | {"component": component}).encode(),
                {"Content-Type": "application/json", "X-authentik-CSRF": csrf or "", "Referer": self.origin + "/"},
            )
            require(status in (200, 302), f"{component}: {status} {body[:300]!r}")
            challenge = self.document(headers["Location"] if status == 302 else executor)
        raise RuntimeError("the flow of Authentik does not end")

    def token(self, metadata: dict[str, Any], user: str, password: str) -> str:
        server = metadata["authorization_servers"][0]
        discovery = self.document(server + ".well-known/openid-configuration")
        require("S256" in discovery["code_challenge_methods_supported"], f"no PKCE: {discovery}")
        client_id = urllib.parse.urlsplit(server).path.rstrip("/").rsplit("/", 1)[1]
        verifier = secrets.token_urlsafe(48)
        query = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CALLBACK,
            "scope": " ".join(metadata["scopes_supported"]),
            "state": "vm",
            "resource": metadata["resource"],
        }
        digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        challenge = {"code_challenge": digest, "code_challenge_method": "S256"}

        address = self.authorize(discovery, query | challenge, user, password)
        require(address.startswith(CALLBACK), f"the sign-in ended at {address}")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(address).query).get("code", [""])[0]
        require(code, f"no code: {address}")
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CALLBACK,
            "client_id": client_id,
            "code_verifier": verifier,
        }
        status, _, body = self.request(discovery["token_endpoint"], urllib.parse.urlencode(form).encode())
        require(status == 200, f"no token: {status} {body[:300]!r}")

        # Without PKCE nothing binds the code to the program that asked for it.
        refused = self.authorize(discovery, query, user, password)
        require("code=" not in refused, "Authentik gave a code without PKCE")
        return json.loads(body)["access_token"]

    def authorize(self, discovery: dict[str, Any], query: dict[str, str], user: str, password: str) -> str:
        """Follows the sign-in until it leaves Authentik or stops with an error."""
        address = discovery["authorization_endpoint"] + "?" + urllib.parse.urlencode(query)
        for _ in range(10):
            if address.startswith(CALLBACK):
                return address
            if re.search(r"/(?:if/flow|flows)/", urllib.parse.urlsplit(address).path):
                address = urllib.parse.urljoin(self.origin, self.flow(address, user, password))
                continue
            status, headers, _ = self.request(address)
            if status not in (301, 302, 303):
                return f"HTTP {status}"
            address = urllib.parse.urljoin(address, headers["Location"])
        raise RuntimeError(f"the sign-in does not end: {address}")


def cockpit(action: str, request: dict[str, Any] | None = None) -> dict[str, Any]:
    result = subprocess.run(
        ["nas-cockpit-api", action],
        input=None if request is None else json.dumps(request),
        stdin=subprocess.DEVNULL if request is None else None,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    require(result.returncode == 0, f"{action}: {result.stderr[-800:]}")
    return json.loads(result.stdout)


def store(agent: dict[str, Any]) -> None:
    view = cockpit("agents")
    require(view["enabled"], "the page Agents is off")
    cockpit(
        "agents-set",
        {"revision": view["revision"], "settings": {"schemaVersion": 1, "agents": {AGENT: agent}}},
    )


class Agent:
    def __init__(self, client: Client, token: str) -> None:
        self.client, self.token = client, token

    def send(self, method: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        meta = {
            "io.modelcontextprotocol/protocolVersion": VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**(params or {}), "_meta": meta}}
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": method,
        }
        if params and "name" in params:
            headers["Mcp-Name"] = params["name"]
        status, _, raw = self.client.request(f"/mcp/{AGENT}", json.dumps(body).encode(), headers)
        return status, json.loads(raw) if raw.startswith(b"{") else {}

    def call(self, tool: str, **arguments: str) -> tuple[bool, str]:
        status, answer = self.send("tools/call", {"name": tool, "arguments": arguments})
        require(status == 200 and "result" in answer, f"{tool}: {status} {answer}")
        return not answer["result"]["isError"], answer["result"]["content"][0]["text"]

    def refused(self, tool: str, reason: str, **arguments: str) -> None:
        worked, text = self.call(tool, **arguments)
        require(not worked and reason in text, f"{tool} {arguments}: {worked} {text}")


def run(client: Client, user: str, password: str) -> None:
    agent = {
        "title": "VM agent",
        "enabled": True,
        "redirects": [CALLBACK],
        "mode": "apply",
        "tools": TOOLS,
        "applications": ["*"],
        "users": ["alice"],
        "approval": ["storage_snapshot"],
        "changesPerHour": 5,
        "callsPerMinute": 60,
        "from": 0,
        "to": 0,
        "tokenMinutes": 15,
    }
    store(agent)
    metadata = client.document(f"/.well-known/oauth-protected-resource/mcp/{AGENT}")
    require(metadata["resource"] == f"{client.origin}/mcp/{AGENT}", f"{metadata}")
    discovery = metadata["authorization_servers"][0] + ".well-known/openid-configuration"
    deadline = time.monotonic() + 300
    while client.request(discovery)[0] != 200:
        require(time.monotonic() < deadline, "Authentik did not get the client of the agent")
        time.sleep(3)

    status, headers, _ = client.request(f"/mcp/{AGENT}", b"{}")
    require(status == 401 and "resource_metadata=" in headers["WWW-Authenticate"], f"without a token: {status}")
    require(Agent(client, "wrong").send("tools/list")[0] == 401, "a wrong token was good")

    working = Agent(client, client.token(metadata, user, password))
    status, answer = working.send("tools/list")
    require(status == 200, f"tools/list: {status} {answer}")
    require(sorted(tool["name"] for tool in answer["result"]["tools"]) == sorted(TOOLS), f"{answer}")
    worked, text = working.call("status_overview")
    require(worked and json.loads(text)["protectedReady"] is True, text)
    worked, text = working.call("accounts_list")
    require(worked and [row["id"] for row in json.loads(text)["accounts"]] == ["alice"], text)

    working.refused("updates_apply", "does not have this tool")
    working.refused("access_revoke", "none of its targets", user=user, application="photos", capability="access")
    working.refused(
        "access_revoke", "may not give this access", user="alice", application="cockpit", capability="admin"
    )

    # The approval runs exactly one call.
    working.refused("storage_snapshot", "waits for an administrator")
    waiting = [call for call in cockpit("agents")["waiting"] if call["agent"] == AGENT]
    require(len(waiting) == 1 and waiting[0]["person"] == user, f"{waiting}")
    cockpit("agents-answer", {"id": waiting[0]["id"], "answer": "approve"})
    worked, text = working.call("storage_snapshot")
    require(worked, text)
    working.refused("storage_snapshot", "waits for an administrator")

    events = cockpit("audit")["events"]
    outcomes = {
        event.get("outcome")
        for event in events
        if event.get("via") == f"agent {AGENT}" and event["users"] == [user] and event["action"] == "storage_snapshot"
    }
    require(outcomes == {"started", "waiting"}, f"the audit log has {outcomes}")

    store(agent | {"enabled": False})
    require(working.send("tools/list")[0] == 404, "an agent that is off still works")
    store(agent)
    require(working.send("tools/list")[0] == 200, "the agent did not come back")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["run", "locked"])
    parser.add_argument("--origin", required=True)
    parser.add_argument("--user", default="nasadmin")
    parser.add_argument("--password-file", type=pathlib.Path)
    args = parser.parse_args()
    client = Client(args.origin)
    if args.step == "locked":
        require(not pathlib.Path("/run/nas-mcp.sock").exists(), "the MCP server listens while the NAS is locked")
        try:
            status = client.request(f"/.well-known/oauth-protected-resource/mcp/{AGENT}")[0]
        except OSError:
            return 0
        require(status != 200, "the MCP server answers while the NAS is locked")
        return 0
    run(client, args.user, args.password_file.read_text().strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
