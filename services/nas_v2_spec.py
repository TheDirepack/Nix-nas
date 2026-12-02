#!/usr/bin/env python3
"""Managed Services V2 schema loader, normalizer, semantic validator, and compiler.

This module is intentionally application-agnostic. It validates configuration
correctness and derives native-projection metadata; it does not authenticate
users, assign Authentik capabilities, supervise workloads, or make request-time
authorization decisions.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

DEFAULT_SPEC_PATH = pathlib.Path(os.environ.get("NAS_V2_SPEC", "/var/lib/nas-control/services.yaml"))
DEFAULT_SCHEMA_PATH = pathlib.Path(os.environ.get("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"))
DEFAULT_PLATFORM_PATH = pathlib.Path(
    os.environ.get("NAS_V2_PLATFORM_CAPABILITIES", "/etc/nas-control/platform-capabilities.json")
)
DEFAULT_EFFECTIVE_PATH = pathlib.Path(os.environ.get("NAS_V2_EFFECTIVE", "/run/nas-control/effective.json"))

SERVICE_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
CAPABILITY_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,255}\.(?:service|timer|target|path|socket|mount)$")
APP_ROOT = pathlib.PurePosixPath("/var/lib/nas-control/apps")
SECRET_ROOT = pathlib.PurePosixPath("/run/nas-secrets")


class ManagedServicesV2Error(RuntimeError):
    """Raised when desired state cannot be safely compiled."""

    def __init__(self, message: str, *, path: str = "$", code: str = "invalid-spec") -> None:
        super().__init__(message)
        self.path = path
        self.code = code

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": str(self)}


def _json_path(parts: Iterable[Any]) -> str:
    rendered = "$"
    for part in parts:
        rendered += f"[{part}]" if isinstance(part, int) else f".{part}"
    return rendered


MAX_YAML_DEPTH = 200
MAX_YAML_NODES = 200_000


def _plain_bounded(
    value: Any,
    ancestors: set[int],
    path: tuple[Any, ...],
    depth: int,
    count: list[int],
) -> Any:
    # Ancestor IDs detect alias cycles; IDs are removed on exit so a shared
    # anchor referenced from siblings (DAG) still expands by value. Expanded
    # nodes count toward the budget so alias amplification fails predictably.
    if isinstance(value, (Mapping, list)):
        if id(value) in ancestors:
            raise ManagedServicesV2Error(
                "YAML alias cycle detected",
                path=_json_path(path) if path else "$",
                code="yaml-cycle",
            )
        if depth > MAX_YAML_DEPTH:
            raise ManagedServicesV2Error(
                f"YAML document exceeds maximum depth of {MAX_YAML_DEPTH}",
                path=_json_path(path) if path else "$",
                code="yaml-depth",
            )
        count[0] += 1
        if count[0] > MAX_YAML_NODES:
            raise ManagedServicesV2Error(
                f"YAML document exceeds maximum of {MAX_YAML_NODES} nodes",
                path=_json_path(path) if path else "$",
                code="yaml-nodes",
            )
        ancestors.add(id(value))
        try:
            if isinstance(value, Mapping):
                return {
                    str(key): _plain_bounded(item, ancestors, path + (str(key),), depth + 1, count)
                    for key, item in value.items()
                }
            return [
                _plain_bounded(item, ancestors, path + (index,), depth + 1, count) for index, item in enumerate(value)
            ]
        finally:
            ancestors.discard(id(value))
    count[0] += 1
    if count[0] > MAX_YAML_NODES:
        raise ManagedServicesV2Error(
            f"YAML document exceeds maximum of {MAX_YAML_NODES} nodes",
            path=_json_path(path) if path else "$",
            code="yaml-nodes",
        )
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ManagedServicesV2Error(
        f"YAML value of type {type(value).__name__} is not JSON-compatible",
        code="yaml-type",
    )


def _plain(value: Any) -> Any:
    return _plain_bounded(value, set(), (), 0, [0])


def parse_yaml_text(text: str, *, source: str = "<memory>") -> dict[str, Any]:
    if text == "" or text.strip() == "":
        raise ManagedServicesV2Error(
            "Managed Services V2 desired state must not be empty",
            code="yaml-empty",
        )
    parser = YAML(typ="safe", pure=True)
    parser.version = (1, 2)
    parser.allow_duplicate_keys = False
    try:
        value = parser.load(text)
    except YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = ""
        path = "$"
        if mark is not None:
            location = f" at line {mark.line + 1}, column {mark.column + 1}"
            path = f"$@{mark.line + 1}:{mark.column + 1}"
        raise ManagedServicesV2Error(
            f"Unable to parse YAML {source}{location}: {exc}",
            path=path,
            code="yaml-parse",
        ) from exc
    if value is None:
        raise ManagedServicesV2Error(
            "Managed Services V2 desired state must not be empty (YAML null)",
            code="yaml-empty",
        )
    try:
        plain = _plain(value)
    except RecursionError as exc:
        raise ManagedServicesV2Error(
            f"Unable to normalize YAML {source}: document nesting exceeds limits",
            path="$",
            code="yaml-depth",
        ) from exc
    if not isinstance(plain, dict):
        raise ManagedServicesV2Error(
            "Managed Services V2 desired state must be a mapping/object",
            code="yaml-root",
        )
    return plain


def _yaml_files_in_dir(directory: pathlib.Path) -> list[pathlib.Path]:
    try:
        entries = list(directory.iterdir())
    except OSError as exc:
        raise ManagedServicesV2Error(
            f"Unable to read Managed Services V2 desired state {directory}: {exc}",
            code="io-read",
        ) from exc
    files = [p for p in entries if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}]
    return sorted(files, key=lambda p: p.name)


def _merge_documents(documents: list[dict[str, Any]]) -> dict[str, Any]:
    if not documents:
        raise ManagedServicesV2Error(
            "Managed Services V2 desired state must not be empty",
            code="yaml-empty",
        )
    merged = copy.deepcopy(documents[0])
    for doc in documents[1:]:
        for key, value in doc.items():
            if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
                merged[key] = {**merged[key], **{k: copy.deepcopy(v) for k, v in value.items()}}
            else:
                merged[key] = copy.deepcopy(value)
    return merged


def parse_yaml(path: pathlib.Path = DEFAULT_SPEC_PATH) -> dict[str, Any]:
    p = pathlib.Path(path)
    if p.is_dir():
        files = _yaml_files_in_dir(p)
        if not files:
            raise ManagedServicesV2Error(
                f"Managed Services V2 desired state directory {p} contains no YAML files",
                code="yaml-empty",
            )
        docs: list[dict[str, Any]] = []
        for f in files:
            try:
                text = f.read_text(encoding="utf-8")
            except OSError as exc:
                raise ManagedServicesV2Error(
                    f"Unable to read Managed Services V2 desired state {f}: {exc}",
                    code="io-read",
                ) from exc
            docs.append(parse_yaml_text(text, source=str(f)))
        return _merge_documents(docs)
    try:
        return parse_yaml_text(p.read_text(encoding="utf-8"), source=str(p))
    except OSError as exc:
        raise ManagedServicesV2Error(
            f"Unable to read Managed Services V2 desired state {p}: {exc}",
            code="io-read",
        ) from exc


def load_schema(path: pathlib.Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManagedServicesV2Error(
            f"Unable to read Managed Services V2 JSON Schema {path}: {exc}",
            code="schema-read",
        ) from exc
    if not isinstance(value, dict):
        raise ManagedServicesV2Error("Managed Services V2 JSON Schema must be an object", code="schema-invalid")
    try:
        Draft202012Validator.check_schema(value)
    except SchemaError as exc:
        raise ManagedServicesV2Error(
            f"Invalid Managed Services V2 JSON Schema: {exc.message}",
            code="schema-invalid",
        ) from exc
    return value


def validate_schema(document: dict[str, Any], schema: dict[str, Any]) -> None:
    errors = sorted(
        Draft202012Validator(schema).iter_errors(document),
        key=lambda error: tuple(str(part) for part in error.absolute_path),
    )
    if not errors:
        return
    first = errors[0]
    path = _json_path(first.absolute_path)
    extra = f" ({len(errors)} schema errors total)" if len(errors) > 1 else ""
    raise ManagedServicesV2Error(
        f"{first.message}{extra}",
        path=path,
        code="schema-validation",
    )


def _safe_absolute_path(value: str, *, path: str) -> pathlib.PurePosixPath:
    if any(ord(character) < 0x20 or character == "\x7f" for character in value):
        raise ManagedServicesV2Error("Path contains a forbidden control character", path=path, code="unsafe-path")
    candidate = pathlib.PurePosixPath(value)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ManagedServicesV2Error("Path must be absolute and must not contain '..'", path=path, code="unsafe-path")
    return candidate


def _under(root: pathlib.PurePosixPath, candidate: pathlib.PurePosixPath) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _safe_host_path_under(root: pathlib.PurePosixPath, value: str, *, path: str) -> pathlib.PurePosixPath:
    candidate = _safe_absolute_path(value, path=path)
    if not _under(root, candidate):
        raise ManagedServicesV2Error(
            f"Path must be beneath {root}",
            path=path,
            code="path-containment",
        )
    resolved_root = pathlib.Path(str(root)).resolve(strict=False)
    resolved_candidate = pathlib.Path(str(candidate)).resolve(strict=False)
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ManagedServicesV2Error(
            f"Path resolves outside {root} through a symlink",
            path=path,
            code="symlink-escape",
        ) from exc
    return candidate


_CONTAINER_RUNTIMES = frozenset({"oci", "quadlet"})


def _normalize_network(policy: dict[str, Any]) -> None:
    policy.setdefault("mode", "host")
    policy.setdefault("outboundDefault", "allow")
    policy.setdefault("lanAccess", False)
    policy.setdefault("allowedHostPorts", [])
    policy.setdefault("allowedEgress", [])
    for rule in policy["allowedEgress"]:
        rule.setdefault("ports", [])


def _normalize_runtime(runtime: dict[str, Any]) -> None:
    runtime_type = runtime["type"]
    if runtime_type == "exec":
        runtime.setdefault("environment", {})
        runtime.setdefault("identity", {"mode": "dynamic"})
        runtime["identity"].setdefault("mode", "dynamic")
        runtime.setdefault("restart", "on-failure")
    elif runtime_type == "python":
        runtime.setdefault("interpreter", "/run/current-system/sw/bin/python3")
        runtime.setdefault("dependencies", {})
        runtime["dependencies"].setdefault("requireHashes", True)
        runtime.setdefault("environment", {})
        runtime.setdefault("identity", {"mode": "dynamic"})
        runtime["identity"].setdefault("mode", "dynamic")
        runtime.setdefault("restart", "on-failure")
        runtime["entrypoint"].setdefault("args", [])
    elif runtime_type == "oci":
        runtime.setdefault("command", [])
        runtime.setdefault("pull", "missing")


def _normalize_service(service: dict[str, Any]) -> None:
    service.setdefault("enabled", True)
    service.setdefault("managed", True)
    service.setdefault("dependencies", [])
    service.setdefault("requiresCapabilities", [])
    service.setdefault("authorization", {"capabilities": []})
    service["authorization"].setdefault("capabilities", [])
    service.setdefault("resources", {})
    service["resources"].setdefault("accelerators", [])
    service.setdefault("sandbox", {})
    sandbox = service["sandbox"]
    generated_runtime = service["runtime"]["type"] in {"exec", "python", "oci"}
    sandbox.setdefault("mode", "strict" if generated_runtime else "inherit")
    if sandbox["mode"] == "strict":
        sandbox.setdefault("readOnlyRoot", True)
        sandbox.setdefault("writablePaths", [])
        sandbox.setdefault("tmpfs", [])
        sandbox.setdefault("addCapabilities", [])
        sandbox.setdefault("dropCapabilities", [])
        sandbox.setdefault("noNewPrivileges", True)
    service.setdefault("storage", [])
    service.setdefault("credentials", [])
    # Absent files must not change the effective representation of older specs.
    for managed_file in service.get("files", []):
        managed_file.setdefault("delivery", "generation")
        managed_file.setdefault("mode", "0444")
        managed_file.setdefault("onChange", "restart")
    service.setdefault("routes", {})
    service.setdefault("listeners", {})

    workload = service["workload"]
    kind = workload["kind"]
    if kind == "daemon":
        workload.setdefault("activation", "persistent")
    elif kind == "job":
        workload.setdefault("schedules", [])
        for schedule in workload["schedules"]:
            schedule.setdefault("randomizedDelaySeconds", 0)
            schedule.setdefault("persistent", True)

    _normalize_runtime(service["runtime"])

    if "readiness" in service:
        readiness = service["readiness"]
        readiness.setdefault("timeoutSeconds", 60)
        readiness.setdefault("intervalMilliseconds", 500)
        for probe in readiness["probes"]:
            if probe["type"] == "tcp":
                probe.setdefault("host", "127.0.0.1")
            elif probe["type"] == "http":
                probe.setdefault("acceptStatusMin", 200)
                probe.setdefault("acceptStatusMax", 399)

    # Rootful containers on the host network share loopback with control-plane
    # listeners that trust local clients, so host networking must be explicit.
    container_runtime = service["runtime"]["type"] in _CONTAINER_RUNTIMES
    if "network" in service:
        if container_runtime:
            service["network"].setdefault("mode", "isolated")
        _normalize_network(service["network"])
    elif container_runtime and "networkProfile" not in service and workload.get("kind") != "session":
        service["network"] = {"mode": "isolated"}
        _normalize_network(service["network"])
    elif workload.get("kind") == "session":
        policy = service.setdefault("network", {})
        policy.setdefault("mode", "isolated")
        policy.setdefault("outboundDefault", "deny")
        _normalize_network(policy)

    for dependency in service["dependencies"]:
        dependency.setdefault("condition", "ready")
    for attachment in service["storage"]:
        attachment.setdefault("access", "read")
    for accelerator in service["resources"]["accelerators"]:
        accelerator.setdefault("vendor", "any")
        accelerator.setdefault("quantity", 1)
        accelerator.setdefault("required", False)
        accelerator.setdefault("mode", "shared")
    for route in service["routes"].values():
        route.setdefault("proxy", {})
        route["proxy"].setdefault("requestHeaders", {})
        route["proxy"].setdefault("removeRequestHeaders", [])
        route["proxy"].setdefault("responseHeaders", {})
        route["proxy"].setdefault("trustedIdentityHeaders", [])
        route["proxy"].setdefault("requireHeaders", {})
        route.setdefault("portal", {})
        route["portal"].setdefault("visible", False)
        route["portal"].setdefault("order", 0)
        auth = route["auth"]
        if auth["mode"] == "identity":
            auth.setdefault("capability", "access")
        target = route["target"]
        if target["type"] in {"http", "https"}:
            target.setdefault("host", "127.0.0.1")
        exposure = route["exposure"]
        if exposure["type"] == "hostname":
            exposure.setdefault("path", "/")
    for listener in service["listeners"].values():
        listener.setdefault("firewall", True)


def normalize(document: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(document)
    result.setdefault("generation", 1)
    result.setdefault("storageResources", {})
    result.setdefault("credentials", {})
    result.setdefault("networkProfiles", {})
    for resource in result["storageResources"].values():
        resource.setdefault("scope", "system")
        resource.setdefault("capabilities", ["read"])
        resource.setdefault("backup", {"enabled": False, "consistency": "filesystem"})
        resource["backup"].setdefault("enabled", False)
        resource["backup"].setdefault("consistency", "filesystem")
        resource.setdefault("fileBrowser", {"visible": False})
        resource["fileBrowser"].setdefault("visible", False)
    for credential in result["credentials"].values():
        credential.setdefault("required", True)
    _default_container_profile_modes(result)
    for profile in result["networkProfiles"].values():
        _normalize_network(profile)
    for service in result["services"].values():
        _normalize_service(service)
    return result


def _default_container_profile_modes(document: dict[str, Any]) -> None:
    """Give container-only profiles the same isolated default as inline policy."""

    container_use: dict[str, set[bool]] = {}
    for service in document["services"].values():
        profile_id = service.get("networkProfile")
        if isinstance(profile_id, str):
            container_use.setdefault(profile_id, set()).add(service["runtime"]["type"] in _CONTAINER_RUNTIMES)
    for profile_id, profile in document["networkProfiles"].items():
        uses = container_use.get(profile_id, set())
        if "mode" in profile or True not in uses:
            continue
        if False in uses:
            raise ManagedServicesV2Error(
                f"Network profile {profile_id!r} is shared by container and native services; set its mode explicitly",
                path=f"$.networkProfiles.{profile_id}.mode",
                code="ambiguous-network-mode",
            )
        profile["mode"] = "isolated"


def _validate_runtime_paths(service_id: str, service: dict[str, Any]) -> None:
    runtime = service["runtime"]
    runtime_type = runtime["type"]
    root = APP_ROOT / service_id

    if runtime_type in {"quadlet", "compose", "vm"}:
        _safe_host_path_under(
            root,
            runtime["source"],
            path=f"$.services.{service_id}.runtime.source",
        )
    elif runtime_type == "python":
        dependencies = runtime["dependencies"]
        if "requirementsFile" in dependencies:
            _safe_host_path_under(
                root,
                dependencies["requirementsFile"],
                path=f"$.services.{service_id}.runtime.dependencies.requirementsFile",
            )
        if "script" in runtime["entrypoint"]:
            _safe_host_path_under(
                root,
                runtime["entrypoint"]["script"],
                path=f"$.services.{service_id}.runtime.entrypoint.script",
            )
    elif runtime_type == "exec":
        command = runtime["command"]
        executable = _safe_absolute_path(command[0], path=f"$.services.{service_id}.runtime.command[0]")
        if executable == pathlib.PurePosixPath("/"):
            raise ManagedServicesV2Error(
                "Executable path must name a file",
                path=f"$.services.{service_id}.runtime.command[0]",
                code="runtime-command",
            )
    elif runtime_type == "systemd":
        unit = runtime["unit"]
        if not SYSTEMD_UNIT_RE.fullmatch(unit):
            raise ManagedServicesV2Error(
                "systemd runtime unit must name a .service, .timer, .target, or .path unit without control characters",
                path=f"$.services.{service_id}.runtime.unit",
                code="runtime-unit",
            )


def _validate_dependency_graph(services: dict[str, dict[str, Any]]) -> None:
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(service_id: str, trail: list[str]) -> None:
        if service_id in visited:
            return
        if service_id in visiting:
            start = trail.index(service_id)
            cycle = trail[start:] + [service_id]
            raise ManagedServicesV2Error(
                "Dependency cycle: " + " -> ".join(cycle),
                path=f"$.services.{service_id}.dependencies",
                code="dependency-cycle",
            )
        visiting.add(service_id)
        trail.append(service_id)
        for dependency in services[service_id]["dependencies"]:
            visit(dependency["service"], trail)
        trail.pop()
        visiting.remove(service_id)
        visited.add(service_id)

    for service_id in sorted(services):
        visit(service_id, [])


def _listener_ports(exposure: dict[str, Any]) -> range:
    if "port" in exposure:
        return range(exposure["port"], exposure["port"] + 1)
    return range(exposure["start"], exposure["end"] + 1)


def _validate_route_publications(document: dict[str, Any], listener_owners: dict[tuple[str, int], str]) -> None:
    services = document["services"]
    profiles = document["networkProfiles"]
    owners: dict[int, set[tuple[str, str]]] = {}
    for (protocol, port), owner in listener_owners.items():
        if protocol == "tcp":
            owners.setdefault(port, set()).add((owner.split(":", 1)[0], owner))

    isolated: list[tuple[str, str, int]] = []
    for service_id, service in services.items():
        policy = profiles[service["networkProfile"]] if "networkProfile" in service else service.get("network", {})
        mode = policy.get("mode", "host")
        if mode == "host":
            for listener_id, listener in service["listeners"].items():
                if listener["protocol"] == "tcp" and "targetPort" in listener:
                    owners.setdefault(listener["targetPort"], set()).add((service_id, f"{service_id}:{listener_id}"))
        for route_id, route in service["routes"].items():
            target = route["target"]
            if target["type"] not in {"http", "https"}:
                continue
            host = target["host"].lower() if mode == "host" else target["host"]
            if host not in {"127.0.0.1", "localhost", "::1"}:
                continue
            if mode == "isolated":
                isolated.append((service_id, route_id, target["port"]))
            elif mode == "host":
                owners.setdefault(target["port"], set()).add((service_id, f"{service_id}:{route_id}"))

    # Native routes may intentionally share an upstream. Only an isolated
    # publication claims a host socket and must not take another service's port.
    for service_id, route_id, port in sorted(isolated):
        conflicts = sorted(owner for owner_service, owner in owners.get(port, set()) if owner_service != service_id)
        if conflicts:
            raise ManagedServicesV2Error(
                f"Isolated route TCP/{port} conflicts with {conflicts[0]}; "
                "choose a unique host port in route.target.port and the matching listener.exposure.port",
                path=f"$.services.{service_id}.routes.{route_id}.target.port",
                code="route-port-conflict",
            )
        owners.setdefault(port, set()).add((service_id, f"{service_id}:{route_id}"))


def _routes_conflict(first: str, second: str) -> bool:
    """True when two path exposures can shadow one another in Caddy.

    Caddy matches a path route with ``path /x /x/*``; ``/api`` therefore
    matches every request that ``/api/users`` does. Treat '/' as the root
    that shadows every other path, compare by leading path segments, and
    ignore redundant `/` characters within each candidate. Parent/child
    conflicts are allowed only when the renderer guarantees
    longest-path-first ordering; exact duplicates and ambiguous overlaps
    must still fail closed. Comparisons are case-folded because hostnames are
    DNS-insensitive and a case variant must never bypass the conflict check.
    """
    first = first.casefold().rstrip("/") or "/"
    second = second.casefold().rstrip("/") or "/"
    if first == "/" or second == "/":
        return True
    first_parts = [part for part in first.strip("/").split("/") if part]
    second_parts = [part for part in second.strip("/").split("/") if part]
    return first_parts[: len(second_parts)] == second_parts or second_parts[: len(first_parts)] == first_parts


_INVALID_ROUTE_PATH_CHARACTERS = frozenset("*?#\\")
_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
RESERVED_ROUTE_PREFIXES = ("/outpost.goauthentik.io",)

# Cockpit's shared bridge runs as root. Its one route is the platform route on
# the appliance site; no other route, path or hostname may reach the socket.
COCKPIT_SERVICE_ID = "cockpit"
COCKPIT_ROUTE_PATH = "/cockpit"
COCKPIT_SOCKET_DIR = "/run/nas-cockpit-sso"
COCKPIT_ROUTE_AUTH = {"mode": "identity", "capability": "admin"}

# Routes the seed once placed outside a per-application prefix. Only the exact
# seeded shape is moved; an administrator's own edits are left to validation.
# Entries: (service id or None for any service, route id, old path, new path,
# whether the route must also strip the old path).
_LEGACY_ROUTE_PATHS: tuple[tuple[str | None, str, str, str, bool], ...] = (
    (COCKPIT_SERVICE_ID, "console", "/console", COCKPIT_ROUTE_PATH, False),
    (None, "dav", "/dav", "/shares/dav", True),
)


def _socket_paths(socket: str) -> set[str]:
    lexical = os.path.normpath("/" + socket.lstrip("/"))
    # /var/run and similar aliases resolve here; the socket itself is Caddy-only.
    return {lexical, os.path.realpath(lexical)}


def targets_cockpit(target: Mapping[str, Any]) -> bool:
    if target.get("type") != "unix-http" or not isinstance(target.get("socket"), str):
        return False
    return any(
        candidate == COCKPIT_SOCKET_DIR or candidate.startswith(COCKPIT_SOCKET_DIR + "/")
        for candidate in _socket_paths(target["socket"])
    )


def _validate_cockpit_route(service_id: str, route_id: str, route: Mapping[str, Any]) -> None:
    location = f"$.services.{service_id}.routes.{route_id}"
    if service_id != COCKPIT_SERVICE_ID:
        raise ManagedServicesV2Error(
            "Only the platform Cockpit service may route to the Cockpit socket",
            path=f"{location}.target.socket",
            code="cockpit-route",
        )
    exposure = route["exposure"]
    if exposure.get("type") != "path" or list(exposure.get("paths", [])) != [COCKPIT_ROUTE_PATH]:
        raise ManagedServicesV2Error(
            f"Cockpit is served only at {COCKPIT_ROUTE_PATH} on the appliance hostname",
            path=f"{location}.exposure",
            code="cockpit-route",
        )
    auth = route["auth"]
    if auth.get("mode") != COCKPIT_ROUTE_AUTH["mode"] or auth.get("capability") != COCKPIT_ROUTE_AUTH["capability"]:
        raise ManagedServicesV2Error(
            "The Cockpit route requires identity authentication with the Cockpit admin capability",
            path=f"{location}.auth",
            code="cockpit-route",
        )


def retire_legacy_route_paths(document: dict[str, Any]) -> dict[str, Any]:
    """Move seeded root-level routes under their application prefix."""
    services = document.get("services")
    if not isinstance(services, dict):
        return document
    result: dict[str, Any] | None = None
    for service_id, service in services.items():
        routes = service.get("routes") if isinstance(service, dict) else None
        if not isinstance(routes, dict):
            continue
        for owner, route_id, old, new, strips in _LEGACY_ROUTE_PATHS:
            route = routes.get(route_id)
            if (owner is not None and service_id != owner) or not isinstance(route, dict):
                continue
            exposure = route.get("exposure")
            proxy = route.get("proxy")
            if (
                not isinstance(exposure, dict)
                or exposure.get("type") != "path"
                or list(exposure.get("paths", [])) != [old]
                or (strips and not (isinstance(proxy, dict) and proxy.get("stripPrefix") == old))
            ):
                continue
            if result is None:
                result = copy.deepcopy(document)
            moved = result["services"][service_id]["routes"][route_id]
            moved["exposure"]["paths"] = [new]
            proxy = moved.get("proxy")
            if isinstance(proxy, dict):
                if proxy.get("stripPrefix") == old:
                    proxy["stripPrefix"] = new
                headers = proxy.get("requestHeaders")
                if isinstance(headers, dict) and headers.get("X-Forwarded-Prefix") == old:
                    headers["X-Forwarded-Prefix"] = new
    return document if result is None else result


def _route_path_is_unsafe(value: str) -> bool:
    return any(
        ord(character) < 0x20
        or ord(character) == 0x7F
        or character in _INVALID_ROUTE_PATH_CHARACTERS
        or character.isspace()
        for character in value
    )


def _canonical_route_path(value: Any, *, path: str) -> str:
    """Return the decoded, case-folded key used for route-conflict checks.

    Caddy matches decoded URL paths, so percent-encoded variants of the same
    path must conflict. The same helper rejects wildcard/query/fragment
    characters that the schema's ``^/`` pattern alone would accept.
    """
    if not isinstance(value, str) or not value.startswith("/"):
        raise ManagedServicesV2Error("Route path must be an absolute HTTP path", path=path, code="route-path")
    if _route_path_is_unsafe(value):
        raise ManagedServicesV2Error(
            f"Route path {value!r} must not contain wildcard, query, fragment, backslash, whitespace, "
            "or control characters",
            path=path,
            code="route-wildcard",
        )
    if _PERCENT_ESCAPE.search(value):
        raise ManagedServicesV2Error(
            f"Route path {value!r} contains an invalid percent escape",
            path=path,
            code="route-encoding",
        )
    try:
        decoded = urllib.parse.unquote(value, errors="strict")
    except UnicodeError as exc:
        raise ManagedServicesV2Error(
            f"Route path {value!r} is not valid UTF-8 after percent-decoding",
            path=path,
            code="route-encoding",
        ) from exc
    if _route_path_is_unsafe(decoded):
        raise ManagedServicesV2Error(
            f"Route path {value!r} decodes to wildcard, query, fragment, backslash, whitespace, or control characters",
            path=path,
            code="route-wildcard",
        )
    segments = [segment for segment in decoded.split("/") if segment]
    if any(segment in {".", ".."} for segment in segments):
        raise ManagedServicesV2Error(
            f"Route path {value!r} must not contain '.' or '..' segments",
            path=path,
            code="route-path",
        )
    canonical = "/" + "/".join(segments) if segments else "/"
    folded = canonical.casefold()
    for prefix in RESERVED_ROUTE_PREFIXES:
        reserved = prefix.casefold()
        if folded == reserved or folded.startswith(reserved + "/"):
            raise ManagedServicesV2Error(
                f"Route path {value!r} uses the reserved Authentik outpost prefix {prefix!r}",
                path=path,
                code="route-reserved",
            )
    return folded


def _validate_managed_files(service_id: str, service: dict[str, Any]) -> None:
    """Validate future non-secret file declarations without pretending to apply them.

    Destinations describe paths inside the service runtime. Their lowering must
    create an isolated mount or namespace before this feature is enabled.
    """
    entries = service.get("files", [])
    if not entries:
        return
    seen_ids: set[str] = set()
    destinations: list[pathlib.PurePosixPath] = []
    reserved = (
        pathlib.PurePosixPath("/proc"),
        pathlib.PurePosixPath("/sys"),
        pathlib.PurePosixPath("/dev"),
        pathlib.PurePosixPath("/nix/store"),
        pathlib.PurePosixPath("/run/nas-control"),
        pathlib.PurePosixPath("/run/credentials"),
        pathlib.PurePosixPath("/var/lib/nas-control"),
    )

    for index, entry in enumerate(entries):
        prefix = f"$.services.{service_id}.files[{index}]"
        file_id = entry["id"]
        if file_id in seen_ids:
            raise ManagedServicesV2Error(
                f"Duplicate managed file ID {file_id!r}",
                path=f"{prefix}.id",
                code="managed-file-conflict",
            )
        seen_ids.add(file_id)
        destination = entry["destination"]
        target = _safe_absolute_path(destination, path=f"{prefix}.destination")
        if str(target) != destination or destination.startswith("//"):
            raise ManagedServicesV2Error(
                "Managed file destination must be a canonical absolute path",
                path=f"{prefix}.destination",
                code="managed-file-path",
            )
        if target == pathlib.PurePosixPath("/") or any(_under(root, target) for root in reserved):
            raise ManagedServicesV2Error(
                "Managed file destination overlaps a reserved runtime path",
                path=f"{prefix}.destination",
                code="managed-file-path",
            )
        for previous in destinations:
            if _under(previous, target) or _under(target, previous):
                raise ManagedServicesV2Error(
                    f"Overlapping managed file destination {destination!r}",
                    path=f"{prefix}.destination",
                    code="managed-file-conflict",
                )
        destinations.append(target)
        payload = entry["content"]["literal"]
        if "\x00" in payload or len(payload.encode("utf-8")) > 65536:
            raise ManagedServicesV2Error(
                "Managed file literal contains NUL or exceeds 64 KiB",
                path=f"{prefix}.content.literal",
                code="managed-file-content",
            )

        for attachment in service["storage"]:
            mount = pathlib.PurePosixPath(attachment["mountPath"])
            if _under(mount, target) or _under(target, mount):
                raise ManagedServicesV2Error(
                    "Managed file destination overlaps a storage attachment",
                    path=f"{prefix}.destination",
                    code="managed-file-conflict",
                )
        for attachment in service["credentials"]:
            if attachment["use"] != "file" or "mountPath" not in attachment:
                continue
            mount = pathlib.PurePosixPath(attachment["mountPath"])
            if _under(mount, target) or _under(target, mount):
                raise ManagedServicesV2Error(
                    "Managed file destination overlaps a credential attachment",
                    path=f"{prefix}.destination",
                    code="managed-file-conflict",
                )

    # This PR establishes the contract only. Do not accept files as configured
    # until generation staging and native service delivery exist.
    raise ManagedServicesV2Error(
        "Managed file delivery is not implemented; declarations cannot be applied yet",
        path=f"$.services.{service_id}.files",
        code="managed-file-unavailable",
    )


def semantic_validate(
    document: dict[str, Any],
    *,
    platform_capabilities: set[str] | None = None,
) -> None:
    resources = document["storageResources"]
    credentials = document["credentials"]
    profiles = document["networkProfiles"]
    services = document["services"]

    for resource_id, resource in resources.items():
        resource_path = _safe_absolute_path(resource["path"], path=f"$.storageResources.{resource_id}.path")
        template = resource.get("pathTemplate")
        if template is not None:
            _safe_absolute_path(template, path=f"$.storageResources.{resource_id}.pathTemplate")
        scope = resource["scope"]
        if scope == "user" and (not isinstance(template, str) or "{user}" not in template):
            raise ManagedServicesV2Error(
                "User-scoped storage requires pathTemplate containing {user}",
                path=f"$.storageResources.{resource_id}.pathTemplate",
                code="storage-template",
            )
        if scope == "instance" and (not isinstance(template, str) or "{instance}" not in template):
            raise ManagedServicesV2Error(
                "Instance-scoped storage requires pathTemplate containing {instance}",
                path=f"$.storageResources.{resource_id}.pathTemplate",
                code="storage-template",
            )
        backup = resource["backup"]
        if resource["stateClass"] in {"cache", "ephemeral"} and backup["enabled"]:
            raise ManagedServicesV2Error(
                "Cache/ephemeral storage cannot be selected as authoritative backup state",
                path=f"$.storageResources.{resource_id}.backup.enabled",
                code="backup-state-class",
            )
        if backup["consistency"] == "zfs-snapshot" and not resource.get("dataset"):
            raise ManagedServicesV2Error(
                "zfs-snapshot consistency requires a dataset",
                path=f"$.storageResources.{resource_id}.dataset",
                code="backup-consistency",
            )
        del resource_path  # lexical safety is the only host-independent check here

    for credential_id, credential in credentials.items():
        try:
            _safe_host_path_under(
                SECRET_ROOT,
                credential["path"],
                path=f"$.credentials.{credential_id}.path",
            )
        except ManagedServicesV2Error as exc:
            if exc.code == "path-containment":
                raise ManagedServicesV2Error(
                    f"Credential references must be beneath {SECRET_ROOT}",
                    path=f"$.credentials.{credential_id}.path",
                    code="credential-path",
                ) from exc
            raise

    for profile_id, profile in profiles.items():
        if "vlanId" in profile and profile["mode"] != "isolated":
            raise ManagedServicesV2Error(
                "VLAN selection requires network mode 'isolated'",
                path=f"$.networkProfiles.{profile_id}.vlanId",
                code="network-vlan",
            )

    route_paths: dict[str, str] = {}
    route_hostpaths: dict[tuple[str, str], str] = {}
    listener_owners: dict[tuple[str, int], str] = {}

    for service_id, service in services.items():
        _validate_runtime_paths(service_id, service)
        kind = service["workload"]["kind"]
        workload = service["workload"]

        if kind == "daemon":
            if workload["activation"] == "on-demand" and "idleSeconds" not in workload:
                raise ManagedServicesV2Error(
                    "On-demand daemons require idleSeconds",
                    path=f"$.services.{service_id}.workload.idleSeconds",
                    code="workload-lifecycle",
                )
            if workload.get("schedules"):
                raise ManagedServicesV2Error(
                    "Daemon workloads cannot declare schedules",
                    path=f"$.services.{service_id}.workload.schedules",
                    code="workload-lifecycle",
                )
        elif kind == "job":
            if "activation" in workload or "idleSeconds" in workload:
                raise ManagedServicesV2Error(
                    "Job workloads cannot declare daemon activation/idle fields",
                    path=f"$.services.{service_id}.workload",
                    code="workload-lifecycle",
                )
        elif kind == "session":
            if "activation" in workload or "schedules" in workload or "idleSeconds" in workload:
                raise ManagedServicesV2Error(
                    "Session workloads cannot declare daemon/job lifecycle fields",
                    path=f"$.services.{service_id}.workload",
                    code="workload-lifecycle",
                )
            if service["runtime"]["type"] != "oci":
                raise ManagedServicesV2Error(
                    "Session workloads require direct OCI runtime",
                    path=f"$.services.{service_id}.runtime.type",
                    code="runtime-session",
                )

        if platform_capabilities is not None:
            missing = sorted(set(service["requiresCapabilities"]) - platform_capabilities)
            if missing:
                raise ManagedServicesV2Error(
                    f"Unavailable platform capabilities: {', '.join(missing)}",
                    path=f"$.services.{service_id}.requiresCapabilities",
                    code="platform-capability",
                )

        if "networkProfile" in service and "network" in service:
            raise ManagedServicesV2Error(
                "Use either network or networkProfile, not both",
                path=f"$.services.{service_id}",
                code="network-policy",
            )
        if "networkProfile" in service and service["networkProfile"] not in profiles:
            raise ManagedServicesV2Error(
                f"Unknown network profile {service['networkProfile']!r}",
                path=f"$.services.{service_id}.networkProfile",
                code="missing-reference",
            )

        policy = profiles[service["networkProfile"]] if "networkProfile" in service else service.get("network")
        if isinstance(policy, dict) and "vlanId" in policy:
            if policy["mode"] != "isolated":
                raise ManagedServicesV2Error(
                    "VLAN selection requires network mode 'isolated'",
                    path=f"$.services.{service_id}.network.vlanId",
                    code="network-vlan",
                )
            runtime_type = service["runtime"]["type"]
            if not service["managed"] or runtime_type not in {"oci", "quadlet", "compose"}:
                raise ManagedServicesV2Error(
                    "VLAN selection requires a V2-managed OCI, Quadlet, or Compose runtime",
                    path=f"$.services.{service_id}.network.vlanId",
                    code="network-vlan-runtime",
                )

        if isinstance(policy, dict) and policy.get("mode") == "isolated":
            runtime_type = service["runtime"]["type"]
            if kind != "session" and (not service["managed"] or runtime_type not in {"oci", "quadlet", "compose"}):
                raise ManagedServicesV2Error(
                    f"Isolated service {service_id!r} requires a V2-managed runtime with a stable V2 bridge; runtime {runtime_type!r} is not implemented",
                    path=f"$.services.{service_id}.network.mode",
                    code="network-isolated-runtime",
                )
            if kind == "session" and (service["routes"] or service["listeners"]):
                raise ManagedServicesV2Error(
                    f"Session service {service_id!r} cannot expose fixed routes/listeners because concurrent instances require per-instance endpoints",
                    path=f"$.services.{service_id}",
                    code="network-session-endpoints",
                )

        mount_targets: set[str] = set()
        for index, attachment in enumerate(service["storage"]):
            resource_id = attachment["resource"]
            if resource_id not in resources:
                raise ManagedServicesV2Error(
                    f"Unknown storage resource {resource_id!r}",
                    path=f"$.services.{service_id}.storage[{index}].resource",
                    code="missing-reference",
                )
            mount = _safe_absolute_path(
                attachment["mountPath"],
                path=f"$.services.{service_id}.storage[{index}].mountPath",
            )
            mount_key = str(mount)
            if mount_key in mount_targets:
                raise ManagedServicesV2Error(
                    f"Conflicting storage mount target {mount_key}",
                    path=f"$.services.{service_id}.storage[{index}].mountPath",
                    code="storage-conflict",
                )
            mount_targets.add(mount_key)
            if service["runtime"]["type"] == "compose" and not attachment.get("target"):
                raise ManagedServicesV2Error(
                    "Compose storage attachments require an explicit target service",
                    path=f"$.services.{service_id}.storage[{index}].target",
                    code="compose-target",
                )
            if service["runtime"]["type"] == "vm" and not attachment.get("mountTag"):
                raise ManagedServicesV2Error(
                    "VM storage attachments require an explicit virtiofs mountTag",
                    path=f"$.services.{service_id}.storage[{index}].mountTag",
                    code="vm-storage",
                )

        for index, attachment in enumerate(service["credentials"]):
            credential_id = attachment["credential"]
            if credential_id not in credentials:
                raise ManagedServicesV2Error(
                    f"Unknown credential {credential_id!r}",
                    path=f"$.services.{service_id}.credentials[{index}].credential",
                    code="missing-reference",
                )
            if attachment["use"] == "file":
                if "mountPath" not in attachment:
                    raise ManagedServicesV2Error(
                        "File credential attachment requires mountPath",
                        path=f"$.services.{service_id}.credentials[{index}].mountPath",
                        code="credential-attachment",
                    )
                _safe_absolute_path(
                    attachment["mountPath"],
                    path=f"$.services.{service_id}.credentials[{index}].mountPath",
                )
            if service["runtime"]["type"] == "compose" and not attachment.get("target"):
                raise ManagedServicesV2Error(
                    "Compose credential attachments require an explicit target service",
                    path=f"$.services.{service_id}.credentials[{index}].target",
                    code="compose-target",
                )

        _validate_managed_files(service_id, service)

        accelerator_entries = service["resources"]["accelerators"]
        for index, accelerator in enumerate(accelerator_entries):
            runtime_type = service["runtime"]["type"]
            if runtime_type == "vm":
                selector = accelerator.get("device", "")
                if accelerator["mode"] != "passthrough" or not selector.startswith("pci:"):
                    raise ManagedServicesV2Error(
                        "VM GPU access requires passthrough mode and an explicit pci: selector",
                        path=f"$.services.{service_id}.resources.accelerators[{index}]",
                        code="gpu-passthrough",
                    )
            elif runtime_type == "compose" and not accelerator.get("target"):
                raise ManagedServicesV2Error(
                    "Compose accelerator requests require an explicit target service",
                    path=f"$.services.{service_id}.resources.accelerators[{index}].target",
                    code="compose-target",
                )
            elif accelerator["mode"] == "passthrough":
                raise ManagedServicesV2Error(
                    "GPU passthrough is currently valid only for VM runtimes",
                    path=f"$.services.{service_id}.resources.accelerators[{index}].mode",
                    code="gpu-mode",
                )

        declared_capabilities = {capability["id"] for capability in service["authorization"]["capabilities"]}
        if len(declared_capabilities) != len(service["authorization"]["capabilities"]):
            raise ManagedServicesV2Error(
                "Duplicate service authorization capability id",
                path=f"$.services.{service_id}.authorization.capabilities",
                code="capability-duplicate",
            )
        for route_id, route in service["routes"].items():
            auth = route["auth"]
            if auth["mode"] == "identity":
                capability = auth["capability"]
                if capability != "access" and capability not in declared_capabilities:
                    raise ManagedServicesV2Error(
                        f"Route references undeclared service capability {capability!r}",
                        path=f"$.services.{service_id}.routes.{route_id}.auth.capability",
                        code="capability-reference",
                    )
            elif "capability" in auth:
                raise ManagedServicesV2Error(
                    "Only identity-protected routes may name a capability",
                    path=f"$.services.{service_id}.routes.{route_id}.auth.capability",
                    code="route-auth",
                )

            cockpit_route = targets_cockpit(route["target"])
            if cockpit_route:
                _validate_cockpit_route(service_id, route_id, route)

            exposure = route["exposure"]
            if exposure["type"] == "path":
                path_location = f"$.services.{service_id}.routes.{route_id}.exposure.paths"
                for route_path in exposure["paths"]:
                    normalized = _canonical_route_path(route_path, path=path_location)
                    if not cockpit_route and (
                        normalized == COCKPIT_ROUTE_PATH or normalized.startswith(COCKPIT_ROUTE_PATH + "/")
                    ):
                        raise ManagedServicesV2Error(
                            f"Route path {route_path!r} uses the reserved Cockpit prefix {COCKPIT_ROUTE_PATH!r}",
                            path=path_location,
                            code="route-reserved",
                        )
                    for registered_path, registered_owner in route_paths.items():
                        if not _routes_conflict(normalized, registered_path):
                            continue
                        # The Caddy renderer orders parent/child paths longest first;
                        # only identical paths and root shadowing remain ambiguous.
                        if normalized == registered_path:
                            raise ManagedServicesV2Error(
                                f"Duplicate route path {route_path!r}; already used by {registered_owner}",
                                path=path_location,
                                code="route-conflict",
                            )
                        if normalized == "/" or registered_path == "/":
                            raise ManagedServicesV2Error(
                                f"Route path {route_path!r} overlaps {registered_path!r} already used by {registered_owner}",
                                path=path_location,
                                code="route-overlap",
                            )
                    route_paths[normalized] = f"{service_id}:{route_id}"
            else:
                path_location = f"$.services.{service_id}.routes.{route_id}.exposure.path"
                # One site block per hostname carries every path route for that
                # host, so distinct paths may share a hostname; only an identical
                # path, or root shadowing another path, is a conflict.
                normalized = _canonical_route_path(exposure["path"], path=path_location)
                for hostname in exposure["hostnames"]:
                    host = hostname.casefold()
                    for (registered_host, registered_path), registered_owner in route_hostpaths.items():
                        if registered_host != host or not _routes_conflict(normalized, registered_path):
                            continue
                        if normalized == registered_path:
                            raise ManagedServicesV2Error(
                                f"Duplicate route hostname+path {hostname!r} {normalized!r}; "
                                f"already used by {registered_owner}",
                                path=f"$.services.{service_id}.routes.{route_id}.exposure.hostnames",
                                code="route-conflict",
                            )
                        if normalized == "/" or registered_path == "/":
                            raise ManagedServicesV2Error(
                                f"Route hostname {hostname!r} path {normalized!r} overlaps "
                                f"{registered_path!r} already used by {registered_owner}",
                                path=path_location,
                                code="route-overlap",
                            )
                    route_hostpaths[(host, normalized)] = f"{service_id}:{route_id}"

        for listener_id, listener in service["listeners"].items():
            exposure = listener["exposure"]
            if "start" in exposure and exposure["end"] < exposure["start"]:
                raise ManagedServicesV2Error(
                    "Listener range end must not precede start",
                    path=f"$.services.{service_id}.listeners.{listener_id}.exposure",
                    code="listener-range",
                )
            if "targetPort" in listener and "port" not in exposure:
                raise ManagedServicesV2Error(
                    "Listener targetPort remapping requires a single exposed port, not a port range",
                    path=f"$.services.{service_id}.listeners.{listener_id}.targetPort",
                    code="listener-target-port",
                )
            for port in _listener_ports(exposure):
                key = (listener["protocol"], port)
                owner = listener_owners.get(key)
                if owner is not None:
                    raise ManagedServicesV2Error(
                        f"Listener {listener['protocol']}/{port} conflicts with {owner}",
                        path=f"$.services.{service_id}.listeners.{listener_id}.exposure",
                        code="listener-conflict",
                    )
                listener_owners[key] = f"{service_id}:{listener_id}"

        seen_dependencies: set[str] = set()
        for index, dependency in enumerate(service["dependencies"]):
            target_id = dependency["service"]
            if target_id == service_id:
                raise ManagedServicesV2Error(
                    "A service cannot depend on itself",
                    path=f"$.services.{service_id}.dependencies[{index}]",
                    code="dependency-self",
                )
            if target_id in seen_dependencies:
                raise ManagedServicesV2Error(
                    f"Duplicate dependency {target_id!r}",
                    path=f"$.services.{service_id}.dependencies[{index}]",
                    code="dependency-duplicate",
                )
            seen_dependencies.add(target_id)
            target = services.get(target_id)
            if target is None:
                raise ManagedServicesV2Error(
                    f"Unknown dependency {target_id!r}",
                    path=f"$.services.{service_id}.dependencies[{index}].service",
                    code="missing-reference",
                )
            if service["enabled"] and not target["enabled"]:
                raise ManagedServicesV2Error(
                    f"Enabled service {service_id!r} depends on disabled service {target_id!r}",
                    path=f"$.services.{service_id}.dependencies[{index}].service",
                    code="dependency-disabled",
                )
            condition = dependency["condition"]
            target_kind = target["workload"]["kind"]
            if condition == "completed" and target_kind != "job":
                raise ManagedServicesV2Error(
                    "completed dependency condition requires a job target",
                    path=f"$.services.{service_id}.dependencies[{index}].condition",
                    code="dependency-condition",
                )
            if condition == "ready":
                if target_kind == "job":
                    raise ManagedServicesV2Error(
                        "Jobs cannot satisfy a ready dependency; use completed or started",
                        path=f"$.services.{service_id}.dependencies[{index}].condition",
                        code="dependency-condition",
                    )
                if "readiness" not in target:
                    raise ManagedServicesV2Error(
                        "ready dependency target must define readiness probes",
                        path=f"$.services.{service_id}.dependencies[{index}].condition",
                        code="dependency-condition",
                    )

    _validate_route_publications(document, listener_owners)
    _validate_dependency_graph(services)


def load_platform_capabilities(path: pathlib.Path = DEFAULT_PLATFORM_PATH) -> set[str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManagedServicesV2Error(
            f"Unable to read platform capability inventory {path}: {exc}",
            code="platform-read",
        ) from exc
    capabilities = value.get("capabilities") if isinstance(value, dict) else None
    if isinstance(capabilities, dict):
        return {key for key, enabled in capabilities.items() if enabled is True}
    if isinstance(capabilities, list) and all(isinstance(item, str) for item in capabilities):
        return set(capabilities)
    raise ManagedServicesV2Error(
        "Platform capability inventory must contain a capabilities object or string array",
        code="platform-invalid",
    )


def build_effective(document: dict[str, Any]) -> dict[str, Any]:
    effective = copy.deepcopy(document)
    derived_authorization: dict[str, Any] = {}
    derived_runtime: dict[str, Any] = {}
    derived_routes: list[dict[str, Any]] = []

    for service_id, service in effective["services"].items():
        capabilities = {"access": f"application.{service_id}.access"}
        for capability in service["authorization"]["capabilities"]:
            capabilities[capability["id"]] = f"application.{service_id}.{capability['id']}"
        derived_authorization[service_id] = {"capabilities": capabilities}

        runtime = service["runtime"]
        if runtime["type"] == "systemd":
            owner_unit = runtime["unit"]
        elif runtime["type"] == "compose":
            # Compose aggregates several generated inner units; systemd
            # targets are the native aggregate owner for that shape.
            owner_unit = f"nas-v2-{service_id}.target"
        else:
            owner_unit = f"nas-v2-{service_id}.service"
        derived_runtime[service_id] = {
            "type": runtime["type"],
            "ownerUnit": owner_unit,
            "managed": service["managed"],
        }

        on_demand = service["workload"]["kind"] == "daemon" and service["workload"].get("activation") == "on-demand"
        for route_id, route in service["routes"].items():
            required_capability = None
            if route["auth"]["mode"] == "identity":
                required_capability = capabilities[route["auth"]["capability"]]
            derived_routes.append(
                {
                    "service": service_id,
                    "route": route_id,
                    "authMode": route["auth"]["mode"],
                    "requiredCapability": required_capability,
                    "onDemandWake": on_demand,
                    "target": copy.deepcopy(route["target"]),
                    "exposure": copy.deepcopy(route["exposure"]),
                    "proxy": copy.deepcopy(route["proxy"]),
                    "portal": copy.deepcopy(route["portal"]),
                }
            )

    effective["derived"] = {
        "authorization": derived_authorization,
        "runtime": derived_runtime,
        "routes": derived_routes,
        "backupResources": sorted(
            resource_id
            for resource_id, resource in effective["storageResources"].items()
            if resource["backup"]["enabled"] and resource["stateClass"] == "authoritative"
        ),
    }
    return effective


_RETIRED_BACKUP_REMOTE_DEFAULTS = {
    "provider": "local",
    "scope": "config-only",
    "rcloneRemote": "",
    "rcloneConfigFile": "",
}


def retire_backup_remote(document: dict[str, Any]) -> dict[str, Any]:
    """Remove the retired top-level ``backup`` block when it requests nothing.

    Nothing ever consumed ``$.backup.remote``; the Restic repository is the
    Nix option ``nas.backup.repositoryFile``. A block holding only the former
    defaults is dropped. Any other value is rejected so a document cannot
    appear to configure an off-pool backup or a narrower scope.
    """
    if "backup" not in document:
        return document
    block = document["backup"]
    remote = block.get("remote", {}) if isinstance(block, dict) else None
    inert = (
        isinstance(block, dict)
        and set(block) <= {"remote"}
        and isinstance(remote, dict)
        and set(remote) <= set(_RETIRED_BACKUP_REMOTE_DEFAULTS)
        and all(remote[key] == _RETIRED_BACKUP_REMOTE_DEFAULTS[key] for key in remote)
    )
    if not inert:
        raise ManagedServicesV2Error(
            "$.backup.remote was never applied and is retired. Configure an off-pool Restic repository "
            "with the Nix option nas.backup.repositoryFile (rclone: and other Restic backends are "
            "supported), then remove $.backup from the desired state.",
            path="$.backup",
            code="retired-field",
        )
    result = dict(document)
    del result["backup"]
    return result


def compile_document(
    document: dict[str, Any],
    schema: dict[str, Any],
    *,
    platform_capabilities: set[str] | None = None,
) -> dict[str, Any]:
    document = retire_legacy_route_paths(retire_backup_remote(document))
    validate_schema(document, schema)
    normalized = normalize(document)
    validate_schema(normalized, schema)
    semantic_validate(normalized, platform_capabilities=platform_capabilities)
    return build_effective(normalized)
