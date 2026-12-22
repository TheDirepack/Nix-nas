from __future__ import annotations

import hashlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
SCHEMA = ROOT / "schemas" / "managed-services-v3.schema.json"
SPEC_SCHEMA = ROOT / "spec" / "managed-services" / "managed-services-v3.schema.json"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from tests.v2_reference import nas_v2_caddy as caddy  # noqa: E402
from tests import v2_compile as spec  # noqa: E402


class V2ReferenceTests(unittest.TestCase):
    def test_schema_copy_parity(self):
        self.assertTrue(SCHEMA.exists(), "schemas/managed-services-v3.schema.json missing")
        self.assertTrue(SPEC_SCHEMA.exists(), "spec/managed-services/managed-services-v3.schema.json missing")
        h1 = hashlib.sha256(SCHEMA.read_bytes()).hexdigest()
        h2 = hashlib.sha256(SPEC_SCHEMA.read_bytes()).hexdigest()
        self.assertEqual(
            h1,
            h2,
            "schemas/managed-services-v3.schema.json and spec/managed-services/managed-services-v3.schema.json must be identical",
        )

    def test_readme_example_compiles(self):
        # The minimal example in spec/managed-services/README.md must compile.
        # It defines a persistent runtime with parent/child paths (/metrics/admin/,
        # /metrics/api/) plus an on-demand workspace on /metrics/.
        # With longest-path-first ordering, this should succeed and render the
        # longer paths before the /metrics/ parent.
        example = {
            "schemaVersion": 3,
            "services": {
                "metrics-storage": {
                    "name": "Metrics storage",
                    "workload": {"kind": "job"},
                    "runtime": {"type": "systemd", "unit": "nas-metrics-storage.service"},
                },
                "metrics-runtime": {
                    "name": "Metrics database",
                    "workload": {"kind": "daemon", "activation": "persistent"},
                    "runtime": {"type": "systemd", "unit": "nas-metrics.service"},
                    "dependencies": [{"service": "metrics-storage", "condition": "completed"}],
                    "authorization": {"capabilities": [{"id": "retention", "title": "Manage retention"}]},
                    "readiness": {"probes": [{"type": "tcp", "port": 8080}]},
                    "routes": {
                        "ui": {
                            "target": {"type": "http", "host": "127.0.0.1", "port": 8080},
                            "exposure": {"type": "path", "paths": ["/metrics/admin/"]},
                            "auth": {"mode": "identity", "capability": "access"},
                            "portal": {"visible": True, "category": "Monitoring"},
                        },
                        "api": {
                            "target": {"type": "http", "host": "127.0.0.1", "port": 8080},
                            "exposure": {"type": "path", "paths": ["/metrics/api/"]},
                            "auth": {"mode": "upstream"},
                        },
                    },
                },
                "dashboards": {
                    "name": "Dashboards",
                    "workload": {"kind": "daemon", "activation": "on-demand", "idleSeconds": 600},
                    "runtime": {"type": "systemd", "unit": "dashboards.service"},
                    "dependencies": [{"service": "metrics-runtime", "condition": "ready"}],
                    "routes": {
                        "main": {
                            "target": {"type": "http", "host": "127.0.0.1", "port": 3000},
                            "exposure": {"type": "path", "paths": ["/metrics/"]},
                            "auth": {"mode": "identity", "capability": "access"},
                            "portal": {"visible": True, "category": "Monitoring"},
                        },
                    },
                },
            },
        }
        schema = spec.load_schema(SCHEMA)
        effective = spec.compile_document(example, schema)
        rendered = caddy.generate_caddyfile(effective)
        # Longest-path-first: /metrics/admin and /metrics/api must appear before /metrics/
        # Use specific path patterns to avoid substring matches
        parent = '"/metrics/" "/metrics" "/metrics/*"'
        self.assertLess(rendered.index('"/metrics/admin/"'), rendered.index(parent))
        self.assertLess(rendered.index('"/metrics/api/"'), rendered.index(parent))


if __name__ == "__main__":
    unittest.main()
