"""Generated rejection and invariant checks for custom pure input boundaries."""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest
from hypothesis import given, settings, strategies as st

from tests.v2_caddy_fixture import caddy_state

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))

from tests.v2_reference import nas_v2_caddy as caddy  # noqa: E402
from tests import v2_reference_spec as v2_spec  # noqa: E402


BASE_V2_DOCUMENT = {
    "schemaVersion": 3,
    "services": {
        "demo": {
            "name": "Demo",
            "workload": {"kind": "daemon"},
            "runtime": {"type": "systemd", "unit": "demo.service"},
        }
    },
}
TEXT = st.text(max_size=512)
INVALID_TEXT = st.tuples(TEXT, st.sampled_from(["\x00", "\r", "\n"]), TEXT).map(
    lambda parts: "a" + "".join(parts) + "b"
)
INVALID_UNIT = INVALID_TEXT | st.sampled_from(["", "../demo.service", "demo"])
INVALID_ID = INVALID_TEXT | st.sampled_from(["", "A", "../escape", "a" * 65])


class CustomInputSurfaceFuzzTests(unittest.TestCase):
    @settings(max_examples=200, deadline=None)
    @given(INVALID_UNIT)
    def test_v2_document_compilation_rejects_hostile_service_fields(self, value: str) -> None:
        document = copy.deepcopy(BASE_V2_DOCUMENT)
        document["services"]["demo"]["runtime"]["unit"] = value
        before = copy.deepcopy(document)
        with self.assertRaises(v2_spec.ManagedServicesV2Error):
            v2_spec.compile_document(document, v2_spec.load_schema(ROOT / "schemas/managed-services-v3.schema.json"))
        self.assertEqual(document, before)

    @settings(max_examples=200, deadline=None)
    @given(INVALID_TEXT)
    def test_invalid_headers_and_paths_are_rejected(self, value: str) -> None:
        with self.assertRaises(caddy.CaddyProjectionError):
            caddy.generate_caddyfile(caddy_state(proxy={"requestHeaders": {value: "value"}}))
        with self.assertRaises(caddy.CaddyProjectionError):
            caddy.generate_caddyfile(caddy_state(path="/" + value))

    @settings(max_examples=200, deadline=None)
    @given(INVALID_ID)
    def test_activation_rejects_invalid_identifiers(self, value: str) -> None:
        state = caddy_state(service=value)
        state["derived"]["routes"][0]["onDemandWake"] = True
        with self.assertRaises(caddy.CaddyProjectionError):
            caddy.generate_caddyfile(state)

    def test_valid_controls_are_accepted(self):
        compiled = v2_spec.compile_document(
            BASE_V2_DOCUMENT, v2_spec.load_schema(ROOT / "schemas/managed-services-v3.schema.json")
        )
        self.assertEqual(compiled["derived"]["runtime"]["demo"]["ownerUnit"], "demo.service")
        self.assertIn(
            'request_header X-Custom "value"',
            caddy.generate_caddyfile(caddy_state(proxy={"requestHeaders": {"X-Custom": "value"}})),
        )


if __name__ == "__main__":
    unittest.main()
