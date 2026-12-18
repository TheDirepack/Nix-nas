from __future__ import annotations

import pathlib
import sys
import unittest

from tests.v2_caddy_fixture import caddy_state

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
TESTS = ROOT / "tests"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

try:
    from hypothesis import HealthCheck, event, given, settings, strategies as st, target
except ImportError:
    HAS_HYPOTHESIS = False
else:
    HAS_HYPOTHESIS = True

    from tests.v2_reference import nas_v2_caddy as caddy
    from tests import v2_reference_spec as v2_spec
    from fuzz_strategies import identifier_candidates


if HAS_HYPOTHESIS:

    class StructuredBoundaryFuzzTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        @settings(max_examples=400, deadline=None)
        @given(identifier_candidates(max_size=512))
        def test_v2_service_id_acceptance_matches_compiler_grammar(self, raw: str) -> None:
            target(len(raw), label="service-id-length")
            matched = v2_spec.SERVICE_ID_RE.fullmatch(raw)
            event("service-id:accepted" if matched is not None else "service-id:rejected")
            if matched is None:
                return
            self.assertLessEqual(len(raw), 64)
            self.assertEqual(matched.group(0), raw)

        @settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(st.text(max_size=8192), st.text(max_size=1024))
        def test_caddy_header_and_path_are_control_safe(self, raw_header: str, raw_path: str) -> None:
            target(len(raw_header) + len(raw_path), label="caddy-input-length")
            try:
                caddy.generate_caddyfile(caddy_state(proxy={"requestHeaders": {raw_header: "value"}}))
            except caddy.CaddyProjectionError:
                event("caddy-header:rejected")
            else:
                event("caddy-header:accepted")
                self.assertNotIn("\x00", raw_header)
            try:
                caddy.generate_caddyfile(caddy_state(path=raw_path))
            except caddy.CaddyProjectionError:
                event("caddy-path:rejected")
            else:
                event("caddy-path:accepted")
                self.assertTrue(raw_path.startswith("/"))

else:

    class StructuredBoundaryFuzzTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        def test_hypothesis_is_required(self) -> None:
            self.fail("Hypothesis is required for the structured boundary fuzz suite")


if __name__ == "__main__":
    unittest.main()
