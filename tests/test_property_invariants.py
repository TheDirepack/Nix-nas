from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

try:
    from hypothesis import given, settings, strategies as st
except ImportError:
    HAS_HYPOTHESIS = False
else:
    HAS_HYPOTHESIS = True
    from tests import v2_reference_spec as v2_spec


if HAS_HYPOTHESIS:

    class PropertyInvariantTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        @settings(max_examples=300, deadline=None)
        @given(st.text(max_size=300))
        def test_v2_service_ids_match_compiler_grammar(self, value: str) -> None:
            matched = v2_spec.SERVICE_ID_RE.fullmatch(value)
            if matched is None:
                return
            self.assertEqual(matched.group(0), value)
            self.assertLessEqual(len(value), 64)
else:

    @unittest.skip("Hypothesis is not installed; CI runs the property-test tier with it")
    class PropertyInvariantTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        def test_hypothesis_tier_placeholder(self) -> None:
            pass


if __name__ == "__main__":
    unittest.main()
