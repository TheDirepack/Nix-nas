from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
TESTS = ROOT / "tests"
STRENGTH_MESSAGES = (
    "KeePass database password must contain at least 16 characters",
    "KeePass database password must use at least 6 different characters",
    "KeePass database password must differ from the administrator password",
    "KeePass database password is too weak",
)
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

try:
    from hypothesis import HealthCheck, event, example, given, settings, strategies as st
except ImportError:
    HAS_HYPOTHESIS = False
else:
    HAS_HYPOTHESIS = True
    import tests  # noqa: F401  (builds nas-keepass-setup)


if HAS_HYPOTHESIS:

    class SecretSecurityFuzzTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        @settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(
            st.text(alphabet=st.characters(min_codepoint=0x20, blacklist_categories=("Cs", "Cc")), max_size=40),
            st.one_of(
                st.none(),
                st.text(
                    alphabet=st.characters(min_codepoint=0x20, blacklist_categories=("Cs", "Cc")),
                    min_size=1,
                    max_size=40,
                ),
            ),
        )
        @example(password="password", administrator=None)
        @example(password="KeePass database password must contain", administrator=None)
        def test_go_strength_floor_matches_the_specification(self, password: str, administrator: str | None) -> None:
            """Differential: StrongKeePassPassword agrees with the written rule."""
            if not password:
                return
            if "NAS_KEEPASS_SETUP_BIN" not in os.environ:
                self.skipTest("nas-keepass-setup is unavailable")
            payload = password + "\n" + ("" if administrator is None else administrator + "\n")
            result = subprocess.run(
                [os.environ["NAS_KEEPASS_SETUP_BIN"], "check-strength"],
                input=payload,
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
            )
            expected = (
                len(password) >= 16
                and len(set(password)) >= 6
                and (administrator is None or password.casefold() != administrator.casefold())
            )
            event("strong" if expected else "weak")
            self.assertEqual(result.returncode == 0, expected, result.stderr)
            if len(password) >= 8:
                # The fixed refusal messages contain words such as "password"
                # and "characters"; only text beyond them can be an echo.
                residue = result.stderr
                for message in STRENGTH_MESSAGES:
                    residue = residue.replace(message, "")
                self.assertNotIn(password, residue)

else:

    @unittest.skip("Hypothesis is not installed; CI runs this suite in the Nix test environment")
    class SecretSecurityFuzzTests(unittest.TestCase):  # pyright: ignore[reportRedeclaration]
        def test_hypothesis_tier_placeholder(self) -> None:
            pass


if __name__ == "__main__":
    unittest.main()
