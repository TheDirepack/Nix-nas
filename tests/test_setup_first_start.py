from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

from nas_setup_config import SetupError  # noqa: E402
from nas_setup_first_start import parse_first_start_request, parse_first_start_secrets  # noqa: E402


def valid_request() -> dict:
    return {
        "schemaVersion": 1,
        "jobId": "a" * 24,
        "reservationToken": "b" * 32,
        "config": "/etc/nas-control/setup.json",
        "planDigest": "c" * 64,
        "devices": ["/dev/disk/by-id/example"],
        "allowDestructiveStorage": False,
        "confirmPasswordReapply": False,
        "encryptStorage": True,
    }


class FirstStartRequestContractTests(unittest.TestCase):
    def test_secret_contract_enforces_administrator_policy_before_any_worker_effect(self):
        good = {
            "username": "nasadmin",
            "name": "Administrator",
            "email": "admin@example.test",
            "password": "long-enough-password",
        }
        for field, value in (
            ("username", "akadmin"),
            ("username", "../root"),
            ("email", "invalid"),
            ("password", "short"),
            ("password", "administrator:password"),
            ("password", "line\nbreak-password"),
            ("name", ""),
            ("name", "x\x00y"),
        ):
            with self.subTest(field=field), self.assertRaises(SetupError):
                parse_first_start_secrets(
                    json.dumps({"keepass": "database-password", "administrator": {**good, field: value}})
                )

    def test_valid_request_keeps_exact_authorized_fields(self) -> None:
        payload = valid_request()
        self.assertEqual(parse_first_start_request(json.dumps(payload)), payload)

    def test_request_rejects_missing_extra_or_incorrect_fields(self) -> None:
        for changed in (
            {k: v for k, v in valid_request().items() if k != "jobId"},
            {**valid_request(), "unexpected": True},
            {**valid_request(), "schemaVersion": 2},
            {**valid_request(), "reservationToken": "wrong"},
            {**valid_request(), "jobId": "wrong"},
            {**valid_request(), "config": "../relative.json"},
            {**valid_request(), "planDigest": "wrong"},
            {**valid_request(), "devices": ["dev", "dev"]},
            {**valid_request(), "allowDestructiveStorage": 1},
            {**valid_request(), "encryptStorage": "true"},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(SetupError):
                    parse_first_start_request(json.dumps(changed))

    def test_bad_json_and_non_mapping_are_rejected(self) -> None:
        for text in ("not-json", "[]", "null"):
            with self.subTest(text=text), self.assertRaises(SetupError):
                parse_first_start_request(text)

    def test_secrets_reject_shape_and_password_failures(self) -> None:
        admin = {
            "username": "admin",
            "name": "Administrator",
            "email": "admin@example.test",
            "password": "long-enough-password",
        }
        self.assertEqual(
            parse_first_start_secrets(json.dumps({"keepass": "valid keepass passphrase", "administrator": admin})),
            ("valid keepass passphrase", admin),
        )
        for weak in ("valid-secret", "aaaaaaaaaaaaaaaaaaaa", admin["password"].upper()):
            with self.subTest(weak=weak), self.assertRaisesRegex(SetupError, "KeePass database password must"):
                parse_first_start_secrets(json.dumps({"keepass": weak, "administrator": admin}))
        for payload in (
            {"keepass": None, "administrator": admin},
            {"keepass": "", "administrator": admin},
            {"keepass": "secret", "administrator": {"username": "admin"}},
            {"keepass": "secret", "administrator": admin, "unknown": 1},
        ):
            with self.subTest(payload=payload), self.assertRaises(SetupError):
                parse_first_start_secrets(json.dumps(payload))
        with self.assertRaises(SetupError):
            parse_first_start_secrets("[]")


if __name__ == "__main__":
    unittest.main()
