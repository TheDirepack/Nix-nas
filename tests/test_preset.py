"""Install a preset with the real compiler, and without a pool or the control plane."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import go_binaries

ROOT = Path(__file__).resolve().parents[1]


class InstallPresetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.pool = self.base / "pool"
        self.datasets = self.base / "datasets"
        self.apps = self.base / "apps"
        self.files = self.base / "services"
        self.bin = self.base / "bin"
        for directory in (self.pool, self.datasets, self.apps, self.files, self.bin):
            directory.mkdir()
        (self.bin / "nas-v2").symlink_to(go_binaries.binary("nas-v2"))
        self.preset = ROOT / "tests/fixtures/presets/example.yaml"
        self.stub("mountpoint", "exit 0")
        # A dataset is a directory here; its mount point follows from its name.
        self.stub(
            "zfs",
            f"""name="${{!#}}"
case "$1" in
list) [[ -d "{self.datasets}/$name" ]] ;;
create) mkdir -p "{self.datasets}/$name" "{self.pool}/${{name#data/box/}}" ;;
esac""",
        )
        self.stub(
            "nas-managed-services-control",
            f"""cd {self.files}
case "$1" in
document)
  for file in *.yaml; do
    [[ ! -f "$file" ]] || jq -n --arg app "${{file%.yaml}}" --rawfile yaml "$file" '{{application: $app, yaml: $yaml}}'
  done | jq -s '{{revision: "r1", split: true, files: .}}' ;;
review-document) echo '{{"ok": true, "review": [{{"service": "example", "text": "It can read notes"}}]}}' ;;
replace-document) [[ ! -e {self.base}/broken ]] || exit 4
  [[ ! -e {self.base}/refused && "$2" == - && "$3" == r1 ]] && cat >"$4.yaml" ;;
esac""",
        )
        self.env = dict(
            os.environ,
            PATH=f"{self.bin}:{os.environ['PATH']}",
            NAS_PRESET_ROOT=str(self.pool),
            NAS_PRESET_DATASET="data/box",
            NAS_PRESET_PUBLIC_HOST="files.example.org:8443",
            NAS_PRESET_APPS=str(self.apps),
            NAS_V2_SCHEMA=str(ROOT / "schemas/managed-services-v3.schema.json"),
            NAS_V2_PLATFORM="",
        )

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n")
        path.chmod(0o755)

    def nas_preset(self, *arguments, status=0, text=""):
        result = subprocess.run(
            [str(go_binaries.binary("nas-preset", blackbox=True)), *arguments],
            env=self.env,
            input=text,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def install(self, status=0):
        return self.nas_preset("install", "--yes", str(self.preset), status=status)

    def variant(self, old, new):
        text = self.preset.read_text()
        self.assertIn(old, text)
        self.preset = self.base / "variant.yaml"
        self.preset.write_text(text.replace(old, new))

    def test_a_preset_takes_the_names_of_the_nas(self):
        (self.pool / "shares").mkdir(mode=0o770)
        (self.pool / "shares").chmod(0o2770)
        (self.base / "refused").touch()
        self.install(status=1)
        secret = (self.apps / "example/secret").read_text()
        self.assertRegex(secret, r"^[0-9a-f]{64}$")
        (self.base / "refused").unlink()
        output = self.install()
        self.assertIn("installed: https://example.files.example.org:8443/", output)
        self.assertIn("Open https://example.files.example.org:8443/ and create", output)

        # The database of the first attempt knows the first secret.
        self.assertEqual((self.apps / "example/secret").read_text(), secret)
        compose = self.apps / "example/compose.yaml"
        self.assertEqual(compose.stat().st_mode & 0o777, 0o600)
        self.assertEqual(compose.read_text().count(secret), 2)
        self.assertIn("https://example.files.example.org:8443/notes", compose.read_text())
        self.assertIn("my-example.local", compose.read_text())
        service = (self.files / "example.yaml").read_text()
        self.assertIn("hostnames: [example.files.example.org]", service)
        for default in ("/tank", "tank/nas", " example.local", "@SECRET@"):
            self.assertNotIn(default, service + compose.read_text())

        config = self.pool / "apps/example/config/conf/main.ini"
        self.assertEqual(config.read_text(), "[server]\nproxy = 127.0.0.1\n")
        self.assertTrue((self.datasets / "data/box/apps/example/database").is_dir())
        self.assertEqual((self.pool / "apps").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.pool / "apps/example/config").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.pool / "shares/notes").stat().st_mode & 0o7777, 0o2770)

        self.assertIn("already installed", self.install(status=1))
        config.write_text("mine")
        (self.files / "example.yaml").unlink()
        self.install()
        self.assertEqual(config.read_text(), "mine")

    def test_the_review_comes_first_and_changes_nothing(self):
        output = self.nas_preset("install", str(self.preset), status=1, text="n\n")
        for text in ("It can read notes", f"{self.pool}/shares/notes", "notes/server:1.2.3", "nothing was installed"):
            self.assertIn(text, output)
        review = json.loads(self.nas_preset("review", "--json", "-", text=self.preset.read_text()))
        self.assertIn(
            "changed since", self.nas_preset("install", "--json", "--reviewed", "0" * 64, str(self.preset), status=1)
        )
        for directory in (self.pool, self.datasets, self.apps, self.files):
            self.assertEqual(os.listdir(directory), [])
        (self.pool / "shares").mkdir()
        self.nas_preset("install", "--json", "--reviewed", review["digest"], "-", text=self.preset.read_text())
        self.assertTrue((self.files / "example.yaml").is_file())

    def test_a_new_dataset_hides_no_files(self):
        (self.pool / "apps").mkdir()
        (self.pool / "apps/mine").touch()
        self.assertIn("would hide", self.install(status=1))
        self.assertEqual(os.listdir(self.files), [])

    def test_a_preset_stays_within_its_own_storage(self):
        for old, new, reason in (
            ("path: /tank/shares/notes", "path: /tank/apps/other/notes", "cannot use the storage"),
            ("path: /tank/shares/notes", "path: /etc/notes", "/etc/notes"),
            ("dataset: tank/nas/apps/example/config", "dataset: tank/nas/apps/example/other", "does not belong"),
            ("files/example-config/", "files/another/", "belongs to no storage"),
            ("restart: always", "privileged: true", "privileged"),
            ("id: example\n", "id: other\n", "one application with its own name"),
        ):
            with self.subTest(new):
                self.preset = ROOT / "tests/fixtures/presets/example.yaml"
                self.variant(old, new)
                self.assertIn(reason, self.install(status=1))
                self.assertEqual(os.listdir(self.files) + os.listdir(self.pool) + os.listdir(self.apps), [])

    def test_a_link_in_the_shares_leads_nowhere_else(self):
        (self.pool / "shares").symlink_to(self.base)
        self.assertIn("escapes", self.install(status=1))
        self.assertFalse((self.base / "notes").exists())

    def test_an_unknown_outcome_has_its_own_status(self):
        (self.pool / "shares").mkdir()
        (self.base / "broken").touch()
        self.assertIn("unknown whether", self.install(status=3))

    def test_usage(self):
        for arguments in ([], ["install"], ["remove", "example"], ["install", "--force", "example"]):
            self.assertIn("usage: nas-preset", self.nas_preset(*arguments, status=64))


if __name__ == "__main__":
    unittest.main()
