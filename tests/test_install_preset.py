"""Install a preset with the real compiler, and without a pool or the control plane."""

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
replace-document) [[ ! -e {self.base}/refused && "$3" == r1 ]] && cp "$2" "$4.yaml" ;;
esac""",
        )
        self.env = dict(
            os.environ,
            PATH=f"{self.bin}:{os.environ['PATH']}",
            NAS_PRESET_DIRECTORY=str(ROOT / "presets"),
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

    def install(self, *arguments, status=0):
        result = subprocess.run(
            ["bash", str(ROOT / "presets/install.sh"), *arguments],
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_a_preset_takes_the_names_of_the_nas(self):
        (self.base / "refused").touch()
        self.install("immich", status=1)
        secret = (self.apps / "immich/secret").read_text()
        self.assertRegex(secret, r"^[0-9a-f]{64}$")
        (self.base / "refused").unlink()
        self.assertIn("https://immich.files.example.org:8443/", self.install("immich"))

        # The database of the first attempt knows the first secret.
        self.assertEqual((self.apps / "immich/secret").read_text(), secret)
        compose = self.apps / "immich/compose.yaml"
        self.assertEqual(compose.stat().st_mode & 0o777, 0o600)
        self.assertEqual(compose.read_text().count(secret), 2)
        self.assertIn("https://immich.files.example.org:8443/api/oauth", compose.read_text())
        service = (self.files / "immich.yaml").read_text()
        self.assertIn("hostnames: [immich.files.example.org]", service)
        for text in (service, compose.read_text()):
            for default in ("/tank", "tank/nas", "immich.local", "@SECRET@"):
                self.assertNotIn(default, text)
        for name in ("library", "database"):
            self.assertTrue((self.datasets / "data/box/apps/immich" / name).is_dir())
            self.assertIn(f"path: {self.pool}/apps/immich/{name}", service)
        self.assertTrue((self.pool / "apps/immich/cache").is_dir())
        self.assertEqual((self.pool / "apps").stat().st_mode & 0o777, 0o700)

        self.assertIn("already installed", self.install("immich", status=1))
        self.assertEqual(self.install("--diff", "immich"), "")
        compose.write_text(compose.read_text().replace("restart: always", "restart: no", 1))
        difference = self.install("--diff", "immich")
        self.assertIn("+    restart: always", difference)
        self.assertNotIn(secret, difference)

    def test_first_files_and_shared_folders(self):
        self.install("home-assistant")
        config = self.pool / "apps/home-assistant/config"
        self.assertIn("trusted_proxies: [127.0.0.1]", (config / "configuration.yaml").read_text())
        (self.files / "home-assistant.yaml").unlink()
        (config / "configuration.yaml").write_text("mine")
        self.install("home-assistant")
        self.assertEqual((config / "configuration.yaml").read_text(), "mine")

        shares = self.pool / "shares"
        shares.mkdir()
        shares.chmod(0o2770)
        self.install("jellyfin")
        self.assertEqual((shares / "media").stat().st_mode & 0o7777, 0o2770)
        self.assertEqual((self.pool / "apps/jellyfin/cache").stat().st_mode & 0o777, 0o755)

    def test_a_new_dataset_hides_no_files(self):
        (self.pool / "apps").mkdir()
        (self.pool / "apps/mine").touch()
        self.assertIn("would hide", self.install("immich", status=1))
        self.assertEqual(os.listdir(self.files), [])

    def test_an_unknown_preset_is_refused(self):
        self.assertIn("immich", self.install(status=2))
        for name in ("missing", "../presets", "install.sh"):
            self.install(name, status=1)


if __name__ == "__main__":
    unittest.main()
