from __future__ import annotations

import gzip
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "vm-bundles.sh"

EXPECTED_BUNDLES = [
    "core",
    "identity",
    "observability",
    "storage",
    "vm-drivers",
]

# Every fake root gets a distinct content hash so a key that drops a dependency
# and substitutes an equal-valued root is distinguishable from the real key.
FAKE_HASHES = {
    "core": "cccccccccc",
    "identity": "iiiiiiiiii",
    "observability": "oooooooooo",
    "storage": "ssssssssss",
    "vm-drivers": "vvvvvvvvvv",
    "nas-vm-driver": "dddddddddd",
    "nas-vm-encrypted-driver": "eeeeeeeeee",
    "driver-shared": "hhhhhhhhhh",
}


def fake_path(name: str) -> str:
    return f"/nix/store/{FAKE_HASHES[name]}-{name}"


FAKE_NIX = """\
#!/usr/bin/env bash
set -eu
if [[ ${NIX_STORE:-} == nix-store ]]; then
  echo "NIX_STORE was overwritten by the bundle helper" >&2
  exit 91
fi
printf '%s\\n' "$*" >> "$NAS_TEST_NIX_LOG"

bundle_hash() {
  case "$1" in
{hash_cases}
    *) printf 'aaaaaaaaaa' ;;
  esac
}

case "$1" in
  eval)
    ref=${3%.outPath}
    if [[ -n ${NAS_TEST_FAIL_REF:-} && $ref == "$NAS_TEST_FAIL_REF" ]]; then
      printf 'simulated root evaluation failure: %s\n' "$ref" >&2
      exit 42
    fi
    case "$ref" in
      .#checks.x86_64-linux.nas-vm.driver) name=nas-vm-driver ;;
      .#checks.x86_64-linux.nas-vm-encrypted.driver) name=nas-vm-encrypted-driver ;;
      *)
        name=${ref##*.x86_64-linux.}
        ;;
    esac
    if [[ -n ${NAS_TEST_FAIL_EVAL:-} && $name == "$NAS_TEST_FAIL_EVAL" ]]; then
      echo "error: evaluation failed for $ref" >&2
      exit 1
    fi
    hash="$(bundle_hash "$name")"
    if [[ ${NAS_TEST_VARY_NAME:-} == "$name" ]]; then
      hash="${NAS_TEST_VARY_HASH:-zzzzzzzzzz}"
    fi
    printf '/nix/store/%s-%s' "$hash" "$name"
    ;;
  path-info)
    if [[ ${NAS_TEST_FAIL_PATH_INFO:-0} == 1 ]]; then
      echo 'promised store path is missing' >&2
      exit 42
    fi
    shift
    if [[ ${1:-} == -r ]]; then shift; fi
    for path in "$@"; do
      printf '%s\\n' "$path"
      case "$path" in
      *-nas-vm-driver|*-nas-vm-encrypted-driver)
        printf '%s\\n' "/nix/store/$(bundle_hash driver-shared)-driver-shared"
        printf '%s\\n' "/nix/store/$(bundle_hash identity)-identity"
        ;;
      *-core) ;;
      *-vm-drivers)
        printf '%s\\n' "/nix/store/$(bundle_hash core)-core"
        printf '%s\\n' "/nix/store/$(bundle_hash identity)-identity"
        ;;
      *)
        printf '%s\\n' "/nix/store/$(bundle_hash core)-core"
        ;;
      esac
    done
    ;;
esac
""".replace(
    "{hash_cases}",
    "\n".join(f"    {name}) printf '{digest}' ;;" for name, digest in FAKE_HASHES.items()),
)

FAKE_NIX_STORE = """\
#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$NAS_TEST_NIX_STORE_LOG"
case "$*" in
  --export*)
    for arg in "$@"; do
      [[ $arg == --export ]] && continue
      printf 'NAR:%s\\n' "$arg"
    done
    ;;
  --import)
    payload="$(cat)"
    if [[ -n ${NAS_TEST_CONSUME_DIR:-} ]]; then
      case "$payload" in
        *-identity*) test ! -e "$NAS_TEST_CONSUME_DIR/core.nar.gz" ;;
        *-observability*) test ! -e "$NAS_TEST_CONSUME_DIR/identity.nar.gz" ;;
      esac
    fi
    if [[ -n ${NAS_TEST_FAIL_IMPORT:-} && $payload == *"$NAS_TEST_FAIL_IMPORT"* ]]; then
      echo 'import failed' >&2
      exit 43
    fi
    printf 'import:%s\\n' "${payload%%$'\\n'*}" >> "$NAS_TEST_NIX_STORE_LOG"
    ;;
esac
"""


class VmBundleScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self._root = pathlib.Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _run(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=ROOT,
            env=env or os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def _fake_environment(self) -> tuple[dict[str, str], pathlib.Path, pathlib.Path]:
        env = os.environ.copy()
        env["PATH"] = f"{self._root}:{env.get('PATH', '')}"
        nix_log = self._root / "nix.log"
        nix_store_log = self._root / "nix-store.log"
        (self._root / "nix").write_text(FAKE_NIX, encoding="utf-8")
        (self._root / "nix").chmod(0o755)
        (self._root / "nix-store").write_text(FAKE_NIX_STORE, encoding="utf-8")
        (self._root / "nix-store").chmod(0o755)
        env["NAS_TEST_NIX_LOG"] = str(nix_log)
        env["NAS_TEST_NIX_STORE_LOG"] = str(nix_store_log)
        return env, nix_log, nix_store_log

    def test_failing_nix_eval_emits_no_partial_keys_or_key_files(self) -> None:
        env, _, _ = self._fake_environment()
        env["NAS_TEST_FAIL_REF"] = ".#checks.x86_64-linux.nas-vm-encrypted.driver"
        output = self._root / "keys"
        result = self._run("keys", str(output), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "", "do not publish a partial GitHub Actions cache key set")
        self.assertIn("failed to compute bundle key for vm-drivers", result.stderr)
        self.assertFalse(output.exists(), "a failed key evaluation must not write any .key files")

    def test_verify_rejects_duplicate_manifest_paths(self) -> None:
        env, _, _ = self._fake_environment()
        out_dir = self._root / "bundles"
        out_dir.mkdir()
        (out_dir / "bundle-manifest.tsv").write_text(
            "core\t/nix/store/shared\nvm-drivers\t/nix/store/shared\n", encoding="utf-8"
        )
        result = self._run("verify", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate", result.stderr)

    def test_verify_handoff_rejects_missing_and_corrupt_archives(self) -> None:
        env, _, _ = self._fake_environment()
        out_dir = self._root / "handoff"
        out_dir.mkdir()
        for name in EXPECTED_BUNDLES:
            (out_dir / f"{name}.nar.gz").write_bytes(f"archive-{name}\n".encode())
        (out_dir / "bundle-manifest.tsv").write_text(
            "".join(f"{name}\t/nix/store/{name}\n" for name in EXPECTED_BUNDLES), encoding="utf-8"
        )
        files = [out_dir / f"{name}.nar.gz" for name in EXPECTED_BUNDLES] + [out_dir / "bundle-manifest.tsv"]
        checksums = subprocess.run(
            ["sha256sum", *(str(path.name) for path in files)],
            cwd=out_dir,
            text=True,
            capture_output=True,
            check=True,
        )
        (out_dir / "bundle-handoff.sha256").write_text(checksums.stdout, encoding="utf-8")
        result = self._run("verify-handoff", str(out_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr)

        (out_dir / "vm-drivers.nar.gz").unlink()
        result = self._run("verify-handoff", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("archive is missing", result.stderr)

        (out_dir / "vm-drivers.nar.gz").write_bytes(b"restored-but-corrupt\n")
        result = self._run("verify-handoff", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum validation failed", result.stderr)

    def test_verify_partial_handoff_accepts_only_missing_archives(self) -> None:
        env, _, _ = self._fake_environment()
        out_dir = self._root / "partial-handoff"
        out_dir.mkdir()
        (out_dir / "vm-drivers.nar.gz").write_bytes(b"driver-archive\n")
        (out_dir / "bundle-manifest.tsv").write_text("vm-drivers\t/nix/store/driver\n", encoding="utf-8")
        checksums = subprocess.run(
            ["sha256sum", "vm-drivers.nar.gz", "bundle-manifest.tsv"],
            cwd=out_dir,
            text=True,
            capture_output=True,
            check=True,
        )
        (out_dir / "bundle-handoff.partial.sha256").write_text(checksums.stdout, encoding="utf-8")

        result = self._run("verify-partial-handoff", str(out_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr)

        (out_dir / "vm-drivers.nar.gz").write_bytes(b"corrupt\n")
        result = self._run("verify-partial-handoff", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum validation failed", result.stderr)

        (out_dir / "vm-drivers.nar.gz").unlink()
        result = self._run("verify-partial-handoff", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contains no archives", result.stderr)

    def test_import_restores_core_before_application_and_driver_deltas(self) -> None:
        env, _, nix_store_log = self._fake_environment()
        in_dir = self._root / "bundles"
        in_dir.mkdir()
        for name in EXPECTED_BUNDLES:
            with gzip.open(in_dir / f"{name}.nar.gz", "wb") as stream:
                stream.write(f"NAR:{fake_path(name)}\n".encode())

        result = self._run("import", str(in_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        imports = [
            line.removeprefix("import:")
            for line in nix_store_log.read_text(encoding="utf-8").splitlines()
            if line.startswith("import:")
        ]
        self.assertEqual(
            imports,
            [f"NAR:{fake_path(name)}" for name in EXPECTED_BUNDLES],
        )
        self.assertEqual(len(list(in_dir.glob("*.nar.gz"))), len(EXPECTED_BUNDLES))

    def test_import_builds_missing_core_before_restoring_cached_deltas(self) -> None:
        env, nix_log, nix_store_log = self._fake_environment()
        in_dir = self._root / "bundles"
        in_dir.mkdir()
        with gzip.open(in_dir / "identity.nar.gz", "wb") as stream:
            stream.write(f"NAR:{fake_path('identity')}\n".encode())

        result = self._run("import", str(in_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("core bundle archive is unavailable", result.stderr)
        self.assertIn(
            "build --no-link .#packages.x86_64-linux.core",
            nix_log.read_text(encoding="utf-8").splitlines(),
        )
        imports = [
            line.removeprefix("import:")
            for line in nix_store_log.read_text(encoding="utf-8").splitlines()
            if line.startswith("import:")
        ]
        self.assertEqual(imports, [f"NAR:{fake_path('identity')}"])

    def test_import_restores_missing_application_roots_before_cached_driver_delta(self) -> None:
        env, nix_log, nix_store_log = self._fake_environment()
        in_dir = self._root / "bundles"
        in_dir.mkdir()
        for name in ("core", "observability", "vm-drivers"):
            with gzip.open(in_dir / f"{name}.nar.gz", "wb") as stream:
                stream.write(f"NAR:{fake_path(name)}\n".encode())
        # The fake import explicitly rejects a driver delta whose missing base
        # roots have not been built yet, rather than checking only the end log.
        store = self._root / "nix-store"
        source = store.read_text(encoding="utf-8")
        source = source.replace(
            '    payload="$(cat)"',
            """    payload="$(cat)"
    if [[ "$payload" == *-vm-drivers* ]]; then
      grep -Fq 'build --no-link -L .#packages.x86_64-linux.identity .#packages.x86_64-linux.storage' "$NAS_TEST_NIX_LOG"
    fi""",
        )
        store.write_text(source, encoding="utf-8")
        result = self._run("import", str(in_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertEqual(
            nix_log.read_text(encoding="utf-8").splitlines(),
            ["build --no-link -L .#packages.x86_64-linux.identity .#packages.x86_64-linux.storage"],
        )
        self.assertIn(f"import:NAR:{fake_path('vm-drivers')}", nix_store_log.read_text(encoding="utf-8"))

    def test_consuming_import_releases_each_verified_bundle_before_the_next(self) -> None:
        env, nix_log, _ = self._fake_environment()
        directory = self._root / "handoff"
        saved = self._run("save", str(directory), env=env)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        env["NAS_TEST_CONSUME_DIR"] = str(directory)
        result = self._run("import", str(directory), "--consume", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(directory.glob("*.nar.gz")), [])
        calls = nix_log.read_text().splitlines()
        for name in EXPECTED_BUNDLES:
            self.assertTrue(any(call.startswith("path-info ") and fake_path(name) in call for call in calls))
        self.assertTrue((directory / "bundle-manifest.tsv").exists())

    def test_consuming_import_retains_unverified_transport(self) -> None:
        for failure in ("checksum", "import", "path-info"):
            with self.subTest(failure=failure):
                env, _, _ = self._fake_environment()
                directory = self._root / failure
                saved = self._run("save", str(directory), env=env)
                self.assertEqual(saved.returncode, 0, saved.stderr)
                if failure == "checksum":
                    (directory / "core.nar.gz").write_bytes(b"corrupt")
                elif failure == "import":
                    env["NAS_TEST_FAIL_IMPORT"] = "core"
                else:
                    env["NAS_TEST_FAIL_PATH_INFO"] = "1"
                result = self._run("import", str(directory), "--consume", env=env)
                self.assertNotEqual(result.returncode, 0)
                diagnostic = {
                    "checksum": "checksum validation failed",
                    "import": "import failed",
                    "path-info": "promised store path is missing",
                }[failure]
                self.assertIn(diagnostic, result.stderr)
                self.assertTrue((directory / "core.nar.gz").exists())
                self.assertTrue((directory / "vm-drivers.nar.gz").exists())

    def test_consuming_import_keeps_failed_later_bundle_after_releasing_verified_core(self) -> None:
        env, _, _ = self._fake_environment()
        directory = self._root / "handoff"
        saved = self._run("save", str(directory), env=env)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        env["NAS_TEST_FAIL_IMPORT"] = "identity"
        result = self._run("import", str(directory), "--consume", env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("import failed", result.stderr)
        self.assertFalse((directory / "core.nar.gz").exists())
        for name in EXPECTED_BUNDLES[1:]:
            self.assertTrue((directory / f"{name}.nar.gz").exists())

    def test_manifest_reconstruction_fails_closed_when_an_evaluation_fails(self) -> None:
        env, _, _ = self._fake_environment()
        env["NAS_TEST_FAIL_EVAL"] = "observability"
        out_dir = self._root / "bundles"
        out_dir.mkdir()
        for name in EXPECTED_BUNDLES:
            with gzip.open(out_dir / f"{name}.nar.gz", "wb") as stream:
                stream.write(f"existing-{name}\n".encode())

        result = self._run("save-missing", str(out_dir), env=env)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("evaluation failed", result.stderr)
        self.assertFalse((out_dir / "bundle-manifest.tsv").exists())
        self.assertFalse((out_dir / "bundle-handoff.sha256").exists())

        # A retry with working evaluation must still reconstruct the complete
        # manifest instead of trusting partial state from the failed run.
        env.pop("NAS_TEST_FAIL_EVAL")
        result = self._run("save-missing", str(out_dir), env=env)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        manifest = (out_dir / "bundle-manifest.tsv").read_text(encoding="utf-8")
        self.assertIn(f"observability\t{fake_path('observability')}", manifest)
        self.assertTrue((out_dir / "bundle-handoff.sha256").is_file())

    def test_import_requires_a_directory_argument(self) -> None:
        result = self._run("import")
        self.assertEqual(result.returncode, 1)
        self.assertIn("import requires exactly one directory", result.stderr)


if __name__ == "__main__":
    unittest.main()
