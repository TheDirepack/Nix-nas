"""Go module tooling: the vendorHash calculator and the Nix packaging pin."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_vendor_hash():
    spec = importlib.util.spec_from_file_location("go_vendor_hash", ROOT / "scripts/go-vendor-hash.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GoToolingTests(unittest.TestCase):
    def test_installed_command_help_and_unknown_option_contract(self) -> None:
        for command in ("nas-keepass-setup", "nas-unlock-api"):
            executable = binary(command)
            for argument, status in (("--help", 0), ("--fuzz-unknown-option", 2)):
                with self.subTest(command=command, argument=argument):
                    result = subprocess.run(
                        [executable, argument],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                    self.assertIn("usage", (result.stdout + result.stderr).lower())

    def test_panicking_path_constructors_take_only_valid_literals(self) -> None:
        # A Must constructor stops the program on bad input, so input must never reach one.
        valid = {
            "Abs": r"/|(?:/[\w@+-][\w.@+-]*)+",
            "Name": r"[\w@+-][\w.@+-]*",
            "Unit": r"[\w@-][\w.@-]*\.(?:service|socket|target|timer|path|mount)",
            "Account": r"[a-z_][a-z0-9_-]{0,31}",
        }
        calls = 0
        for source in sorted((ROOT / "go").rglob("*.go")):
            if source.name.endswith("_test.go") or source.parent.name == "syspath":
                continue
            for use in re.finditer(r"\bsyspath\.Must(\w+)(\(\"([^\"\\]*)\"\))?", source.read_text(encoding="utf-8")):
                with self.subTest(source=source.name, use=use.group(0)):
                    self.assertIsNotNone(use.group(2), "argument is not a plain string literal")
                    self.assertRegex(use.group(3), rf"\A(?:{valid[use.group(1)]})\Z")
                calls += 1
        self.assertGreater(calls, 0)

    def test_nar_hash_matches_nix_hash_for_files_executables_symlinks_and_directories(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tree = pathlib.Path(raw) / "tree"
            (tree / "d").mkdir(parents=True)
            (tree / "a").write_text("x", encoding="utf-8")
            (tree / "b").write_text("#!/bin/sh\n", encoding="utf-8")
            (tree / "a").chmod(0o644)
            (tree / "b").chmod(0o755)
            (tree / "c").symlink_to("a")
            (tree / "d/e").write_text("nested\n", encoding="utf-8")
            (tree / "d/e").chmod(0o644)
            # Reference value from `nix-hash --type sha256 --sri`.
            self.assertEqual(load_vendor_hash().nar_sri(tree), "sha256-lnFXrlb4WW4VrV7D3Wg1RRMqFd6ZC1bmlzSGIc/FmTs=")

    def test_nix_packaging_pins_a_vendor_hash_and_the_go_entry_points(self) -> None:
        nix = (ROOT / "modules/nas/internal/secret-tools.nix").read_text(encoding="utf-8")
        self.assertRegex(nix, r'vendorHash = "sha256-[A-Za-z0-9+/]{43}=";')
        accounts = (ROOT / "modules/nas/internal/account-tools.nix").read_text(encoding="utf-8")
        for command in sorted(os.listdir(ROOT / "go/cmd")):
            self.assertIn(f'"cmd/{command}"', nix + accounts)
        self.assertIn("nasCockpitDispatch = buildNasGoModule", accounts)
        self.assertIn("main.workerPath=${nasPythonApplication}/libexec/nas-cockpit-api-worker", accounts)
        self.assertIn('exec ${nasCockpitApiScript} "$@"', accounts)

    def test_apply_worker_has_a_dedicated_command_search_path(self) -> None:
        modules = ROOT / "modules/nas"
        tools = (modules / "internal/secret-tools.nix").read_text(encoding="utf-8")
        worker_package = tools.split('nasV2ApplyWorker = pkgs.runCommand "nas-v2-apply-worker-bin"', 1)[1].split(
            "'';", 1
        )[0]
        self.assertEqual(re.findall(r'"\$out/bin/([^"]+)"', worker_package), ["nas-v2-apply-worker"])
        wrappers = (modules / "internal/account-tools.nix").read_text(encoding="utf-8")
        self.assertIn("(lib.makeBinPath [ nasV2ApplyWorker ])", wrappers)
        reconcile = (modules / "config/managed-services.nix").read_text(encoding="utf-8")
        self.assertIn("path = [ nasInternal.nasV2ApplyWorker pkgs.nvidia-container-toolkit ];", reconcile)

    def test_go_module_targets_the_pinned_nix_toolchain(self) -> None:
        mod = (ROOT / "go/go.mod").read_text(encoding="utf-8")
        language = re.search(r"^go (\d+)\.(\d+)", mod, re.MULTILINE)
        assert language is not None
        self.assertLessEqual((int(language.group(1)), int(language.group(2))), (1, 26))
        toolchain = re.search(r"(?m)^toolchain go(1\.27\.\d+)$", mod)
        assert toolchain is not None
        pin = (ROOT / "go/toolchain.nix").read_text(encoding="utf-8")
        self.assertIn(f'version = "{toolchain.group(1)}";', pin)
        self.assertIn("dontBuild = true;", pin)
        self.assertNotIn("GOROOT_BOOTSTRAP", pin)
        self.assertNotIn("./make.bash", pin)
        self.assertIn("https://go.dev/dl/go", pin)
        self.assertRegex(pin, r'linux-amd64 = "[a-f0-9]{64}";')
        self.assertIn("doInstallCheck = true;", pin)
        self.assertIn("CGO_ENABLED=0", pin)

    def test_gobra_runs_a_digest_pinned_image_over_opted_in_packages(self) -> None:
        script = (ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8")
        self.assertRegex(script, r'image="ghcr\.io/viperproject/gobra:v[0-9.]+@sha256:[a-f0-9]{64}"')
        self.assertIn("--network=none", script)
        self.assertIn('-v "$PWD:/src:ro"', script)
        ci = (ROOT / "scripts/ci-qualification.sh").read_text(encoding="utf-8")
        self.assertIn("./scripts/gobra-check.sh", ci)

        go = ROOT / "go"
        module = json.loads((go / "gobra-mod.json").read_text(encoding="utf-8"))["default_job_cfg"]
        go_module = re.search(r"(?m)^module (\S+)$", (go / "go.mod").read_text(encoding="utf-8"))
        assert go_module is not None
        self.assertEqual(module["module"], go_module.group(1))
        self.assertGreater(module["assert_timeout"], 0)
        for include in module["includes"]:
            self.assertTrue((go / include).is_dir(), include)
        jobs = [path.parent for path in go.rglob("gobra.json") if "verification" not in path.parts]
        self.assertIn(go / "internal/hardening", jobs)
        self.assertIn(go / "internal/syspath", jobs)
        self.assertIn(go / "internal/hostfs", jobs)
        for job in jobs:
            with self.subTest(package=job.relative_to(go).as_posix()):
                self.assertTrue(any(job.glob("*.go")), "gobra.json must sit in a Go package directory")

    def test_v2_gobra_coverage_and_negative_controls_are_scheduled(self) -> None:
        minimum_files = {
            "cmd/nas-v2": {"comparison.go", "cleanup.go", "exec_runner.go"},
            "internal/v2apply": {"bundle.go", "files.go", "roots.go"},
            "internal/v2request": {
                "blueprint.go", "cockpit.go", "directive.go", "firewall.go", "install.go",
                "limits.go", "placeholder.go", "publication.go", "rollback.go", "session.go", "systemd.go",
            },
        }
        go = ROOT / "go"
        for package, files in minimum_files.items():
            with self.subTest(package=package):
                directory = go / package
                config = json.loads((directory / "gobra.json").read_text(encoding="utf-8"))
                for filename in files:
                    source = (directory / filename).read_text(encoding="utf-8")
                    if config.get("only_files_with_header"):
                        self.assertRegex(source, r"(?m)^// \+gobra$")
                self.assertNotIn("input_files", config, "an input file filter can silently narrow proof coverage")
                self.assertNotIn("exclude", config, "an exclusion can silently narrow proof coverage")
        request_config = json.loads((go / "internal/v2request/gobra.json").read_text(encoding="utf-8"))
        self.assertTrue(request_config.get("check_consistency"))

        units = subprocess.run(
            [ROOT / "scripts/gobra-check.sh", "--list-shard", "0/1"],
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        for package in minimum_files:
            self.assertIn(f"baseline {package}", units)
            self.assertIn(f"negative {package}", units)

        script = (ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8")
        required = {
            "cmd/nas-v2": {
                "a < b ==> result == -1", "order[j] == 0",
                "0 < available && available < size ==> n == available",
                "*result == nil ==> old(*result) == nil", 'd.Command[0] != "/"',
                "syspath.CleanSpec(*d.WorkingDirectory)",
            },
            "internal/v2apply": {
                "!(req.Unpublished && len(req.Remove) > 0)", "file.Mode == file.Mode.Perm()",
                "!unpublished", "!(unpublished && e.remove)", 'res != "/"',
                "relative[0] != '/'", "!strict || gid >= 0",
            },
            "internal/v2request": {
                "valid ==> 1 <= len(value) && len(value) <= 48", "allowed == (claimed && persisted)",
                "claimed == (!recordExists || (state == RollbackArmed && commandMatches))",
                'matches == (compiled != "" && compiled == observed)',
                "decision == NodeAccepted ==> next == remaining-1", 'permitted == (r.Service == "cockpit"',
                "owned ==> len(name) == 16", "owned ==> 4 <= len(slug)", "value[i] != 13) ==> safe",
                "RequestPlaceholderAt(value, j)", "allowed ==> len(value) >= 1 && value[0] != '-'",
                "unpublished && !remove ==> operation == LinkNewProjection",
            },
        }
        for package, assertions in required.items():
            if package == "internal/v2request":
                block = script.split('  check_mutation session ', 1)[1].split('  for file in ', 1)[0]
                lines = ["  check_mutation session " + block.splitlines()[0], *block.splitlines()[1:]]
            else:
                block = script.split(f'  if [[ "$negative_job" == {package} ]]; then\n', 1)[1].split('    exit "$failed"', 1)[0]
                lines = block.splitlines()
            calls = [line.strip() for line in lines if line.strip().startswith("check_mutation ")]
            for assertion in assertions:
                with self.subTest(package=package, assertion=assertion):
                    self.assertTrue(any(assertion in call for call in calls), assertion)

    def test_ci_shards_run_every_proof_and_negative_control_once(self) -> None:
        go = ROOT / "go"
        script = (ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8")
        declared = re.search(r"negative_packages=\((.*?)\)", script, re.S)
        assert declared is not None
        controls = {name for name in declared.group(1).split() if (go / name / "gobra.json").exists()}
        jobs = {
            path.parent.relative_to(go).as_posix()
            for path in go.rglob("gobra.json")
            if "verification" not in path.relative_to(go).parts
        }
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        matrix = re.search(r"(?m)^        shard: \[([0-9, ]+)\]$", workflow)
        assert matrix is not None
        shards = [int(index) for index in matrix.group(1).split(",")]
        self.assertEqual(shards, list(range(len(shards))))
        units: list[str] = []
        for index in shards:
            units += subprocess.run(
                [ROOT / "scripts/gobra-check.sh", "--list-shard", f"{index}/{len(shards)}"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.splitlines()
        expected = {f"baseline {job}" for job in jobs} | {f"negative {name}" for name in controls}
        self.assertEqual(sorted(units), sorted(expected))
        self.assertIn('timeout --kill-after=30 "$proof_timeout"', script)


if __name__ == "__main__":
    unittest.main()
