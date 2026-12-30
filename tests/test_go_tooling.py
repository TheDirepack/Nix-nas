"""Go module tooling: the vendorHash calculator and the Nix packaging pin."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

from tests.go_binaries import SCHEMA_DIGEST, binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def proof_jobs() -> set[str]:
    go = ROOT / "go"
    return {job.parent.relative_to(go).as_posix() for job in go.glob("*/*/gobra.json")}


class GoToolingTests(unittest.TestCase):
    def test_coverage_suites_exist(self) -> None:
        source = (ROOT / "scripts/go-coverage.py").read_text(encoding="utf-8")
        suites = re.findall(r'"tests\.(\w+)"', source)
        self.assertTrue(suites)
        self.assertEqual([name for name in suites if not (ROOT / f"tests/{name}.py").is_file()], [])

    def test_installed_command_help_and_unknown_option_contract(self) -> None:
        for command in ("nas-unlock-api", "nas-setup-storage"):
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
            "Abs": r"/|(?:/(?!\.{1,2}(?:/|\Z))[\w.@+-]+)+",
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
            self.assertEqual(
                load_script("go-vendor-hash").nar_sri(tree), "sha256-lnFXrlb4WW4VrV7D3Wg1RRMqFd6ZC1bmlzSGIc/FmTs="
            )

    def test_nix_packaging_pins_a_vendor_hash_and_the_go_entry_points(self) -> None:
        nix = (ROOT / "modules/nas/internal/secret-tools.nix").read_text(encoding="utf-8")
        self.assertRegex(nix, r'vendorHash = "sha256-[A-Za-z0-9+/]{43}=";')
        accounts = (ROOT / "modules/nas/internal/account-tools.nix").read_text(encoding="utf-8")
        maintenance = (ROOT / "modules/nas/internal/maintenance-tools.nix").read_text(encoding="utf-8")
        installer = (ROOT / "modules/installer/image.nix").read_text(encoding="utf-8")
        for command in sorted(os.listdir(ROOT / "go/cmd")):
            self.assertIn(f'"cmd/{command}"', nix + accounts + maintenance + installer)
        self.assertIn("nasCockpitDispatch = buildNasGoModule", accounts)
        self.assertNotIn("main.workerPath", accounts)
        self.assertNotIn("nas-cockpit-api-worker", accounts)
        self.assertIn("program = nasCockpitApiScript;", accounts)

    def test_the_refresh_takes_the_checksums_of_the_pinned_compiler(self) -> None:
        script = load_script("refresh-nix-hashes")
        text = f'version = "1.2.3";\nlinux-amd64 = "{"0" * 64}";\nlinux-arm64 = "{"0" * 64}";\n'

        def release(version: str, digit: str) -> dict:
            archives = [
                {"os": "linux", "arch": arch, "kind": "archive", "sha256": digit * 63 + end}
                for arch, end in (("amd64", "a"), ("arm64", "b"))
            ]
            return {
                "version": version,
                "files": [*archives, {"os": "", "arch": "", "kind": "source", "sha256": "f" * 64}],
            }

        self.assertEqual(
            script.toolchain(text, [release("go1.2.4", "2"), release("go1.2.3", "1")]),
            f'version = "1.2.3";\nlinux-amd64 = "{"1" * 63}a";\nlinux-arm64 = "{"1" * 63}b";\n',
        )
        with self.assertRaises(KeyError):
            script.toolchain(text, [release("go1.2.4", "2")])
        with self.assertRaises(SystemExit):
            script.replace("hash hash", "(hash)", "new")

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
        self.assertIn(go / "internal/nativerule", jobs)
        self.assertIn(go / "internal/hardening", jobs)
        self.assertIn(go / "internal/syspath", jobs)
        self.assertIn(go / "internal/hostfs", jobs)
        for job in jobs:
            with self.subTest(package=job.relative_to(go).as_posix()):
                self.assertTrue(any(job.glob("*.go")), "gobra.json must sit in a Go package directory")

    def test_gobra_runtime_selection_and_config(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            log = directory / "calls"
            for name in ("gobra", "docker"):
                executable = directory / name
                executable.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$(basename "$0") $*|${JAVA_TOOL_OPTIONS-}" >> "$GOBRA_TEST_LOG"\n',
                    encoding="utf-8",
                )
                executable.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.defpath}", "GOBRA_TEST_LOG": str(log)}
            env.pop("NAS_GOBRA_RUNTIME", None)
            env["JAVA_TOOL_OPTIONS"] = "-Dexample=present"
            command = [ROOT / "scripts/gobra-check.sh", "internal/hardening"]
            subprocess.run(command, env=env, check=True, capture_output=True, text=True)
            self.assertEqual(
                log.read_text().strip(), f"gobra --config {ROOT}/go/internal/hardening|-Dexample=present -Xss128m"
            )
            log.unlink()
            subprocess.run(
                command, env={**env, "NAS_GOBRA_RUNTIME": "docker"}, check=True, capture_output=True, text=True
            )
            inspect, call = log.read_text().splitlines()
            self.assertTrue(inspect.startswith("docker image inspect "), inspect)
            self.assertTrue(call.startswith("docker run "), call)
            self.assertIn("--network=none", call)
            self.assertIn("--config /src/internal/hardening", call)
            log.unlink()
            subprocess.run(
                command, env={**env, "NAS_GOBRA_RUNTIME": "native"}, check=True, capture_output=True, text=True
            )
            self.assertTrue(log.read_text().startswith("gobra --config "))
            for runtime in ("native", "invalid"):
                result = subprocess.run(
                    command,
                    env={**env, "PATH": os.defpath, "NAS_GOBRA_RUNTIME": runtime},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("not available" if runtime == "native" else "invalid NAS_GOBRA_RUNTIME", result.stderr)

    def test_go_packages_import_only_their_layer(self) -> None:
        boundary = load_script("check-architecture-boundary")
        self.assertEqual(boundary.layering(), [])
        for package, imported, allowed in (
            ("internal/claimrule", "os", False),
            ("internal/claimrule", "internal/statefile", False),
            ("internal/claimrule", "internal/routerule", True),
            ("internal/podman", "internal/systemd", False),
            ("internal/caddy", "internal/editor", False),
            ("internal/podman", "internal/appsource", True),
            ("internal/unitplan", "internal/podman", False),
            ("internal/reconcile", "internal/apply", False),
            ("internal/apply", "internal/projection", True),
            ("internal/nassetup", "cmd/nas-v2", False),
        ):
            with self.subTest(package=package, imported=imported):
                self.assertEqual(boundary.layer_fault(package, imported) == "", allowed)

    def test_nas_v2_accepts_only_the_schema_of_its_build(self) -> None:
        self.assertIn(f'"-X {SCHEMA_DIGEST}=', (ROOT / "modules/nas/internal/secret-tools.nix").read_text())
        schema = (ROOT / "schemas/managed-services-v3.schema.json").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as raw:
            changed = pathlib.Path(raw) / "schema.json"
            for text, status in ((schema, 0), (schema + "\n", 2)):
                changed.write_text(text, encoding="utf-8")
                result = subprocess.run(
                    [binary("nas-v2"), "validate", "--no-platform", "--schema", changed],
                    env={"NAS_V2_SPEC": str(ROOT / "spec/managed-services/examples/minimal.yaml")},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual("differs from the installed schema" in result.stderr, status != 0, result.stderr)

    def test_v2_gobra_jobs_cover_their_files(self) -> None:
        minimum_files = {
            "internal/statefile": {"cleanup.go"},
            "internal/rootedfs": {"rootedfs.go"},
            "internal/applyrule": {
                "claim.go",
                "edit.go",
                "guard.go",
                "name.go",
                "publication.go",
                "restore.go",
                "rollback.go",
                "state.go",
                "units.go",
            },
            "internal/inputrule": {"authority.go", "limits.go"},
            "internal/nativerule": {
                "blueprint.go",
                "directive.go",
                "firewall.go",
                "placeholder.go",
                "session.go",
                "systemd.go",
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

    def test_partial_gobra_jobs_keep_their_expected_files(self) -> None:
        go = ROOT / "go"
        expected = {
            "cmd/nas-unlock-api": {"main.go", "policy.go"},
            "internal/statefile": {"cleanup.go"},
            "internal/hardening": {"peer.go", "process.go"},
            "internal/healthrule": {"credential.go", "healthrule.go", "unit.go"},
            "internal/cockpitapi": {"auth.go", "ids.go", "surrogates.go"},
        }
        selected = {}
        for job in sorted(go.glob("*/*/gobra.json")):
            config = json.loads(job.read_text(encoding="utf-8"))
            if not config.get("only_files_with_header"):
                continue
            package = job.parent.relative_to(go).as_posix()
            self.assertNotIn("input_files", config, package)
            self.assertNotIn("exclude", config, package)
            selected[package] = {
                source.name
                for source in job.parent.glob("*.go")
                if not source.name.endswith("_test.go")
                and re.search(r"(?m)^// \+gobra$", source.read_text(encoding="utf-8"))
            }
        self.assertEqual(selected, expected)

    def test_gobra_jobs_keep_consistency_checking_enabled(self) -> None:
        go = ROOT / "go"
        module = json.loads((go / "gobra-mod.json").read_text(encoding="utf-8"))
        self.assertIs(module["default_job_cfg"]["check_consistency"], True)
        # The pinned verifier reports "Local variable ... not found" for a
        # deferred call that returns a value.
        disabled = {
            job.parent.relative_to(go).as_posix()
            for job in go.glob("*/*/gobra.json")
            if json.loads(job.read_text(encoding="utf-8")).get("check_consistency", True) is not True
        }
        self.assertEqual(
            disabled,
            {
                "internal/diskcheck",
                "internal/hostfs",
                "internal/secret",
                "internal/stateio",
                "internal/storagelife",
            },
        )

    def test_packages_that_a_proof_reads_avoid_the_words_of_gobra(self) -> None:
        """Gobra parses every imported package, and fails minutes later on a name that is a keyword of its own."""
        go = ROOT / "go"
        module = "github.com/TheDirepack/Nix-nas/go/"
        load = load_script("gobra-key").sources
        words = (
            r"\b(?:old|before|pure|ghost|pred|fold|unfold|acc|requires|ensures|assert|assume|inhale|exhale"
            r"|forall|exists)\b"
        )
        # A partial job reads only the files with the header, also of the packages that it imports.
        waiting = [(job, bool(self.job_config(job).get("only_files_with_header"))) for job in sorted(proof_jobs())]
        seen, clashes = set(waiting), set()
        while waiting:
            package, partial = waiting.pop()
            for path in load(go / package, partial):
                text = path.read_text(encoding="utf-8")
                for name in re.findall(rf'(?m)^\s*(?:\w+ )?"{re.escape(module)}([^"]+)"$', text):
                    if (name, partial) not in seen:
                        seen.add((name, partial))
                        waiting.append((name, partial))
                if path.suffix == ".go":
                    code = re.sub(
                        r"""`[^`]*`|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\])+'|/\*.*?\*/|//[^\n]*""", "", text, flags=re.S
                    )
                    clashes.update(f"{path.relative_to(go)}: {word}" for word in re.findall(words, code))
        self.assertEqual(sorted(clashes), [])

    @staticmethod
    def job_config(job: str) -> dict:
        return json.loads((ROOT / "go" / job / "gobra.json").read_text(encoding="utf-8"))

    def test_every_trusted_function_is_in_the_register(self) -> None:
        go = ROOT / "go"
        text = (ROOT / "docs/development/gobra-requirements.md").read_text(encoding="utf-8")
        section = text[text.index("### 4.4 Trusted functions") : text.index("## 5. Rules for implementers")]
        rows = re.findall(r"(?m)^\| `((?:cmd|internal)/\S+)` \| ([^|]+) \| [^|]+ \| [^|]+ \| [^|]+ \|$", section)
        listed = sorted((package, name) for package, names in rows for name in re.findall(r"`(\w+)`", names))
        self.assertEqual(len(rows), section.count("\n| `"), "every row needs all of its columns")
        trusted = []
        for directory in ("cmd", "internal"):
            for path in (go / directory).rglob("*.go"):
                lines = path.read_text(encoding="utf-8").splitlines()
                for number, line in enumerate(lines):
                    if re.fullmatch(r"\s*//\s*@\s*trusted\s*", line):
                        name = next(filter(None, (re.match(r"func (?:\(.*?\) )?(\w+)", x) for x in lines[number:])))
                        trusted.append((path.parent.relative_to(go).as_posix(), name.group(1)))
        self.assertEqual(listed, sorted(trusted))

    def test_every_unproved_assumption_is_listed(self) -> None:
        # Section 4.3 of docs/development/gobra-requirements.md gives the reason
        # for each. A higher count adds something the proofs take on trust.
        expected = {
            "internal/cmdexec/cmdexec.go": 20,
            "internal/keepass/keepass.go": 8,
            "internal/stateio/authority.go": 1,
            "internal/syspath/syspath.go": 3,
            "verification/stubs-unlock/net/ip.gobra": 1,
            "verification/stubs/errors/errors.gobra": 1,
            "verification/stubs/strconv/itoa.gobra": 1,
        }
        go = ROOT / "go"
        escape = re.compile(r"(?m)^\s*(?://\s*@\s*|/\*@\s*)?(?:ghost\s+)?(?:trusted\s*$|assume\s|inhale\s)")
        listed = re.compile(r"(?m)^\s*//\s*@\s*trusted\s*$")
        # A ghost function without a body is an axiom: the information-flow
        # proofs use it to declare a value public. Every use counts as well.
        axiom = re.compile(r"(?m)^\s*//\s*@\s*(?:ghost\s+)?func\s+(?:\([^)]*\)\s*)?(\w+)\([^{\n]*$")

        def assumptions(path: pathlib.Path) -> int:
            text = path.read_text(encoding="utf-8")
            names = set(axiom.findall(text)) if path.suffix == ".go" else set()
            uses = sum(len(re.findall(rf"(?m)^\s*//\s*@\s*{name}\(", text)) for name in names)
            return len(escape.findall(text)) - len(listed.findall(text)) + len(names) + uses

        found = {
            path.relative_to(go).as_posix(): count
            for directory in ("cmd", "internal", "verification")
            for path in (go / directory).rglob("*")
            if path.suffix in {".go", ".gobra"} and not path.name.endswith("_test.go")
            if (count := assumptions(path))
        }
        self.assertEqual(found, expected)

    def test_no_annotation_is_skipped_by_a_partial_job(self) -> None:
        go = ROOT / "go"
        for job in go.glob("*/*/gobra.json"):
            if not json.loads(job.read_text(encoding="utf-8")).get("only_files_with_header"):
                continue
            for source in job.parent.glob("*.go"):
                text = source.read_text(encoding="utf-8")
                if source.name.endswith("_test.go") or re.search(r"(?m)^// \+gobra$", text):
                    continue
                self.assertNotRegex(text, r"(?m)^\s*(?://\s*@|/\*@)", f"{source}: Gobra never reads this annotation")

    def test_input_is_admitted_by_proven_grammars_not_regular_expressions(self) -> None:
        # The listed files rewrite or locate text whose result is validated afterwards.
        transformations = {
            "internal/identity/syncthing_key.go",
            "internal/nascommon/systemd.go",
        }
        go = ROOT / "go"
        found = {
            path.relative_to(go).as_posix()
            for directory in ("cmd", "internal")
            for path in (go / directory).rglob("*.go")
            if not path.name.endswith("_test.go")
            and re.search(r"regexp\.(Must)?(Compile|Match)", path.read_text(encoding="utf-8"))
        }
        self.assertEqual(found, transformations, "admit new input with internal/inputrule")

    def test_ci_shards_run_every_proof_once(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        matrix = re.search(r"(?m)^        shard: \[([0-9, ]+)\]$", workflow)
        assert matrix is not None
        shards = [int(index) for index in matrix.group(1).split(",")]
        self.assertEqual(shards, list(range(len(shards))))
        packages: list[str] = []
        for index in shards:
            packages += subprocess.run(
                [ROOT / "scripts/gobra-check.sh", "--list-shard", f"{index}/{len(shards)}"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.splitlines()
        self.assertEqual(sorted(packages), sorted(proof_jobs()))

    def test_ci_shard_fails_when_discovery_or_ordering_is_incomplete(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        for failure, message in (
            ("discovery", "could not discover proof jobs"),
            ("ordering", "could not order the proofs"),
            ("truncated", "shard plan omitted packages"),
        ):
            with self.subTest(failure=failure):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        """
                        sort() {
                          if [[ $# == 0 && "$GOBRA_TEST_FAILURE" == discovery ]]; then return 1; fi
                          if [[ $# != 0 ]]; then
                            case "$GOBRA_TEST_FAILURE" in
                              ordering) return 1 ;;
                              truncated) command sort "$@" | sed '$d'; return ;;
                            esac
                          fi
                          command sort "$@"
                        }
                        export -f sort
                        exec "$1" --shard 0/6
                        """,
                        "test",
                        str(script),
                    ],
                    env={**os.environ, "GOBRA_TEST_FAILURE": failure},
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)

    def test_shard_reports_what_it_proved_replayed_or_failed(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        packages = subprocess.run(
            [script, "--list-shard", "0/1"], check=True, capture_output=True, text=True
        ).stdout.splitlines()
        shard = f"{packages.index('internal/hardening')}/{len(packages)}"
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            log, cache, report = directory / "calls", directory / "cache", directory / "report"
            fake = directory / "gobra"
            fake.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$*" >> "$GOBRA_TEST_LOG"\nexit "$GOBRA_TEST_EXIT"\n', encoding="utf-8"
            )
            fake.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{directory}:{os.defpath}",
                "GOBRA_TEST_LOG": str(log),
                "NAS_GOBRA_RUNTIME": "native",
                "GOBRA_TEST_EXIT": "0",
                "NAS_GOBRA_CACHE_DIR": str(cache),
                "NAS_GOBRA_REPORT": str(report),
            }

            def run(expected: str, status: int = 0) -> tuple[str, str]:
                result = subprocess.run(
                    [script, "--shard", shard], env=env, check=False, capture_output=True, text=True
                )
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                (line,) = report.read_text(encoding="utf-8").splitlines()
                package, outcome, seconds, key, origin = line.split("\t")
                self.assertEqual((package, outcome), ("internal/hardening", expected))
                self.assertRegex(seconds, r"^\d+$")
                self.assertRegex(origin, r"^[0-9TZ:-]+ run (\d+|local)$")
                self.assertIn(f"internal/hardening {expected}", result.stdout)
                return key, origin

            key, origin = run("proved")
            self.assertEqual([path.name for path in cache.iterdir()], [key])
            self.assertEqual(len(log.read_text().splitlines()), 1)
            (cache / key).write_text("7 2026-01-01T00:00Z run 42\n", encoding="utf-8")
            self.assertEqual(run("cached"), (key, "2026-01-01T00:00Z run 42"))
            self.assertEqual(len(log.read_text().splitlines()), 1, "a replayed proof must not invoke the verifier")
            (cache / key).unlink()
            env["GOBRA_TEST_EXIT"] = "1"
            self.assertEqual(run("failed", 1)[0], key)
            self.assertEqual(list(cache.iterdir()), [], "a failed proof must not be remembered")

    def test_weights_name_real_packages_and_enter_no_key(self) -> None:
        weights = (ROOT / "scripts/gobra-weights").read_text(encoding="utf-8").splitlines()
        packages = proof_jobs()
        for line in weights:
            self.assertRegex(line, r"^\S+ [1-9][0-9]*$")
            self.assertIn(line.rpartition(" ")[0], packages)
        self.assertEqual(weights, sorted(set(weights)))
        self.assertNotIn("weights", (ROOT / "scripts/gobra-key.py").read_text(encoding="utf-8"))

    def test_proof_cache_key_tracks_every_verifier_input(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tree = pathlib.Path(raw) / "go"
            subprocess.run(["cp", "-R", str(ROOT / "go"), str(tree)], check=True)

            def key(verifier: str = "pinned") -> str:
                command = [sys.executable, "-I", ROOT / "scripts/gobra-key.py", "cmd/nas-setup-storage", verifier]
                return subprocess.run(command, cwd=tree, check=True, capture_output=True, text=True).stdout.strip()

            def edit(name: str, old: str, new: str) -> None:
                path = tree / name
                text = path.read_text(encoding="utf-8")
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1), encoding="utf-8")

            original = key()
            self.assertRegex(original, r"^[0-9a-f]{64}$")
            self.assertNotEqual(original, key(verifier="other"))

            # The verifier reads neither tests, comments, unrelated packages and
            # stubs, nor the bodies behind an imported contract.
            function = "package setuprule\n\n// @ ensures res == 1\nfunc zz() (res int) {\n\treturn 1\n}\n"
            imported = "internal/setuprule/zz.go"
            (tree / imported).write_text(function, encoding="utf-8")
            self.assertNotEqual(original, key())
            original = key()
            (tree / "internal/setuprule/zz_test.go").write_text("package setuprule\n", encoding="utf-8")
            (tree / "internal/appspec/zz.go").write_text("package appspec\n", encoding="utf-8")
            (tree / "verification/stubs/zz").mkdir()
            (tree / "verification/stubs/zz/zz.gobra").write_text("package zz\n", encoding="utf-8")
            edit(imported, "package setuprule\n", "// A comment.\npackage setuprule\n")
            edit(imported, "\treturn 1\n", "\tres = 1\n\treturn res\n")
            self.assertEqual(original, key())

            for name, old, new in (
                (imported, "res == 1", "res == 2"),
                (imported, "func zz() (res int)", "func zz(n int) (res int)"),
                (imported, "// @ ensures", "// @ pure\n// @ ensures"),
                # The body of a pure function is a part of its contract.
                (imported, "\tres = 1\n", ""),
                ("gobra-mod.json", '"project_root": "."', '"project_root": "./"'),
                ("verification/stubs/errors/errors.gobra", "package errors", "package errors\nconst zz = 1"),
                ("cmd/nas-setup-storage/main.go", "return ", "return  "),
            ):
                with self.subTest(name=name, new=new):
                    edit(name, old, new)
                    self.assertNotEqual(original, key())
                    original = key()

            for name, text in (
                ("zz.go", "package main\nimport _ `github.com/TheDirepack/Nix-nas/go/internal/appspec`\n"),
                ("zz.gobra", 'package main\nimport "github.com/TheDirepack/Nix-nas/go/internal/appspec"\n'),
                ("zz.gobra", 'package main\nimport "zz"\n'),
            ):
                with self.subTest(name=name, text=text):
                    local = tree / "cmd/nas-setup-storage" / name
                    local.write_text(text, encoding="utf-8")
                    original = key()
                    dependency = (
                        "verification/stubs/zz/zz.gobra" if text.endswith('"zz"\n') else "internal/appspec/zz.go"
                    )
                    with (tree / dependency).open("a", encoding="utf-8") as file:
                        file.write("const added = 1\n")
                    self.assertNotEqual(original, key(), "an import enters the cache key")
                    local.unlink()

    def test_collected_shards_must_prove_every_package(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            fake = directory / "gobra"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.defpath}", "NAS_GOBRA_RUNTIME": "native"}
            verifier = hashlib.sha256(fake.read_bytes()).hexdigest()
            rows = []
            for package in sorted(proof_jobs()):
                key = subprocess.run(
                    [sys.executable, "-I", ROOT / "scripts/gobra-key.py", package, verifier],
                    cwd=ROOT / "go",
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                rows.append([package, "proved", "7", key, "2026-01-01T00:00Z run 42"])
            reports = directory / "reports"
            (reports / "gobra-proofs-0").mkdir(parents=True)
            report = reports / "gobra-proofs-0/gobra-proofs-0.tsv"
            for change, status in ((None, 0), ("failed", 1), ("stale", 1), ("absent", 1)):
                with self.subTest(change=change):
                    changed = [list(row) for row in rows]
                    if change == "failed":
                        changed[0][1] = "failed"
                    elif change == "stale":
                        changed[0][3] = "0" * 64
                    elif change == "absent":
                        del changed[0]
                    report.write_text("".join("\t".join(row) + "\n" for row in changed), encoding="utf-8")
                    cache = directory / f"cache-{change}"
                    result = subprocess.run(
                        [script, "--collect", reports],
                        env={**env, "NAS_GOBRA_CACHE_DIR": str(cache)},
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual("no shard proved" in result.stderr, status != 0)
                    self.assertEqual((cache / rows[0][3]).exists(), status == 0)
                    self.assertTrue((cache / rows[1][3]).exists(), "the other proofs are kept")


if __name__ == "__main__":
    unittest.main()
