"""Go module tooling: the vendorHash calculator and the Nix packaging pin."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import unittest

from tests.go_binaries import SCHEMA_DIGEST, binary

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def negative_controls() -> dict[str, str]:
    controls = ROOT / "scripts/gobra-controls"
    return {
        path.relative_to(controls).with_suffix("").as_posix(): path.read_text(encoding="utf-8")
        for path in controls.rglob("*.sh")
    }


def mutations(file: pathlib.Path) -> list[list[str]]:
    """The arguments of every check_mutation in a controls file."""
    recorder = 'check_mutation() { printf "%s\\0" "$#" "$@"; }; source "$1"'
    output = subprocess.run(["bash", "-c", recorder, "record", str(file)], check=True, capture_output=True, text=True)
    fields = output.stdout.split("\0")[:-1]
    calls = []
    while fields:
        count = int(fields[0])
        calls.append(fields[1 : count + 1])
        fields = fields[count + 1 :]
    return calls


def go_functions(lines: list[str]) -> list[tuple[str, int, int]]:
    """Each top-level function with its first contract line and its last line."""
    found = []
    for start, line in enumerate(lines):
        if match := re.match(r"func (?:\((?:\w+ )?\*?(\w+)\) )?(\w+)", line):
            first, last = start, start
            while first > 0 and lines[first - 1].startswith("//"):
                first -= 1
            while not lines[last].endswith("}") if last == start else lines[last] != "}":
                last += 1
            found.append((".".join(filter(None, match.groups())), first, last))
    return found


def changed_functions(before: str, after: str) -> set[str]:
    old, new = before.splitlines(), after.splitlines()
    touched = set()
    for tag, low, high, _, _ in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        # An insertion changes no old line, so its neighbours locate it.
        for line in range(low, high) if high > low else (low - 1, low):
            touched |= {name for name, first, last in go_functions(old) if first <= line <= last}
    return touched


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
        self.assertIn('exec ${nasCockpitApiScript} "$@"', accounts)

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
        self.assertIn('-v "$root:/src:ro"', script)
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

    def test_v2_gobra_coverage_and_negative_controls_are_scheduled(self) -> None:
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
        self.assertTrue(minimum_files.keys() <= negative_controls().keys())

    def test_partial_gobra_jobs_keep_their_expected_files(self) -> None:
        go = ROOT / "go"
        expected = {
            "cmd/nas-unlock-api": {"main.go", "policy.go"},
            "internal/statefile": {"cleanup.go"},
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
                "cmd/nas-setup-storage",
                "cmd/nas-zfs",
                "internal/hostfs",
                "internal/secret",
                "internal/stateio",
            },
        )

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

    def test_ci_shards_run_every_proof_and_negative_control_once(self) -> None:
        go = ROOT / "go"
        script = (ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8")
        controls = set(negative_controls())
        jobs = {
            path.parent.relative_to(go).as_posix()
            for path in go.rglob("gobra.json")
            if "verification" not in path.relative_to(go).parts
        }
        self.assertEqual(controls, jobs, "every Gobra job needs negative controls and every control needs a job")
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
        self.assertIn('timeout --kill-after=30 "$run_timeout"', script)

    def test_ci_shard_fails_when_discovery_or_ordering_is_incomplete(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        for failure, message in (
            ("discovery", "could not discover proof jobs"),
            ("ordering", "could not order proof units"),
            ("truncated", "shard plan omitted proof units"),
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

    def test_negative_control_matches_assertion_in_the_target_diagnostic(self) -> None:
        script = (ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8")
        function = script[
            script.index("matches_negative_diagnostic()") : script.index("if ((check_negative && !failed))")
        ]
        first = "Error at: </src/expected.go:8:2> Fold might fail.\n"
        count = "Gobra found 1 error.\n"
        for log, status in (
            (first + "Assertion wanted might not hold.\n" + count, 0),
            (
                first
                + "Error at: </src/unrelated.go:3:2> Fold might fail.\nAssertion wanted might not hold.\n"
                + count,
                1,
            ),
            (first + count + "Assertion wanted might not hold.\n", 1),
        ):
            with self.subTest(log=log):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        function + '\nmatches_negative_diagnostic expected "Fold might fail" wanted /dev/stdin',
                    ],
                    input=log,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)

    def test_negative_shard_does_not_cache_verifier_infrastructure_failure(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        units = subprocess.run([script, "--list-shard", "0/1"], check=True, capture_output=True, text=True)
        entries = units.stdout.splitlines()
        shard = f"{entries.index('negative internal/hardening')}/{len(entries)}"
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            verifier = directory / "gobra"
            verifier.write_text(
                """#!/bin/sh
source=$2/process.go
[ "$1" != --input ] || source=${2%@*}
if grep -q 'Cur: 1' "$source"; then
  assertion=CoreLimitZero
else
  assertion=ProcessNotDumpable
fi
printf 'Error at: </src/internal/hardening/process.go:5:2> Fold might fail.\n'
printf 'Assertion %s might not hold.\nGobra found 1 error.\n' "$assertion"
exit "$GOBRA_TEST_EXIT"
""",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            cache = directory / "cache"
            env = {
                **os.environ,
                "PATH": f"{directory}:{os.defpath}",
                "NAS_GOBRA_RUNTIME": "native",
                "NAS_GOBRA_CACHE_DIR": str(cache),
            }
            for status in (124, 125, 137, 1):
                with self.subTest(status=status):
                    result = subprocess.run(
                        [script, "--shard", shard],
                        env={**env, "GOBRA_TEST_EXIT": str(status)},
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, int(status != 1), result.stdout + result.stderr)
                    self.assertEqual(len(list(cache.iterdir())), int(status == 1))

    def member_arguments(self, root: pathlib.Path, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", ROOT / "scripts/gobra-units.py", "member", str(root), *arguments],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_one_run_checks_every_mutated_function_of_a_package(self) -> None:
        units = load_script("gobra-units")
        source = """package p

// second calls first, and itself.
//
// @ ensures res == n
func second(n int) (res int) {
\tif n == 0 {
\t\treturn first()
\t}
\treturn second(n-1) + 1
}

// @ ensures res == 0
func first() (res int) { return other.first() }

// @ ghost
// @ ensures false
func axiom(n int)

func last() int { return 1 }
"""
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "internal/p").mkdir(parents=True)
            (root / "gobra-mod.json").write_text((ROOT / "go/gobra-mod.json").read_text(encoding="utf-8"))
            (root / "internal/p/gobra.json").write_text("{}")
            (root / "internal/p/p.go").write_text(source)
            (root / "internal/p.sh").write_text(
                "check_mutation p 's/n == 0/n == 1/' 'res == n'\n"
                "check_mutation p 's/^package p$/package q/' 'res == n'\n"
                "check_mutation p 's/other.first() }/other.first() + 2 }/' 'res == 0' 'Assert might fail'\n"
            )
            plan, arguments = units.batch(root, "internal/p", root)
            text = (root / "internal/p/p.go").read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(text.startswith(source), "the original functions stay")
            # The change outside of a function needs a run of its own.
            self.assertEqual([control["index"] for control in plan], [0, 2])
            self.assertEqual(arguments[:2], ["--input", "@SRC@/internal/p/p.go@25,33"])
            self.assertEqual(lines[24], "func secondMutant0(n int) (res int) {")
            self.assertEqual(lines[25], "\tif n == 1 {")
            self.assertEqual(lines[28], "\treturn secondMutant0(n-1) + 1")
            self.assertEqual(
                units.functions(["func axiom(n int)", "", "func last() int {", "}"]), [(0, 0, 0), (2, 2, 3)]
            )
            self.assertEqual(lines[32], "func firstMutant2() (res int) { return other.first() + 2 }")

        wanted = (
            "Error at: </src/internal/p/p.go:29:2> Postcondition might not hold. \nAssertion res == n might not hold.\n"
        )
        other = "Error at: </src/internal/p/p.go:33:2> Assert might fail. \nAssertion res == 0 might not hold.\n"
        for log, expected in (
            (wanted, [0]),
            (wanted + other, [0, 2]),
            (wanted + wanted, []),
            (wanted.replace("res == n", "res == 0"), []),
            (wanted.replace("Postcondition", "Precondition"), []),
            (wanted.replace(":29:", ":9:"), []),
            (wanted.replace("p.go", "o.go"), []),
            (wanted.replace("\nAssertion", "\n06:11:09.015 [main] INFO\nAssertion"), []),
        ):
            with self.subTest(log=log):
                self.assertEqual(units.settled(plan, log), expected)

        # A query without an end keeps the settled controls and stops the verifier.
        command = ["bash", "-c", 'printf "%s" "$1"; exec sleep 60', "fake", wanted]
        started = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(units.judge(plan, command, quiet=0.2), [0])
        self.assertLess(time.monotonic() - started, 30)

    def test_negative_control_selects_only_the_changed_member(self) -> None:
        source = """package p

const limit = 3

// first is small.
//
// @ ensures res == 1
func first() (res int) { return 1 }

// @ ensures res == limit
func second() (res int) {
\tif limit > 2 {
\t\treturn limit
\t}
\treturn 3
}
"""
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            package = root / "internal/p"
            package.mkdir(parents=True)
            (root / "gobra-mod.json").write_text((ROOT / "go/gobra-mod.json").read_text(encoding="utf-8"))
            (package / "gobra.json").write_text('{"check_consistency": true, "other": ["--hyperMode", "extended"]}')
            (package / "other.go").write_text("package p\n")
            (package / "p_test.go").write_text("package p\n")
            original = root / "original.go"
            original.write_text(source)
            for change, line in (
                (("return 1 }", "return 2 }"), 8),
                (("res == 1", "false"), 8),
                (("return limit", "return 4"), 11),
                (("\treturn 3\n", ""), 11),
                (("limit = 3", "limit = 4"), None),
            ):
                with self.subTest(change=change):
                    (package / "p.go").write_text(source.replace(*change))
                    result = self.member_arguments(root, "internal/p", str(original), "p")
                    if line is None:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("not confined to one function", result.stderr)
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    arguments = result.stdout.splitlines()
                    self.assertEqual(
                        arguments[:3], ["--input", "@SRC@/internal/p/other.go", f"@SRC@/internal/p/p.go@{line}"]
                    )
                    self.assertEqual(arguments[-3:], ["--checkConsistency", "--hyperMode", "extended"])
            (package / "gobra.json").write_text('{"overflow": true}')
            (package / "p.go").write_text(source.replace("return 1 }", "return 2 }"))
            result = self.member_arguments(root, "internal/p", str(original), "p")
            self.assertIn("no command-line form for ['overflow']", result.stderr)

    def test_inconclusive_member_control_verifies_the_whole_package(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        conclusive = "Error at: </src/internal/hardening/process.go:5:2> Fold might fail.\\nAssertion $assertion\\n"
        for scope, member, package, status, calls in (
            ("member", 1, 0, 0, {"--input"}),
            ("member", 0, 1, 0, {"--input", "--config"}),
            ("member", 0, 0, 1, {"--input", "--config"}),
            ("member", 124, 1, 1, {"--input"}),
            ("package", 0, 1, 0, {"--config"}),
        ):
            with self.subTest(scope=scope, member=member, package=package), tempfile.TemporaryDirectory() as raw:
                directory = pathlib.Path(raw)
                log = directory / "calls"
                fake = directory / "gobra"
                fake.write_text(
                    f"""#!/bin/sh
printf '%s\\n' "$1" >> "$GOBRA_TEST_LOG"
source=$2/process.go status={package}
[ "$1" != --input ] || status={member}
for argument; do case $argument in *.go@*) source=${{argument%@*}} ;; esac; done
assertion=ProcessNotDumpable
! grep -q 'Cur: 1' "$source" || assertion=CoreLimitZero
[ "$status" != 1 ] || printf "{conclusive}Gobra found 1 error.\\n"
exit "$status"
""",
                    encoding="utf-8",
                )
                fake.chmod(0o755)
                result = subprocess.run(
                    [script, "--check-negative", "--skip-baseline", "internal/hardening"],
                    env={
                        **os.environ,
                        "PATH": f"{directory}:{os.defpath}",
                        "GOBRA_TEST_LOG": str(log),
                        "NAS_GOBRA_RUNTIME": "native",
                        "NAS_GOBRA_MUTATION_SCOPE": scope,
                    },
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertEqual(set(log.read_text().split()), calls)

    def controlled(self, controls: pathlib.Path) -> set[str]:
        """The functions that a control mutates, as "package source function"."""
        found = set()
        stubs = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "go/verification").rglob("*.gobra"))
        for path in controls.glob("*/*.sh"):
            package = path.relative_to(controls).with_suffix("").as_posix()
            sources = {
                source.stem: source.read_text(encoding="utf-8") for source in (ROOT / "go" / package).glob("*.go")
            }
            contracts = "".join(sources.values()) + stubs
            for source, edit, assertion, *kind in mutations(path):
                with self.subTest(package=package, edit=edit):
                    before = sources[source]
                    after = subprocess.run(["sed", edit], input=before, check=True, capture_output=True, text=True)
                    functions = changed_functions(before, after.stdout)
                    self.assertTrue(functions, "the mutation changes no function")
                    found |= {f"{package} {source} {name}" for name in functions}
                    # The verifier quotes a failed precondition from the called package.
                    if not kind or kind == ["Assert might fail"]:
                        stated = assertion in contracts or re.match(r"Permission to |Assertion ", assertion)
                        self.assertTrue(stated, f"no contract states {assertion!r}")
        return found

    def test_every_required_contract_has_its_own_negative_control(self) -> None:
        controls = ROOT / "scripts/gobra-controls"
        required = [
            f"{package} {source} {name}"
            for package, source, *names in map(str.split, (controls / "required").read_text().splitlines())
            for name in names
        ]
        self.assertEqual(required, sorted(set(required)))
        self.assertEqual(set(required) - self.controlled(controls), set())
        with tempfile.TemporaryDirectory() as raw:
            copy = pathlib.Path(raw) / "internal/workloadrule.sh"
            copy.parent.mkdir()
            lines = (controls / "internal/workloadrule.sh").read_text(encoding="utf-8").splitlines(keepends=True)
            copy.write_text("".join(line for line in lines if "ComposeTarget" not in line), encoding="utf-8")
            here = {entry for entry in required if entry.startswith("internal/workloadrule ")}
            self.assertEqual(here - self.controlled(pathlib.Path(raw)), {"internal/workloadrule storage ComposeTarget"})

    def test_every_postcondition_file_has_a_negative_control(self) -> None:
        go = ROOT / "go"
        mutated = {
            name: set(re.findall(r"(?m)^\s*check_mutation (\w+) ", body)) for name, body in negative_controls().items()
        }
        for package, sources in mutated.items():
            directory = go / package
            header_only = json.loads((directory / "gobra.json").read_text(encoding="utf-8")).get(
                "only_files_with_header"
            )
            for path in sorted(directory.glob("*.go")):
                text = path.read_text(encoding="utf-8")
                if path.name.endswith("_test.go") or (header_only and not re.search(r"(?m)^// \+gobra$", text)):
                    continue
                if re.search(r"(?m)^\s*// @ ensures", text):
                    with self.subTest(package=package, file=path.name):
                        self.assertIn(path.stem, sources)
            for source in sources:
                with self.subTest(package=package, mutated=source):
                    self.assertTrue((directory / f"{source}.go").exists())

    def test_shard_builder_refuses_a_control_without_a_job(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "scripts").mkdir()
            (root / "go/internal/hardening").mkdir(parents=True)
            script = root / "scripts/gobra-check.sh"
            script.write_text((ROOT / "scripts/gobra-check.sh").read_text(encoding="utf-8"), encoding="utf-8")
            script.chmod(0o755)
            (root / "scripts/gobra-weights").touch()
            (root / "scripts/gobra-controls/internal").mkdir(parents=True)
            (root / "scripts/gobra-controls/internal/hardening.sh").touch()
            result = subprocess.run([script, "--list-shard", "0/1"], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("has no gobra.json", result.stderr)

    def test_shard_reports_what_it_proved_replayed_or_failed(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        units = subprocess.run(
            [script, "--list-shard", "0/1"], check=True, capture_output=True, text=True
        ).stdout.splitlines()
        shard = f"{units.index('baseline internal/hardening')}/{len(units)}"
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
                kind, package, outcome, seconds, key, origin = line.split("\t")
                self.assertEqual((kind, package, outcome), ("baseline", "internal/hardening", expected))
                self.assertRegex(seconds, r"^\d+$")
                self.assertRegex(origin, r"^[0-9TZ:-]+ run (\d+|local)$")
                self.assertIn(f"baseline internal/hardening {expected}", result.stdout)
                return key, origin

            key, origin = run("proved")
            self.assertEqual([path.name for path in cache.iterdir()], [key])
            self.assertEqual(len(log.read_text().splitlines()), 1)
            (cache / key).write_text("7 2026-01-01T00:00Z run 42\n", encoding="utf-8")
            self.assertEqual(run("cached"), (key, "2026-01-01T00:00Z run 42"))
            self.assertEqual(len(log.read_text().splitlines()), 1, "a replayed unit must not invoke the verifier")
            (cache / key).unlink()
            env["GOBRA_TEST_EXIT"] = "1"
            self.assertEqual(run("failed", 1)[0], key)
            self.assertEqual(list(cache.iterdir()), [], "a failed unit must not be remembered")

    def test_weights_name_real_units_and_enter_no_key(self) -> None:
        weights = (ROOT / "scripts/gobra-weights").read_text(encoding="utf-8").splitlines()
        units = {f"{kind} {name}" for kind in ("baseline", "negative") for name in negative_controls()}
        for line in weights:
            self.assertRegex(line, r"^(baseline|negative) \S+ [1-9][0-9]*$")
            self.assertIn(line.rpartition(" ")[0], units)
        self.assertEqual(weights, sorted(set(weights)))
        self.assertNotIn("weights", (ROOT / "scripts/gobra-units.py").read_text(encoding="utf-8"))

    def test_proof_cache_key_tracks_every_verifier_input(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tree = pathlib.Path(raw) / "go"
            subprocess.run(["cp", "-R", str(ROOT / "go"), str(tree)], check=True)
            controls = pathlib.Path(raw) / "controls"
            subprocess.run(["cp", "-R", str(ROOT / "scripts/gobra-controls"), str(controls)], check=True)

            def key(kind: str = "baseline", package: str = "cmd/nas-setup-storage", verifier: str = "pinned") -> str:
                command = [sys.executable, "-I", ROOT / "scripts/gobra-units.py", "key", kind, package, controls]
                return subprocess.run(
                    [*command, verifier], cwd=tree, check=True, capture_output=True, text=True
                ).stdout.strip()

            def edit(name: str, old: str, new: str) -> None:
                path = tree / name
                text = path.read_text(encoding="utf-8")
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1), encoding="utf-8")

            original = key()
            self.assertRegex(original, r"^[0-9a-f]{64}$")
            self.assertNotEqual(original, key(verifier="other"))
            negative = key("negative")
            self.assertNotEqual(original, negative)
            (controls / "internal/hardening.sh").write_text("# changed\n", encoding="utf-8")
            self.assertEqual(negative, key("negative"), "another package's controls do not invalidate the unit")
            (controls / "cmd/nas-setup-storage.sh").write_text("# changed\n", encoding="utf-8")
            self.assertNotEqual(negative, key("negative"))
            self.assertEqual(original, key(), "controls are not inputs of a baseline proof")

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
                ("cmd/nas-setup-storage/devices.go", "return ", "return  "),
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

    def test_collected_shards_must_prove_every_unit(self) -> None:
        script = ROOT / "scripts/gobra-check.sh"
        with tempfile.TemporaryDirectory() as raw:
            directory = pathlib.Path(raw)
            fake = directory / "gobra"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(0o755)
            env = {**os.environ, "PATH": f"{directory}:{os.defpath}", "NAS_GOBRA_RUNTIME": "native"}
            verifier = hashlib.sha256(fake.read_bytes()).hexdigest()
            units = subprocess.run([script, "--list-shard", "0/1"], check=True, capture_output=True, text=True).stdout
            rows = []
            for kind, package in map(str.split, units.splitlines()):
                command = [sys.executable, "-I", ROOT / "scripts/gobra-units.py", "key", kind, package]
                key = subprocess.run(
                    [*command, ROOT / "scripts/gobra-controls", verifier],
                    cwd=ROOT / "go",
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()
                rows.append([kind, package, "proved", "7", key, "2026-01-01T00:00Z run 42"])
            reports = directory / "reports"
            (reports / "gobra-units-0").mkdir(parents=True)
            report = reports / "gobra-units-0/gobra-units-0.tsv"
            for change, status in ((None, 0), ("failed", 1), ("stale", 1), ("absent", 1)):
                with self.subTest(change=change):
                    changed = [list(row) for row in rows]
                    if change == "failed":
                        changed[0][2] = "failed"
                    elif change == "stale":
                        changed[0][4] = "0" * 64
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
                    self.assertEqual((cache / rows[0][4]).exists(), status == 0)
                    self.assertTrue((cache / rows[1][4]).exists(), "the other proofs are kept")


if __name__ == "__main__":
    unittest.main()
