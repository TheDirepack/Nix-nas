#!/usr/bin/env python3
"""The parts of gobra-check.sh that read source: proof keys and negative controls.

key KIND PACKAGE CONTROLS VERIFIER        print the cache key of a proof unit
member ROOT PACKAGE ORIGINAL SOURCE       print the arguments that verify one changed function
batch ROOT PACKAGE CONTROLS PLAN          add every mutated function to ROOT, print the arguments
judge PLAN SETTLED -- COMMAND...          run the verifier and list the controls that it settled
"""

from __future__ import annotations

import difflib
import hashlib
import json
import pathlib
import queue
import re
import signal
import subprocess
import sys
import threading

# Raise this when a change of the proof scripts can turn an accepted unit into a
# rejected one. Every saved proof is then made again.
KEY_VERSION = 1

# A batch that settled a control and then says nothing for this long waits for a
# query that does not end. The rest of its controls run one by one.
QUIET_SECONDS = 90

HEADER = re.compile(r"(?m)^// \+gobra$")
ANNOTATION = re.compile(r"\s*//\s*(?:@|\+gobra$|\+build|go:)")
POSTCONDITION = "Postcondition might not hold"


def configuration(root: pathlib.Path, package: str) -> dict:
    config = json.loads((root / "gobra-mod.json").read_text(encoding="utf-8"))["default_job_cfg"]
    job = json.loads((root / package / "gobra.json").read_text(encoding="utf-8"))
    if "includes" in job:
        sys.exit("job includes are relative to the job")
    return config | job


def sources(directory: pathlib.Path, header_only: bool = False) -> list[pathlib.Path]:
    """The files that the verifier reads of a package."""
    return [
        path
        for path in sorted([*directory.glob("*.go"), *directory.glob("*.gobra")])
        if not path.name.endswith("_test.go")
        and not (header_only and not HEADER.search(path.read_text(encoding="utf-8")))
    ]


def functions(lines: list[str]) -> list[tuple[int, int, int]]:
    """The first contract line, the first line and the last line of each function."""
    found = []
    for start, line in enumerate(lines):
        if not line.startswith("func "):
            continue
        end = start
        # A ghost function without a body ends with its signature.
        if line.endswith(("{", "(", ",")):
            while end < len(lines) and lines[end] != "}":
                end += 1
        first = start
        while first > 0 and lines[first - 1].startswith("//"):
            first -= 1
        found.append((first, start, end))
    return found


# --- keys -------------------------------------------------------------------


def without_comments(lines: list[str]) -> list[str]:
    # A raw string can hold lines that look like comments.
    if any(line.count("`") % 2 for line in lines):
        return lines
    return [line for line in lines if line.strip() and (not line.lstrip().startswith("//") or ANNOTATION.match(line))]


def interface(lines: list[str]) -> list[str]:
    """What an importing package gets: everything but the bodies of impure functions.

    The verifier uses an imported function by its contract. The body of a pure
    function is a part of its contract.
    """
    dropped: set[int] = set()
    ghost = []
    inside = False
    for line in lines:
        inside = inside or "/*@" in line
        ghost.append(inside)
        inside = inside and "@*/" not in line
    for first, start, end in functions(lines):
        if ghost[start] or any(re.search(r"\bpure\b", line) for line in lines[first:start]):
            continue
        head = start
        while head < end and not lines[head].endswith("{"):
            head += 1
        dropped.update(range(head + 1, end))
    return [line for number, line in enumerate(lines) if number not in dropped]


def unit_key(kind: str, package: str, controls: pathlib.Path, verifier: str) -> str:
    """Hash everything that the verdict of a unit depends on. Reads the directory go."""
    root = pathlib.Path()
    config = configuration(root, package)
    module = re.escape(config["module"])
    includes = [root / include for include in config["includes"]]
    header_only = config.get("only_files_with_header", False)
    record = [f"key {KEY_VERSION} {kind} {package}", f"verifier {verifier}", json.dumps(config, sort_keys=True)]
    if kind == "negative":
        record.append((controls / f"{package}.sh").read_text(encoding="utf-8"))
    seen: set[pathlib.Path] = set()
    pending = [root / package]
    while pending:
        directory = pending.pop()
        if directory in seen:
            continue
        seen.add(directory)
        own = directory == root / package
        for path in sources(directory, header_only and own):
            text = path.read_text(encoding="utf-8")
            lines = without_comments(text.splitlines())
            for name in re.findall(rf"{module}/([\w./-]+)", "\n".join(lines)):
                if (root / name).is_dir():
                    pending.append(root / name)
            for name in re.findall(r"[\"`]([\w.-]+(?:/[\w.-]+)*)[\"`]", "\n".join(lines)):
                pending += [place / name for place in includes if place != root and (place / name).is_dir()]
            if not own and path.suffix == ".go":
                lines = without_comments(interface(text.splitlines()))
            record.append("\n".join([f"file {path}", *lines]))
    # The order of the walk must not matter.
    head, files = record[:3], sorted(record[3:])
    return hashlib.sha256("\0".join([*head, *files]).encode()).hexdigest()


# --- negative controls ------------------------------------------------------


def changed_function(before: list[str], after: list[str]) -> tuple[int, int, int] | None:
    """The only function of after that differs from before, contract included."""
    members = functions(after)
    touched = set()
    for tag, _, _, low, high in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        # A deletion leaves no line behind, so its neighbours locate it.
        for line in range(low, high) if high > low else (low - 1, low):
            touched.add(next((member for member in members if member[0] <= line <= member[2]), None))
    return touched.pop() if len(touched) == 1 else None


def selection(root: pathlib.Path, package: str, positions: dict[str, list[int]]) -> list[str]:
    """The arguments that verify only the functions at the positions, as the job of the package does.

    Job files cannot select members: their input_files key conflicts with the
    module's project_root.
    """
    config = configuration(root, package)
    header_only = config.pop("only_files_with_header", False)
    arguments = ["--input"]
    for path in sources(root / package, header_only):
        lines = positions.get(path.name)
        arguments.append(f"@SRC@/{package}/{path.name}" + (f"@{','.join(map(str, lines))}" if lines else ""))
    arguments += ["--module", config.pop("module"), "--include"]
    arguments += [f"@SRC@/{include}".removesuffix("/.") for include in config.pop("includes")]
    arguments += ["--assertTimeout", str(config.pop("assert_timeout"))]
    if header_only:
        arguments.append("--onlyFilesWithHeader")
    if config.pop("check_consistency"):
        arguments.append("--checkConsistency")
    arguments += config.pop("other", [])
    config.pop("project_root")
    if config:
        sys.exit(f"no command-line form for {sorted(config)}")
    return arguments


def member(root: pathlib.Path, package: str, original: pathlib.Path, source: str) -> list[str]:
    before = original.read_text(encoding="utf-8").splitlines()
    after = (root / package / f"{source}.go").read_text(encoding="utf-8").splitlines()
    found = changed_function(before, after)
    if found is None:
        sys.exit("the change is not confined to one function")
    return selection(root, package, {f"{source}.go": [found[1] + 1]})


def controls_of(file: pathlib.Path) -> list[list[str]]:
    recorder = 'check_mutation() { printf "%s\\0" "$1" "$2" "$3" "${4:-$default}"; }; default=$2; source "$1"'
    fields = subprocess.run(
        ["bash", "-c", recorder, "record", str(file), POSTCONDITION], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.split("\0")[:-1]
    return [fields[index : index + 4] for index in range(0, len(fields), 4)]


def batch(root: pathlib.Path, package: str, controls: pathlib.Path) -> tuple[list[dict], list[str]]:
    """Add each mutated function to its file under a name of its own.

    One run then reads the package once for all controls. The originals stay, so
    a mutation changes nothing for the other functions.
    """
    plan = []
    positions: dict[str, list[int]] = {}
    files: dict[pathlib.Path, list[str]] = {}
    for index, (source, edit, assertion, kind) in enumerate(controls_of(controls / f"{package}.sh")):
        path = root / package / f"{source}.go"
        before = path.read_text(encoding="utf-8").splitlines()
        after = subprocess.run(["sed", edit, path], check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines()
        found = changed_function(before, after)
        if found is None:
            continue
        first, start, end = found
        name = re.match(r"func (?:\([^)]*\) )?(\w+)", after[start])
        if name is None:
            continue
        # A function can name itself in its contract and its body. A name behind
        # a point belongs to another package or is a method.
        renamed = [
            re.sub(rf"(?<!\.)\b{name[1]}\b", f"{name[1]}Mutant{index}", line)
            if not line.startswith("//") or ANNOTATION.match(line)
            else line
            for line in after[first : end + 1]
        ]
        text = files.setdefault(path, before)
        text.append("")
        low = len(text) + 1
        text += renamed
        positions.setdefault(path.name, []).append(low + start - first)
        plan.append(
            {
                "index": index,
                "source": source,
                "low": low,
                "high": len(text),
                "kind": kind,
                "assertion": assertion,
            }
        )
    for path, text in files.items():
        path.write_text("\n".join(text) + "\n", encoding="utf-8")
    return plan, selection(root, package, positions) if plan else []


def settled(plan: list[dict], log: str) -> list[int]:
    """The controls whose function has exactly one error, which is the expected one."""
    errors: dict[int, list[bool]] = {}
    for block in re.split(r"(?=Error at: <)", log)[1:]:
        # The next message of the verifier begins with a time.
        message = re.split(r"\n(?=\d\d:\d\d:\d\d\.|Gobra found )", block)[0]
        place = re.match(r"Error at: <\S*?/([^/\s]+)\.go:(\d+):\d+> ([^\n]*)", message)
        if place is None:
            continue
        for control in plan:
            if control["source"] == place[1] and control["low"] <= int(place[2]) <= control["high"]:
                expected = re.match(control["kind"], place[3]) is not None and control["assertion"] in message
                errors.setdefault(control["index"], []).append(expected)
    return sorted(index for index, results in errors.items() if results == [True])


def judge(plan: list[dict], command: list[str], quiet: float = QUIET_SECONDS) -> list[int]:
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    assert process.stdout is not None
    stream = process.stdout
    lines: queue.Queue[str | None] = queue.Queue()

    def read() -> None:
        for line in stream:
            lines.put(line)
        lines.put(None)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    log: list[str] = []
    patience = None
    while True:
        try:
            line = lines.get(timeout=patience)
        except queue.Empty:
            process.send_signal(signal.SIGTERM)
            break
        if line is None:
            break
        log.append(line)
        print(line, end="", flush=True)
        if "Error at: <" in line:
            patience = quiet
    process.wait()
    reader.join()
    stream.close()
    return settled(plan, "".join(log))


def main(arguments: list[str]) -> None:
    match arguments:
        case ["key", kind, package, controls, verifier]:
            print(unit_key(kind, package, pathlib.Path(controls), verifier))
        case ["member", root, package, original, source]:
            print("\n".join(member(pathlib.Path(root), package, pathlib.Path(original), source)))
        case ["batch", root, package, controls, plan_file]:
            plan, selected = batch(pathlib.Path(root), package, pathlib.Path(controls))
            pathlib.Path(plan_file).write_text(json.dumps(plan), encoding="utf-8")
            print("\n".join(selected))
        case ["judge", plan_file, result, "--", *command]:
            plan = json.loads(pathlib.Path(plan_file).read_text(encoding="utf-8"))
            found = judge(plan, command)
            pathlib.Path(result).write_text("".join(f"{index}\n" for index in found), encoding="utf-8")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
