#!/usr/bin/env python3
"""Parse Python sources without creating bytecode caches.

Tests below the call of unittest.main() do not exist yet when a file runs
directly, so the call must come last.
"""

from __future__ import annotations

import ast
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PATHS = (ROOT / "services", ROOT / "scripts", ROOT / "tests")


def main() -> int:
    failures: list[str] = []
    count = 0
    for directory in PATHS:
        for path in sorted(directory.rglob("*.py")):
            count += 1
            try:
                source = path.read_text(encoding="utf-8")
                compile(source, str(path), "exec")
                body = ast.parse(source, str(path)).body
                if any(isinstance(node, ast.If) and "__main__" in ast.unparse(node.test) for node in body[:-1]):
                    failures.append(f"{path.relative_to(ROOT)}: the __main__ block is not the last statement")
            except (OSError, SyntaxError) as exc:
                failures.append(f"{path.relative_to(ROOT)}: {exc}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"python syntax ok: {count} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
