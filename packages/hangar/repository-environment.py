#!/usr/bin/env python3
"""Print the environment that Restic needs for a repository of Hangar.

hangar-run --print-plan hides the values. The restore check of the NAS needs
them, so this asks the function that hangar-run itself uses. Each entry ends
with a NUL byte.
"""

import json
import pathlib
import runpy
import sys

runner = runpy.run_path(str(pathlib.Path(__file__).with_name("hangar-run")))
repository = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for name, value in runner["backend_env"](repository).items():
    sys.stdout.write(f"{name}={value}\0")
