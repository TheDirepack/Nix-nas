#!/usr/bin/env python3
"""Print the environment that Restic needs for a repository of Hangar.

hangar-run --print-plan hides the values and the login in a URL. The restore check
of the NAS needs both, so this asks the functions that hangar-run itself uses. Each
entry ends with a NUL byte.
"""

import json
import pathlib
import runpy
import sys

runner = runpy.run_path(str(pathlib.Path(__file__).with_name("hangar-run")))
repository = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
environment = {"RESTIC_REPOSITORY": runner["repo_url"](repository), **runner["backend_env"](repository)}
for name, value in environment.items():
    sys.stdout.write(f"{name}={value}\0")
