#!/usr/bin/env python3
"""Print the environment that Restic needs for a repository of Hangar.

hangar-run --print-plan hides the values. The restore check of the NAS needs them, so
this asks the functions that hangar-run itself uses. They keep a login out of the
address, and refuse one that Restic could not parse, without showing it: Restic would
repeat it in its error, with the password. Each entry ends with a NUL byte.
"""

import json
import os
import pathlib
import runpy
import sys

runner = runpy.run_path(str(pathlib.Path(__file__).with_name("hangar-run")))
path = pathlib.Path(sys.argv[1])
repository = {**json.loads(path.read_text(encoding="utf-8")), "id": path.stem}
environment = {"RESTIC_REPOSITORY": runner["repo_url"](repository), **runner["backend_env"](repository)}
for name, value in environment.items():
    sys.stdout.buffer.write(os.fsencode(f"{name}={value}\0"))
