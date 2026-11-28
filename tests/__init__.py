"""Repository test helpers shared by behavior and contract suites."""

import os
import unittest

from tests.go_binaries import binary

for setting, name in (
    ("NAS_KEEPASS_SETUP_BIN", "nas-keepass-setup"),
    ("NAS_V2_APPLY_WORKER_BIN", "nas-v2-apply-worker"),
):
    if setting not in os.environ:
        try:
            os.environ[setting] = str(binary(name))
        except unittest.SkipTest:
            pass
