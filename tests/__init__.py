"""Repository test helpers shared by behavior and contract suites."""

import os
import unittest

from tests.go_binaries import binary

if "NAS_V2_GO_BIN" not in os.environ:
    try:
        os.environ["NAS_V2_GO_BIN"] = str(binary("nas-v2"))
    except unittest.SkipTest:
        pass
