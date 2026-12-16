"""Repository test helpers shared by behavior and contract suites."""

import os
import shutil
import unittest

from tests.go_binaries import binary

if "NAS_KEEPASS_SETUP_BIN" not in os.environ:
    try:
        os.environ["NAS_KEEPASS_SETUP_BIN"] = str(binary("nas-keepass-setup"))
    except unittest.SkipTest:
        pass

if os.environ.get("GOCOVERDIR") or shutil.which("nas-v2-apply-worker") is None:
    try:
        worker = binary("nas-v2-apply-worker")
        os.environ["PATH"] = os.pathsep.join(filter(None, (str(worker.parent), os.environ.get("PATH"))))
    except unittest.SkipTest:
        pass

if "NAS_V2_GO_BIN" not in os.environ:
    try:
        os.environ["NAS_V2_GO_BIN"] = str(binary("nas-v2"))
    except unittest.SkipTest:
        pass
