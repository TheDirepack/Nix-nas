"""Repository test helpers shared by behavior and contract suites."""

import atexit
import os
import pathlib
import shutil
import tempfile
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

if "NAS_V2_APP_ROOT" not in os.environ:
    # /var/lib/nas-control/apps exists only on the appliance, so point the V2
    # reconcilers at a writable fixture root instead of failing unprivileged
    # storage preparation on a host that has no such directory.
    _app_root = pathlib.Path(tempfile.mkdtemp(prefix="nas-v2-apps-")) / "apps"
    _app_root.mkdir(parents=True)
    atexit.register(shutil.rmtree, _app_root.parent, ignore_errors=True)
    os.environ["NAS_V2_APP_ROOT"] = str(_app_root)
