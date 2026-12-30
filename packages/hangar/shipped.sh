#!/usr/bin/env bash
# What the package changes in Hangar, looked for in the files it installs.
# usage: shipped.sh OUT
set -euo pipefail

page=$1/share/cockpit/hangar
libexec=$1/libexec

python3 - "$libexec" <<'PYTHON'
import os
import runpy
import sys

libexec = sys.argv[1]
wrapped = os.path.join(libexec, ".hangar-buddy-wrapped")
buddy = runpy.run_path(wrapped if os.path.exists(wrapped) else os.path.join(libexec, "hangar-buddy"))
found = {name: buddy[name] for name in ("SWITCH_DEFAULT", "WANTS_DIR", "UNIT_DIR", "HELPER")}
assert found == {
    "SWITCH_DEFAULT": True,
    "WANTS_DIR": "/etc/hangar/units/nas-protected-services.target.wants",
    "UNIT_DIR": "/etc/hangar/units",
    "HELPER": os.path.join(libexec, "hangar-buddy"),
}, found
assert os.path.exists(buddy["proxy"]())
assert runpy.run_path(os.path.join(libexec, "hangar-run"))["BUDDY_DEFAULT"] is True
PYTHON

node - "$page" "$libexec" <<'NODE'
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const [page, libexec] = process.argv.slice(2);
const config = require(path.join(page, 'js/core/config.js'));
const flags = (stored) => { const c = config.mergeGlobal(stored); return [c.hostManaged, c.rescueImages, c.buddyBackup]; };
assert.deepEqual(flags(null), [true, false, true]);
assert.deepEqual(flags({ hostManaged: false, rescueImages: true, buddyBackup: false }), [true, false, false]);
assert.equal(require(path.join(page, 'js/core/buddy.js')).HELPER, path.join(libexec, 'hangar-buddy'));
// A page that asks for a file that is not there writes an error to the console at each start.
const boot = fs.readFileSync(path.join(page, 'js/boot.js'), 'utf8');
const index = fs.readFileSync(path.join(page, 'index.html'), 'utf8');
const wanted = [...boot.matchAll(/'((?:html|js)\/[^']+)'/g), ...index.matchAll(/(?:src|href)="((?:css|js|html)\/[^"]+)"/g)].map((m) => m[1]);
assert.ok(wanted.length > 20, 'the page is built in another way: ' + wanted.length);
assert.deepEqual(wanted.filter((file) => !fs.existsSync(path.join(page, file))), []);
NODE
