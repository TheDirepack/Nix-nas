import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {diskSize, groupTitle, NEW_GROUPS} from "../../cockpit/src/disks-model.js";
import * as wizard from "../../setup/first-start-wizard/src/disks.js";

// The least number of disks of each layout, read from setuprule.MinimumDevices.
async function goMinimums() {
  const source = await readFile(
    new URL("../../go/internal/setuprule/topology.go", import.meta.url),
    "utf8",
  );
  const body = source.match(/^func MinimumDevices[\s\S]*?^}/m)[0];
  const cases = [...body.matchAll(/case ([^:]+):\s*return (\d+)/g)];
  return Object.fromEntries(
    cases.flatMap(([, names, least]) =>
      [...names.matchAll(/"([^"]+)"/g)].map(([, name]) => [name, Number(least)]),
    ),
  );
}

const WIZARD = [...wizard.LAYOUTS, ...wizard.BTRFS_LAYOUTS];

test("the wizard and the Disks page know the layouts of setuprule", async () => {
  const minimums = await goMinimums();
  assert.ok(Object.keys(minimums).length >= 11);
  assert.deepEqual(Object.fromEntries(WIZARD.map((l) => [l.value, l.minimum])), minimums);
  for (const {value, name} of WIZARD) {
    assert.equal(groupTitle({layout: value, name: "unnamed", role: "normal"}), name);
  }
});

test("a new group is offered in every ZFS layout but a stripe", () => {
  assert.deepEqual(
    Object.fromEntries(NEW_GROUPS.map(([id, label, least]) => [id, [label, least]])),
    Object.fromEntries(
      wizard.LAYOUTS.filter((l) => l.value !== "stripe").map((l) => [l.value, [l.name, l.minimum]]),
    ),
  );
});

test("a disk has the same size in the wizard and on the Disks page", () => {
  for (const bytes of [1, 512, 1000, 5e6, 5e11, 999e9, 1e12, 4e12, 18.2e12, 1.5e15, 2e18]) {
    assert.equal(diskSize(bytes), wizard.diskSize(bytes), String(bytes));
  }
  assert.equal(diskSize(4000787030016), "4 TB");
  assert.equal(diskSize(0), "unknown size");
});
