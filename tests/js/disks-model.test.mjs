import test from "node:test";
import assert from "node:assert/strict";
import {
  choiceComplete,
  choiceHint,
  confirmed,
  diskCapabilities,
  diskLabel,
  groupSafety,
  groupTitle,
  memberState,
  restText,
  taskText,
  testState,
  usableDisks,
  widenLabel,
} from "../../cockpit/src/disks-model.js";

test("disks and groups are named by what is printed on them", () => {
  assert.equal(diskLabel({serial: "SN1", size: 4e12, model: "X"}), "SN1, 4.0 TB, X");
  assert.equal(diskLabel({path: "/dev/disk/by-id/usb-a", size: 5e11}), "usb-a, 500.0 GB");
  assert.equal(groupTitle({layout: "raidz2", role: "special"}), "RAIDZ2 for metadata");
  assert.equal(groupTitle({layout: "", name: "draid1-0", role: "normal"}), "draid1-0");
  assert.match(groupSafety({role: "normal", losses: 0}), /lost if one more/);
  assert.match(groupSafety({role: "normal", losses: 2}), /^2 more/);
  assert.equal(taskText({task: "resilver", percent: 7}), "Copying data to a new disk: 7%");
  assert.equal(taskText({}), "");
});

test("a failed disk is never shown as working", () => {
  const level = (member) =>
    memberState({state: "ONLINE", errors: 0, disk: {health: "passed"}, ...member})[0];
  assert.equal(level({}), "ok");
  assert.equal(level({state: "FAULTED"}), "failed");
  assert.equal(level({state: "UNAVAIL", disk: null}), "failed");
  assert.equal(level({disk: {health: "failing"}}), "failed");
  assert.equal(level({errors: 1}), "warning");
  assert.deepEqual(testState({state: "failed", notes: ["bad"]}), [
    "failed",
    "Failed its test: bad",
  ]);
  assert.equal(testState(undefined)[1], "Not tested");
});

test("only free disks can be chosen, and as many as the layout needs", () => {
  const unused = [{path: "a"}, {path: "b", refusal: "used"}, {path: "c", test: {state: "running"}}];
  assert.deepEqual(usableDisks({unused}), [{path: "a"}]);
  assert.equal(choiceComplete("add", "raidz1", ["a", "b"]), false);
  assert.equal(choiceComplete("add", "mirror", ["a", "b"]), true);
  assert.equal(choiceComplete("add", "single", ["a", "b"]), false);
  assert.equal(choiceComplete("replace", "mirror", ["a", "b"]), false);
  assert.equal(confirmed({erases: [{name: "A"}, {name: "B"}]}, ["A"]), false);
  assert.equal(confirmed({erases: [{name: "A"}]}, [" A "]), true);
});

test("a disk says whether it rests only when the NAS lets disks sleep", () => {
  assert.equal(restText(null), "");
  assert.equal(restText({}), "");
  assert.equal(restText({sleep: {asleep: false, wakes: 0}}), "Runs");
  assert.equal(
    restText({sleep: {asleep: true, wakes: 1}}),
    "Sleeps, woke up once since the last start",
  );
});

test("disk operations follow the capabilities of the backend", () => {
  assert.deepEqual(diskCapabilities({}), {replace: false, widen: false, add: false, grow: false});
  assert.deepEqual(
    diskCapabilities({
      capabilities: {replaceDisk: true, widenGroup: false, addGroup: true, growGroup: false},
    }),
    {replace: true, widen: false, add: true, grow: false},
  );
});

test("btrfs layouts have clear group titles and widen labels", () => {
  assert.equal(groupTitle({layout: "raid1", role: "normal"}), "RAID1");
  assert.equal(groupTitle({layout: "raid1c3", role: "normal"}), "RAID1C3");
  assert.equal(groupTitle({layout: "raid1c4", role: "normal"}), "RAID1C4");
  assert.equal(groupTitle({layout: "raid10", role: "normal"}), "RAID10");
  assert.equal(groupTitle({layout: "raid0", role: "normal"}), "RAID0");
  assert.equal(widenLabel({layout: "raid1"}), "Add a disk for more space");
  assert.equal(widenLabel({layout: "raidz1"}), "Add a disk for more space");
  assert.equal(widenLabel({layout: "single"}), "Add a mirrored disk");
  assert.equal(widenLabel({layout: "mirror"}), "Add a mirrored disk");
});

test("a single disk with two chosen says why the change cannot be checked", () => {
  assert.match(choiceHint("add", "single", ["a", "b"]), /2 are chosen/);
  for (const given of [
    ["add", "single", ["a"]],
    ["add", "mirror", ["a", "b"]],
    ["replace", "single", ["a", "b"]],
  ]) {
    assert.equal(choiceHint(...given), "");
  }
});
