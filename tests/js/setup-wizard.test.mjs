import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";

const wizard = async (name) =>
  readFile(new URL(`../../setup/first-start-wizard/${name}`, import.meta.url), "utf8");

test("wizard shell references only relative, locally served assets", async () => {
  const html = await wizard("index.html");
  assert.match(html, /src="\.\/first-start-wizard\.js"/);
  assert.match(html, /href="\.\/first-start-wizard\.css"/);
  assert.doesNotMatch(html, /https?:\/\//, "wizard shell must not depend on CDN assets");
});

test("wizard pins the same PatternFly generation as the cockpit plugin", async () => {
  const [wizardPkg, cockpitPkg] = await Promise.all([
    wizard("package.json").then(JSON.parse),
    readFile(new URL("../../cockpit/package.json", import.meta.url), "utf8").then(JSON.parse),
  ]);
  for (const dep of ["@patternfly/patternfly", "@patternfly/react-core", "react", "react-dom"]) {
    assert.equal(
      wizardPkg.dependencies[dep],
      cockpitPkg.dependencies[dep],
      `${dep} diverges from cockpit`,
    );
  }
});

test("every pool on the disks is offered and what blocks its import is named", async () => {
  const {freePoolName, importablePools, importProblem, volumeLabel} =
    await import("../../setup/first-start-wizard/src/pools.js");
  const options = {
    pool: "tank",
    poolPresent: false,
    importable: [{name: "old"}, {name: "tank"}, {name: "tank2"}],
  };
  assert.deepEqual(importablePools(options), options.importable);
  assert.deepEqual(importablePools({...options, poolPresent: true}), []);
  assert.deepEqual(importablePools(null), []);
  assert.equal(freePoolName(options), "tank3");
  assert.equal(freePoolName({pool: "box"}), "box");

  assert.equal(importProblem("tank/nas", {blocking: [], volumes: [{name: "tank/media"}]}), "");
  assert.match(
    importProblem("tank/nas", {blocking: ["org.example:new"], volumes: []}),
    /org\.example:new/,
  );
  assert.match(
    importProblem("tank/nas", {blocking: [], volumes: [{name: "tank/nas"}]}),
    /Choose another name/,
  );

  assert.equal(
    volumeLabel({name: "tank/disk", kind: "volume", used: 5_000_000}),
    "tank/disk — 5 MB — block device, not a folder",
  );
  assert.match(
    volumeLabel({name: "tank/private", kind: "filesystem", used: 0, key: "passphrase"}),
    /locked with a passphrase$/,
  );
});

test("a proposal says what it holds and survives, and a change leaves it", async () => {
  const {matchingPreset, presetLabel} = await import("../../setup/first-start-wizard/src/disks.js");
  const raid = {topology: "raidz2", devices: ["a", "b", "c", "d"], size: 8e12, spare: 2};
  const stripe = {topology: "stripe", devices: ["a", "b"], size: 8e12, spare: 0};
  assert.equal(
    presetLabel(raid),
    "RAIDZ2 on 4 disks — about 8 TB for data, nothing is lost when 2 disks fail",
  );
  assert.match(presetLabel(stripe), /everything is lost when a disk fails$/);
  assert.match(
    presetLabel({topology: "single", devices: ["a"], size: 4e12, spare: 0}),
    /^Single disk on one disk/,
  );
  const presets = [raid, stripe];
  assert.equal(matchingPreset(presets, {topology: "raidz2", devices: ["d", "c", "b", "a"]}), 0);
  assert.equal(matchingPreset(presets, {topology: "raidz2", devices: ["a", "b", "c", "e"]}), -1);
  assert.equal(matchingPreset(presets, {topology: "mirror", devices: ["a", "b"]}), -1);
});
