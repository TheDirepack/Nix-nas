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

test("only the configured pool is offered and what blocks its import is named", async () => {
  const {importablePools, importProblem, volumeLabel} =
    await import("../../setup/first-start-wizard/src/pools.js");
  const options = {
    pool: "tank",
    dataset: "tank/nas",
    poolPresent: false,
    importable: [{name: "old"}, {name: "tank"}],
  };
  assert.deepEqual(importablePools(options), {own: {name: "tank"}, others: [{name: "old"}]});
  assert.deepEqual(importablePools({...options, poolPresent: true}), {own: null, others: []});
  assert.deepEqual(importablePools(null), {own: null, others: []});

  assert.equal(importProblem(options, {blocking: [], volumes: [{name: "tank/media"}]}), "");
  assert.match(
    importProblem(options, {blocking: ["org.example:new"], volumes: []}),
    /org\.example:new/,
  );
  assert.match(
    importProblem(options, {blocking: [], volumes: [{name: "tank/nas"}]}),
    /nas\.zfsDataset/,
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
