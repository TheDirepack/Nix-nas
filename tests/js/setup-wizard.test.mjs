import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";

const wizard = async (name) =>
  readFile(new URL(`../../setup/first-run-wizard/${name}`, import.meta.url), "utf8");

test("wizard shell references only relative, locally served assets", async () => {
  const html = await wizard("index.html");
  assert.match(html, /src="\.\/first-run-wizard\.js"/);
  assert.match(html, /href="\.\/first-run-wizard\.css"/);
  assert.doesNotMatch(html, /https?:\/\//, "wizard shell must not depend on CDN assets");
});

test("dist index.html matches the reviewed source shell", async () => {
  const [source, dist] = await Promise.all([wizard("index.html"), wizard("dist/index.html")]);
  assert.equal(
    dist,
    source,
    "dist/index.html is stale; run node build.js in setup/first-run-wizard/",
  );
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
