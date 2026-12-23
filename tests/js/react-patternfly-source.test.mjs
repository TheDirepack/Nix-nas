import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";

const source = async (name) => readFile(new URL(`../../cockpit/${name}`, import.meta.url), "utf8");

test("build follows the Starter Kit esbuild and Sass source-to-dist pattern", async () => {
  const build = await source("build.js");
  const packageJson = JSON.parse(await source("package.json"));
  assert.match(build, /import\("esbuild"\)/);
  assert.match(build, /import\("esbuild-sass-plugin"\)/);
  assert.match(build, /sourceSha256/);
  assert.equal(packageJson.dependencies.react, "19.3.1");
  assert.equal(packageJson.dependencies["@patternfly/react-core"], "6.7.0");
  const buildScript = fileURLToPath(new URL("../../cockpit/build.js", import.meta.url));
  const result = spawnSync(process.execPath, [buildScript, "--check-source"], {
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
});

test("Cockpit runtime API uses the host script without a bare-module require", async () => {
  const api = await source("src/api.js");
  const build = await source("build.js");
  const bundle = await source("dist/index.js");
  assert.match(api, /globalThis\.cockpit/);
  assert.doesNotMatch(build, /external:\s*\["cockpit"\]/);
  assert.doesNotMatch(bundle, /Dynamic require of/);
});

test("manifest does not weaken Cockpit content security policy", async () => {
  const manifest = JSON.parse(await source("src/manifest.json"));
  assert.equal(manifest["content-security-policy"].includes("unsafe-inline"), false);
  assert.doesNotMatch(manifest["content-security-policy"], /connect-src/);
  assert.match(manifest["content-security-policy"], /frame-ancestors 'self'/);
  assert.equal(manifest.requires.cockpit, "300");
});
