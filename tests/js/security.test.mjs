import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {fileURLToPath} from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function text(name) {
  return fs.readFileSync(path.join(root, name), "utf8");
}

test("browser sources avoid direct HTML/code injection sinks", () => {
  const sources = ["cockpit/src", "setup/first-start-wizard/src", "web"]
    .flatMap((dir) =>
      fs
        .readdirSync(path.join(root, dir), {recursive: true})
        .filter((name) => /\.(jsx?|html)$/.test(name))
        .map((name) => text(path.join(dir, name))),
    )
    .join("\n");
  for (const sink of [
    "dangerouslySetInnerHTML",
    "document.write(",
    "insertAdjacentHTML(",
    "eval(",
    "new Function(",
    "javascript:",
  ]) {
    assert.equal(sources.includes(sink), false, sink);
  }
});

test("static locked notice renders no identity or Caddy template input", () => {
  const notice = text("web/locked/index.html");
  assert.doesNotMatch(notice, /\{\{|Remote-|X-Authentik-/);
  assert.doesNotMatch(notice, /<script|<form|<input/i);
});

import {
  managedApplicationLinks,
  managedServiceMap,
  managedServiceOperationsBusy,
  managedServiceRows,
  healthAreas,
  managedServiceFacts,
  managedServiceProblems,
  managedServiceRuntimeText,
  managedServiceUnitState,
  mib,
  revisionModel,
  safeInternalPath,
  setupModel,
  staticLinks,
  visibleOperations,
} from "../../cockpit/src/view-model.js";
import {parseJsonOutput} from "../../cockpit/src/api.js";

function seeded(seed) {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

function fuzzValue(random, depth = 0) {
  const hostile = [
    null,
    true,
    false,
    0,
    -1,
    2 ** 31 - 1,
    "",
    "../",
    "' OR 1=1 --",
    '<img src=x onerror="globalThis.__nas_xss=1">',
    "\r\nX-Injected: yes",
    "A".repeat(2048),
  ];
  if (depth >= 3 || random() < 0.55) return hostile[Math.floor(random() * hostile.length)];
  if (random() < 0.5)
    return Array.from({length: Math.floor(random() * 6)}, () => fuzzValue(random, depth + 1));
  const result = {};
  for (let i = 0; i < Math.floor(random() * 6); i += 1)
    result[`k${Math.floor(random() * 20)}`] = fuzzValue(random, depth + 1);
  return result;
}

test("V2 view-model helpers stay total over malformed JSON-shaped backend data", () => {
  const random = seeded(0x4e415332);
  const functions = [
    (value) => managedServiceMap(value),
    (value) => managedServiceRows(value),
    (value) => revisionModel(value),
    (value) => staticLinks(value),
    (value) => managedApplicationLinks(value),
    (value) => safeInternalPath(value),
    (value) => setupModel(value),
    (value) => healthAreas(value),
    (value) => healthAreas({health: value}),
    (value) => managedServiceFacts(value),
    (value) => managedServiceFacts({milestones: value}),
    (value) => managedServiceProblems({problems: value}),
    (value) => managedServiceUnitState(value),
    (value) => managedServiceRuntimeText(value),
    (value) => managedServiceOperationsBusy(value),
    (value) => visibleOperations(value),
    (value) => mib(value),
  ];
  for (let i = 0; i < 2000; i += 1) {
    const value = fuzzValue(random);
    for (const fn of functions) assert.doesNotThrow(() => fn(value));
  }
});

test("V2 link helpers fail closed on external and control-character paths", () => {
  for (const value of [
    "//evil.invalid/",
    "https://evil.invalid/",
    "javascript:alert(1)",
    "/ok\r\nX-Injected: yes",
  ]) {
    assert.equal(safeInternalPath(value), null);
  }
  assert.deepEqual(
    managedApplicationLinks({
      managedServiceLinks: [
        {id: "bad", label: "bad", url: "//evil.invalid/"},
        {id: "script", label: "script", url: "javascript:alert(1)"},
        {id: "plain", label: "plain", url: "http://photos.example/"},
        {id: "credentials", label: "credentials", url: "https://user:secret@photos.example/"},
        {id: "good", label: "good", url: "/shares/"},
        {id: "hostname", label: "hostname", url: "https://photos.example/"},
      ],
    }).map((entry) => entry.id),
    ["good", "hostname"],
  );
});

test("JSON output parser accepts JSON only and never evaluates injected code", () => {
  globalThis.__nas_xss = 0;
  const payload = JSON.stringify({
    value: "<script>globalThis.__nas_xss=1</script>",
    nested: {constructor: {prototype: {polluted: true}}},
  });
  const parsed = parseJsonOutput(payload);
  assert.equal(parsed.value.includes("<script>"), true);
  assert.equal(globalThis.__nas_xss, 0);
  assert.equal({}.polluted, undefined);
  for (const invalid of [
    "",
    "{",
    "undefined",
    "(()=>{globalThis.__nas_xss=1})()",
    "<script>alert(1)</script>",
  ]) {
    assert.throws(() => parseJsonOutput(invalid));
  }
  assert.equal(globalThis.__nas_xss, 0);
});
