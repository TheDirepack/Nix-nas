import assert from "node:assert/strict";
import test from "node:test";
import {installPreset, reviewPreset} from "../../cockpit/src/api.js";
import {matchingPresets, presetFromLink} from "../../cockpit/src/presets-model.js";

test("a search needs every word, in any part of a preset", () => {
  const photos = {
    id: "immich",
    name: "Immich",
    description: "Photos and videos",
    category: "Media",
  };
  const films = {id: "jellyfin", name: "Jellyfin", description: "Films", category: "Media"};
  assert.deepEqual(matchingPresets([photos, films], " media  PHOTOS "), [photos]);
  assert.deepEqual(matchingPresets([photos, films], ""), [photos, films]);
});

test("only an https link opens a preset", () => {
  assert.deepEqual(presetFromLink(" https://example.org/a.yaml "), {
    source: "https://example.org/a.yaml",
  });
  assert.throws(() => presetFromLink("/etc/shadow"), /https/);
});

test("an installation names the review", async () => {
  const sent = [];
  const spawn = (args) =>
    Object.assign(Promise.resolve("{}"), {input: (text) => sent.push([args[1], JSON.parse(text)])});
  const digest = "a".repeat(64);
  await reviewPreset({source: "immich"}, spawn);
  await installPreset({text: "format: 1"}, digest, spawn);
  await assert.rejects(async () => installPreset({source: "immich"}, "stale", spawn), /Review/);
  assert.deepEqual(sent, [
    ["preset-review", {source: "immich"}],
    ["preset-install", {text: "format: 1", reviewed: digest}],
  ]);
});
