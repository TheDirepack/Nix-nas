import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp, readFile, rm, writeFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {tmpdir} from "node:os";
import {join} from "node:path";

const wizard = async (name) =>
  readFile(new URL(`../../setup/first-start-wizard/${name}`, import.meta.url), "utf8");

test("wizard shell references only relative, locally served assets", async () => {
  const html = await wizard("index.html");
  assert.match(html, /src="\.\/first-start-wizard\.js"/);
  assert.match(html, /href="\.\/first-start-wizard\.css"/);
  assert.doesNotMatch(html, /https?:\/\//, "wizard shell must not depend on CDN assets");
});

test("the wizard build refuses a page without its stylesheet", async (t) => {
  const require = createRequire(import.meta.url);
  const {verifyOutput} = require("../../setup/first-start-wizard/build.js");
  const output = await mkdtemp(join(tmpdir(), "nas-wizard-"));
  t.after(() => rm(output, {recursive: true, force: true}));
  await writeFile(join(output, "index.html"), await wizard("index.html"));
  await writeFile(join(output, "first-start-wizard.js"), "");
  assert.throws(() => verifyOutput(output), /missing asset \.\/first-start-wizard\.css/);
  const stylesheet = join(output, "first-start-wizard.css");
  await writeFile(stylesheet, "a{background:url(assets/gone.svg)}");
  assert.throws(() => verifyOutput(output), /missing asset assets\/gone\.svg/);
  await writeFile(stylesheet, "a{color:red}");
  verifyOutput(output);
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

test("btrfs presets label backend and mixed sizes, and layouts follow backend", async () => {
  const {layoutsFor, matchingPreset, presetLabel, recommendedLayout} =
    await import("../../setup/first-start-wizard/src/disks.js");
  const mixedBtrfs = {
    backend: "btrfs",
    topology: "raid1",
    devices: ["a", "b"],
    size: 4e12,
    spare: 1,
    mixed: true,
  };
  const zfsSingle = {
    backend: "zfs",
    topology: "single",
    devices: ["a"],
    size: 4e12,
    spare: 0,
  };
  assert.equal(
    presetLabel(mixedBtrfs),
    "Btrfs RAID1 on 2 disks (disks of different sizes) — about 4 TB for data, nothing is lost when one disk fails",
  );
  assert.match(presetLabel(zfsSingle), /^ZFS Single disk on one disk/);
  assert.equal(
    matchingPreset([mixedBtrfs, zfsSingle], {
      backend: "btrfs",
      topology: "raid1",
      devices: ["b", "a"],
    }),
    0,
  );
  assert.equal(
    matchingPreset([mixedBtrfs, zfsSingle], {
      backend: "zfs",
      topology: "raid1",
      devices: ["a", "b"],
    }),
    -1,
  );
  assert.equal(recommendedLayout(2, "btrfs"), "raid1");
  assert.equal(recommendedLayout(5, "btrfs"), "raid1c3");
  assert.equal(recommendedLayout(2, "zfs"), "mirror");
  const btrfsValues = layoutsFor("btrfs").map((item) => item.value);
  assert.deepEqual(btrfsValues, ["single", "raid1", "raid1c3", "raid1c4", "raid10", "raid0"]);
});

test("a layout that the operator chose stays when disks change", async () => {
  const {toggledDisk} = await import("../../setup/first-start-wizard/src/disks.js");
  const settings = {backend: "zfs", devices: ["a", "b"], topology: "mirror"};
  assert.deepEqual(toggledDisk(settings, "c", true), {
    devices: ["a", "b", "c"],
    topology: "raidz1",
  });
  assert.deepEqual(toggledDisk({...settings, manualLayout: true}, "c", true), {
    devices: ["a", "b", "c"],
    topology: "mirror",
  });
  assert.deepEqual(toggledDisk({...settings, manualLayout: true}, "b", false), {
    devices: ["a"],
    topology: "mirror",
  });
});

test("plan states are named in words", async () => {
  const {planStatusLabel} = await import("../../setup/first-start-wizard/src/setup-state.js");
  assert.equal(planStatusLabel("manual-recovery-required"), "Manual recovery required");
  assert.equal(planStatusLabel("journal-invalid"), "Setup journal is damaged");
  assert.equal(planStatusLabel("something-new"), "something-new");
});

test("the wizard refuses the administrator passwords that setup refuses", async () => {
  const {accountErrors} = await import("../../setup/first-start-wizard/src/validation.js");
  const error = (password, options) =>
    accountErrors(
      {username: "nasadmin", name: "Admin", email: "a@b.test", password, confirm: password},
      "a keepass passphrase",
      "a keepass passphrase",
      options,
    ).password;
  assert.match(error("abcdeabcdeabcde"), /6 different characters/);
  assert.match(error("ééééééééééééé"), /6 different characters/);
  assert.equal(error("abcdefabcdef"), "");
  // A resumed setup takes the password that it began with.
  assert.equal(error("abababababab", {resumed: true}), "");
  assert.match(error("short", {resumed: true}), /at least 12/);
});

const answers = async () => {
  const {accountErrors} = await import("../../setup/first-start-wizard/src/validation.js");
  const good = {
    username: "nasadmin",
    name: "Admin",
    email: "a@b.test",
    password: "administrator-password",
  };
  return (changes, keePass = "a keepass passphrase") => {
    const administrator = {...good, ...changes};
    return accountErrors({...administrator, confirm: administrator.password}, keePass, keePass);
  };
};

// The cases below follow parseAdministrator in go/internal/setupconfig.
test("the wizard takes a username only as setup takes it", async () => {
  const of = await answers();
  const refused = (username) => of({username}).username !== "";
  for (const username of ["a", "max_1-x", "a".repeat(32)]) {
    assert.equal(refused(username), false, username);
  }
  for (const username of ["_max", "1max", "-max", "Max", "a.b", "a".repeat(33), "akadmin"]) {
    assert.equal(refused(username), true, username);
  }
});

test("the wizard refuses control characters and lengths as setup does", async () => {
  const of = await answers();
  // Go refuses C0 and DEL in a line, and accepts C1.
  for (const [field, value] of [
    ["name", "Ad\u009fmin"],
    ["email", "a\u0080@b.test"],
    ["password", "administrator\u009dpassword"],
  ]) {
    assert.equal(of({[field]: value})[field], "", field);
  }
  for (const [field, value] of [
    ["name", "Ad\u0007min"],
    ["name", "Ad\u007fmin"],
    ["email", "a\u0000@b.test"],
    ["password", "administrator\tpassword"],
    // White space only, in Go's sense of white space.
    ["name", "\u0085\u00a0\u3000"],
    ["email", "a\u0085@b.test"],
    ["name", "é".repeat(257)],
    ["email", `${"a".repeat(314)}@b.test`],
    ["password", "abcdefgh".repeat(513)],
  ]) {
    assert.notEqual(of({[field]: value})[field], "", `${field}: ${JSON.stringify(value)}`);
  }
  assert.equal(of({name: "\ufeff"}).name, "");
  // Characters count, not UTF-16 units.
  assert.equal(of({name: "😀".repeat(256)}).name, "");
  assert.equal(of({email: `${"a".repeat(313)}@b.test`}).email, "");
});

test("the KeePassXC password differs from the administrator password in more than case", async () => {
  const of = await answers();
  const same = (password, keePass) => /must differ/.test(of({password}, keePass).keePass);
  assert.ok(same("Passphrase-(1)*[x]", "PASSPHRASE-(1)*[X]"));
  // As bytes.EqualFold: a final sigma and a long s fold, a dotted capital I does not.
  assert.ok(same("λόγος-and-some-more", "ΛΌΓΟΣ-AND-SOME-MORE"));
  assert.ok(same("ſeven-and-some-more", "seven-and-some-more"));
  assert.ok(!same("İstanbul-and-some-more", "i̇stanbul-and-some-more"));
  assert.ok(!same("passphrase.of.words", "passphrase-of-words"));
});

test("the wizard stacks the setup notice above the steps", async () => {
  const css = await wizard("src/wizard.css");
  assert.match(css, /\.nas-setup-main \{[^}]*flex-direction: column;/);
  assert.match(css, /\.nas-setup-notice \{/);
});
