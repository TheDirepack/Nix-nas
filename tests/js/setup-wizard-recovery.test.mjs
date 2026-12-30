import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {createRequire} from "node:module";
import {fileURLToPath} from "node:url";
import {initialSetup} from "../../setup/first-start-wizard/src/setup-machine.js";

const wizardRoot = fileURLToPath(new URL("../../setup/first-start-wizard/", import.meta.url));
const wizardRequire = createRequire(path.join(wizardRoot, "package.json"));
const esbuildPath = wizardRequire.resolve("esbuild");
const {build} = (await import(esbuildPath)).default ?? (await import(esbuildPath));

// Renders the shipped wizard components (not copies) for each case.
async function render(cases) {
  const src = path.join(wizardRoot, "src");
  const entry = `
    import React from "react";
    import {renderToString} from "react-dom/server";
    import {Wizard, WizardStep} from "@patternfly/react-core";
    import SetupNotice from ${JSON.stringify(path.join(src, "SetupNotice.jsx"))};
    import ConfirmStep from ${JSON.stringify(path.join(src, "steps/ConfirmStep.jsx"))};
    import * as state from ${JSON.stringify(path.join(src, "setup-state.js"))};
    import * as machine from ${JSON.stringify(path.join(src, "setup-machine.js"))};
    const confirm = (props) => (
      <Wizard>
        <WizardStep id="wizard-confirm" name="Confirm">
          <ConfirmStep onRefreshPlan={() => {}} setup={{state: {...machine.initialSetup, phase: "absent"}}} {...props} />
        </WizardStep>
      </Wizard>
    );
    globalThis.__NAS_WIZARD__ = {
      state,
      machine,
      html: globalThis.__CASES__.map(([kind, props]) =>
        renderToString(kind === "notice" ? <SetupNotice onRefresh={() => {}} {...props} /> : confirm(props)),
      ),
    };
  `;
  const result = await build({
    stdin: {contents: entry, loader: "jsx", resolveDir: src},
    jsx: "automatic",
    jsxImportSource: "react",
    bundle: true,
    format: "cjs",
    platform: "node",
    write: false,
    logLevel: "silent",
    loader: {".css": "empty"},
    define: {"process.env.NODE_ENV": '"production"'},
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nas-wizard-recovery-"));
  const file = path.join(dir, "bundle.cjs");
  fs.writeFileSync(file, result.outputFiles[0].text);
  const originalError = console.error;
  console.error = () => {};
  globalThis.__CASES__ = cases;
  try {
    wizardRequire(file);
    return globalThis.__NAS_WIZARD__;
  } finally {
    console.error = originalError;
    delete globalThis.__CASES__;
    delete globalThis.__NAS_WIZARD__;
    fs.rmSync(dir, {recursive: true, force: true});
  }
}

const ADMINISTRATOR = {
  username: "nasadmin",
  name: "NAS Administrator",
  email: "admin@example.test",
  password: "administrator-password",
  confirm: "administrator-password",
};
const BLOCKED = {
  status: "manual-recovery-required",
  setupJournal: {status: "manual-recovery-required", step: "identity-database-regeneration"},
  message:
    "Setup stopped at identity-database-regeneration and needs manual recovery. Use nas-setup reconcile-first-start.",
};
const READY = {
  status: "ready",
  planDigest: "a".repeat(64),
  storage: {devices: []},
  setupJournal: null,
};
const confirmProps = (plan) => ({
  administrator: ADMINISTRATOR,
  accountProblem: "",
  keePassPassword: "database-password",
  allowDestructive: false,
  encryptStorage: true,
  plan,
});
const runSetupButton = (html) =>
  html.match(/<button[^>]*>(?:(?!<\/button>).)*Run setup(?:(?!<\/button>).)*<\/button>/s)?.[0];

test("manual recovery is shown before any password is submitted, without acknowledging it", async () => {
  const {html} = await render([["notice", {plan: BLOCKED}]]);
  const [notice] = html;
  assert.match(notice, /id="wizard-recovery-required"/);
  assert.match(notice, /Setup needs manual recovery/);
  assert.match(notice, /identity-database-regeneration/);
  assert.match(notice, /href="\/cockpit\/nas#\/setup"/);
  assert.doesNotMatch(
    notice,
    /<form|<input|<textarea/,
    "the wizard never collects a recovery acknowledgement",
  );
});

test("confirmation cannot start setup while the CLI reports manual recovery", async () => {
  const {html} = await render([
    ["confirm", confirmProps(BLOCKED)],
    ["confirm", confirmProps(READY)],
  ]);
  const [blocked, ready] = html;
  assert.match(blocked, /Setup cannot start until the recovery shown above is acknowledged/);
  assert.match(runSetupButton(blocked), /disabled=""/);
  assert.ok(runSetupButton(ready), "ready plan renders the submission button");
  assert.doesNotMatch(runSetupButton(ready), /disabled=""/);
});

test("interrupted but resumable journals are explained; clean plans render nothing", async () => {
  const resumable = {
    ...READY,
    passwordMode: "resume",
    setupJournal: {status: "failed", step: "identity-accounts"},
  };
  const {html} = await render([
    ["notice", {plan: resumable, idle: true}],
    ["notice", {plan: READY, idle: true}],
    ["notice", {plan: {...READY, setupJournal: {status: "running", step: "storage"}}}],
    ["notice", {plan: {status: "journal-invalid", message: "Invalid operation journal"}}],
    ["notice", {plan: {...READY, setupJournal: {status: "running", step: "storage"}}, idle: true}],
    ["notice", {plan: {...resumable, passwordMode: "fresh"}, idle: true}],
  ]);
  assert.match(html[0], /id="wizard-setup-resume"/);
  assert.match(html[0], /stopped at identity-accounts/);
  assert.match(html[0], /same administrator and KeePassXC passwords/);
  assert.equal(html[1], "");
  assert.equal(html[2], "", "an active worker's journal is reported by resume, not as interrupted");
  assert.match(html[3], /Setup journal needs repair/);
  assert.match(html[5], /Running setup resumes it\./);
  assert.doesNotMatch(html[5], /same administrator/);
  assert.match(html[4], /stopped at storage/, "no job is left after a power loss");
});

test("the plan decides whether setup can be submitted", async () => {
  const {state} = await render([]);
  assert.equal(state.planProblem(READY), "");
  assert.equal(state.planProblem({...READY, status: "complete"}), "");
  assert.match(state.planProblem({status: "state-invalid", message: "damaged"}), /damaged/);
  assert.match(state.planProblem(null), /not loaded/);
  assert.match(state.planProblem({status: "journal-invalid"}), /journal shown above is repaired/);
  assert.match(state.planProblem(BLOCKED), /recovery shown above is acknowledged/);
  assert.match(state.planProblem({...READY, planDigest: "not-a-digest"}), /not loaded/);
});

const JOB = {jobId: "a".repeat(24), status: "running"};
const FAILED = {
  ...JOB,
  status: "failed",
  manualRecovery: {required: true, message: "stopped at storage"},
};
const found = (job, capability = "first") => ({type: "found", job, capability});
const look = {type: "request", request: "look"};
const submit = {type: "request", request: "submit"};

async function machine() {
  const {machine: loaded} = await render([]);
  const run = (...events) => events.reduce(loaded.setupReducer, loaded.initialSetup);
  return {...loaded, run, actions: (...events) => loaded.setupActions(run(...events))};
}

test("a submission without a usable answer is never offered again before a check", async () => {
  const {run, actions} = await machine();
  const absent = [look, {type: "look-failed", status: 404, message: "none"}];
  const lost = [...absent, submit, {type: "submit-failed", refused: false, message: "network"}];
  assert.equal(run(...lost).phase, "uncertain");
  assert.equal(actions(...lost).submit, null);
  assert.equal(actions(...lost).back, false);
  assert.equal(actions(...lost).look[0], "Check for running setup");
  const unchecked = [...lost, look, {type: "look-failed", status: 503, message: "unverified"}];
  assert.equal(actions(...unchecked).submit, null, "a check that failed proves nothing");
  assert.equal(run(...unchecked).error, "unverified");
  assert.equal(run(...lost, look, found(JOB)).phase, "running");
  assert.equal(
    actions(...lost, look, {type: "look-failed", status: 404, message: "none"}).submit[0],
    "Run setup",
  );
  const refused = [
    ...absent,
    submit,
    {type: "submit-failed", refused: true, message: "stale plan"},
  ];
  assert.equal(actions(...refused).submit[0], "Run setup");
  assert.equal(run(...refused).error, "stale plan");
});

test("polling survives interruptions and ignores answers that are out of date", async () => {
  const {run, actions} = await machine();
  const running = [look, found(JOB)];
  const interrupted = run(...running, {type: "poll-failed"});
  assert.equal(interrupted.phase, "running");
  assert.equal(interrupted.interrupted, true);
  const answer = {type: "polled", job: {...JOB, status: "complete"}, capability: "first"};
  const complete = run(...running, {type: "poll-failed"}, answer);
  assert.equal(complete.phase, "complete");
  assert.equal(complete.interrupted, false);
  const replaced = [...running, look, found({...JOB, jobId: "b".repeat(24)}, "second")];
  assert.equal(run(...replaced, answer).phase, "running");
  assert.equal(
    run(...replaced, {type: "poll-refused", capability: "first"}).capability,
    "second",
    "a refusal of the old authorization keeps the new one",
  );
  assert.equal(
    actions(...running, {type: "poll-refused", capability: "first"}).look[0],
    "Check for running setup",
  );
});

test("a failed job is retried only after its recovery was checked again", async () => {
  const {run, actions} = await machine();
  const failed = [look, found(FAILED)];
  const answer = (plan, error = "") => ({type: "plan", plan, error});
  assert.equal(actions(look, found({...JOB, status: "failed"})).submit[0], "Retry setup");
  assert.equal(actions(...failed).submit, null);
  assert.equal(
    actions(...failed, answer(READY)).submit,
    null,
    "a plan nobody asked for clears nothing",
  );
  assert.equal(actions(...failed, {type: "recheck"}, answer(READY)).submit[0], "Retry setup");
  for (const [plan, error, note] of [
    [BLOCKED, "", /still required/],
    [null, "HTTP 502", /could not be checked: HTTP 502/],
  ]) {
    const state = run(...failed, {type: "recheck"}, answer(plan, error));
    assert.equal(state.recovery.step, "required");
    assert.match(state.recovery.note, note);
  }
});

test("a reboot is final once accepted and stays available after a lost answer", async () => {
  const {run, actions} = await machine();
  const complete = [look, found({...JOB, status: "complete"})];
  const reboot = {type: "request", request: "reboot"};
  const lost = {type: "reboot-failed", refused: false, message: "network"};
  assert.equal(actions(...complete, reboot, lost).reboot, true);
  assert.match(run(...complete, reboot, lost).error, /got no answer/);
  const expired = {type: "reboot-failed", refused: true, status: 401, message: "expired"};
  assert.equal(actions(...complete, reboot, expired).look[0], "Request reboot access");
  const restarting = [...complete, reboot, {type: "reboot-accepted"}];
  assert.equal(run(...restarting, {type: "poll-failed"}, found(JOB)).phase, "restarting");
  assert.deepEqual(actions(...restarting), {back: false, submit: null, look: null, reboot: false});
});

test("a job document with an unknown status is not a job", async () => {
  const {splitJobDocument} = await machine();
  assert.throws(() => splitJobDocument({...JOB, status: "cancelled"}), /unusable/);
  assert.throws(() => splitJobDocument({}), /unusable/);
  assert.throws(() => splitJobDocument({status: "toString"}), /unusable/);
});

test("the review names the backend and layout and warns before disks are wiped", async () => {
  const create = {
    ...READY,
    requiresDestructiveConfirmation: true,
    storage: {backend: "zfs", pool: "tank", createPool: true, topology: "mirror", devices: []},
  };
  const keep = {
    ...READY,
    requiresDestructiveConfirmation: false,
    storage: {backend: "btrfs", pool: "tank", createPool: false, topology: "single", devices: []},
  };
  const {html} = await render([
    ["confirm", {...confirmProps(create), allowDestructive: true}],
    ["confirm", confirmProps(keep)],
  ]);
  const [wiped, kept] = html.map((text) => text.replaceAll("<!-- -->", ""));
  assert.match(wiped, /Storage backend: ZFS/);
  assert.match(wiped, /Pool layout: Mirror/);
  assert.match(wiped, /The listed devices will be wiped/);
  assert.match(kept, /Storage backend: Btrfs/);
  assert.doesNotMatch(kept, /Pool layout|will be wiped/);
});

test("the wipe warning is gone once the run is asked for", async () => {
  const plan = {...READY, requiresDestructiveConfirmation: true};
  const reviewing = {...confirmProps(plan), allowDestructive: true};
  const asked = (state) => ({state: {...initialSetup, phase: "absent", ...state}});
  const {html} = await render([
    ["confirm", reviewing],
    ["confirm", {...reviewing, setup: asked({request: "submit"})}],
  ]);
  const [before, submitting] = html;
  assert.match(before, /id="wizard-wipe-warning"/);
  assert.match(submitting, /Starting setup/);
  assert.doesNotMatch(submitting, /wizard-wipe-warning|will be wiped/);
});
