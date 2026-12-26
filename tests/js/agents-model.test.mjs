import test from "node:test";
import assert from "node:assert/strict";
import {
  effectText,
  fromForm,
  newAgent,
  openCalls,
  reachable,
  toForm,
  toggled,
  withAgent,
} from "../../cockpit/src/agents-model.js";

const TOOLS = [
  {name: "status_overview", title: "Status", effect: "reads"},
  {name: "applications_review", title: "Check", effect: "previews"},
  {name: "storage_scrub", title: "Scrub", effect: "changes"},
  {name: "updates_apply", title: "Update", effect: "changes", asks: true},
];

test("a new agent only reads, and asks before each change", () => {
  const agent = newAgent(TOOLS);
  assert.equal(agent.mode, "read");
  assert.deepEqual(agent.tools, ["status_overview"]);
  assert.deepEqual(agent.approval, ["storage_scrub", "updates_apply"]);
  assert.deepEqual([agent.applications, agent.users], [[], []]);
});

test("the form keeps the settings", () => {
  const agent = {...newAgent(TOOLS), redirects: ["http://localhost/a"], users: ["*"]};
  assert.deepEqual(fromForm(toForm(agent)), agent);
  const form = {...toForm(agent), applications: " photos, music\nphotos ", from: "8"};
  assert.deepEqual(fromForm(form).applications, ["photos", "music"]);
  assert.equal(fromForm(form).from, 8);
  for (const value of ["", "-1", "24", "1e1", "x"]) {
    assert.throws(() => fromForm({...form, from: value}), /Works from hour: use 0 to 23/);
  }
});

test("the mode decides which tools work", () => {
  const works = (mode) => TOOLS.filter((tool) => reachable(tool, mode)).length;
  assert.deepEqual(["read", "preview", "apply"].map(works), [1, 2, 4]);
  assert.match(effectText(TOOLS[3]), /always waits/);
});

test("changes of the list do not touch the version that was read", () => {
  const settings = {schemaVersion: 1, agents: {a: {title: "A"}}};
  assert.deepEqual(withAgent(settings, "b", {title: "B"}).agents.b, {title: "B"});
  assert.deepEqual(withAgent(settings, "a", null).agents, {});
  assert.deepEqual(settings.agents, {a: {title: "A"}});
  assert.deepEqual(toggled(["a", "b"], "a", false), ["b"]);
  assert.deepEqual(toggled(["a"], "a", true), ["a"]);
});

test("only calls without an answer are shown", () => {
  const call = {tool: "storage_scrub", arguments: {a: 1}};
  const calls = openCalls({
    tools: TOOLS,
    waiting: [
      {...call, id: "1", answer: 0},
      {...call, id: "2", answer: 1},
      {...call, id: "3", answer: 2},
    ],
  });
  assert.deepEqual(
    calls.map(({id, title, arguments: sent}) => [id, title, sent]),
    [["1", "Scrub", '{\n  "a": 1\n}']],
  );
});
