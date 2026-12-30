import {isApplicationName} from "./api.js";

export const MODES = [
  ["read", "Only read"],
  ["preview", "Read and check changes"],
  ["apply", "Make changes"],
];

const EFFECTS = {reads: "Reads", previews: "Checks a change", changes: "Changes the NAS"};
const REACH = {read: ["reads"], preview: ["reads", "previews"], apply: Object.keys(EFFECTS)};

export function effectText(tool) {
  return tool.asks ? `${EFFECTS[tool.effect]}, always waits for approval` : EFFECTS[tool.effect];
}

// Tools that the mode excludes stay visible, but do nothing.
export function reachable(tool, mode) {
  return REACH[mode].includes(tool.effect);
}

// A new agent reads the state of the NAS. Each change it gets later waits for a
// person until the administrator says otherwise.
export function newAgent(tools) {
  return {
    title: "",
    enabled: true,
    redirects: [],
    mode: "read",
    tools: tools.filter((tool) => tool.name === "status_overview").map((tool) => tool.name),
    applications: [],
    users: [],
    approval: tools.filter((tool) => tool.effect === "changes").map((tool) => tool.name),
    changesPerHour: 20,
    callsPerMinute: 60,
    from: 0,
    to: 0,
    tokenMinutes: 15,
  };
}

const LISTS = ["redirects", "applications", "users"];
export const NUMBERS = [
  ["changesPerHour", "Changes per hour", 0, 1000],
  ["callsPerMinute", "Calls per minute", 1, 600],
  ["from", "Works from hour", 0, 23],
  ["to", "Works until hour", 0, 23],
  ["tokenMinutes", "Minutes of a sign-in token", 5, 60],
];

// The form holds each list and number as text.
export function toForm(agent) {
  const form = {...agent};
  for (const name of LISTS) form[name] = agent[name].join("\n");
  for (const [name] of NUMBERS) form[name] = String(agent[name]);
  return form;
}

export function fromForm(form) {
  const agent = {...form};
  for (const name of LISTS) {
    agent[name] = [...new Set(form[name].split(/[\s,]+/).filter(Boolean))];
  }
  for (const [name, label, least, most] of NUMBERS) {
    const value = /^\d{1,4}$/.test(form[name].trim()) ? Number(form[name]) : NaN;
    if (!(value >= least && value <= most)) throw new Error(`${label}: use ${least} to ${most}.`);
    agent[name] = value;
  }
  return agent;
}

// What keeps the form from being saved, or "". added marks a new agent.
export function formProblem({id, added, taken, form}) {
  if (!isApplicationName(id) || id.length > 40) {
    return "Name: use up to 40 lowercase letters, digits and dashes.";
  }
  if (added && taken.includes(id)) return "An agent has this name already.";
  return form.title.trim() ? "" : "Title: give the agent a title.";
}

// An agent that can change the NAS is marked apart from one that only looks.
export function modeBadge({enabled, mode}) {
  if (!enabled) return ["neutral", "Off"];
  const label = MODES.find(([known]) => known === mode)?.[1];
  if (!label) return ["neutral", mode || "Unknown"];
  return [mode === "apply" ? "warning" : "ok", label];
}

export function toggled(list, name, on) {
  const rest = list.filter((other) => other !== name);
  return on ? [...rest, name] : rest;
}

export function withAgent(settings, name, agent) {
  const agents = {...settings.agents};
  if (agent) agents[name] = agent;
  else delete agents[name];
  return {...settings, agents};
}

const OPEN = 0;

export function openCalls({waiting, tools}) {
  return waiting
    .filter((call) => call.answer === OPEN)
    .map((call) => ({
      ...call,
      title: tools.find((tool) => tool.name === call.tool)?.title || call.tool,
      arguments: JSON.stringify(call.arguments, null, 2),
    }));
}

export function agentAddress(host, name) {
  return `https://${host}/mcp/${name}`;
}
