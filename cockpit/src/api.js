function requireSpawn(spawn) {
  if (typeof spawn !== "function") throw new Error("Cockpit process API is unavailable.");
  return spawn;
}

export function parseJsonOutput(output) {
  return JSON.parse(output);
}

function jsonResult(process) {
  // Cockpit Deferred callbacks do not turn thrown parse errors into rejections.
  return Promise.resolve(process).then(parseJsonOutput);
}

function sha256(value, label) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(`${label} must be a lowercase SHA-256 digest.`);
  }
  return value;
}

// nas-cockpit-api is the only command that this page starts. It holds the list of
// what the page may do; there is no second way to a privileged command.
export async function api(args, spawn = globalThis.cockpit?.spawn) {
  const run = requireSpawn(spawn);
  return jsonResult(run(["nas-cockpit-api", ...args], await processOptions()));
}

export async function apiInput(args, payload, spawn = globalThis.cockpit?.spawn) {
  const run = requireSpawn(spawn);
  const options = await processOptions();
  const process = run(["nas-cockpit-api", ...args], options);
  process.input(JSON.stringify(payload));
  return jsonResult(process);
}

// All administrators share one root session, so the audit log cannot see who sent
// a request. The gate in front of Cockpit gives each sign-in an ID for that. A
// request without one still works.
async function signIn() {
  try {
    const response = await fetch("/cockpit/nas-sign-in", {
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    const id = response.ok ? await response.text() : "";
    return /^[0-9a-f]{32}$/.test(id) ? id : "";
  } catch {
    return "";
  }
}

async function processOptions() {
  const options = {superuser: "require", err: "message"};
  const id = await signIn();
  if (id) options.environ = [`NAS_COCKPIT_SIGN_IN=${id}`];
  return options;
}

export function managedServicesDocument(spawn = globalThis.cockpit?.spawn) {
  return api(["services-document"], spawn);
}

const APPLICATION = /^[a-z][a-z0-9-]{0,63}$/;

export function isApplicationName(value) {
  return typeof value === "string" && APPLICATION.test(value);
}

function applicationName(value) {
  if (!isApplicationName(value)) {
    throw new Error("Invalid Managed Services V2 application file name.");
  }
  return value;
}

// The application selects one file. It is null while the desired state is one file.
function sendServices(command, content, revision, application, spawn) {
  const request = {revision: sha256(revision, "Revision"), ...content};
  if (application !== null) request.application = applicationName(application);
  return apiInput([command], request, spawn);
}

export function replaceManagedServicesDocument(
  yaml,
  revision,
  application,
  spawn = globalThis.cockpit?.spawn,
) {
  if (typeof yaml !== "string" || yaml.length === 0) {
    throw new Error("Managed Services V2 YAML must not be empty.");
  }
  return sendServices("services-replace", {yaml}, revision, application, spawn);
}

export function replaceManagedServicesJsonDocument(
  document,
  revision,
  application,
  spawn = globalThis.cockpit?.spawn,
) {
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new Error("Managed Services V2 schema editor value must be an object.");
  }
  return sendServices("services-replace", {document}, revision, application, spawn);
}

// Checks a change without saving it and returns the access that it adds. The
// content is YAML text or the value of the schema form.
export function reviewManagedServicesDocument(
  content,
  revision,
  application,
  spawn = globalThis.cockpit?.spawn,
) {
  const request = typeof content === "string" ? {yaml: content} : {document: content};
  return sendServices("services-review", request, revision, application, spawn);
}

// Status 1 means that nas-cockpit-api refused the change or that nothing changed.
// Any other failure, such as a lost connection, leaves the outcome open.
export function changeRejected(reason) {
  return reason?.exit_status === 1;
}

export function removeManagedServicesApplication(
  revision,
  application,
  spawn = globalThis.cockpit?.spawn,
) {
  return apiInput(
    ["services-remove"],
    {revision: sha256(revision, "Revision"), application: applicationName(application)},
    spawn,
  );
}

export function splitManagedServices(revision, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["services-split"], {revision: sha256(revision, "Revision")}, spawn);
}

// Describes a change of disks without making it.
export function reviewDisks(request, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["disks-review"], {request}, spawn);
}

// request also has the reviewed disks and the serial numbers that were typed.
export function changeDisks(request, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["disks-change"], {request}, spawn);
}

export function stopDiskTest(disk, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["disks-stop-test"], {disk}, spawn);
}

// Replaces the settings of every agent. revision names the ones that were read.
export function setAgents(settings, revision, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["agents-set"], {revision: sha256(revision, "Revision"), settings}, spawn);
}

export function answerAgent(id, approve, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["agents-answer"], {id, answer: approve ? "approve" : "deny"}, spawn);
}

export function listPresets(spawn = globalThis.cockpit?.spawn) {
  return api(["presets"], spawn);
}

// preset is {source}, a name in the catalogue or a link, or {text}.
export function reviewPreset(preset, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["preset-review"], preset, spawn);
}

// reviewed is the digest of the review that the administrator saw.
export function installPreset(preset, reviewed, spawn = globalThis.cockpit?.spawn) {
  return apiInput(["preset-install"], {...preset, reviewed: sha256(reviewed, "Review")}, spawn);
}

export function setManagedServiceMode(serviceId, mode, spawn = globalThis.cockpit?.spawn) {
  if (!isApplicationName(serviceId)) {
    throw new Error("Invalid Managed Services V2 service identifier.");
  }
  if (!new Set(["off", "on-demand", "always"]).has(mode)) {
    throw new Error("Invalid Managed Services V2 service mode.");
  }
  return apiInput(["services-set"], {service: serviceId, mode}, spawn);
}

// Starts newer images of an application on a copy of its data. major also
// accepts another major version.
export function updateManagedService(serviceId, major, spawn = globalThis.cockpit?.spawn) {
  if (!isApplicationName(serviceId)) {
    throw new Error("Invalid Managed Services V2 service identifier.");
  }
  return apiInput(
    ["services-update"],
    {service: serviceId, mode: major ? "major" : "compatible"},
    spawn,
  );
}
