const ACTIONS = {
  action: "Started a job",
  "services-set": "Changed the mode of an application",
  "services-replace": "Edited an application",
  "services-remove": "Removed an application",
  "services-split": "Gave each application its own file",
  "services-update": "Updated an application",
  "applications-revision": "Saved a version of the applications",
  "managed-services": "Applications",
  "update-control": "Started an update of the system",
  "update-keep": "Kept the new version of the system",
  "disks-change": "Changed a pool",
  "disks-stop-test": "Stopped the test of a disk",
  disks: "Changed a pool",
  "database-copy": "Downloaded the password database",
  "agents-set": "Changed the agents",
  "agents-answer": "Answered an agent",
  applications_apply: "Edited an application",
  applications_remove: "Removed an application",
  applications_mode: "Changed the mode of an application",
  applications_update: "Updated an application",
  accounts_create: "Created an account",
  accounts_disable: "Disabled an account",
  access_grant: "Gave access",
  access_revoke: "Took access away",
  backups_verify: "Started a restore test",
  storage_snapshot: "Took a snapshot",
  storage_scrub: "Checked the pool",
  updates_apply: "Started an update of the system",
  "first-start-reconcile": "Confirmed a repaired setup",
  "first-start": "Setup",
  "account-apply": "Changed an account",
  "account-disable": "Disabled an account",
  "state-restore": "Restored the state",
  unlock: "Unlocked the NAS",
  model_created: "Created in Authentik",
  model_updated: "Changed in Authentik",
  model_deleted: "Deleted in Authentik",
  user_write: "Changed a user",
  password_set: "Set a password",
  secret_view: "Read a secret",
  secret_rotate: "Replaced a secret",
  impersonation_started: "Acted as another user",
  impersonation_ended: "Stopped acting as another user",
};

const OUTCOMES = {
  done: ["ok", "Done"],
  started: ["neutral", "Started"],
  failed: ["failed", "Failed"],
  unknown: ["warning", "Outcome unknown"],
  refused: ["warning", "Refused"],
  waiting: ["neutral", "Waited for approval"],
};

const VIAS = {cockpit: "Cockpit", account: "NAS account", unlock: "unlock page"};

function who({users, via}) {
  if (users?.length) return `${users.join(" or ")} (${VIAS[via] || via})`;
  if (via === "cockpit") return "An administrator in Cockpit";
  return via ? `The NAS (${via})` : "The NAS";
}

// One list of the log of the NAS and of Authentik, the newest first.
export function changeRows({events = [], authentik = {}}) {
  const rows = [
    ...events.map((event) => ({
      key: event.id,
      time: event.time,
      who: who(event),
      what: ACTIONS[event.action] || event.action,
      target: event.target || "",
      outcome: OUTCOMES[event.outcome] || ["neutral", "Not finished"],
    })),
    ...(authentik.events || []).map((event, index) => ({
      key: `authentik-${index}`,
      time: event.time,
      who: `${event.user} (Authentik)`,
      what: ACTIONS[event.action] || event.action,
      target: event.target,
      outcome: OUTCOMES.done,
    })),
  ];
  return rows.sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
}

export function matchingRows(rows, text) {
  const wanted = text.trim().toLowerCase();
  if (!wanted) return rows;
  return rows.filter((row) =>
    [row.who, row.what, row.target, row.outcome[1]].some((value) =>
      value.toLowerCase().includes(wanted),
    ),
  );
}
