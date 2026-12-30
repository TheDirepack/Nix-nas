import {diskSize} from "./disks-model.js";

const MODE_LABELS = {
  off: "Off",
  "on-demand": "On demand",
  always: "Always on",
};

export function modeLabel(service, mode) {
  // An enabled job runs on its schedule or when it is started.
  if (mode === "always" && service?.workloadKind === "job") return "Enabled";
  return MODE_LABELS[mode] || mode || "unknown";
}

export const LINK_LABELS = {
  identity: "Identity (Authentik)",
  accountSettings: "My account settings",
  docs: "NAS help",
  backups: "Backups (Hangar)",
  containers: "Containers",
  virtualMachines: "Virtual machines",
  network: "Network and firewall",
  power: "Power",
  logs: "System logs",
  terminal: "Terminal",
  scheduler: "Schedules",
};

// Cockpit pages that change what Managed Services V2 runs without telling it.
const DIRECT_LINKS = new Set(["containers", "virtualMachines", "scheduler"]);

// Jobs and pages of the appliance itself. Those whose unit is not installed,
// or whose backend capability is absent, are not offered.
const HOST_JOBS = [
  ["nas-alert-test", "Send a test alert", "nas-alert-test.service", null],
  [
    "nas-backup-restore-verify",
    "Verify the latest backup",
    "nas-backup-restore-verify.service",
    null,
  ],
  [
    "nas-storage-manual-snapshot",
    "Take a snapshot",
    "nas-storage-manual-snapshot.service",
    "snapshots",
  ],
  [
    "nas-storage-manual-scrub",
    "Check all data for damage",
    "nas-storage-manual-scrub.service",
    "scrub",
  ],
  [
    "nas-storage-replication",
    "Replicate the snapshots now",
    "nas-storage-replication.service",
    "replication",
  ],
];
// The units of the diagnostics pages also run while Caddy does not serve the pages.
const DIAGNOSTICS_PAGES = new Set(["/victoriametrics/", "/alerts/"]);
const HOST_PAGES = [
  ["Grafana", "/metrics/", "grafana.service"],
  ["VictoriaMetrics", "/victoriametrics/", "victoriametrics.service"],
  ["Alerts", "/alerts/", "alertmanager.service"],
  ["Notifications", "/notifications/", "ntfy-sh.service"],
];

function unitInstalled(data, unit) {
  return data?.services?.[unit]?.loadState === "loaded";
}

const FILE_SYSTEMS = {
  zfs: "ZFS",
  btrfs: "Btrfs",
};

export function storageModel(data = {}) {
  const storage = data?.storage || {};
  const size = (bytes) => (bytes ? diskSize(bytes) : "nothing");
  const known = Number.isFinite(storage.used) && Number.isFinite(storage.free);
  const capabilities =
    storage.capabilities &&
    typeof storage.capabilities === "object" &&
    !Array.isArray(storage.capabilities)
      ? storage.capabilities
      : {};
  return {
    pool: storage.pool || "",
    fileSystem: FILE_SYSTEMS[storage.backend] || String(storage.backend || "unknown"),
    capabilities,
    healthy: storage.healthy === true,
    // null means that the pool could not be read, not that it is unwell.
    level: storage.healthy === true ? "ok" : storage.healthy === false ? "failed" : "neutral",
    state: storage.stateLabel || "Status unavailable",
    notice: storage.notice || "",
    space: known ? `${size(storage.used)} used, ${size(storage.free)} free` : "",
  };
}

export function managedServiceMap(data = {}) {
  const services = Array.isArray(data?.managedServices?.services)
    ? data.managedServices.services
    : [];
  return Object.fromEntries(
    services
      .filter(
        (service) =>
          service && typeof service === "object" && typeof service.id === "string" && service.id,
      )
      .map((service) => [service.id, service]),
  );
}

export function managedServiceRows(data = {}) {
  return Object.values(managedServiceMap(data)).sort((left, right) =>
    String(left.label || left.id).localeCompare(String(right.label || right.id)),
  );
}

export function revisionModel(update = {}) {
  update = update && typeof update === "object" && !Array.isArray(update) ? update : {};
  if (update.ok === false) return {kind: "error", error: update.error || "Unknown error"};
  const divergence =
    Number.isInteger(update.ahead) && Number.isInteger(update.behind)
      ? `${update.ahead} ahead / ${update.behind} approved update${update.behind === 1 ? "" : "s"} available`
      : "Upstream status unavailable until a tracking branch is configured";
  const checkout = update.dirty === true ? "dirty" : update.dirty === false ? "clean" : "unknown";
  return {
    kind: "status",
    revision: update.revision || "unknown",
    branch: update.branch || "unknown",
    upstream: update.upstream || "not configured",
    divergence,
    checked:
      Number.isInteger(update.fetchedAt) && update.fetchedAt > 0
        ? new Date(update.fetchedAt * 1000).toLocaleString()
        : "never",
    checkout,
  };
}

// nas-update owns apply admission; this only renders what its status reported.
// Missing or malformed status disables Apply because the API refuses it too.
export function updateApplyModel(update = {}) {
  update = update && typeof update === "object" && !Array.isArray(update) ? update : {};
  if (!Array.isArray(update.applyBlockers)) {
    return {
      available: false,
      reasons: [update.error || "nas-update did not report whether an update can be applied."],
    };
  }
  const reasons = update.applyBlockers.map((blocker) =>
    blocker && typeof blocker === "object"
      ? String(blocker.message || blocker.code || "Unknown update blocker")
      : String(blocker),
  );
  return {available: reasons.length === 0, reasons};
}

export function safeInternalPath(value) {
  if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//")) return null;
  if (value.includes("\\")) return null;
  if (
    [...value].some((character) => {
      const code = character.charCodeAt(0);
      return code < 32 || code === 127;
    })
  )
    return null;
  return value;
}

// An application can have its own hostname, which the portal links to directly.
export function safeApplicationUrl(value) {
  const path = safeInternalPath(value);
  if (path || typeof value !== "string" || !value.startsWith("https://")) return path;
  try {
    const url = new URL(value);
    return url.username || url.password ? null : url.href;
  } catch (_error) {
    return null;
  }
}

export function staticLinks(data = {}) {
  const links =
    data?.links && typeof data.links === "object" && !Array.isArray(data.links) ? data.links : {};
  const pages = HOST_PAGES.filter(
    ([, url, unit]) =>
      unitInstalled(data, unit) && (data.diagnosticsWeb === true || !DIAGNOSTICS_PAGES.has(url)),
  ).map(([label, url, unit]) => ({key: unit, label, url}));
  // Cockpit's Storage page knows neither the pools of the NAS nor their locks.
  // The Disks page does.
  return Object.entries(links)
    .filter(([key]) => key !== "storage")
    .map(([key, url]) => ({
      key,
      label: LINK_LABELS[key] || key,
      url: safeInternalPath(url),
      direct: DIRECT_LINKS.has(key),
    }))
    .filter((entry) => entry.url)
    .concat(pages);
}

export function managedApplicationLinks(data = {}) {
  const entries = Array.isArray(data?.managedServiceLinks) ? data.managedServiceLinks : [];
  return entries
    .filter(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        typeof entry.id === "string" &&
        typeof entry.label === "string" &&
        safeApplicationUrl(entry.url),
    )
    .map((entry) => ({
      ...entry,
      url: safeApplicationUrl(entry.url),
      category: typeof entry.category === "string" && entry.category ? entry.category : "Other",
      order: Number.isFinite(entry.order) ? entry.order : 0,
    }))
    .sort(
      (left, right) =>
        left.order - right.order ||
        left.category.localeCompare(right.category) ||
        left.label.localeCompare(right.label),
    );
}

export function setupModel(data = {}) {
  data = data && typeof data === "object" && !Array.isArray(data) ? data : {};
  const setup = data.setup;
  if (!setup || typeof setup !== "object") {
    return {
      complete: false,
      verified: false,
      pending: true,
      ready: false,
      status: "unknown",
      message:
        "First-start state is unavailable. Recheck the configuration or inspect the setup service.",
      configPath: "",
      planDigest: "",
      storage: {},
      accountCount: 0,
      destructiveRequired: false,
      journal: null,
    };
  }
  const firstStart =
    setup.firstStart && typeof setup.firstStart === "object" ? setup.firstStart : {};
  const stateStatus = setup.setupState?.status;
  const status = firstStart.status || stateStatus || "unknown";
  const complete = status === "complete";
  return {
    complete,
    verified: status === "complete",
    pending: !complete,
    ready: status === "ready",
    status,
    message: firstStart.message || setup.error || "First-start state is unavailable.",
    configPath: firstStart.configPath || "",
    planDigest: firstStart.planDigest || setup.setupState?.planDigest || "",
    storage: firstStart.storage || {},
    accountCount: Number(firstStart.accountCount || 0),
    destructiveRequired: firstStart.requiresDestructiveConfirmation === true,
    journal:
      setup.setupJournal && typeof setup.setupJournal === "object" ? setup.setupJournal : null,
  };
}

const HEALTH_LEVELS = {
  ok: ["ok", "OK"],
  attention: ["warning", "Needs attention"],
  failed: ["failed", "Failed"],
  stale: ["warning", "Out of date"],
  unknown: ["neutral", "Unknown"],
};

// The areas that nas-doctor reports. An answer that is missing is unknown.
export function healthAreas(data = {}) {
  const areas = Array.isArray(data?.health?.areas) ? data.health.areas : [];
  const rows = areas
    .filter((area) => area && typeof area === "object" && typeof area.id === "string")
    .map((area) => {
      const [level, text] = Object.hasOwn(HEALTH_LEVELS, area.state)
        ? HEALTH_LEVELS[area.state]
        : HEALTH_LEVELS.unknown;
      return {
        id: area.id,
        label: typeof area.label === "string" ? area.label : area.id,
        level,
        text,
        summary: typeof area.summary === "string" ? area.summary : "",
      };
    });
  if (rows.length) return rows;
  const error = data?.health?.error;
  return [
    {
      id: "unavailable",
      label: "Health",
      level: "neutral",
      text: "Unknown",
      summary:
        typeof error === "string" && error
          ? error
          : "The health of the NAS is not available. Refresh to retry.",
    },
  ];
}

const BACKUP_ROW_LEVELS = {ok: "ok", attention: "warning", unavailable: "neutral"};

export function backupRows(data = {}) {
  const backup = data?.backup;
  if (!backup || typeof backup !== "object" || !Array.isArray(backup.rows) || !backup.rows.length) {
    return [
      {
        id: "unavailable",
        label: "Backup",
        state: "unavailable",
        level: "neutral",
        summary: "Status unavailable",
        detail:
          typeof backup?.error === "string" && backup.error
            ? backup.error
            : "Backup status is unavailable. Refresh to retry.",
      },
    ];
  }
  return backup.rows
    .filter((row) => row && typeof row === "object" && typeof row.id === "string")
    .map((row) => {
      const state = Object.hasOwn(BACKUP_ROW_LEVELS, row.state) ? row.state : "unavailable";
      return {
        id: row.id,
        label: typeof row.label === "string" ? row.label : row.id,
        state,
        level: BACKUP_ROW_LEVELS[state],
        summary: typeof row.summary === "string" ? row.summary : "Status unavailable",
        detail: typeof row.detail === "string" ? row.detail : "",
      };
    });
}

// A restore test is useless without a repository. A configured one can hold
// snapshots of runs that left no record here, so the test itself looks.
export function backupVerifiable(data = {}) {
  return data?.backup?.evidence?.configured !== "no";
}

export function protectedBadge(ready) {
  if (ready === true) return {level: "ok", text: "ready"};
  if (ready === false) return {level: "warning", text: "locked"};
  return {level: "neutral", text: "unknown"};
}

const SETUP_FAILURES = new Set([
  "manual-recovery-required",
  "journal-invalid",
  "journal-unreadable",
  "state-invalid",
  "configuration-invalid",
]);

export function setupLevel(status) {
  if (status === "complete") return "ok";
  if (status === "unknown") return "neutral";
  return SETUP_FAILURES.has(status) ? "failed" : "warning";
}

// What a command of source-control or update-control printed.
export function commandOutput(result) {
  const text = (value) => (typeof value === "string" ? value.trimEnd() : "");
  const stdout = text(result?.stdout);
  const stderr = text(result?.stderr);
  // Starting a unit prints nothing; an inspection with nothing to show neither.
  const silent = result?.unit ? `Started ${result.unit}.` : "The command printed nothing.";
  return {
    stdout,
    stderr,
    note: stdout || stderr ? "" : silent,
    failed:
      Number.isInteger(result?.returncode) && result.returncode !== 0 ? result.returncode : null,
  };
}

export function managedServiceUnitState(service = {}) {
  service = service && typeof service === "object" && !Array.isArray(service) ? service : {};
  return typeof service.stateLabel === "string" ? service.stateLabel : "Status unavailable";
}

function desiredStateFact({published, applied, converged}) {
  if (published === "no") return ["warning", "Not published"];
  if (applied === "no") return ["warning", "Not applied"];
  if (converged === "no") return ["warning", "Partly in effect"];
  if (converged === "yes") return ["ok", "In effect"];
  return ["neutral", "Unknown"];
}

const HEALTH_FACTS = {yes: ["ok", "Healthy"], no: ["failed", "Not healthy"]};

// What runs, what the administrator chose, how far that choice got, and whether
// a check proved that the application works are separate answers.
export function managedServiceFacts(service = {}) {
  service = service && typeof service === "object" && !Array.isArray(service) ? service : {};
  const milestones =
    service.milestones && typeof service.milestones === "object" ? service.milestones : {};
  const facts = [
    ["Runtime", service.statusLevel, managedServiceUnitState(service)],
    ["Policy", "neutral", modeLabel(service, service.requestedMode)],
    ["Settings", ...desiredStateFact(milestones)],
    [
      "Health",
      ...(Object.hasOwn(HEALTH_FACTS, milestones.healthy)
        ? HEALTH_FACTS[milestones.healthy]
        : ["neutral", "Not checked"]),
    ],
  ];
  return facts.map(([term, level, text]) => ({term, level: String(level), text: String(text)}));
}

const tagOf = (image) => {
  const [name] = String(image).split("@");
  return name.slice(name.lastIndexOf("/") + 1);
};

// What the registries offer for an application, or null without anything newer.
export function managedServiceUpdate(service = {}) {
  const offer = service?.update;
  const images = Array.isArray(offer?.images) ? offer.images : [];
  const line = (image, next) =>
    tagOf(image.current) === next ? `${next}: a newer build` : `${tagOf(image.current)} to ${next}`;
  const compatible = images.filter((image) => image?.next);
  const major = images.filter((image) => image?.major);
  if (!compatible.length && !major.length) return null;
  const changes = (list, next) => list.map((image) => line(image, next(image)));
  const upgrade = (image) => `${tagOf(image.current).split(":")[0]}:${image.major}`;
  return {
    compatible: changes(compatible, (image) => tagOf(image.next)),
    major: changes(major, upgrade),
    refused: typeof offer.refused === "string" ? offer.refused : "",
    failed: offer.failed === true,
    sources: [
      ...new Set(
        images
          .map((image) => image?.source)
          .filter((source) => typeof source === "string" && source.startsWith("https://")),
      ),
    ],
  };
}

export function managedServiceProblems(service = {}) {
  return (Array.isArray(service?.problems) ? service.problems : []).filter(
    (problem) => typeof problem === "string" && problem,
  );
}

export function managedServiceRuntimeText(service = {}) {
  service = service && typeof service === "object" && !Array.isArray(service) ? service : {};
  const details = [];
  if (service.managed === false) details.push("Lifecycle remains native to the platform");
  if (service.runtimeAvailable === false) details.push("Runtime unavailable");
  if (service.effectiveMode === "on-demand" && service.running)
    details.push("Native idle lease active");
  else if (service.effectiveMode === "on-demand")
    details.push("Starts on authorized access or explicit wake");
  if (Number.isFinite(service.idleSeconds) && service.effectiveMode === "on-demand") {
    details.push(`Idle policy ${Math.ceil(service.idleSeconds / 60)} min`);
  }
  return details.join(" · ");
}

export function managedServiceOperationsBusy(data = {}) {
  const busy = new Set(
    Array.isArray(data?.operations?.busyClasses) ? data.operations.busyClasses : [],
  );
  const conflicts = Array.isArray(data?.operations?.managedServicesConflicts)
    ? data.operations.managedServicesConflicts
    : ["runtime", "appliance", "first-start"];
  return conflicts.some((item) => busy.has(item));
}

export function activeOperations(data = {}) {
  const active = data?.operations?.active;
  return (Array.isArray(active) ? active : []).map((entry) =>
    String(entry?.action || entry?.diagnostic || "unknown operation"),
  );
}

const UPDATE_UNIT = /^nas-update-(preview|sync|apply)\.service$/;

export function failedUpdates(data = {}) {
  return (Array.isArray(data?.failedUnits) ? data.failedUnits : [])
    .map((line) =>
      String(line)
        .split(/\s+/)
        .find((word) => UPDATE_UNIT.test(word)),
    )
    .filter(Boolean);
}

export function visibleOperations(data = {}) {
  const services = managedServiceMap(data);
  const jobs = Object.values(services)
    .filter(
      (service) =>
        service?.workloadKind === "job" &&
        ["managed", "effective", "verified", "available", "runtimeAvailable"].every(
          (field) => service[field] === true,
        ),
    )
    .map((service) => [service.id, service.label || service.id]);
  const capabilities = storageModel(data).capabilities;
  const hostJobs = HOST_JOBS.filter(
    ([, , unit, capability]) =>
      unitInstalled(data, unit) && (!capability || Boolean(capabilities[capability])),
  ).map(([id, label]) => [id, label]);
  return [...hostJobs, ...jobs, ["protected-restart", "Restart protected services"]];
}

export function mib(bytes) {
  if (!Number.isFinite(bytes)) return "—";
  return (bytes / 1048576).toFixed(bytes < 104857600 ? 1 : 0);
}
