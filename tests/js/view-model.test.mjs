import test from "node:test";
import assert from "node:assert/strict";
import {confirmationReducer} from "../../cockpit/src/lib/confirmation.js";
import {
  backupRows,
  backupVerifiable,
  commandOutput,
  protectedBadge,
  safeApplicationUrl,
  setupLevel,
  healthAreas,
  managedApplicationLinks,
  managedServiceFacts,
  managedServiceUpdate,
  managedServiceMap,
  managedServiceOperationsBusy,
  managedServiceRuntimeText,
  managedServiceUnitState,
  mib,
  revisionModel,
  safeInternalPath,
  setupModel,
  staticLinks,
  storageModel,
  updateApplyModel,
  visibleOperations,
} from "../../cockpit/src/view-model.js";

test("managed service and application link models follow V2 state", () => {
  const data = {
    managedServices: {
      services: [
        {
          id: "snapshot",
          label: "Create snapshot",
          managed: true,
          workloadKind: "job",
          effective: true,
          available: true,
          verified: true,
          runtimeAvailable: true,
          effectiveMode: "always",
        },
        {
          id: "waiting",
          managed: true,
          workloadKind: "job",
          effective: true,
          available: false,
          verified: false,
          runtimeAvailable: false,
        },
        {id: "vaultwarden", available: true, effectiveMode: "off"},
      ],
    },
    managedServiceLinks: [
      {id: "syncthing.web", label: "Syncthing", url: "/syncthing/", category: "Files", order: 20},
      {id: "files.web", label: "Files", url: "/shares/", category: "Files", order: 10},
    ],
    links: {accountSettings: "/settings/", identity: "/identity/if/user/"},
  };
  assert.equal(managedServiceMap(data).snapshot.effectiveMode, "always");
  assert.deepEqual(
    managedApplicationLinks(data).map((entry) => entry.id),
    ["files.web", "syncthing.web"],
  );
  assert.deepEqual(
    staticLinks(data)
      .map((entry) => entry.key)
      .sort(),
    ["accountSettings", "identity"],
  );
  data.storage = {
    backend: "zfs",
    capabilities: {snapshots: "zfs-snapshot", scrub: "zfs-scrub", replication: "zfs-send"},
  };
  data.services = {
    "nas-storage-manual-snapshot.service": {loadState: "loaded"},
    "nas-storage-manual-scrub.service": {loadState: "loaded"},
    "nas-storage-replication.service": {loadState: "not-found"},
    "grafana.service": {loadState: "loaded"},
  };
  assert.deepEqual(
    visibleOperations(data).map(([id]) => id),
    ["nas-storage-manual-snapshot", "nas-storage-manual-scrub", "snapshot", "protected-restart"],
  );
  data.storage = {
    backend: "xfs",
    capabilities: {snapshots: "", scrub: "", replication: ""},
  };
  assert.deepEqual(
    visibleOperations(data).map(([id]) => id),
    ["snapshot", "protected-restart"],
  );
  assert.equal(staticLinks(data).at(-1).url, "/metrics/");
});

test("the diagnostics pages are offered only when they are served and their units exist", () => {
  const loaded = {loadState: "loaded"};
  const services = {
    "grafana.service": loaded,
    "victoriametrics.service": loaded,
    "alertmanager.service": loaded,
    "ntfy-sh.service": loaded,
  };
  const urls = (data) => staticLinks(data).map((entry) => entry.url);
  assert.deepEqual(urls({services, diagnosticsWeb: true}), [
    "/metrics/",
    "/victoriametrics/",
    "/alerts/",
    "/notifications/",
  ]);
  for (const data of [{services, diagnosticsWeb: false}, {services}])
    assert.deepEqual(urls(data), ["/metrics/", "/notifications/"]);
  const withoutAlerting = {...services, "alertmanager.service": {loadState: "not-found"}};
  assert.deepEqual(urls({services: withoutAlerting, diagnosticsWeb: true}), [
    "/metrics/",
    "/victoriametrics/",
    "/notifications/",
  ]);
});

test("pages that bypass Managed services stand apart, and Cockpit Storage is not offered", () => {
  const links = {
    storage: "/cockpit/storage",
    network: "/cockpit/network",
    containers: "/cockpit/podman",
    virtualMachines: "/cockpit/@localhost/machines",
    scheduler: "/cockpit/system/services#/?type=timer",
  };
  assert.deepEqual(
    staticLinks({links}).map((entry) => [entry.key, entry.direct]),
    [
      ["network", false],
      ["containers", true],
      ["virtualMachines", true],
      ["scheduler", true],
    ],
  );
});

test("the storage card names the pool, its file system and its space", () => {
  const storage = {
    backend: "zfs",
    pool: "tank",
    healthy: true,
    stateLabel: "Healthy",
    used: 2e12,
    free: 0,
  };
  assert.equal(storageModel({storage}).fileSystem, "ZFS");
  assert.equal(storageModel({storage}).space, "2 TB used, nothing free");
  assert.equal(storageModel({}).state, "Status unavailable");
  assert.equal(storageModel({storage: {backend: "zfs"}}).space, "");
});

test("service runtime and memory formatting are deterministic", () => {
  assert.equal(managedServiceUnitState({managed: false, units: []}), "Status unavailable");
  assert.equal(
    managedServiceUnitState({
      stateLabel: "Partially running",
      units: [{active: true}, {active: false}],
      effectiveMode: "always",
    }),
    "Partially running",
  );
  assert.match(
    managedServiceRuntimeText({effectiveMode: "on-demand", running: false, idleSeconds: 600}),
    /authorized access/,
  );
  assert.equal(mib(10 * 1048576), "10.0");
  assert.equal(mib(Number.NaN), "—");
});

test("setup and revision models retain recovery distinctions", () => {
  assert.deepEqual(
    setupModel({
      setup: {
        firstStart: {
          status: "ready",
          message: "ready",
          requiresDestructiveConfirmation: true,
          accountCount: 3,
        },
      },
    }),
    {
      complete: false,
      verified: false,
      pending: true,
      ready: true,
      status: "ready",
      message: "ready",
      configPath: "",
      planDigest: "",
      storage: {},
      accountCount: 3,
      destructiveRequired: true,
      journal: null,
    },
  );
  assert.equal(revisionModel({dirty: true}).checkout, "dirty");
  assert.equal(revisionModel({dirty: null}).checkout, "unknown");
  assert.deepEqual(revisionModel({ok: false, error: "unsafe tree"}), {
    kind: "error",
    error: "unsafe tree",
  });
});

test("operation conflicts disable V2 lifecycle controls while privileged work is active", () => {
  const data = {
    operations: {
      busyClasses: ["storage"],
      managedServicesConflicts: ["runtime", "appliance", "first-start"],
    },
  };
  assert.equal(managedServiceOperationsBusy(data), false);
  data.operations.busyClasses.push("runtime");
  assert.equal(managedServiceOperationsBusy(data), true);
});

test("backend link destinations remain same-origin root-relative paths", () => {
  assert.equal(safeInternalPath("/identity/"), "/identity/");
  assert.equal(safeInternalPath("/docs/?q=test#section"), "/docs/?q=test#section");
  for (const value of [
    null,
    1,
    "",
    "//evil.invalid/",
    "https://evil.invalid/",
    "javascript:alert(1)",
    "/\\evil.example/",
    "/ok\r\nX-Test: bad",
  ]) {
    assert.equal(safeInternalPath(value), null, String(value));
  }
});

test("backup rows render CLI observations and never infer success", () => {
  const rows = backupRows({
    backup: {
      rows: [
        {
          id: "repository",
          label: "Restic repository",
          state: "attention",
          summary: "Same pool",
          detail: "x",
        },
        {id: "last-backup", label: "Last backup", state: "succeeded", summary: "Succeeded"},
        null,
        {label: "missing id"},
      ],
    },
  });
  assert.deepEqual(
    rows.map((row) => [row.id, row.state]),
    [
      ["repository", "attention"],
      ["last-backup", "unavailable"],
    ],
  );
  for (const data of [
    {},
    {backup: null},
    {backup: {rows: []}},
    {backup: {ok: false, error: "Policy missing", rows: []}},
  ]) {
    const [row] = backupRows(data);
    assert.equal(row.state, "unavailable");
    assert.equal(row.summary, "Status unavailable");
  }
  assert.equal(
    backupRows({backup: {error: "Policy missing", rows: []}})[0].detail,
    "Policy missing",
  );
});

test("update apply availability renders nas-update admission and fails closed", () => {
  assert.deepEqual(updateApplyModel({applyBlockers: []}), {available: true, reasons: []});
  assert.deepEqual(
    updateApplyModel({
      applyBlockers: [
        {
          code: "external-probe-unconfigured",
          message: "Set nas.update.externalProbeCommand.",
        },
        {code: "external-probe-invalid"},
      ],
    }),
    {
      available: false,
      reasons: ["Set nas.update.externalProbeCommand.", "external-probe-invalid"],
    },
  );
  for (const unavailable of [undefined, null, [], {}, {applyBlockers: "none"}]) {
    assert.equal(updateApplyModel(unavailable).available, false);
  }
  assert.deepEqual(updateApplyModel({ok: false, error: "nas-update failed"}).reasons, [
    "nas-update failed",
  ]);
});

test("policy, runtime, settings and health of an application are separate answers", () => {
  const facts = (service) =>
    Object.fromEntries(
      managedServiceFacts(service).map(({term, level, text}) => [term, [level, text]]),
    );
  const service = {
    stateLabel: "Running",
    statusLevel: "ok",
    requestedMode: "always",
    milestones: {published: "yes", applied: "yes", converged: "yes", healthy: "unknown"},
  };
  assert.deepEqual(facts(service), {
    Runtime: ["ok", "Running"],
    Policy: ["neutral", "Always on"],
    Settings: ["ok", "In effect"],
    Health: ["neutral", "Not checked"],
  });
  for (const [milestones, settings, health] of [
    [{published: "no", applied: "no", converged: "no"}, "Not published", "Not checked"],
    [{published: "yes", applied: "no", converged: "no"}, "Not applied", "Not checked"],
    [
      {published: "yes", applied: "yes", converged: "no", healthy: "no"},
      "Partly in effect",
      "Not healthy",
    ],
    [{published: "yes", applied: "yes", converged: "unknown"}, "Unknown", "Not checked"],
    [undefined, "Unknown", "Not checked"],
  ]) {
    const result = facts({...service, milestones});
    assert.equal(result.Settings[1], settings);
    assert.equal(result.Health[1], health);
    assert.equal(result.Runtime[1], "Running");
  }
});

test("a health area without a known answer is unknown, never good", () => {
  assert.deepEqual(
    healthAreas({health: {areas: [{id: "backup", label: "Backup", state: "ok", summary: "Done"}]}}),
    [{id: "backup", label: "Backup", level: "ok", text: "OK", summary: "Done"}],
  );
  for (const state of [undefined, "fine", "constructor"]) {
    assert.equal(healthAreas({health: {areas: [{id: "backup", state}]}})[0].text, "Unknown");
  }
  for (const health of [undefined, {areas: []}, {ok: false, error: "probe failed"}]) {
    const [row] = healthAreas({health});
    assert.equal(row.text, "Unknown");
    assert.ok(row.summary);
  }
});

test("a confirmation keeps its error and never repeats an action of unknown outcome", () => {
  const ask = {type: "ask", question: {title: "Apply?"}};
  const run = (...events) => events.reduce(confirmationReducer, null);
  assert.equal(run(ask, {type: "run"}, {type: "done"}), null);
  assert.equal(run(ask, {type: "cancel"}), null);
  assert.equal(run(ask, {type: "run"}, {type: "cancel"}).phase, "running");
  assert.equal(run(ask, {type: "run"}, {...ask, question: {title: "Other"}}).title, "Apply?");
  const refused = run(ask, {type: "run"}, {type: "refused", error: "no space"});
  assert.deepEqual(
    [refused.phase, refused.error, refused.title],
    ["refused", "no space", "Apply?"],
  );
  assert.equal(confirmationReducer(refused, {type: "run"}).error, "");
  assert.equal(run(ask, {type: "run"}, {type: "unknown", error: "closed"}).phase, "unknown");
});

test("an offered update names what changes and keeps only web links", () => {
  assert.equal(managedServiceUpdate({}), null);
  assert.equal(managedServiceUpdate({update: {images: [{current: "r.io/app:1@sha256:0"}]}}), null);
  const update = managedServiceUpdate({
    update: {
      images: [
        {
          current: "r.io:5000/a/app:1.0@sha256:0",
          next: "r.io:5000/a/app:1.1@sha256:1",
          major: "2.0",
          source: "https://example.com/app",
        },
        {
          current: "r.io/db:16@sha256:0",
          next: "r.io/db:16@sha256:1",
          source: "javascript:alert(1)",
        },
      ],
    },
  });
  assert.deepEqual(update, {
    compatible: ["app:1.0 to app:1.1", "db:16: a newer build"],
    major: ["app:1.0 to app:2.0"],
    refused: "",
    failed: false,
    sources: ["https://example.com/app"],
  });
});

test("what was not observed is neither shown as good nor as broken", () => {
  assert.deepEqual(protectedBadge(true), {level: "ok", text: "ready"});
  assert.deepEqual(protectedBadge(false), {level: "warning", text: "locked"});
  assert.deepEqual(protectedBadge(undefined), {level: "neutral", text: "unknown"});
  assert.equal(storageModel({storage: {healthy: true}}).level, "ok");
  assert.equal(storageModel({storage: {healthy: false}}).level, "failed");
  assert.equal(storageModel({storage: {healthy: null}}).level, "neutral");
  assert.equal(storageModel({}).level, "neutral");
  assert.equal(backupRows({})[0].level, "neutral");
  const rows = ["ok", "attention", "unavailable", "new-state"].map((state) => ({id: state, state}));
  assert.deepEqual(
    backupRows({backup: {rows}}).map((row) => row.level),
    ["ok", "warning", "neutral", "neutral"],
  );
  assert.deepEqual(
    ["complete", "ready", "unknown", "journal-invalid", "state-invalid"].map(setupLevel),
    ["ok", "warning", "neutral", "failed", "failed"],
  );
});

test("a restore test is refused only without a repository", () => {
  const verifiable = (evidence) => backupVerifiable({backup: {evidence}});
  assert.equal(verifiable({configured: "no", successful: "no"}), false);
  for (const evidence of [
    {configured: "yes", successful: "yes"},
    {configured: "yes", successful: "no"},
    {configured: "yes", successful: "unknown"},
    {configured: "unknown", successful: "unknown"},
    {},
    undefined,
  ]) {
    assert.equal(verifiable(evidence), true, JSON.stringify(evidence));
  }
});

test("the output of a command is its text, and a failure names its status", () => {
  assert.deepEqual(commandOutput({returncode: 0, stdout: "## main\n M a\n", stderr: ""}), {
    stdout: "## main\n M a",
    stderr: "",
    note: "",
    failed: null,
  });
  assert.equal(commandOutput({returncode: 128, stderr: "fatal\n"}).failed, 128);
  assert.deepEqual(commandOutput(undefined), {
    stdout: "",
    stderr: "",
    note: "The command printed nothing.",
    failed: null,
  });
  assert.equal(
    commandOutput({unit: "nas-update-sync.service", stdout: "", stderr: ""}).note,
    "Started nas-update-sync.service.",
  );
});

test("only a path of the NAS or a web address without a password becomes a link", () => {
  assert.equal(safeApplicationUrl("https://notes.local/"), "https://notes.local/");
  assert.equal(safeApplicationUrl("/notes/"), "/notes/");
  for (const value of [
    "javascript:alert(1)",
    "http://notes.local/",
    "https://a:b@host/",
    "",
    null,
  ]) {
    assert.equal(safeApplicationUrl(value), null, String(value));
  }
});
