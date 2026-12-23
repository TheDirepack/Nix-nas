import test from "node:test";
import assert from "node:assert/strict";
import {
  backupRows,
  managedApplicationLinks,
  managedServiceMap,
  managedServiceOperationsBusy,
  managedServiceRuntimeText,
  managedServiceUnitState,
  mib,
  revisionModel,
  safeInternalPath,
  setupModel,
  staticLinks,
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
  data.services = {
    "nas-zfs-manual-scrub.service": {loadState: "loaded"},
    "nas-syncoid.service": {loadState: "not-found"},
    "grafana.service": {loadState: "loaded"},
  };
  assert.deepEqual(
    visibleOperations(data).map(([id]) => id),
    ["nas-zfs-manual-scrub", "snapshot", "protected-restart"],
  );
  assert.equal(staticLinks(data).at(-1).url, "/metrics/");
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
          serviceCount: 8,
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
      serviceCount: 8,
      destructiveRequired: true,
      journal: null,
      authorityHealth: null,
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
