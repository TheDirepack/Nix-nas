import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const xss = '<img src=x onerror="globalThis.__nas_xss=(globalThis.__nas_xss||0)+1">';
const longToken = `long-${"W".repeat(2048)}`;
const hostileDisplayCorpus = [
  ["img-onerror", xss],
  ["script-tag", "<script>globalThis.__nas_xss=2</script>"],
  ["svg-onload", "<svg/onload=globalThis.__nas_xss=3>"],
  ["javascript-url", "javascript:globalThis.__nas_xss=4"],
  ["attribute-breakout", '"><img src=x onerror=globalThis.__nas_xss=5>'],
  ["details-ontoggle", '<details open ontoggle="globalThis.__nas_xss=6">x</details>'],
  ["body-onload", '<body onload="globalThis.__nas_xss=7">'],
  ["iframe-srcdoc", '<iframe srcdoc="<script>parent.__nas_xss=8<\\/script>"></iframe>'],
  ["data-html-url", "data:text/html,<script>parent.__nas_xss=9</script>"],
  ["single-quote-breakout", "'><svg onload=globalThis.__nas_xss=10>"],
  ["encoded-script", "&lt;script&gt;globalThis.__nas_xss=11&lt;/script&gt;"],
  ["mixed-case-script", "<ScRiPt>globalThis.__nas_xss=12</ScRiPt>"],
  ["nullish-tag", "<img src=x onerror=globalThis.__nas_xss=13\u0000>"],
  ["template-ish", "${globalThis.__nas_xss=14}<img src=x onerror=globalThis.__nas_xss=15>"],
  ["css-url", 'url("javascript:globalThis.__nas_xss=16")'],
  ["event-newline", '<img src=x\nonerror="globalThis.__nas_xss=17">'],
  ["bidi-long-text", "\u202e" + "W".repeat(1024)],
];

function overview() {
  return {
    host: `nas-${xss}`,
    protectedReady: true,
    zfsReplicationInstalled: true,
    authentikTokenWarning: "",
    setup: {
      firstStart: {status: "complete", message: "complete"},
      setupState: {status: "complete"},
    },
    identity: {
      ok: true,
      users: [{uid: "alice"}],
      groups: [],
      administrators: ["operator"],
      shareAuthority: "CopyParty",
    },
    capabilities: {
      ok: true,
      users: [
        {
          id: "alice",
          displayName: xss,
          administrator: false,
          capabilities: {
            files: {allowed: true, source: xss},
            webdav: {allowed: false, source: "default"},
            vault: {allowed: true, source: "group"},
          },
        },
      ],
    },
    featureControl: {
      features: [
        {
          id: "jellyfin",
          label: xss,
          description: xss,
          available: true,
          runtimeAvailable: true,
          effective: true,
          requestedMode: "on-demand",
          effectiveMode: "on-demand",
          allowedModes: ["off", "on-demand", "always"],
          running: false,
          idleRemainingSeconds: null,
          units: [],
        },
      ],
      memory: {
        residentEstimateMiB: {min: 100, max: 200, typical: 150},
        activeEstimateMiB: {min: 100, max: 200, typical: 150},
        configuredMaximumMiB: {min: 200, max: 300, typical: 250},
        onDemandSavingsMiB: {typical: 100},
        system: {availableBytes: 1024 * 1024 * 1024},
        components: [
          {
            id: "core",
            label: xss,
            configured: true,
            resident: true,
            mode: "core",
            estimateMiB: {min: 1, max: 2, typical: 1},
            currentBytes: 1024,
            notes: xss,
          },
        ],
      },
    },
    update: {
      revision: "deadbeef",
      branch: "main",
      upstream: "origin/main",
      ahead: 0,
      behind: 0,
      dirty: false,
    },
    services: [
      {
        unit: "cockpit.socket",
        active: "active",
        enabled: "enabled",
        sub: "listening",
        load: "loaded",
      },
    ],
    managedServices: {
      services: [
        {
          id: "policy-probe",
          label: xss,
          description: "hostile label probe",
          managed: true,
          requestedMode: "off",
          effectiveMode: "always",
          healthy: true,
          allowedModes: ["off", "on-demand", "always"],
          units: [],
        },
        {
          id: "operation-probe",
          label: "Run system health checks",
          description: "hostile-operation action probe",
          managed: true,
          workloadKind: "job",
          effective: true,
          effectiveMode: "always",
          units: [{role: "owner", unit: "nas-operation-probe.service"}],
        },
      ],
    },
    zpool: {ok: true, text: xss},
    storage: {
      backend: "zfs",
      capabilities: {snapshots: "zfs-snapshot", scrub: "zfs-scrub", replication: "zfs-send"},
      pool: `tank ${xss}`,
      healthy: true,
      stateLabel: "Healthy",
    },
    failedUnits: [xss, longToken],
    timers: [],
    operationState: {busyClasses: [], conflictsByAction: {}, featureConflicts: ["runtime"]},
    links: {
      identity: "/identity/",
      documentation: "/docs/",
      shares: "/shares/",
      zfs: "/zfs/",
      network: "/network/",
      settings: "javascript:globalThis.__nas_xss=9",
      files: "//evil.invalid/files",
    },
  };
}

function hostileOverview(value) {
  const data = overview();
  data.host = value;
  data.managedServices.services[0].label = value;
  data.managedServices.services[0].description = value;
  data.setup.firstStart.message = value;
  data.setup.firstStart.configPath = value;
  data.setup.firstStart.planDigest = value;
  data.update.revision = value;
  data.update.branch = value;
  data.update.upstream = value;
  data.featureControl.features[0].label = value;
  data.featureControl.features[0].description = value;
  data.featureControl.features[0].parent = value;
  data.featureControl.features[0].availabilityReason = value;
  data.featureControl.features[0].heldBy = [value];
  data.featureControl.memory.components[0].label = value;
  data.featureControl.memory.components[0].mode = value;
  data.featureControl.memory.components[0].notes = value;
  data.capabilities.users[0].displayName = value;
  data.capabilities.users[0].capabilities.files.source = value;
  data.operationState.active = [{action: value, startedAt: 0}];
  data.failedUnits = [value, longToken];
  data.timers = [value];
  data.services = [{unit: value, active: value, enabled: value, sub: value, load: value}];
  data.zpool.text = value;
  data.storage.pool = value;
  data.storage.stateLabel = value;
  data.storage.notice = value;
  for (const key of Object.keys(data.links)) data.links[key] = value;
  return data;
}

async function installCockpitMock(page, behavior = {}) {
  const data = behavior.payload || overview();
  await page.addInitScript(
    ({payload, configuredBehavior}) => {
      globalThis.__nas_xss = 0;
      globalThis.__nas_spawn_calls = [];
      const response = structuredClone(payload);
      const overviewOutputs = [...(configuredBehavior.overviewOutputs || [])];
      const rejected = (message) => {
        const promise = Promise.reject(Object.assign(new Error(message), {exit_status: 1}));
        promise.input = () => {};
        promise.stream = () => promise;
        return promise;
      };
      globalThis.cockpit = {
        spawn(args, options) {
          globalThis.__nas_spawn_calls.push([...args]);
          if (args[0] !== "nas-cockpit-api") return rejected(`Unexpected program ${args[0]}`);
          if (
            args[0] === "nas-cockpit-api" &&
            args[1] === "overview" &&
            configuredBehavior.overviewError
          ) {
            return rejected(configuredBehavior.overviewError);
          }
          if (
            args[0] === "nas-cockpit-api" &&
            args[1] === "feature" &&
            configuredBehavior.featureError
          ) {
            return rejected(configuredBehavior.featureError);
          }
          if (
            args[0] === "nas-cockpit-api" &&
            args[1] === "action" &&
            configuredBehavior.actionError
          ) {
            return rejected(configuredBehavior.actionError);
          }
          let value = {ok: true};
          if (args[0] === "nas-cockpit-api" && args[1] === "overview") value = response;
          if (args[0] === "nas-cockpit-api" && args[1] === "feature")
            value = {ok: true, feature: args[2], mode: args[3]};
          if (args[0] === "nas-cockpit-api" && args[1] === "action")
            value = {ok: true, action: args[2], output: "ok"};
          if (
            args[0] === "nas-cockpit-api" &&
            args[1] === "services-document" &&
            configuredBehavior.documentError
          ) {
            return rejected(configuredBehavior.documentError);
          }
          if (args[0] === "nas-cockpit-api" && args[1] === "services-document") {
            value = {
              ok: true,
              revision: "a".repeat(64),
              split: true,
              files: [
                {
                  application: "photos",
                  yaml: "schemaVersion: 3\nservices: {}\n",
                  document: {schemaVersion: 3, services: {}},
                },
              ],
              schema: {},
            };
          }
          let output = JSON.stringify(value);
          if (args[0] === "nas-cockpit-api" && args[1] === "overview" && overviewOutputs.length) {
            output = overviewOutputs.shift();
          }
          if (
            args[0] === "nas-cockpit-api" &&
            args[1] === "action" &&
            Object.hasOwn(configuredBehavior, "actionOutput")
          ) {
            output = configuredBehavior.actionOutput;
          }
          if (configuredBehavior.cockpitThenable) {
            return {
              input() {},
              then(fulfilled) {
                // Cockpit Deferred lets callback exceptions escape instead of rejecting.
                return new Promise((resolve) => {
                  setTimeout(() => resolve(fulfilled(output)), 0);
                });
              },
            };
          }
          const promise = Promise.resolve(output);
          promise.input = () => {};
          promise.stream = () => promise;
          return promise;
        },
      };
    },
    {payload: data, configuredBehavior: behavior},
  );
}

async function openApp(page, behavior = {}) {
  await installCockpitMock(page, behavior);
  await page.goto("/index.html");
  await expect(page.getByRole("heading", {name: "NixOS NAS"})).toBeVisible();
  await expect(page.getByText("Managed Services V2").first()).toBeVisible();
}

async function openOperationsSection(page) {
  await page.locator(".pf-v6-c-nav").getByText("Operations", {exact: true}).click();
  await expect(page.getByRole("heading", {name: "Operations"})).toBeVisible();
}

function firstMaintenanceAction(page) {
  return page.locator(".nas-actions button").first();
}

test("renders hostile backend text as text, never executable markup", async ({page}) => {
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  await openApp(page);
  await expect(page.getByText(xss, {exact: true}).first()).toBeVisible();
  expect(await page.evaluate(() => globalThis.__nas_xss)).toBe(0);
  expect(
    await page
      .locator("script")
      .evaluateAll((nodes) => nodes.some((node) => node.textContent?.includes("__nas_xss"))),
  ).toBe(false);
  expect(await page.locator("img").count()).toBe(0);
  await expect(page.getByRole("link", {name: "My account settings"})).toHaveCount(0);
  await expect(page.getByRole("link", {name: "Host files"})).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});

test("unavailable CLI probes never render an empty successful health result", async ({page}) => {
  const data = overview();
  data.failedUnits = null;
  data.storage = {healthy: null, stateLabel: "Status unavailable"};
  data.backup = {ok: false, error: "Backup policy is unavailable", rows: []};
  await installCockpitMock(page, {payload: data});
  await page.goto("/index.html");
  await expect(page.getByText("Failed-unit status unavailable. Refresh to retry.")).toBeVisible();
  await expect(page.getByText("No failed units reported.")).toHaveCount(0);
  const card = (title) =>
    page
      .locator(".pf-v6-c-card")
      .filter({has: page.locator(".pf-v6-c-card__title").getByText(title, {exact: true})});
  await expect(card("Storage").getByText("Status unavailable", {exact: true})).toBeVisible();
  const backup = card("Backup");
  await expect(backup.getByText("Status unavailable", {exact: true})).toBeVisible();
  await expect(backup.getByText("Backup policy is unavailable")).toBeVisible();
  await expect(backup.getByText("Succeeded")).toHaveCount(0);
  await expect(card("Health").getByText("Unknown", {exact: true})).toBeVisible();
});

test("source page explains and disables an update apply that nas-update would refuse", async ({
  page,
}) => {
  const message =
    "Applying an update requires an independent management probe. Set nas.update.externalProbeCommand in the NixOS configuration.";
  const data = overview();
  data.update.applyBlockers = [{code: "external-probe-unconfigured", message}];
  await openApp(page, {payload: data});
  await page.locator(".pf-v6-c-nav").getByText("Source & updates", {exact: true}).click();
  await expect(page.getByText("Applying updates is unavailable")).toBeVisible();
  await expect(page.getByText(message)).toBeVisible();
  await expect(page.getByRole("button", {name: "Apply validated candidate"})).toBeDisabled();
  await expect(page.getByRole("button", {name: "Validate candidate"})).toBeEnabled();
  await expect(page.getByRole("button", {name: "Fetch approved update"})).toBeEnabled();
});

test("source page offers update apply only when nas-update reports no blockers", async ({page}) => {
  const data = overview();
  data.update.applyBlockers = [];
  await openApp(page, {payload: data});
  await page.locator(".pf-v6-c-nav").getByText("Source & updates", {exact: true}).click();
  await expect(page.getByRole("button", {name: "Apply validated candidate"})).toBeEnabled();
  await expect(page.getByText("Applying updates is unavailable")).toHaveCount(0);
});

for (const [name, payload] of hostileDisplayCorpus) {
  test(`overview, managed-service label, and source branch stay inert: ${name}`, async ({page}) => {
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    await openApp(page, {payload: hostileOverview(payload)});
    await expect(page.locator("strong").filter({hasText: payload}).first()).toBeVisible();
    await page.locator(".pf-v6-c-nav").getByText("Managed services", {exact: true}).click();
    await expect(page.getByLabel(`${payload} runtime policy`)).toBeVisible();
    await page.locator(".pf-v6-c-nav").getByText("Source & updates", {exact: true}).click();
    await expect(
      page.locator(".pf-v6-c-description-list__description").filter({hasText: payload}).first(),
    ).toBeVisible();
    expect(await page.evaluate(() => globalThis.__nas_xss)).toBe(0);
    const unsafeNodes = await page
      .locator("script, iframe, svg, img, object, embed")
      .evaluateAll((nodes) =>
        nodes
          .filter((node) => {
            const tag = node.tagName.toLowerCase();
            const html = node.outerHTML;
            if (tag === "svg") {
              return /onerror\s*=|onload\s*=|javascript:|srcdoc\s*=|__nas_xss/i.test(html);
            }
            return /__nas_xss|javascript:|onerror\s*=|onload\s*=|srcdoc\s*=|<script[^>]*>[^<]/i.test(
              html,
            );
          })
          .map((node) => node.outerHTML),
      );
    expect(unsafeNodes).toEqual([]);
    expect(await page.locator('[href^="javascript:"], [href^="//"]').count()).toBe(0);
    expect(pageErrors).toEqual([]);
  });
}

test("stays within the viewport and keeps controls usable", async ({page}) => {
  await openApp(page);
  const metrics = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    pageWidth: document.documentElement.scrollWidth,
    bodyWidth: document.body.scrollWidth,
  }));
  expect(metrics.pageWidth).toBeLessThanOrEqual(metrics.viewport + 1);
  expect(metrics.bodyWidth).toBeLessThanOrEqual(metrics.viewport + 1);

  await page.locator(".pf-v6-c-nav").getByText("Managed services", {exact: true}).click();
  const select = page.getByLabel(`${xss} runtime policy`);
  await expect(select).toBeVisible();
  await select.selectOption("always");
  await openOperationsSection(page);
  await firstMaintenanceAction(page).click();
  await expect(page.getByRole("heading", {name: "Confirm maintenance action"})).toBeVisible();
  await page.getByRole("button", {name: "Cancel"}).click();
});

test("has no serious or critical automated accessibility violations", async ({page}) => {
  await openApp(page);
  const result = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const blocking = result.violations.filter((item) =>
    ["serious", "critical"].includes(item.impact),
  );
  expect(blocking).toEqual([]);
});

test("handles narrow, wide, and enlarged-text layouts without document overflow", async ({
  page,
}) => {
  await openApp(page);
  for (const viewport of [
    {width: 320, height: 568},
    {width: 375, height: 667},
    {width: 768, height: 900},
    {width: 1366, height: 768},
    {width: 1920, height: 1080},
  ]) {
    await page.setViewportSize(viewport);
    for (const fontScale of [1, 2]) {
      await page.evaluate((scale) => {
        document.documentElement.style.fontSize = `${scale * 100}%`;
      }, fontScale);
      // The navigation clips its own overflow, so the width of the page hides a link that is cut off.
      for (const link of await page
        .getByRole("navigation", {name: "NAS sections"})
        .getByRole("link")
        .all()) {
        const box = await link.boundingBox();
        expect(box.x, `${viewport.width}px at ${fontScale * 100}%`).toBeGreaterThanOrEqual(-1);
        expect(box.x + box.width, `${viewport.width}px at ${fontScale * 100}%`).toBeLessThanOrEqual(
          viewport.width + 1,
        );
      }
      const metrics = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        pageWidth: document.documentElement.scrollWidth,
        bodyWidth: document.body.scrollWidth,
      }));
      expect(metrics.pageWidth).toBeLessThanOrEqual(metrics.viewport + 1);
      expect(metrics.bodyWidth).toBeLessThanOrEqual(metrics.viewport + 1);
    }
  }
});

test("overview controls stay horizontally contained and keyboard reachable", async ({page}) => {
  await page.setViewportSize({width: 360, height: 740});
  await openApp(page);
  const controls = page.locator(
    'button, a[href], select, input, textarea, [tabindex]:not([tabindex="-1"])',
  );
  const count = await controls.count();
  expect(count).toBeGreaterThan(4);
  const visible = [];
  for (let index = 0; index < count; index += 1) {
    const control = controls.nth(index);
    if (!(await control.isVisible())) continue;
    if (await control.isDisabled()) continue;
    visible.push(index);
    const box = await control.boundingBox();
    if (!box) continue;
    expect(box.width).toBeGreaterThan(0);
    expect(box.height).toBeGreaterThan(0);
    expect(box.x).toBeGreaterThanOrEqual(-1);
    expect(box.x + box.width).toBeLessThanOrEqual(361);
  }
  const reached = new Set();
  for (let step = 0; step < count * 2; step += 1) {
    await page.keyboard.press("Tab");
    for (const index of visible) {
      if (await controls.nth(index).evaluate((node) => node === document.activeElement))
        reached.add(index);
    }
  }
  expect([...reached].sort((a, b) => a - b)).toEqual(visible);
});

test("has unique DOM ids and keeps the confirmation dialog usable at extreme zoom", async ({
  page,
}) => {
  await page.setViewportSize({width: 320, height: 568});
  await openApp(page);
  const ids = await page
    .locator("[id]")
    .evaluateAll((nodes) => nodes.map((node) => node.id).filter(Boolean));
  expect(new Set(ids).size).toBe(ids.length);

  await openOperationsSection(page);
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  await firstMaintenanceAction(page).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  const box = await dialog.boundingBox();
  expect(box).not.toBeNull();
  expect(box.x).toBeGreaterThanOrEqual(-1);
  expect(box.x + box.width).toBeLessThanOrEqual(321);
  const cancel = page.getByRole("button", {name: "Cancel"});
  await expect(cancel).toBeVisible();
  await cancel.focus();
  await expect(cancel).toBeFocused();
});

test("backend refresh failure becomes a bounded operator-visible error", async ({page}) => {
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  await installCockpitMock(page, {overviewError: "simulated backend outage"});
  await page.goto("/index.html");
  await expect(page.getByRole("heading", {name: "NixOS NAS"})).toBeVisible();
  await expect(page.getByRole("heading", {name: /Unable to load appliance status/})).toBeVisible();
  await expect(page.getByText("simulated backend outage", {exact: true})).toBeVisible();
  await expect(page.getByLabel("Loading NAS state")).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});

for (const [name, output] of [
  ["empty", ""],
  ["malformed", "not-json"],
  ["truncated", '{"ok":'],
]) {
  test(`Cockpit ${name} overview JSON clears loading and permits explicit refresh`, async ({
    page,
  }) => {
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    await openApp(page, {cockpitThenable: true, overviewOutputs: [output]});
    await expect(
      page.getByRole("heading", {name: "Unable to load appliance status"}),
    ).toBeVisible();
    await expect(page.getByLabel("Loading NAS state")).toHaveCount(0);
    expect(
      await page.evaluate(
        () => globalThis.__nas_spawn_calls.filter((args) => args[1] === "overview").length,
      ),
    ).toBe(1);
    await page
      .locator("section")
      .filter({has: page.getByRole("heading", {name: "NixOS NAS", exact: true})})
      .getByRole("button", {name: "Refresh", exact: true})
      .click();
    await expect(page.getByText(xss, {exact: true}).first()).toBeVisible();
    await expect(page.getByRole("heading", {name: "Unable to load appliance status"})).toHaveCount(
      0,
    );
    expect(
      await page.evaluate(
        () => globalThis.__nas_spawn_calls.filter((args) => args[1] === "overview").length,
      ),
    ).toBe(2);
    expect(pageErrors).toEqual([]);
  });

  test(`Cockpit ${name} action JSON leaves the outcome open and releases busy state`, async ({
    page,
  }) => {
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    await openApp(page, {cockpitThenable: true, actionOutput: output});
    await openOperationsSection(page);
    await firstMaintenanceAction(page).click();
    await page.getByRole("button", {name: "Confirm", exact: true}).click();
    await expect(
      page.locator(".pf-v6-c-alert__title").filter({hasText: "Operation outcome is unknown"}),
    ).toBeVisible();
    await expect(
      page.locator(".pf-v6-c-alert__title").filter({hasText: "Operation completed."}),
    ).toHaveCount(0);
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText("It is unknown whether this took effect")).toBeVisible();
    await expect(dialog.getByRole("button", {name: "Confirm", exact: true})).toHaveCount(0);
    await dialog.locator("footer").getByRole("button", {name: "Close", exact: true}).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(page.getByRole("heading", {name: "Operation outcome is unknown"})).toBeVisible();
    expect(
      await page.evaluate(
        () => globalThis.__nas_spawn_calls.filter((args) => args[1] === "action").length,
      ),
    ).toBe(1);
    expect(pageErrors).toEqual([]);
  });
}

test("shows a maintenance confirmation without displaying the command response", async ({page}) => {
  const data = overview();
  data.services = {"nas-storage-manual-snapshot.service": {loadState: "loaded"}};
  await openApp(page, {
    payload: data,
    actionOutput: JSON.stringify({job: "maintenance-command-result"}),
  });
  await openOperationsSection(page);
  await page.getByRole("button", {name: "Take a snapshot"}).click();
  await page.getByRole("button", {name: "Confirm", exact: true}).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(
    page.getByText("Started: Take a snapshot. A failure appears on the Overview page."),
  ).toBeVisible();
  await expect(page.getByText("maintenance-command-result", {exact: false})).toHaveCount(0);
});

test("explains why backup verification is disabled before a backup exists", async ({page}) => {
  const data = overview();
  data.services = {"nas-backup-restore-verify.service": {loadState: "loaded"}};
  data.backup = {evidence: {configured: "no", successful: "no"}};
  await openApp(page, {payload: data});
  await openOperationsSection(page);
  await expect(page.getByRole("button", {name: "Verify the latest backup"})).toBeDisabled();
  await expect(
    page.getByText("Choose a repository and run a successful backup in Hangar"),
  ).toBeVisible();
});

test("privileged action failure stays recoverable and never becomes an uncaught page error", async ({
  page,
}) => {
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  await openApp(page, {actionError: "simulated operation rejection"});
  await openOperationsSection(page);
  await firstMaintenanceAction(page).click();
  await page.getByRole("button", {name: "Confirm"}).click();
  await expect(
    page.locator(".pf-v6-c-alert__title").filter({hasText: "Operation failed"}),
  ).toBeVisible();
  await expect(page.getByRole("dialog").getByText("simulated operation rejection")).toBeVisible();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.getByRole("button", {name: "Cancel"}).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});

test("services editor load failure is shown instead of silently ignored", async ({page}) => {
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  await openApp(page, {documentError: "not-found"});
  await page.locator(".pf-v6-c-nav").getByText("Managed services", {exact: true}).click();
  await page.getByRole("button", {name: "Edit services", exact: true}).click();
  await expect(page.locator(".pf-v6-c-alert__title").filter({hasText: "not-found"})).toBeVisible();
  await expect(page.locator(".nas-editor-card")).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});

test("confirmation dialog supports keyboard cancellation", async ({page}) => {
  await openApp(page);
  await openOperationsSection(page);
  const trigger = firstMaintenanceAction(page);
  await trigger.click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(trigger).toBeFocused();
  const actionCalls = await page.evaluate(
    () => globalThis.__nas_spawn_calls.filter((args) => args[1] === "action").length,
  );
  expect(actionCalls).toBe(0);
});
