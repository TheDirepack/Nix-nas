import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const storageChoice = {
  pool: "tank",
  dataset: "tank/nas",
  algorithm: "aes-256-gcm",
  algorithms: ["aes-256-gcm", "aes-128-gcm"],
};

const plan = {
  schemaVersion: 2,
  status: "ready",
  planDigest: "a".repeat(64),
  requiresDestructiveConfirmation: true,
  storage: {
    pool: "tank",
    dataset: "tank/nas",
    devices: ["/dev/disk/by-id/disk-one", "/dev/disk/by-id/disk-two"],
  },
};

async function mockSetupApi(page, handler) {
  await page.route("**/setup/api/**", async (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    const result = await handler({request, pathname});
    await route.fulfill({
      status: result?.statusCode || 200,
      contentType: "application/json",
      body: JSON.stringify(result?.body ?? result ?? {}),
    });
  });
}

async function openWizard(page) {
  await page.goto("/setup/");
  await expect(page.getByRole("heading", {name: "First-start setup"})).toBeVisible();
  await expect(page.getByLabel("Username")).toBeVisible();
}

async function fillAdministrator(page) {
  await page.getByLabel("Username").fill("nasadmin");
  await page.getByLabel("Full name").fill("NAS Administrator");
  await page.getByLabel("Email").fill("admin@example.test");
  await page.locator("#wizard-admin-password").fill("administrator-password");
  await page.locator("#wizard-admin-password-confirm").fill("administrator-password");
  await page.locator("#wizard-keepass-password").fill("keepass-password");
  await page.locator("#wizard-keepass-password-confirm").fill("keepass-password");
}

async function goToConfirmation(page) {
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByText("Review the storage plan published by the appliance")).toBeVisible();
  await expect(page.getByRole("link", {name: "Open Storage"})).toHaveAttribute(
    "href",
    "/cockpit/storage",
  );
  await expect(page.getByRole("link", {name: "Open Terminal"})).toHaveAttribute(
    "href",
    "/cockpit/system/terminal",
  );
  await page.getByLabel("I understand the listed devices will be wiped").check();
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByText("Finishing setup applies the reviewed plan")).toBeVisible();
}

test("sets up a fresh appliance from disk discovery without a prepared JSON file", async ({
  page,
}) => {
  let current = {status: "configuration-missing"};
  const created = [];
  const submissions = [];
  await mockSetupApi(page, async ({request, pathname}) => {
    if (request.method() === "GET" && pathname.endsWith("/first-start")) return current;
    if (pathname.endsWith("/storage-options"))
      return {
        ...storageChoice,
        poolPresent: false,
        presets: [
          {topology: "single", devices: ["/dev/disk/by-id/data-one"], size: 4e12, spare: 0},
        ],
        devices: [
          {
            path: "/dev/vda",
            stablePath: "/dev/vda",
            type: "disk",
            available: false,
            model: "Boot disk",
            size: 64e9,
          },
          {
            path: "/dev/vdb",
            stablePath: "/dev/disk/by-id/data-one",
            type: "disk",
            available: true,
            model: "Data disk",
            serial: "ONE",
            size: 4e12,
          },
        ],
      };
    if (pathname.endsWith("/first-start/plan")) {
      created.push(request.postDataJSON());
      current = {
        ...plan,
        planReplaceable: true,
        storage: {
          ...plan.storage,
          devices: ["/dev/disk/by-id/data-one"],
          deviceIdentities: [{path: "/dev/disk/by-id/data-one", size: "7812500000"}],
        },
      };
      return current;
    }
    if (pathname.endsWith("/first-start/run")) {
      submissions.push(request.postDataJSON());
      return {jobId: "b".repeat(24), status: "complete", capability: "d".repeat(48)};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await openWizard(page);
  await fillAdministrator(page);
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByRole("heading", {name: "Create the storage plan"})).toBeVisible();
  const preset = page.getByLabel("Single disk on one disk — about 4 TB for data", {exact: false});
  await expect(preset).toBeChecked();
  await expect(page.getByRole("button", {name: "Review storage plan"})).toBeEnabled();
  await page.getByRole("button", {name: "Advanced"}).click();
  await expect(page.getByLabel("/dev/vda", {exact: false})).toBeDisabled();
  const disk = page.getByLabel("/dev/disk/by-id/data-one — Data disk — serial ONE — 4 TB");
  await expect(disk).toBeChecked();
  await page.getByLabel("Pool layout").selectOption("mirror");
  await expect(preset).not.toBeChecked();
  await expect(page.getByText("This layout does not fit 1 selected disk.")).toBeVisible();
  await expect(page.getByRole("button", {name: "Review storage plan"})).toBeDisabled();
  await preset.check();
  await expect(page.getByLabel("Pool layout")).toHaveValue("single");
  await page.getByLabel("Pool name").fill("box");
  await expect(page.getByLabel("Dataset of the appliance")).toHaveValue("box/nas");
  await page.getByLabel("Cipher").selectOption("aes-128-gcm");
  await page.getByRole("button", {name: "Review storage plan"}).click();
  await expect
    .poll(() => created)
    .toEqual([
      {
        storage: {
          createPool: true,
          devices: ["/dev/disk/by-id/data-one"],
          topology: "single",
          wipeDevices: true,
        },
        backend: "zfs",
        pool: "box",
        dataset: "box/nas",
        algorithm: "aes-128-gcm",
      },
    ]);
  expect(submissions).toHaveLength(0);
  await expect(page.getByText("/dev/disk/by-id/data-one (4 TB)", {exact: true})).toBeVisible();
  await page.getByRole("button", {name: "Change storage plan"}).click();
  await expect(page.getByRole("heading", {name: "Create the storage plan"})).toBeVisible();
  await page.getByRole("button", {name: "Keep the current plan"}).click();
  await expect(page.getByLabel("I understand the listed devices will be wiped")).not.toBeChecked();
  await page.getByLabel("I understand the listed devices will be wiped").check();
  await page.getByRole("button", {name: "Next"}).click();
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(
    page.getByRole("heading", {name: "Success alert: Setup completed", exact: true}),
  ).toBeVisible();
  await expect(page.getByRole("button", {name: "Back"})).toHaveCount(0);
  expect(submissions).toHaveLength(1);
  expect(submissions[0].planDigest).toBe(current.planDigest);
  expect(submissions[0].devices).toEqual(current.storage.devices);
});

test("plan creation failures preserve input and cannot enable setup", async ({page}) => {
  let attempts = 0;
  await mockSetupApi(page, async ({pathname}) => {
    if (pathname.endsWith("/first-start")) return {status: "configuration-missing"};
    if (pathname.endsWith("/storage-options"))
      return {
        ...storageChoice,
        poolPresent: false,
        presets: [],
        devices: ["/dev/vdb", "/dev/vdc", "/dev/vdd"].map((path) => ({
          path,
          stablePath: path,
          type: "disk",
          available: true,
          refusal: path === "/dev/vdd" ? "it is a host-managed SMR disk" : undefined,
        })),
      };
    if (pathname.endsWith("/first-start/plan")) {
      attempts += 1;
      return {statusCode: 400, body: {error: "Configured storage device is in use"}};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await openWizard(page);
  await fillAdministrator(page);
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByLabel("cannot be used: it is a host-managed SMR disk")).toBeDisabled();
  await page.getByLabel("/dev/vdb", {exact: false}).check();
  await page.getByRole("button", {name: "Review storage plan"}).click();
  await expect(page.getByText("Configured storage device is in use", {exact: false})).toBeVisible();
  await expect(page.getByLabel("/dev/vdb", {exact: false})).toBeChecked();
  await page.getByLabel("/dev/vdb", {exact: false}).uncheck();
  await expect(page.getByText("Configured storage device is in use", {exact: false})).toBeHidden();
  await expect(page.getByRole("button", {name: "Review storage plan"})).toBeDisabled();
  await page.getByLabel("/dev/vdb", {exact: false}).check();
  await page.getByRole("button", {name: "Review storage plan"}).click();
  await expect(page.getByText("Configured storage device is in use", {exact: false})).toBeVisible();
  await page.getByLabel("/dev/vdc", {exact: false}).check();
  await expect(page.getByLabel("Pool layout")).toHaveValue("mirror");
  await expect(page.getByText("Configured storage device is in use", {exact: false})).toBeHidden();
  await expect(page.getByRole("button", {name: "Next"})).toBeDisabled();
  expect(attempts).toBe(2);
});

test("a pool of another system is imported under its own name", async ({page}) => {
  const requests = [];
  let current = {status: "configuration-missing"};
  await mockSetupApi(page, async ({request, pathname}) => {
    if (pathname.endsWith("/first-start")) return current;
    if (pathname.endsWith("/storage-options"))
      return {
        ...storageChoice,
        poolPresent: false,
        presets: [{topology: "single", devices: ["/dev/vdc"], size: 4e12, spare: 0}],
        devices: [],
        importable: [
          {name: "tank", state: "ONLINE", usedElsewhere: false},
          {name: "main", state: "ONLINE", usedElsewhere: true},
        ],
      };
    if (pathname.endsWith("/first-start/resume"))
      return {statusCode: 404, body: {error: "Not found"}};
    if (request.method() === "POST") requests.push([pathname, request.postDataJSON()]);
    if (pathname.endsWith("/storage/inspect"))
      return {blocking: [], volumes: [{name: "main/nas", kind: "filesystem", used: 5e6}]};
    if (pathname.endsWith("/storage/import"))
      return {...storageChoice, pool: "main", dataset: "main/box", poolPresent: true, devices: []};
    if (pathname.endsWith("/first-start/plan")) {
      current = {...plan, requiresDestructiveConfirmation: false};
      return current;
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await openWizard(page);
  await fillAdministrator(page);
  await page.getByRole("button", {name: "Next"}).click();
  // The proposal erases disks, so a pool with data comes first.
  await expect(page.getByText("Proposed pools")).toBeHidden();
  await expect(page.getByRole("button", {name: "Review storage plan"})).toBeHidden();
  await page.getByRole("button", {name: "Create a new pool instead"}).click();
  await page.getByRole("button", {name: "Advanced"}).click();
  await expect(page.getByLabel("Pool name")).toHaveValue("tank2");

  const main = page.locator("#wizard-existing-pool-main");
  await main.getByRole("button", {name: "Show what the pool holds"}).click();
  await expect(main.getByText("The pool already has the dataset main/nas")).toBeVisible();
  await main.getByLabel("Dataset of the appliance").fill("main/box");
  await expect(main.getByText("The pool already has the dataset")).toBeHidden();
  await expect(main.getByRole("button", {name: "Import the pool"})).toBeDisabled();
  await main.getByLabel("The system that used this pool is off", {exact: false}).check();
  await main.getByLabel("Dataset of the appliance").clear();
  await expect(main.getByRole("button", {name: "Import the pool"})).toBeDisabled();
  await expect(main.getByText("Enter a dataset below this pool.")).toBeVisible();
  await main.getByLabel("Dataset of the appliance").fill("main/box");
  await main.getByRole("button", {name: "Import the pool"}).click();
  await expect(page.getByText("The pool main is ready.", {exact: false})).toBeVisible();
  await page.getByRole("button", {name: "Review storage plan"}).click();
  await expect(page.getByText("Review the storage plan published by the appliance")).toBeVisible();
  expect(requests).toEqual([
    ["/setup/api/storage/inspect", {pool: "main"}],
    ["/setup/api/storage/import", {pool: "main", dataset: "main/box", usedElsewhere: true}],
    ["/setup/api/first-start/plan", {storage: {createPool: false}}],
  ]);
});

test("completes every first-start control through reboot", async ({page}) => {
  const submissions = [];
  const capability = "d".repeat(48);
  const requestedPaths = [];
  let rebooted = false;
  await mockSetupApi(page, async ({request, pathname}) => {
    requestedPaths.push(pathname);
    if (request.method() === "GET" && pathname.endsWith("/first-start")) return plan;
    if (request.method() === "POST" && pathname.endsWith("/first-start/run")) {
      submissions.push(request.postDataJSON());
      return {schemaVersion: 1, jobId: "b".repeat(24), status: "submitted", capability};
    }
    if (request.method() === "GET" && pathname.endsWith("/first-start/job")) {
      expect(request.headers()["x-nas-setup-capability"]).toBe(capability);
      return {schemaVersion: 1, jobId: "b".repeat(24), status: "complete"};
    }
    if (request.method() === "POST" && pathname.endsWith("/reboot")) {
      expect(request.headers()["x-nas-setup-capability"]).toBe(capability);
      rebooted = true;
      return {rebooting: true};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });

  await openWizard(page);
  await expect(page.getByRole("button", {name: "Cancel"})).toHaveCount(0);
  await page.getByLabel("Color theme").selectOption("dark");
  await expect(page.locator("html")).toHaveClass(/pf-v6-theme-dark/);
  await fillAdministrator(page);
  await goToConfirmation(page);
  await expect(page.getByRole("button", {name: "Finish"})).toHaveCount(0);

  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByRole("button", {name: "Reboot now"})).toBeVisible({timeout: 6_000});
  expect(submissions).toHaveLength(1);
  expect(submissions[0]).toEqual({
    password: "keepass-password",
    administrator: {
      username: "nasadmin",
      name: "NAS Administrator",
      email: "admin@example.test",
      password: "administrator-password",
    },
    planDigest: "a".repeat(64),
    devices: plan.storage.devices,
    allowDestructiveStorage: true,
    encryptStorage: true,
  });
  await page.getByRole("button", {name: "Reboot now"}).click();
  await expect(
    page.getByText("This page will disconnect while the appliance restarts."),
  ).toBeVisible();
  expect(rebooted).toBe(true);
  expect(requestedPaths.some((pathname) => /\/job\/[0-9a-f]{24}$/.test(pathname))).toBe(false);
});

test("validates entries, refreshes the plan, and safely retries a failed job", async ({page}) => {
  const submissions = [];
  const failedCapability = "e".repeat(48);
  const completedCapability = "f".repeat(48);
  let planRequests = 0;
  let jobRequests = 0;
  await mockSetupApi(page, async ({request, pathname}) => {
    if (request.method() === "GET" && pathname.endsWith("/first-start")) {
      planRequests += 1;
      if (planRequests === 1) return {statusCode: 503, body: {error: "Plan is still preparing"}};
      return plan;
    }
    if (request.method() === "POST" && pathname.endsWith("/first-start/run")) {
      submissions.push(request.postDataJSON());
      if (submissions.length === 1) {
        return {jobId: "c".repeat(24), status: "submitted", capability: failedCapability};
      }
      return {jobId: "d".repeat(24), status: "complete", capability: completedCapability};
    }
    if (request.method() === "GET" && pathname.endsWith("/first-start/job")) {
      expect(request.headers()["x-nas-setup-capability"]).toBe(failedCapability);
      jobRequests += 1;
      return {jobId: "c".repeat(24), status: "failed", error: "Injected setup failure"};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });

  await openWizard(page);
  await page.getByLabel("Username").fill("Invalid Name");
  await page.getByLabel("Full name").fill("NAS Administrator");
  await page.getByLabel("Email").fill("invalid");
  await page.locator("#wizard-admin-password").fill("password:with-colon");
  await page.locator("#wizard-admin-password-confirm").fill("short");
  for (const message of [
    "Use a valid administrator username.",
    "Enter a valid administrator email address.",
    "The administrator password must not contain a colon.",
    "The two administrator passwords differ.",
  ])
    await expect(page.getByText(message)).toBeVisible();
  await page.getByLabel("Full name").fill("   ");
  await expect(page.getByText("Enter a full name.")).toBeVisible();
  await expect(page.getByRole("button", {name: "Next"})).toBeDisabled();
  await page.getByLabel("Full name").fill("NAS Administrator");
  await expect(page.getByRole("button", {name: "Next"})).toBeDisabled();
  await fillAdministrator(page);
  await page.getByRole("button", {name: "Next"}).click();
  await expect(page.getByText("Plan is still preparing")).toBeVisible();
  await page.getByRole("button", {name: "Refresh plan"}).click();
  await expect(page.getByText("/dev/disk/by-id/disk-one")).toBeVisible();
  await page.getByRole("button", {name: "Back"}).click();
  await goToConfirmation(page);
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByText("Injected setup failure", {exact: true})).toBeVisible({
    timeout: 6_000,
  });
  await page.getByRole("button", {name: "Retry setup"}).click();
  await expect(page.getByRole("button", {name: "Reboot now"})).toBeVisible();
  expect(jobRequests).toBeGreaterThan(0);
  expect(submissions).toHaveLength(2);
  expect(submissions[1]).toEqual(submissions[0]);
});

test("fits the viewport and has no serious accessibility violations", async ({page}) => {
  await mockSetupApi(page, async ({pathname}) =>
    pathname.endsWith("/first-start") ? plan : {statusCode: 404, body: {error: "Not found"}},
  );
  await openWizard(page);
  const metrics = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    pageWidth: document.documentElement.scrollWidth,
    bodyWidth: document.body.scrollWidth,
  }));
  expect(metrics.pageWidth).toBeLessThanOrEqual(metrics.viewport + 1);
  expect(metrics.bodyWidth).toBeLessThanOrEqual(metrics.viewport + 1);
  const result = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(result.violations.filter((item) => ["serious", "critical"].includes(item.impact))).toEqual(
    [],
  );
});

test("refreshing an already approved destructive plan requires fresh consent", async ({page}) => {
  const secondPlan = {
    ...plan,
    planDigest: "b".repeat(64),
    storage: {...plan.storage, devices: ["/dev/disk/by-id/disk-three"]},
  };
  let requests = 0;
  const submissions = [];
  await mockSetupApi(page, async ({request, pathname}) => {
    if (request.method() === "GET" && pathname.endsWith("/first-start")) {
      requests += 1;
      return requests === 1 ? plan : secondPlan;
    }
    if (request.method() === "POST" && pathname.endsWith("/first-start/run")) {
      submissions.push(request.postDataJSON());
      return {jobId: "a".repeat(24), status: "submitted", capability: "d".repeat(48)};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await openWizard(page);
  await fillAdministrator(page);
  await page.getByRole("button", {name: "Next"}).click();

  const consent = page.getByLabel("I understand the listed devices will be wiped");
  await expect(page.getByText("/dev/disk/by-id/disk-one")).toBeVisible();
  await consent.check();
  await expect(consent).toBeChecked();
  await page.getByRole("button", {name: "Refresh plan"}).click();
  await expect(page.getByText("/dev/disk/by-id/disk-three")).toBeVisible();
  await expect(consent).not.toBeChecked();

  await expect(page.getByRole("button", {name: "Next"})).toBeDisabled();
  expect(submissions).toHaveLength(0);
});

test("a running job outlives the page and the authorization, and locks the other steps", async ({
  page,
}) => {
  const jobId = "a".repeat(24);
  const capabilities = ["d".repeat(48), "e".repeat(48), "f".repeat(48)];
  let resumed = 0;
  let finished = false;
  await mockSetupApi(page, async ({request, pathname}) => {
    if (pathname.endsWith("/first-start")) return plan;
    if (pathname.endsWith("/first-start/resume")) {
      return {jobId, status: "running", capability: capabilities[resumed++]};
    }
    if (pathname.endsWith("/first-start/job")) {
      // The first authorization is refused, as after a long sleep.
      if (request.headers()["x-nas-setup-capability"] === capabilities[0]) {
        return {statusCode: 401, body: {error: "Setup capability is missing, invalid, or expired"}};
      }
      return {
        jobId,
        status: finished ? "complete" : "running",
        startedAt: Math.floor(Date.now() / 1000) - 65,
      };
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await page.goto("/setup/");
  await expect(page.getByText("Setup is in progress")).toBeVisible();
  await expect(page.getByRole("button", {name: "Back"})).toBeDisabled();
  await expect(page.getByRole("button", {name: "Run setup"})).toHaveCount(0);
  await expect.poll(() => resumed, {timeout: 6_000}).toBe(2);
  await expect(page.getByText(/Elapsed time: 1m/)).toBeVisible();
  await expect(page.getByText("Administrator:", {exact: false})).toHaveCount(0);
  finished = true;
  await expect(page.getByRole("button", {name: "Reboot now"})).toBeVisible({timeout: 6_000});
});

test("a lost answer to the submission is followed up instead of submitted again", async ({
  page,
}) => {
  const jobId = "a".repeat(24);
  let submissions = 0;
  let looks = 0;
  let polls = 0;
  await mockSetupApi(page, async ({pathname}) => {
    if (pathname.endsWith("/first-start")) return plan;
    if (pathname.endsWith("/first-start/run")) {
      submissions += 1;
      return {statusCode: 502, body: {error: "The proxy lost the connection"}};
    }
    if (pathname.endsWith("/first-start/resume")) {
      if (submissions === 0) return {statusCode: 404, body: {error: "No resumable setup state"}};
      looks += 1;
      if (looks === 1) return {statusCode: 503, body: {error: "Worker state is indeterminate"}};
      return {jobId, status: "running", capability: "d".repeat(48)};
    }
    if (pathname.endsWith("/first-start/job")) {
      polls += 1;
      if (polls === 1) return {statusCode: 502, body: {error: "Restarting"}};
      return {jobId, status: "complete"};
    }
    return {statusCode: 404, body: {error: "Not found"}};
  });
  await openWizard(page);
  await fillAdministrator(page);
  await goToConfirmation(page);
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByText("Setup may have started")).toBeVisible();
  await expect(page.getByText("Worker state is indeterminate")).toBeVisible();
  await expect(page.getByRole("button", {name: "Run setup"})).toHaveCount(0);
  await page.getByRole("button", {name: "Check for running setup"}).click();
  await expect(page.getByText("Setup is in progress")).toBeVisible();
  await expect(page.getByText("Reconnecting to setup progress")).toBeVisible({timeout: 6_000});
  await expect(page.getByRole("button", {name: "Reboot now"})).toBeVisible({timeout: 10_000});
  expect(submissions).toBe(1);
});

test("an expired sign-in is named and keeps the form", async ({page}) => {
  await page.route("**/setup/api/**", (route) =>
    route.request().url().endsWith("/first-start")
      ? route.fulfill({contentType: "application/json", body: JSON.stringify(plan)})
      : route.continue(),
  );
  await openWizard(page);
  await fillAdministrator(page);
  await goToConfirmation(page);
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByText("Your sign-in expired.", {exact: false})).toBeVisible();
  await expect(page.getByRole("button", {name: "Run setup"})).toBeEnabled();
});
