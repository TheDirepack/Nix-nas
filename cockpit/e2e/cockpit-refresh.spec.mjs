import {test, expect} from "@playwright/test";

async function openServices(page, behavior) {
  await page.addInitScript((behavior) => {
    let overviewReads = 0;
    let documentReads = 0;
    window.saveAttempts = 0;
    window.cockpit = {
      spawn(args) {
        if (args[0] !== "nas-cockpit-api") throw new Error(`Unexpected program ${args[0]}`);
        const command = args[1];
        let request;
        const operation = Promise.resolve().then(() => {
          if (command === "overview") {
            if (++overviewReads === 2 && behavior === "overview-failure")
              throw new Error("Overview unavailable");
            return JSON.stringify({
              protectedReady: true,
              managedServices: {
                services: [{id: "music", requestedMode: "always", allowedModes: ["off", "always"]}],
              },
            });
          }
          if (command === "services-document") {
            if (++documentReads === 2 && behavior === "document-failure")
              throw new Error("Readback unavailable");
            return JSON.stringify({
              ok: true,
              revision: (documentReads === 1 ? "a" : "b").repeat(64),
              split: true,
              files: ["music", "photos"].map((application) => ({
                application,
                document: {services: {}},
                yaml: `# ${application}\nservices: {}\n`,
              })),
              schema: {type: "object"},
            });
          }
          if (command === "services-review") {
            const review =
              behavior === "public"
                ? [{service: "music", kind: "public-route", text: "Everyone can open /music."}]
                : [];
            return JSON.stringify({ok: true, review});
          }
          if (["services-replace", "services-remove"].includes(command)) {
            window.saveAttempts++;
            window.savedRequest = {command, ...request};
            if (window.saveAttempts === 1 && behavior === "unknown")
              throw new Error("Connection closed");
            if (window.saveAttempts === 1 && behavior === "rejected")
              throw Object.assign(new Error("services: must be a mapping"), {exit_status: 1});
            return JSON.stringify({ok: true});
          }
          if (command === "services-set") {
            if (++window.saveAttempts === 1)
              throw Object.assign(new Error("another change is running"), {exit_status: 1});
            return JSON.stringify({ok: true});
          }
          throw new Error(`Unexpected command ${command}`);
        });
        operation.input = (value) => {
          request = JSON.parse(value);
        };
        return operation;
      },
    };
  }, behavior);
  await page.goto("/index.html#/services");
  await page.getByRole("button", {name: "Edit services"}).click();
  return page.getByRole("button", {name: "Validate, save, and reconcile"});
}

test("each application file is edited and added on its own", async ({page}) => {
  const save = await openServices(page, "none");
  const files = page.getByRole("combobox", {name: "Application file"});
  await expect(files).toHaveValue("music");
  await files.selectOption("photos");
  await page.getByRole("button", {name: "Advanced YAML"}).click();
  await expect(page.locator(".nas-editor-card textarea")).toHaveValue(/# photos/);
  await page.getByRole("button", {name: "Schema form"}).click();
  const add = page.getByRole("button", {name: "Add application"});
  const name = page.getByRole("textbox", {name: "New application name"});
  for (const invalid of ["../video", "photos"]) {
    await name.fill(invalid);
    await expect(add).toBeDisabled();
  }
  await name.fill("video");
  await add.click();
  await expect(files).toHaveValue("video");
  await save.click();
  await expect(page.getByText("Operation completed.")).toBeVisible();
  expect(await page.evaluate(() => window.savedRequest.application)).toBe("video");
});

test("a successful save survives an overview failure", async ({page}) => {
  const save = await openServices(page, "overview-failure");
  await save.click();
  await expect(page.getByText("Operation completed.")).toBeVisible();
  await expect(page.getByText("Appliance status may be stale")).toBeVisible();
  await expect(page.getByText(/Last refreshed at/)).toBeVisible();
  await expect(page.getByText("Operation failed")).toHaveCount(0);
  await page.getByRole("button", {name: "Refresh", exact: true}).click();
  await expect(page.getByText("Appliance status may be stale")).toHaveCount(0);
});

for (const [behavior, expected] of [
  ["unknown", "The outcome of the save is unknown"],
  ["document-failure", "Save confirmed"],
]) {
  test(`${behavior} prevents another save until a readback succeeds`, async ({page}) => {
    const save = await openServices(page, behavior);
    await save.click();
    await expect(page.getByText(expected, {exact: false})).toBeVisible();
    await expect(save).toBeDisabled();
    expect(await page.evaluate(() => window.saveAttempts)).toBe(1);
    await page.getByRole("button", {name: "Load current revision"}).click();
    await expect(save).toBeEnabled();
  });
}

test("a refused change keeps the edits and can be corrected at once", async ({page}) => {
  const save = await openServices(page, "rejected");
  await page.getByRole("button", {name: "Advanced YAML"}).click();
  const yaml = page.locator(".nas-editor-card textarea");
  await yaml.fill("services: []\n");
  await save.click();
  await expect(page.getByText("services: must be a mapping").first()).toBeVisible();
  await expect(yaml).toHaveValue("services: []\n");
  await yaml.fill("services: {}\n");
  await save.click();
  await expect(page.getByText("Operation completed.")).toBeVisible();
  expect(await page.evaluate(() => window.saveAttempts)).toBe(2);
});

test("a change that adds access is saved only after a confirmation", async ({page}) => {
  const save = await openServices(page, "public");
  const dialog = page.getByRole("dialog");
  await save.click();
  await expect(dialog).toContainText("music: Everyone can open /music.");
  await dialog.getByRole("button", {name: "Cancel"}).click();
  expect(await page.evaluate(() => window.saveAttempts)).toBe(0);
  await save.click();
  await dialog.getByRole("button", {name: "Confirm"}).click();
  await expect(page.getByText("Operation completed.")).toBeVisible();
  expect(await page.evaluate(() => window.saveAttempts)).toBe(1);
});

test("unsaved edits survive other pages and are discarded only on request", async ({page}) => {
  await openServices(page, "none");
  await page.getByRole("button", {name: "Advanced YAML"}).click();
  const yaml = page.locator(".nas-editor-card textarea");
  await yaml.fill("# draft\n");
  await expect(page.getByRole("button", {name: "Schema form"})).toBeDisabled();
  await page.locator(".pf-v6-c-nav").getByText("Overview", {exact: true}).click();
  await expect(yaml).toBeHidden();
  await page.locator(".pf-v6-c-nav").getByText("Managed services", {exact: true}).click();
  await expect(yaml).toHaveValue("# draft\n");
  const files = page.getByRole("combobox", {name: "Application file"});
  await files.selectOption("photos");
  await page.getByRole("dialog").getByRole("button", {name: "Cancel"}).click();
  await expect(yaml).toHaveValue("# draft\n");
  await files.selectOption("photos");
  await page.getByRole("dialog").getByRole("button", {name: "Confirm"}).click();
  await expect(yaml).toHaveValue(/# photos/);
});

test("deleting an application asks first and names its file", async ({page}) => {
  await openServices(page, "none");
  await page.getByRole("button", {name: "Delete application"}).click();
  await expect(page.getByRole("dialog")).toContainText("Delete music.yaml?");
  await page.getByRole("dialog").getByRole("button", {name: "Confirm"}).click();
  await expect(page.getByText("Operation completed.")).toBeVisible();
  expect(await page.evaluate(() => window.savedRequest)).toEqual({
    command: "services-remove",
    revision: "a".repeat(64),
    application: "music",
  });
});

test("a refused mode change stays in its dialog and can be confirmed again", async ({page}) => {
  await openServices(page, "none");
  await page.getByRole("button", {name: "Close", exact: true}).click();
  await page.getByRole("combobox", {name: "music runtime policy"}).selectOption("off");
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", {name: "Confirm"}).click();
  await expect(dialog.getByText("another change is running")).toBeVisible();
  await dialog.getByRole("button", {name: "Confirm"}).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Operation completed.")).toBeVisible();
  expect(await page.evaluate(() => window.saveAttempts)).toBe(2);
});
