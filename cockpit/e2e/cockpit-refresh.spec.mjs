import {test, expect} from "@playwright/test";

async function openServices(page, behavior) {
  await page.addInitScript((behavior) => {
    let overviewReads = 0;
    let documentReads = 0;
    window.saveAttempts = 0;
    window.cockpit = {
      spawn(args) {
        const command = args[1];
        const operation = Promise.resolve().then(() => {
          if (command === "overview") {
            if (++overviewReads === 2 && behavior === "overview-failure")
              throw new Error("Overview unavailable");
            return JSON.stringify({protectedReady: true});
          }
          if (command === "document") {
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
          if (command === "replace-json-document") {
            window.saveAttempts++;
            window.savedArguments = args;
            if (window.saveAttempts === 1 && behavior === "unknown")
              throw new Error("Connection closed");
            return JSON.stringify({ok: true});
          }
          throw new Error(`Unexpected command ${command}`);
        });
        operation.input = () => {};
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
  expect(await page.evaluate(() => window.savedArguments.at(-1))).toBe("video");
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
  ["unknown", "Save outcome is unknown"],
  ["document-failure", "Save confirmed"],
]) {
  test(`${behavior} prevents another save until a readback succeeds`, async ({page}) => {
    const save = await openServices(page, behavior);
    await save.click();
    await expect(page.getByText(expected, {exact: false})).toBeVisible();
    await expect(save).toBeDisabled();
    expect(await page.evaluate(() => window.saveAttempts)).toBe(1);
    await page.getByRole("button", {name: "Reload current revision"}).click();
    await expect(save).toBeEnabled();
  });
}
