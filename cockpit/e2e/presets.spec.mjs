import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const DIGEST = "a".repeat(64);
const REVIEW = {
  id: "notes",
  name: "Notes",
  description: "Notes <b>for</b> everyone",
  digest: DIGEST,
  address: "https://notes.local/",
  access: ["The NAS does not ask for a sign-in at notes.local/."],
  images: [`registry.example.org/notes/server:1.2.3@sha256:${DIGEST}`],
  storage: ["/tank/apps/notes/data"],
  after: "Create the first account.\n",
};
const CATALOGUE = ["notes", "immich"].map((id) => ({
  id,
  name: id === "notes" ? "Notes" : "Immich",
  description: "Something",
  category: "Test",
}));

async function open(page, answers) {
  await page.addInitScript(
    (given) => {
      window.sent = [];
      window.cockpit = {
        spawn(args) {
          const answer = given[args[1]] ?? {
            ok: true,
            protectedReady: true,
            managedServices: {services: [{id: "immich"}]},
          };
          const process = answer.refused
            ? Promise.reject(Object.assign(new Error(answer.refused), {exit_status: answer.status}))
            : Promise.resolve(JSON.stringify(answer));
          process.catch(() => {});
          process.input = (text) => window.sent.push([args[1], JSON.parse(text)]);
          return process;
        },
      };
    },
    {presets: {presets: CATALOGUE}, "preset-review": REVIEW, "preset-install": REVIEW, ...answers},
  );
  await page.goto("/index.html#/services");
  await page.getByRole("button", {name: "Add from a preset"}).click();
}

test("an administrator sees what a preset asks for and installs it on a phone", async ({page}) => {
  await page.setViewportSize({width: 320, height: 640});
  await open(page, {
    "preset-install": {
      ...REVIEW,
      administrator: {user: "nas-admin", password: "0123456789abcdef", ready: true},
    },
  });
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Search the presets").fill("notes");
  await expect(dialog.getByText("Immich")).toHaveCount(0);
  await dialog.getByRole("button", {name: "Look at Notes"}).click();
  await expect(dialog.getByText("Notes <b>for</b> everyone")).toBeVisible();
  for (const text of [REVIEW.access[0], REVIEW.storage[0], REVIEW.images[0]]) {
    await expect(dialog.getByText(text)).toBeVisible();
  }
  const {violations} = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(violations.filter((item) => ["serious", "critical"].includes(item.impact))).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);

  await dialog.getByRole("button", {name: "Install"}).click();
  await expect(dialog.getByText("Create the first account.")).toBeVisible();
  await expect(dialog.getByRole("link", {name: REVIEW.address})).toBeVisible();
  for (const text of ["nas-admin", "0123456789abcdef", "sudo nas-preset administrator notes"]) {
    await expect(dialog.getByText(text, {exact: true})).toBeVisible();
  }
  expect(await page.evaluate(() => window.sent)).toEqual([
    ["preset-review", {source: "notes"}],
    ["preset-install", {source: "notes", reviewed: DIGEST}],
  ]);
});

test("a file is imported also when the list cannot be read", async ({page}) => {
  await open(page, {
    presets: {refused: "the list of presets cannot be read", status: 1},
    "preset-install": {refused: "the apply failed", status: 3},
  });
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("the list of presets cannot be read")).toBeVisible();
  await dialog.getByLabel("Link to a preset").fill("/etc/shadow");
  await dialog.getByRole("button", {name: "Open link"}).click();
  await expect(dialog.getByText("A link to a preset starts with https://.")).toBeVisible();
  await dialog
    .getByLabel("Or choose a file:")
    .setInputFiles({name: "a.yaml", mimeType: "text/yaml", buffer: Buffer.from("format: 1\n")});
  await dialog.getByRole("button", {name: "Install"}).click();
  await expect(dialog.getByText("It is unknown whether this took effect")).toBeVisible();
  await expect(dialog.getByRole("button", {name: "Install"})).toHaveCount(0);
  expect((await page.evaluate(() => window.sent))[1]).toEqual([
    "preset-install",
    {text: "format: 1\n", reviewed: DIGEST},
  ]);
});

test("an installed application is not offered again", async ({page}) => {
  await open(page, {});
  await expect(page.getByRole("button", {name: "Look at Immich"})).toBeDisabled();
});
