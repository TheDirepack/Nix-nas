import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const disk = (name, more = {}) => ({
  path: `/dev/disk/by-id/ata-${name}`,
  serial: name,
  model: "Test disk",
  size: 4e12,
  health: "passed",
  ...more,
});

const OVERVIEW = {
  backend: "zfs",
  capabilities: {
    replaceDisk: true,
    widenGroup: true,
    addGroup: true,
    growGroup: true,
  },
  pools: [
    {
      name: "tank",
      state: "DEGRADED",
      percent: 0,
      notice: "One or more devices could not be used.",
      groups: [
        {
          name: "mirror-0",
          layout: "mirror",
          role: "normal",
          state: "DEGRADED",
          losses: 0,
          members: [
            {
              id: "11",
              state: "ONLINE",
              errors: 0,
              disk: disk("GOOD", {sleep: {asleep: true, changed: 5, wakes: 2}}),
            },
            {id: "12", state: "UNAVAIL", errors: 3, disk: null},
          ],
        },
      ],
    },
  ],
  unused: [
    disk("NEW", {contents: ["ntfs (<b>old</b>)"]}),
    disk("BUSY", {refusal: "something uses it"}),
    disk("TESTED", {
      test: {state: "running", step: "Writing", percent: 12},
      refusal: "something uses it",
    }),
  ],
};

async function openDisks(page, failure = "") {
  await page.addInitScript(
    ({overview, failure}) => {
      window.requests = [];
      window.cockpit = {
        spawn(args) {
          const command = args[1];
          let request;
          const operation = Promise.resolve().then(() => {
            if (command === "overview") return JSON.stringify({protectedReady: true});
            if (command === "disks") return JSON.stringify(overview);
            window.requests.push({command, ...request});
            if (command === "disks-review")
              return JSON.stringify({
                facts: ["The pool rebuilds the data."],
                erases: [{path: "/dev/disk/by-id/ata-NEW", name: "NEW", contents: ["ntfs (old)"]}],
                reviewed: [{path: "/dev/disk/by-id/ata-NEW", diskSeq: "9"}],
              });
            if (command === "disks-change" && failure)
              throw Object.assign(new Error("zpool failed"), {exit_status: Number(failure)});
            return JSON.stringify({ok: true});
          });
          operation.input = (value) => {
            request = JSON.parse(value);
          };
          return operation;
        },
      };
    },
    {overview: OVERVIEW, failure},
  );
  await page.goto("/index.html#/disks");
  await expect(page.getByRole("heading", {name: "Disks", exact: true})).toBeVisible();
}

async function review(page) {
  await page.getByRole("button", {name: "Replace 12"}).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("checkbox")).toHaveCount(1);
  await dialog.getByRole("checkbox", {name: /NEW/}).check();
  await dialog.getByRole("button", {name: "Show the effect"}).click();
  await expect(dialog.getByText("The pool rebuilds the data.")).toBeVisible();
  return dialog;
}

test("a missing disk is replaced after its serial number was typed", async ({page}) => {
  await openDisks(page);
  await expect(page.getByText("The pool is lost if one more disk fails.")).toBeVisible();
  await expect(page.getByText("Sleeps, woke up 2 times since the last start")).toBeVisible();
  await expect(page.getByText("Testing: Writing 12%")).toBeVisible();
  await expect(page.getByText("ntfs (<b>old</b>)")).toBeVisible();
  const dialog = await review(page);
  const change = dialog.getByRole("button", {name: "Erase and continue"});
  await expect(change).toBeDisabled();
  await dialog.getByRole("textbox").fill("OLD");
  await expect(change).toBeDisabled();
  await dialog.getByRole("textbox").fill("NEW");
  await change.click();
  await expect(dialog).toBeHidden();
  const request = {
    pool: "tank",
    action: "replace",
    member: "12",
    disks: ["/dev/disk/by-id/ata-NEW"],
  };
  expect(await page.evaluate(() => window.requests)).toEqual([
    {command: "disks-review", request},
    {
      command: "disks-change",
      request: {
        ...request,
        reviewed: [{path: "/dev/disk/by-id/ata-NEW", diskSeq: "9"}],
        confirmed: ["NEW"],
      },
    },
  ]);
});

for (const [status, retries] of [
  ["1", 1],
  ["3", 0],
]) {
  test(`exit status ${status} offers ${retries ? "another" : "no other"} attempt`, async ({
    page,
  }) => {
    await openDisks(page, status);
    const dialog = await review(page);
    await dialog.getByRole("textbox").fill("NEW");
    await dialog.getByRole("button", {name: "Erase and continue"}).click();
    await expect(dialog.getByText("zpool failed")).toBeVisible();
    await expect(dialog.getByRole("button", {name: "Erase and continue"})).toHaveCount(retries);
  });
}

test("a running test can be stopped", async ({page}) => {
  await openDisks(page);
  await page.getByRole("button", {name: "Stop the test of TESTED"}).click();
  await expect
    .poll(() => page.evaluate(() => window.requests))
    .toEqual([{command: "disks-stop-test", disk: "/dev/disk/by-id/ata-TESTED"}]);
});

test("the page and its dialog are accessible and fit a phone", async ({page}) => {
  await page.setViewportSize({width: 320, height: 640});
  await openDisks(page);
  const check = async () => {
    const result = await new AxeBuilder({page})
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
      .analyze();
    expect(
      result.violations.filter((item) => ["serious", "critical"].includes(item.impact)),
    ).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      321,
    );
  };
  await check();
  await page.getByRole("button", {name: "Add a group of disks"}).click();
  await check();
  await page.getByRole("button", {name: "Cancel"}).click();
  await review(page);
  await check();
});
