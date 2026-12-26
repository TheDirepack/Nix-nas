import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const REVISION = "a".repeat(64);
const VIEW = {
  enabled: true,
  host: "nas.example",
  revision: REVISION,
  settings: {schemaVersion: 1, agents: {}},
  tools: [
    {name: "status_overview", title: "Status", description: "Health.", effect: "reads"},
    {name: "storage_scrub", title: "Check the pool", description: "Scrub.", effect: "changes"},
    {
      name: "updates_apply",
      title: "Install an update",
      description: "Update.",
      effect: "changes",
      asks: true,
    },
  ],
  waiting: [
    {
      id: "0123456789abcdef0123456789abcdef",
      agent: "helper",
      person: "alice",
      tool: "storage_scrub",
      target: "<b>photos</b>",
      arguments: {application: "<b>photos</b>"},
      reasons: ["The settings of the agent want an approval for each use."],
      answer: 0,
      expires: 1_900_000_000,
    },
  ],
};

async function open(page, view) {
  await page.addInitScript((shown) => {
    window.sent = [];
    window.cockpit = {
      spawn(args) {
        const process = Promise.resolve(
          JSON.stringify(
            args[1] === "agents" ? shown : {ok: true, protectedReady: true, revision: "b"},
          ),
        );
        process.input = (text) => window.sent.push([args[1], JSON.parse(text)]);
        return process;
      },
    };
  }, view);
  await page.goto("/index.html#/agents");
}

test("an administrator answers a call and adds an agent on a phone", async ({page}) => {
  await page.setViewportSize({width: 320, height: 640});
  await open(page, VIEW);
  await expect(
    page.getByText("helper wants to: Check the pool (<b>photos</b>)", {exact: true}),
  ).toBeVisible();
  await page.getByRole("button", {name: "Allow once"}).click();
  await expect(page.getByText("The agent can now repeat the call once.")).toBeVisible();

  await page.getByRole("button", {name: "Add an agent"}).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name in the address").fill("desk");
  await dialog.getByLabel("Title", {exact: false}).first().fill("Desk");
  await dialog.getByLabel("Addresses for the sign-in").fill("http://localhost:1/callback");
  await dialog.getByLabel("It may at most").selectOption("apply");
  await dialog.getByRole("checkbox", {name: "Check the pool"}).check();
  await expect(dialog.getByRole("checkbox", {name: "Ask before each use of “Check"})).toBeChecked();
  await dialog.getByRole("checkbox", {name: "Install an update"}).check();
  await expect(dialog.getByRole("checkbox", {name: "Ask before each use of “Install"})).toHaveCount(
    0,
  );
  const {violations} = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(violations.filter((item) => ["serious", "critical"].includes(item.impact))).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);

  await dialog.getByLabel("Calls per minute").fill("0");
  await dialog.getByRole("button", {name: "Save"}).click();
  await expect(dialog.getByText("Calls per minute: use 1 to 600.")).toBeVisible();
  await dialog.getByLabel("Calls per minute").fill("30");
  await dialog.getByRole("button", {name: "Save"}).click();
  await expect(dialog).toHaveCount(0);

  const sent = await page.evaluate(() => window.sent);
  expect(sent[0]).toEqual([
    "agents-answer",
    {id: "0123456789abcdef0123456789abcdef", answer: "approve"},
  ]);
  expect(sent[1][0]).toBe("agents-set");
  expect(sent[1][1].revision).toBe(REVISION);
  expect(sent[1][1].settings.agents.desk).toMatchObject({
    title: "Desk",
    enabled: true,
    mode: "apply",
    tools: ["status_overview", "storage_scrub", "updates_apply"],
    redirects: ["http://localhost:1/callback"],
    callsPerMinute: 30,
  });
});

test("a NAS without the server says how to turn it on", async ({page}) => {
  await open(page, {...VIEW, enabled: false});
  await expect(page.getByText("nas.mcp.enable = true")).toBeVisible();
  await expect(page.getByRole("button", {name: "Add an agent"})).toHaveCount(0);
});
