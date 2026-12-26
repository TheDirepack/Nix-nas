import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const SIGN_IN = "0123456789abcdef0123456789abcdef";
const LOG = {
  damaged: 1,
  events: [
    {
      id: "1",
      time: "2026-12-26T10:00:00Z",
      via: "cockpit",
      users: ["alice"],
      action: "services-set",
      target: "<b>music</b>",
      outcome: "failed",
    },
  ],
  authentik: {
    events: [{time: "2026-12-26T11:00:00Z", user: "bob", action: "password_set", target: "carol"}],
  },
};

test("the changes name the person and can be searched on a phone", async ({page}) => {
  await page.setViewportSize({width: 320, height: 640});
  await page.route("**/cockpit/nas-sign-in", (route) => route.fulfill({body: SIGN_IN}));
  await page.addInitScript((log) => {
    window.environments = [];
    window.cockpit = {
      spawn(args, options) {
        window.environments.push(options.environ);
        return Promise.resolve(JSON.stringify(args[1] === "audit" ? log : {protectedReady: true}));
      },
    };
  }, LOG);
  await page.goto("/index.html#/changes");
  const rows = page.locator(".nas-changes tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("bob (Authentik)");
  await expect(rows.last()).toContainText("<b>music</b>");
  await expect(rows.last()).toContainText("Failed");
  await expect(page.getByText("1 damaged lines are left out")).toBeVisible();
  const environments = await page.evaluate(() => window.environments);
  expect(new Set(environments.flat())).toEqual(new Set([`NAS_COCKPIT_SIGN_IN=${SIGN_IN}`]));

  await page.getByRole("textbox", {name: "Search the changes"}).fill("ALICE");
  await expect(rows).toHaveCount(1);

  const {violations} = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(violations.filter((item) => ["serious", "critical"].includes(item.impact))).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
});
