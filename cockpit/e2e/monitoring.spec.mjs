import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const SPANS = {"6h": [21_600, 300], "24h": [86_400, 1200]};

test("the charts show their values on a phone, with the keyboard and after a new time span", async ({
  page,
}) => {
  await page.setViewportSize({width: 320, height: 640});
  await page.addInitScript((spans) => {
    window.requests = [];
    const answer = (operation) => {
      window.requests.push(operation);
      const [length, step] = spans[operation];
      const end = 1_798_660_800;
      const start = end - length;
      const line = (name, value) => ({
        name,
        points: Array.from({length: length / step + 1}, (_, at) => [
          start + at * step,
          (value + (at % 7)) * 10,
        ]),
      });
      return {
        available: true,
        start,
        end,
        step,
        problems: [{title: "Disk is hot", text: "<b>sda</b>", critical: true, since: start}],
        ups: {read: end, flags: ["OB", "LB"], charge: 9, minutes: 3},
        charts: [
          {id: "cpu", series: [line("", operation === "6h" ? 60 : 10)]},
          {id: "memory", series: []},
          {id: "ups", series: [line("Battery charge", 80), line("Load", 20)]},
          {id: "space", series: [line("/", 20), line("/tank/<b>x</b>", 70)]},
          {
            id: "temperature",
            series: ["a", "b", "c", "d", "e", "f", "g", "h"].map((name, at) =>
              line(`sd${name}`, 30 + at * 2),
            ),
          },
        ],
      };
    };
    window.cockpit = {
      spawn(args) {
        if (args[1] !== "metrics") return Promise.resolve(JSON.stringify({protectedReady: true}));
        let resolve;
        const process = new Promise((done) => {
          resolve = done;
        });
        process.input = (text) => resolve(JSON.stringify(answer(JSON.parse(text).operation)));
        return process;
      },
    };
  }, SPANS);
  await page.goto("/index.html#/monitoring");
  const cpu = page.getByRole("row", {name: /Busy/});
  await expect(cpu).toContainText("16 %");
  await expect(page.getByText("<b>sda</b>")).toBeVisible();
  await expect(page.getByText("No measurements in this time.")).toBeVisible();
  await expect(page.getByRole("rowheader", {name: "/tank/<b>x</b>"})).toBeVisible();
  await expect(page.locator(".nas-chart .nas-chart-line")).toHaveCount(13);
  await expect(page.getByText("On battery, Battery nearly empty")).toBeVisible();
  await expect(page.getByText("3 minutes")).toBeVisible();

  const chart = page.getByRole("img", {name: /Processor/});
  await chart.focus();
  await chart.press("ArrowLeft");
  await chart.press("ArrowLeft");
  await expect(cpu.getByRole("cell").first()).toHaveText("11 %");
  await expect(page.locator(".nas-chart-picked")).toHaveCount(1);
  await chart.press("Escape");
  await expect(page.locator(".nas-chart-picked")).toHaveCount(0);

  for (const dark of [false, true]) {
    await page.evaluate(
      (on) => document.documentElement.classList.toggle("pf-v6-theme-dark", on),
      dark,
    );
    const {violations} = await new AxeBuilder({page})
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
      .analyze();
    expect(violations.filter((item) => ["serious", "critical"].includes(item.impact))).toEqual([]);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);

  await page.getByRole("button", {name: "6 hours"}).click();
  await expect(cpu).toContainText("66 %");
  expect(await page.evaluate(() => window.requests)).toEqual(["24h", "6h"]);
});
