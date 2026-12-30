import {test, expect} from "@playwright/test";

// answers maps a command of nas-cockpit-api to a list of replies; the last one
// repeats. A reply with "refused" rejects the call.
async function openPage(page, hash, answers) {
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  await page.addInitScript((given) => {
    window.sent = [];
    window.cockpit = {
      spawn(args) {
        const command = args[1];
        const replies = given[command] ?? [{ok: true, protectedReady: true}];
        const reply = replies.length > 1 ? replies.shift() : replies[0];
        const process = reply.refused
          ? Promise.reject(Object.assign(new Error(reply.refused), {exit_status: 1}))
          : Promise.resolve(JSON.stringify(reply));
        process.catch(() => {});
        process.input = (text) => window.sent.push([command, JSON.parse(text)]);
        return process;
      },
    };
  }, answers);
  await page.goto(`/index.html#/${hash}`);
  return errors;
}

const sent = (page) => page.evaluate(() => window.sent);

test("a page that fails to render leaves the navigation usable", async ({page}) => {
  await openPage(page, "agents", {agents: [{enabled: true, tools: [], waiting: []}]});
  await expect(page.getByText("This page cannot be shown")).toBeVisible();
  await page.getByRole("link", {name: "Operations"}).click();
  await expect(page.getByRole("heading", {name: "Operations"})).toBeVisible();
  await expect(page.getByText("This page cannot be shown")).toHaveCount(0);
});

test("unreadable changes show no empty list and can be read again", async ({page}) => {
  await openPage(page, "changes", {audit: [{refused: "no log"}, {events: []}]});
  await expect(page.getByText("no log")).toBeVisible();
  await expect(page.locator(".nas-changes")).toHaveCount(0);
  await expect(page.getByText("No change was found.")).toHaveCount(0);
  await page.getByRole("button", {name: "Try again"}).click();
  await expect(page.getByText("No change was found.")).toBeVisible();
});

test("the administrator sees what an agent sent and must give a new one a title", async ({page}) => {
  const view = {
    enabled: true,
    host: "nas.example",
    revision: "a".repeat(64),
    settings: {agents: {}},
    tools: [],
    waiting: [
      {
        id: "1",
        agent: "helper",
        person: "alice",
        tool: "remove",
        arguments: {application: "photos"},
        reasons: [],
        answer: 0,
        expires: 1_900_000_000,
      },
    ],
  };
  await openPage(page, "agents", {agents: [view]});
  await expect(page.getByText('"application": "photos"')).toBeVisible();
  await page.getByRole("button", {name: "Add an agent"}).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name in the address").fill("desk");
  await dialog.getByRole("button", {name: "Save"}).click();
  await expect(dialog.getByText("Title: give the agent a title.")).toBeVisible();
  expect(await sent(page)).toEqual([]);
});

test("the output of an inspection is text and does not outlive a failure", async ({page}) => {
  await openPage(page, "source", {
    "source-control": [
      {ok: true, returncode: 0, stdout: "## main\n M flake.nix\n", stderr: ""},
      {refused: "no repository"},
    ],
  });
  const show = page.getByRole("button", {name: "Show changed files"});
  await show.click();
  await expect(page.locator(".nas-pre")).toHaveText("## main\n M flake.nix");
  await show.click();
  await expect(page.getByText("no repository")).toBeVisible();
  await expect(page.getByText("Last result")).toHaveCount(0);
});

test("a recovery is acknowledged only with a note and a confirmation", async ({page}) => {
  await openPage(page, "setup", {
    overview: [{setup: {setupJournal: {status: "manual-recovery-required"}}}],
  });
  const acknowledge = page.getByRole("button", {name: "Acknowledge completed recovery"});
  const note = page.getByRole("textbox", {name: "Recovery note"});
  await note.fill("   ");
  await expect(acknowledge).toBeDisabled();
  await note.fill(" repaired the pool ");
  await acknowledge.click();
  expect(await sent(page)).toEqual([]);
  await page.getByRole("dialog").getByRole("button", {name: "Confirm"}).click();
  await expect(note).toHaveValue("");
  expect(await sent(page)).toEqual([["first-start-reconcile", {note: "repaired the pool"}]]);
});

async function openEditor(page) {
  await openPage(page, "services", {
    "services-document": [
      {
        ok: true,
        revision: "a".repeat(64),
        split: false,
        files: [{application: "services", document: {limits: [1, 2]}, yaml: "limits: [1, 2]\n"}],
        schema: {type: "object", properties: {limits: {type: "array", items: {type: "integer"}}}},
      },
    ],
  });
  await page.getByRole("button", {name: "Edit services"}).click();
  return {
    first: page.getByRole("spinbutton", {name: "Item 1"}),
    second: page.getByRole("spinbutton", {name: "Item 2"}),
    save: page.getByRole("button", {name: "Validate, save, and reconcile"}),
  };
}

test("a number field with text that is no number blocks the save", async ({page}) => {
  const {first, save} = await openEditor(page);
  await first.fill("1e3");
  await expect(page.getByText("Enter a whole number")).toBeVisible();
  await expect(save).toBeDisabled();
  await first.fill("");
  await first.blur();
  await expect(first).toHaveValue("");
  await expect(save).toBeDisabled();
  await first.pressSequentially("7e");
  await first.blur();
  await expect(save).toBeDisabled();
  await first.fill("12");
  await expect(save).toBeEnabled();
});

test("a removed list item takes only its own draft along", async ({page}) => {
  const {first, second, save} = await openEditor(page);
  await second.fill("");
  await page.getByRole("button", {name: "Remove item"}).first().click();
  await expect(second).toHaveCount(0);
  await expect(first).toHaveValue("");
  await expect(save).toBeDisabled();
  await page.getByRole("button", {name: "Discard edits"}).click();
  await page.getByRole("dialog").getByRole("button", {name: "Confirm"}).click();
  await expect(second).toHaveValue("2");
  await expect(first).toHaveValue("1");
  await expect(save).toBeEnabled();
});
