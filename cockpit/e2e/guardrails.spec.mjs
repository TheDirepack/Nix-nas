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
          : reply.held
            ? new Promise((resolve) => {
                window.answer = () => resolve(JSON.stringify(reply.held));
              })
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

test("the administrator sees what an agent sent and must give a new one a title", async ({
  page,
}) => {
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

test("a started update names its unit instead of printing nothing", async ({page}) => {
  await openPage(page, "source", {
    "update-control": [
      {ok: true, unit: "nas-update-preview.service", returncode: 0, stdout: "", stderr: ""},
    ],
  });
  await page.getByRole("button", {name: "Validate candidate"}).click();
  await expect(page.getByText("Started nas-update-preview.service.")).toBeVisible();
  await expect(page.getByText("The command printed nothing.")).toHaveCount(0);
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

const DOCUMENT = {
  ok: true,
  revision: "a".repeat(64),
  split: false,
  files: [{application: "services", document: {limits: [1, 2]}, yaml: "limits: [1, 2]\n"}],
  schema: {type: "object", properties: {limits: {type: "array", items: {type: "integer"}}}},
};

async function openEditor(page, documents = [DOCUMENT], answers = {}) {
  await openPage(page, "services", {"services-document": documents, ...answers});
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
  await expect(page.getByText("Enter a whole number")).toBeVisible();
  await expect(save).toBeDisabled();
  await first.fill("12");
  await expect(save).toBeEnabled();
});

test("a draft that is no number is kept until the administrator discards it", async ({page}) => {
  const {first} = await openEditor(page);
  await first.fill("");
  await expect(page.getByRole("button", {name: "Advanced YAML"})).toBeDisabled();
  const leaves = await page.evaluate(() =>
    window.dispatchEvent(new Event("beforeunload", {cancelable: true})),
  );
  expect(leaves).toBe(false);
  await page.getByRole("button", {name: "Close", exact: true}).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Discard unsaved edits?")).toBeVisible();
  await dialog.getByRole("button", {name: "Cancel"}).click();
  await expect(first).toHaveValue("");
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

test("nothing typed while the current revision loads can be lost", async ({page}) => {
  const {first, second, save} = await openEditor(page, [DOCUMENT, {held: DOCUMENT}], {
    "services-review": [{refused: "not valid"}],
  });
  await first.fill("7");
  await save.click();
  const load = page.getByRole("button", {name: "Load current revision"});
  await load.click();
  await expect(second).toBeDisabled();
  await expect(save).toBeDisabled();
  await expect(page.getByRole("button", {name: "Close", exact: true})).toBeDisabled();
  await page.evaluate(() => window.answer());
  await expect(second).toBeEnabled();
  await expect(first).toHaveValue("7");
  await second.fill("");
  await expect(second).toHaveValue("");
});

test("a map key that cannot be used says so while it is typed", async ({page}) => {
  const names = {
    ...DOCUMENT,
    files: [{application: "services", document: {alpha: "1", beta: "2"}, yaml: "alpha: '1'\n"}],
    schema: {type: "object", additionalProperties: {type: "string"}},
  };
  const {save} = await openEditor(page, [names]);
  const key = page.getByRole("textbox", {name: "Key for alpha", exact: true});
  await key.fill("beta");
  await expect(page.getByText("That key already exists.")).toBeVisible();
  await expect(key).toBeFocused();
  await expect(save).toBeDisabled();
  await page.getByRole("button", {name: "Discard edits"}).click();
  await page.getByRole("dialog").getByRole("button", {name: "Confirm"}).click();
  await expect(key).toHaveValue("alpha");
  await expect(save).toBeEnabled();
});

const AGENTS = {
  enabled: true,
  host: "nas.example",
  revision: "a".repeat(64),
  tools: [],
  waiting: [],
  settings: {
    agents: {old: {title: "Old helper", enabled: false, mode: "read"}},
  },
};

test("an agent is removed only after a confirmation", async ({page}) => {
  await openPage(page, "agents", {agents: [AGENTS]});
  await page.getByRole("button", {name: "Remove old"}).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Old helper and its settings are deleted.")).toBeVisible();
  await dialog.getByRole("button", {name: "Cancel"}).click();
  expect(await sent(page)).toEqual([]);
  await page.getByRole("button", {name: "Remove old"}).click();
  await dialog.getByRole("button", {name: "Confirm"}).click();
  await expect(page.getByText("The agent was removed.")).toBeVisible();
  const [[command, request]] = await sent(page);
  expect(command).toBe("agents-set");
  expect(request.settings.agents).toEqual({});
});

test("damaged agent settings are replaced only after a confirmation", async ({page}) => {
  const damaged = {...AGENTS, error: "the file is not JSON.", settings: {agents: {}}};
  await openPage(page, "agents", {agents: [damaged]});
  await page.getByRole("button", {name: "Add an agent"}).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Saving a new agent replaces all settings")).toBeVisible();
  await dialog.getByRole("button", {name: "Cancel"}).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", {name: "Add an agent"}).click();
  await dialog.getByRole("button", {name: "Confirm"}).click();
  await expect(dialog.getByLabel("Name in the address")).toBeVisible();
  expect(await sent(page)).toEqual([]);
});

async function mockSetup(page, plan, extra = {}, password = "administrator-password") {
  await page.route("**/setup/api/**", (route) => {
    const path = new URL(route.request().url()).pathname.replace("/setup/api/", "");
    return route.fulfill({json: path === "first-start" ? plan : (extra[path] ?? {})});
  });
  await page.goto("/setup/");
  await page.getByLabel("Username").fill("nasadmin");
  await page.getByLabel("Full name").fill("NAS Administrator");
  await page.getByLabel("Email").fill("admin@example.test");
  await page.locator("#wizard-admin-password").fill(password);
  await page.locator("#wizard-admin-password-confirm").fill(password);
  await page.locator("#wizard-keepass-password").fill("keepass-database-password");
  await page.locator("#wizard-keepass-password-confirm").fill("keepass-database-password");
}

test("the recovery notice of setup stands above the steps", async ({page}) => {
  await mockSetup(page, {status: "manual-recovery-required", message: "Repair the pool."});
  const notice = await page.locator("#wizard-recovery-required").boundingBox();
  const wizard = await page.locator(".nas-setup-wizard").boundingBox();
  expect(notice.y + notice.height).toBeLessThanOrEqual(wizard.y);
  expect(wizard.y + wizard.height).toBeLessThanOrEqual(page.viewportSize().height + 1);
});

test("only the passwords of a resumed setup may be repetitive", async ({page}) => {
  const plan = {status: "ready", planDigest: "a".repeat(64), storage: {devices: []}};
  const next = page.getByRole("button", {name: "Next"});
  // A journal without a verifier and without a step binds no passwords.
  const journal = {status: "failed", step: null};
  await mockSetup(
    page,
    {...plan, passwordMode: "fresh", setupJournal: journal},
    {},
    "abababababab",
  );
  await expect(page.getByText("Running setup resumes it.")).toBeVisible();
  await expect(next).toBeDisabled();
  await mockSetup(
    page,
    {
      ...plan,
      passwordMode: "resume",
      setupJournal: {status: "failed", step: "identity-accounts"},
    },
    {},
    "abababababab",
  );
  await expect(next).toBeEnabled();
});

test("a setup that no password resumes takes none", async ({page}) => {
  const message = "It cannot be resumed. To start over, run `sudo nas-setup abandon-first-start`.";
  await mockSetup(page, {status: "journal-invalid", passwordMode: "blocked", message});
  await expect(page.getByText(message)).toBeVisible();
  await expect(page.getByRole("button", {name: "Next"})).toBeDisabled();
});

test("names and addresses are limited in characters, not in UTF-16 units", async ({page}) => {
  await mockSetup(page, {status: "configuration-missing"});
  const next = page.getByRole("button", {name: "Next"});
  const name = page.getByLabel("Full name");
  const email = page.getByLabel("Email");
  await name.fill("\u{1F600}".repeat(129));
  await email.fill(`${"\u{1F600}".repeat(170)}@b.test`);
  await expect(name).toHaveValue("\u{1F600}".repeat(129));
  await expect(email).toHaveValue(`${"\u{1F600}".repeat(170)}@b.test`);
  await expect(next).toBeEnabled();
  await name.fill("\u{1F600}".repeat(257));
  await expect(page.getByText("Enter a full name.")).toBeVisible();
  await expect(next).toBeDisabled();
});

test("a password that only setup finds equal is refused in its words", async ({page}) => {
  const error = "KeePass database password must differ from the administrator password";
  await mockSetup(page, {status: "ready", planDigest: "a".repeat(64), storage: {devices: []}});
  await page.route("**/setup/api/first-start/run", (route) =>
    route.fulfill({status: 400, json: {error}}),
  );
  await page.getByRole("button", {name: "Next"}).click();
  await page.getByRole("button", {name: "Next"}).click();
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByText(error)).toBeVisible();
});

test("the wipe warning is shown for the review and gone during the run", async ({page}) => {
  const plan = {
    status: "ready",
    planDigest: "a".repeat(64),
    requiresDestructiveConfirmation: true,
    storage: {pool: "tank", createPool: true, topology: "single", devices: ["/dev/vdb"]},
  };
  await mockSetup(page, plan);
  let answer;
  const answered = new Promise((resolve) => {
    answer = resolve;
  });
  await page.route("**/setup/api/first-start/run", async (route) => {
    await answered;
    await route.fulfill({json: {jobId: "b".repeat(24), status: "running", capability: "c"}});
  });
  await page.getByRole("button", {name: "Next"}).click();
  await page.locator("#wizard-destructive").check();
  await page.getByRole("button", {name: "Next"}).click();
  const warning = page.locator("#wizard-wipe-warning.pf-v6-c-alert.pf-m-danger");
  await expect(warning).toBeVisible();
  await page.getByRole("button", {name: "Run setup"}).click();
  await expect(page.getByRole("button", {name: "Starting setup"})).toBeVisible();
  await expect(page.locator(".pf-v6-c-alert.pf-m-danger")).toHaveCount(0);
  answer();
  await expect(page.getByText("Setup is in progress")).toBeVisible();
  await expect(warning).toHaveCount(0);
});

test("a chosen pool layout survives a disk selection, and an empty pool says so", async ({
  page,
}) => {
  const devices = ["one", "two", "three"].map((name) => ({
    path: `/dev/${name}`,
    stablePath: `/dev/disk/by-id/${name}`,
    type: "disk",
    available: true,
  }));
  const options = {
    pool: "tank",
    dataset: "tank/nas",
    algorithms: ["aes-256-gcm"],
    devices,
    importable: [{name: "old", state: "ONLINE"}],
  };
  await mockSetup(
    page,
    {status: "configuration-missing"},
    {"storage-options": options, "storage/inspect": {volumes: [], blocking: []}},
  );
  await page.getByRole("button", {name: "Next"}).click();
  await page.getByRole("button", {name: "Show what the pool holds"}).click();
  await expect(page.getByText("The pool holds no datasets")).toBeVisible();
  await page.getByRole("button", {name: "Create a new pool instead"}).click();
  const disk = (index) => page.locator(`#wizard-disk-${index}`);
  await disk(0).check();
  await disk(1).check();
  const layout = page.locator("#wizard-pool-topology");
  await expect(layout).toHaveValue("mirror");
  await layout.selectOption("stripe");
  await disk(2).check();
  await expect(layout).toHaveValue("stripe");
});

test("First start is listed until setup is complete, and its address keeps working", async ({
  page,
}) => {
  const complete = {protectedReady: true, setup: {firstStart: {status: "complete"}}};
  await openPage(page, "overview", {overview: [complete]});
  const nav = page.getByRole("navigation", {name: "NAS sections"});
  const tab = nav.getByRole("link", {name: "First start"});
  await expect(page.getByText("First start: complete")).toBeVisible();
  await expect(tab).toHaveCount(0);
  await page.evaluate(() => (window.location.hash = "#/setup"));
  await expect(page.getByRole("heading", {name: "First start"})).toBeVisible();
  await expect(tab).toBeVisible();
});

test("First start stays listed while a journal asks for a recovery", async ({page}) => {
  await openPage(page, "overview", {
    overview: [
      {
        setup: {
          firstStart: {status: "complete"},
          setupJournal: {status: "manual-recovery-required"},
        },
      },
    ],
  });
  await expect(page.getByRole("link", {name: "First start"})).toBeVisible();
});

test("pages that bypass Managed services carry a warning", async ({page}) => {
  await openPage(page, "applications", {
    overview: [
      {
        protectedReady: true,
        links: {
          storage: "/cockpit/storage",
          network: "/cockpit/network",
          containers: "/cockpit/podman",
        },
      },
    ],
  });
  const section = (name) =>
    page.locator(".nas-section").filter({has: page.getByRole("heading", {name})});
  await expect(section("Platform tools").getByRole("link")).toHaveCount(1);
  await expect(section("Direct system tools").getByRole("link")).toHaveAttribute(
    "href",
    "/cockpit/podman",
  );
  await expect(page.getByText("Changes here bypass Managed services")).toBeVisible();
  await expect(page.locator('a[href="/cockpit/storage"]')).toHaveCount(0);
  await expect(page.getByRole("button", {name: "Add from a preset"})).toHaveCount(0);
});

test("no preset is installed under an open editor", async ({page}) => {
  await openPage(page, "services", {"services-document": [DOCUMENT]});
  const add = page.getByRole("button", {name: "Add from a preset"});
  await expect(add).toBeEnabled();
  await page.getByRole("button", {name: "Edit services"}).click();
  await expect(add).toBeDisabled();
  await page.getByRole("button", {name: "Close", exact: true}).click();
  await expect(add).toBeEnabled();
});

test("the editor and the presets never open over each other", async ({page}) => {
  await openPage(page, "services", {"services-document": [{held: DOCUMENT}]});
  const add = page.getByRole("button", {name: "Add from a preset"});
  const edit = page.getByRole("button", {name: "Edit services"});
  await edit.click();
  await expect(add).toBeDisabled();
  await page.evaluate(() => window.answer());
  await expect(page.getByRole("button", {name: "Close", exact: true})).toBeVisible();
  await page.getByRole("button", {name: "Close", exact: true}).click();
  await add.click();
  await expect(page.getByRole("dialog")).toBeVisible();
  // The page behind an open dialog is hidden from assistive technology.
  await expect(page.locator("button", {hasText: "Edit services"})).toBeDisabled();
});

const goTo = (page, hash) => page.evaluate((next) => (window.location.hash = next), hash);

test("an idle preset dialog closes when the administrator leaves its page", async ({page}) => {
  await openPage(page, "services", {presets: [{presets: []}]});
  await page.getByRole("button", {name: "Add from a preset"}).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await goTo(page, "#/operations");
  await expect(page.getByRole("heading", {name: "Operations"})).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await goTo(page, "#/services");
  await expect(page.getByRole("button", {name: "Add from a preset"})).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("a running installation is hidden with its page and keeps its result", async ({page}) => {
  const review = {
    id: "notes",
    name: "Notes",
    description: "Notes",
    digest: "a".repeat(64),
    address: "https://notes.local/",
    access: [],
    images: [],
    storage: [],
    after: "Create the first account.",
  };
  await openPage(page, "services", {
    presets: [{presets: [{id: "notes", name: "Notes", category: "Test"}]}],
    "preset-review": [review],
    "preset-install": [{held: review}],
  });
  await page.getByRole("button", {name: "Add from a preset"}).click();
  await page.getByRole("button", {name: "Look at Notes"}).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", {name: "Install"}).click();
  await expect(dialog.getByRole("status")).toBeVisible();
  await goTo(page, "#/operations");
  await expect(page.getByRole("heading", {name: "Operations"})).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await page.evaluate(() => window.answer());
  await goTo(page, "#/services");
  await expect(dialog.getByText(review.after)).toBeVisible();
});
