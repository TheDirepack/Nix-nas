import {test, expect} from "@playwright/test";

test("unlock waits out the retry limit and keeps the password", async ({page}) => {
  await page.route("**/unlock/api/status", (route) =>
    route.fulfill({json: {locked: true, busy: false}}),
  );
  let attempts = 0;
  await page.route("**/unlock/api/activate", (route) => {
    attempts += 1;
    return route.fulfill({
      status: 429,
      headers: {"Retry-After": "3"},
      json: {error: "Too many attempts"},
    });
  });
  await page.goto("/unlock/");
  const input = page.getByLabel("KeePassXC database password");
  await input.fill("fixture-password");
  await page.getByRole("button", {name: "Unlock", exact: true}).click();
  await expect(page.getByRole("button", {name: /Retry in/})).toBeDisabled();
  await input.press("Enter");
  expect(attempts).toBe(1);
  await expect(input).toHaveValue("fixture-password");
  await expect(page.getByRole("button", {name: "Unlock", exact: true})).toBeEnabled();
  await expect(page.getByRole("link", {name: "Sign in with another account"})).toHaveAttribute(
    "href",
    "/outpost.goauthentik.io/sign_out",
  );
});

test("unlock takes no password before the status is known and forgets it when done", async ({
  page,
}) => {
  let answer;
  const asked = new Promise((resolve) => {
    answer = resolve;
  });
  await page.route("**/unlock/api/status", async (route) => {
    await asked;
    await route.fulfill({json: {locked: true, busy: false, retryAfterSeconds: 0}});
  });
  await page.route("**/unlock/api/activate", (route) =>
    route.fulfill({status: 429, headers: {"Retry-After": "2"}, json: {error: "Too many attempts"}}),
  );
  await page.goto("/unlock/");
  const input = page.getByLabel("KeePassXC database password");
  await expect(input).toBeDisabled();
  answer();
  await input.fill("fixture-password");
  await page.getByRole("button", {name: "Unlock", exact: true}).click();
  await expect(page.getByRole("button", {name: /Retry in/})).toBeDisabled();
  await expect(page.getByRole("button", {name: "Unlock", exact: true})).toBeEnabled();
});

test("an unlock that another page finished clears the typed password", async ({page}) => {
  let polls = 0;
  await page.route("**/unlock/api/status", (route) => {
    polls += 1;
    return route.fulfill({json: polls === 1 ? {locked: true, busy: false} : {locked: false}});
  });
  await page.route("**/unlock/api/activate", (route) => route.abort());
  await page.goto("/unlock/");
  const input = page.getByLabel("KeePassXC database password");
  await input.fill("fixture-password");
  await page.getByRole("button", {name: "Unlock", exact: true}).click();
  await expect(page.getByText("Unlocked. Protected services are starting")).toBeVisible();
  await expect(page.locator("#unlock-password")).toHaveValue("");
});

test("a 429 without Retry-After takes the wait from the status", async ({page}) => {
  let wait = 0;
  await page.route("**/unlock/api/status", (route) =>
    route.fulfill({json: {locked: true, busy: false, retryAfterSeconds: wait}}),
  );
  await page.route("**/unlock/api/activate", (route) => {
    wait = 30;
    return route.fulfill({status: 429, json: {error: "Too many attempts"}});
  });
  await page.goto("/unlock/");
  const input = page.getByLabel("KeePassXC database password");
  await input.fill("fixture-password");
  await page.getByRole("button", {name: "Unlock", exact: true}).click();
  await expect(page.getByRole("button", {name: /Retry in/})).toBeDisabled();
  await expect(input).toHaveValue("fixture-password");
});

test("the fields open only after the status answered", async ({page}) => {
  const failures = [
    (route) => route.fulfill({status: 503, contentType: "text/html", body: "starting"}),
    (route) => route.abort(),
  ];
  await page.route("**/unlock/api/status", (route) => {
    const fail = failures.shift();
    return fail ? fail(route) : route.fulfill({json: {locked: true, busy: false}});
  });
  await page.clock.install();
  await page.goto("/unlock/");
  const input = page.getByLabel("KeePassXC database password");
  for (const left of [1, 0]) {
    await expect.poll(() => failures.length).toBe(left);
    await expect(page.getByText("The unlock service does not answer. Trying again")).toBeVisible();
    await expect(input).toBeDisabled();
    await page.clock.runFor(3000);
  }
  await expect(input).toBeEnabled();
  await expect(page.locator("#unlock-status")).toHaveText("");
});

test("the status is asked only a few times before the page gives up", async ({page}) => {
  let asked = 0;
  await page.route("**/unlock/api/status", (route) => {
    asked += 1;
    return route.fulfill({status: 503, contentType: "text/html", body: "down"});
  });
  await page.clock.install();
  await page.goto("/unlock/");
  for (let attempt = 1; attempt < 5; attempt += 1) {
    await expect.poll(() => asked).toBe(attempt);
    await expect(page.getByText("Trying again")).toBeVisible();
    await page.clock.runFor(3000);
  }
  await expect(page.getByText("Reload the page to try again.")).toBeVisible();
  await page.clock.runFor(60_000);
  expect(asked).toBe(5);
  await expect(page.getByLabel("KeePassXC database password")).toBeDisabled();
});
