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
  let locked = true;
  await page.route("**/unlock/api/status", async (route) => {
    await asked;
    await route.fulfill({json: {locked, busy: false}});
  });
  // A proxy that drops Retry-After leaves the wait in the body.
  await page.route("**/unlock/api/activate", (route) => {
    locked = false;
    return route.fulfill({status: 429, json: {error: "Too many attempts", retryAfterSeconds: 2}});
  });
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
