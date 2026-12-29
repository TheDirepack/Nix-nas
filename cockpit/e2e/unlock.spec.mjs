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
