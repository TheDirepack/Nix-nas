import {defineConfig, devices} from "@playwright/test";

const suite = process.env.NAS_BROWSER_SUITE || "deterministic";
const isFinalVm = suite === "vm";

// Playwright remains appropriate for DOM/XSS execution, layout, interaction,
// accessibility, and final-VM browser behavior. Protocol-level HTTP probes use
// curl in the VM harness instead of paying browser startup cost per request.
const testMatch = isFinalVm
  ? "final-vm.spec.mjs"
  : [
      "ui-security.spec.mjs",
      "common-xss.spec.mjs",
      "first-start-wizard.spec.mjs",
      "schema-editor-a11y.spec.mjs",
      "cockpit-refresh.spec.mjs",
      "disks.spec.mjs",
    ];

const installedMutation = /@installed-mutation/;
const signOut = /@sign-out/;
// The deterministic suite covers the other engines and the phone layout.
const desktopChrome = {...devices["Desktop Chrome"]};

export default defineConfig({
  testDir: ".",
  testMatch,
  timeout: isFinalVm ? 90_000 : 45_000,
  expect: {timeout: isFinalVm ? 30_000 : 8_000},
  fullyParallel: true,
  workers: process.env.CI ? 4 : undefined,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI
    ? [["line"], ["html", {outputFolder: "../playwright-report", open: "never"}]]
    : "line",
  use: {
    baseURL: isFinalVm ? process.env.NAS_VM_BASE_URL : "http://127.0.0.1:4173",
    ignoreHTTPSErrors: isFinalVm,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  webServer: isFinalVm
    ? undefined
    : {
        command: "node e2e/deterministic-server.mjs",
        url: "http://127.0.0.1:4173/index.html",
        cwd: "..",
        reuseExistingServer: !process.env.CI,
        timeout: 20_000,
      },
  projects: isFinalVm
    ? [
        {name: "chromium-final-vm", use: desktopChrome, grepInvert: [installedMutation, signOut]},
        {
          name: "chromium-final-vm-mutation",
          use: desktopChrome,
          grep: installedMutation,
          // Reconcile reloads Caddy and closes other tests' Cockpit connections.
          dependencies: ["chromium-final-vm"],
        },
        {
          name: "chromium-final-vm-sign-out",
          use: desktopChrome,
          grep: signOut,
          // A sign-out ends the Cockpit connections of the same user everywhere.
          dependencies: ["chromium-final-vm-mutation"],
        },
      ]
    : [
        {name: "chromium-desktop", use: desktopChrome},
        {name: "firefox-desktop", use: {...devices["Desktop Firefox"]}},
        {name: "webkit-desktop", use: {...devices["Desktop Safari"]}},
        {name: "chromium-mobile", use: {...devices["Pixel 7"]}},
      ],
});
