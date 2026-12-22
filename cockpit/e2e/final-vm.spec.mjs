import {test, expect} from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import {execFile} from "node:child_process";
import {promisify} from "node:util";

const runFile = promisify(execFile);

const username = process.env.NAS_VM_TEST_USER;
const password = process.env.NAS_VM_TEST_PASSWORD;

if (!username || !password) {
  throw new Error(
    "NAS_VM_TEST_USER and NAS_VM_TEST_PASSWORD are required for the final VM browser suite",
  );
}

test.describe.configure({mode: "parallel"});

const VIEWPORTS = [
  {width: 320, height: 568},
  {width: 375, height: 667},
  {width: 768, height: 900},
  {width: 1366, height: 768},
  {width: 1920, height: 1080},
];
const TEXT_SCALES = [1, 1.5, 2];
const INTERACTIVE = 'button, a[href], select, input, textarea, [role="dialog"], [role="alert"]';

function isNasComponentFrame(frame) {
  try {
    const url = new URL(frame.url());
    return /\/cockpit\/@[^/]+\/nas(?:\/|$)/.test(url.pathname);
  } catch {
    return false;
  }
}

async function getNasComponentFrame(page) {
  await expect
    .poll(() => page.frames().filter(isNasComponentFrame).length, {
      timeout: 30_000,
      message: "Cockpit never loaded the installed nas package frame",
    })
    .toBe(1);
  const frame = page.frames().find(isNasComponentFrame);
  if (!frame) throw new Error("nas Cockpit frame disappeared after discovery");
  return frame;
}

async function expectLogin(page) {
  await expect(page).toHaveURL(/\/identity\//);
  await expect(page.getByRole("textbox", {name: "Email or Username", exact: true})).toBeVisible();
  await expect(page.locator('button[type="submit"]').filter({visible: true}).first()).toBeVisible();
  expect(page.frames().some(isNasComponentFrame)).toBe(false);
}

async function submitUsername(page, value) {
  const user = page.getByRole("textbox", {name: "Email or Username", exact: true});
  await expect(user).toBeVisible();
  await user.fill(value);
  await page.locator('button[type="submit"]').filter({visible: true}).first().click();
}

async function login(page) {
  await page.goto("/cockpit/nas");
  await expectLogin(page);
  await submitUsername(page, username);
  const pass = page.getByRole("textbox", {name: "Password", exact: true});
  await expect(pass).toBeVisible();
  await pass.fill(password);
  await page.locator('button[type="submit"]').filter({visible: true}).first().click();
  await expect(page).toHaveURL(/\/cockpit\/nas(?:[?#]|$)/);
}

async function openNasOverview(page) {
  await login(page);
  const frame = await getNasComponentFrame(page);
  await expect(frame.getByRole("heading", {name: "NixOS NAS"})).toBeVisible({timeout: 30_000});
  return frame;
}

async function openOperationsSection(frame) {
  await frame.locator(".pf-v6-c-nav").getByText("Operations", {exact: true}).click();
  await expect(frame.getByRole("heading", {name: "Operations"})).toBeVisible();
}

async function expectNoSeriousAxeViolations(page) {
  // axe-core traverses same-origin frames from the Cockpit shell.  The caller
  // first proves that the real nas frame exists so this cannot silently
  // degrade into a shell-only accessibility check.
  await getNasComponentFrame(page);
  const result = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const blocking = result.violations.filter((item) =>
    ["serious", "critical"].includes(item.impact),
  );
  expect(blocking).toEqual([]);
}

async function expectLayoutHealthy(frame, viewport) {
  const metrics = await frame.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    pageWidth: document.documentElement.scrollWidth,
    bodyWidth: document.body.scrollWidth,
  }));
  expect(metrics.pageWidth).toBeLessThanOrEqual(metrics.viewport + 1);
  expect(metrics.bodyWidth).toBeLessThanOrEqual(metrics.viewport + 1);

  const boxes = await frame.locator(INTERACTIVE).evaluateAll((nodes) =>
    nodes
      .filter((node) => {
        if (node.tabIndex === -1 && node.closest('[aria-hidden="true"]')) return false;
        const style = getComputedStyle(node);
        const rect = node.getBoundingClientRect();
        return (
          style.visibility !== "hidden" &&
          style.display !== "none" &&
          rect.width > 0 &&
          rect.height > 0
        );
      })
      .slice(0, 100)
      .map((node, index) => {
        const rect = node.getBoundingClientRect();
        return {
          index,
          tag: node.tagName,
          id: node.id || "",
          text: (node.getAttribute("aria-label") || node.textContent || "").trim().slice(0, 80),
          x: rect.x,
          y: rect.y,
          width: rect.width,
          height: rect.height,
        };
      }),
  );

  for (const box of boxes) {
    expect(box.x, JSON.stringify(box)).toBeGreaterThanOrEqual(-1);
    expect(box.x + box.width).toBeLessThanOrEqual(viewport.width + 1);
    expect(box.y + box.height).toBeGreaterThanOrEqual(-1);
  }

  const collisions = [];
  for (let left = 0; left < boxes.length; left += 1) {
    for (let right = left + 1; right < boxes.length; right += 1) {
      const a = boxes[left];
      const b = boxes[right];
      const overlapWidth = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
      const overlapHeight = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
      if (overlapWidth > 4 && overlapHeight > 4) {
        collisions.push({a, b, overlapWidth, overlapHeight});
      }
    }
  }
  expect(
    collisions,
    `unexpected interactive element overlaps: ${JSON.stringify(collisions.slice(0, 8))}`,
  ).toEqual([]);
}

async function exerciseLayoutMatrix(page, frame) {
  for (const viewport of VIEWPORTS) {
    await page.setViewportSize(viewport);
    for (const scale of TEXT_SCALES) {
      await frame.evaluate((value) => {
        document.documentElement.style.fontSize = `${value * 100}%`;
      }, scale);
      await expectLayoutHealthy(frame, viewport);
    }
  }
}

test("anonymous clients see only the Authentik login boundary", async ({page}) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  const response = await page.goto("/cockpit/");
  expect(response).not.toBeNull();
  expect(response.headers()["strict-transport-security"]).toBe("max-age=31536000");
  expect(response.headers()["x-powered-by"]).toBeUndefined();
  await expectLogin(page);
  expect(errors).toEqual([]);
});

test("upstream login boundary remains reachable at common sizes and 200 percent text", async ({
  page,
}) => {
  await page.goto("/cockpit/");
  await expectLogin(page);
  const result = await new AxeBuilder({page})
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  // Report upstream accessibility findings without requiring a source fork.
  test.info().annotations.push({
    type: "upstream-authentik-accessibility",
    description: JSON.stringify(result.violations.map(({id, impact}) => ({id, impact}))),
  });
  for (const viewport of VIEWPORTS) {
    await page.setViewportSize(viewport);
    for (const scale of TEXT_SCALES) {
      await page.evaluate((value) => {
        document.documentElement.style.fontSize = `${value * 100}%`;
      }, scale);
      await expectLogin(page);
      for (const control of [
        page.getByRole("textbox", {name: "Email or Username", exact: true}),
        page.locator('button[type="submit"]').filter({visible: true}).first(),
      ]) {
        await control.scrollIntoViewIfNeeded();
        await expect(control).toBeInViewport();
        const box = await control.boundingBox();
        expect(box).not.toBeNull();
        expect(box.x).toBeGreaterThanOrEqual(-1);
        expect(box.x + box.width).toBeLessThanOrEqual(viewport.width + 1);
      }
    }
  }
});

test("direct anonymous attempts to reach the NAS component remain login-protected", async ({
  page,
}) => {
  for (const path of [
    "/cockpit/cockpit/@localhost/nas/index.html",
    "/cockpit/cockpit/@localhost/nas/",
    "/cockpit/nas",
  ]) {
    await page.goto(path);
    await expectLogin(page);
  }
});

test("invalid credentials cannot expose the NAS component", async ({page}) => {
  await page.goto("/cockpit/");
  await expectLogin(page);
  await submitUsername(page, username);
  await page
    .getByRole("textbox", {name: "Password", exact: true})
    .fill("definitely-not-a-password");
  await page.locator('button[type="submit"]').filter({visible: true}).first().click();
  await expect(page.getByRole("textbox", {name: "Password", exact: true})).toBeVisible();
  await expect(page.getByRole("alert", {name: "Invalid password", exact: true})).toBeVisible();
  await expect(page).toHaveURL(/\/identity\//);
  expect(page.frames().some(isNasComponentFrame)).toBe(false);
});

const hostileLoginPayloads = [
  "<script>globalThis.__nas_login_xss=1</script>",
  '<img src=x onerror="globalThis.__nas_login_xss=2">',
  "<svg/onload=globalThis.__nas_login_xss=3>",
  '\"><iframe srcdoc="<script>parent.__nas_login_xss=4<\\/script>"></iframe>',
  "javascript:globalThis.__nas_login_xss=5",
  "' OR 1=1 --",
  "../../../../etc/passwd",
  "\r\nX-Injected: yes",
];

// One test per payload. A single test looping all eight overran the 90 second
// budget in WebKit on the installed VM, where the authentication form can take
// tens of seconds to render after a flow reset; a fresh page per payload needs
// no reset at all.
for (const [index, payload] of hostileLoginPayloads.entries()) {
  test(`hostile anonymous login value ${index + 1} stays inert`, async ({page}) => {
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    await page.addInitScript(() => {
      globalThis.__nas_login_xss = 0;
    });
    await page.goto("/cockpit/");
    await expectLogin(page);
    await submitUsername(page, payload);
    const pass = page.getByRole("textbox", {name: "Password", exact: true});
    await expect(pass).toBeVisible();
    await pass.fill(payload);
    await page.locator('button[type="submit"]').filter({visible: true}).first().click();
    await expect(page.getByRole("alert", {name: "Invalid password", exact: true})).toBeVisible();
    await expect(page).toHaveURL(/\/identity\//);
    expect(await page.evaluate(() => globalThis.__nas_login_xss)).toBe(0);
    expect(page.frames().some(isNasComponentFrame)).toBe(false);
    await page.close();
    expect(errors).toEqual([]);
  });
}

test("final VM exposes the installed Cockpit NAS component after real authentication", async ({
  page,
}) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(String(error)));
  const frame = await openNasOverview(page);
  await expect(frame.getByText("Managed Services V2").first()).toBeVisible();
  expect(errors).toEqual([]);
});

test("native Cockpit HTML retains same-origin framing and isolation", async ({page}) => {
  await openNasOverview(page);
  for (const path of [
    "/cockpit/",
    "/cockpit/cockpit/@localhost/system/index.html",
    "/cockpit/cockpit/@localhost/system/services.html",
    "/cockpit/cockpit/@localhost/zfs/index.html",
    "/cockpit/system",
  ]) {
    const response = await page.request.get(path);
    expect(response.status(), path).toBe(200);
    const headers = response.headers();
    expect(headers["content-security-policy"], path).toContain("frame-ancestors 'self'");
    expect(headers["content-security-policy"], path).not.toContain("unsafe-inline");
    expect(headers["x-frame-options"].toLowerCase(), path).toBe("sameorigin");
    expect(headers["cross-origin-embedder-policy"], path).toBe("require-corp");
    expect(headers["cross-origin-opener-policy"], path).toBe("same-origin");
    expect(headers["cross-origin-resource-policy"], path).toBe("same-origin");
  }
});

test("NAS Help menu opens the installed manual instead of an error page", async ({page}) => {
  await page.setViewportSize({width: 1366, height: 900});
  await openNasOverview(page);
  const loaded = page.waitForResponse((response) => {
    const path = new URL(response.url()).pathname;
    return (
      path.startsWith("/cockpit/cockpit/") && path.endsWith("/nas/docs/admin/installation.html")
    );
  });
  await page.getByRole("link", {name: "NAS Help", exact: true}).click();
  const response = await loaded;
  expect(response.status()).toBe(200);
  expect(response.headers()["content-security-policy"]).toContain("frame-ancestors 'self'");
  const frame = page.frameLocator('iframe[src*="/nas/docs/admin/installation.html#"]');
  await expect(
    frame.getByRole("heading", {name: "Install and set up your NAS", exact: true}),
  ).toBeVisible();
});

test("final VM protects remembered-device cookies without breaking native CSRF", async ({page}) => {
  await openNasOverview(page);
  const cookies = await page.context().cookies();
  const device = cookies.find((cookie) => cookie.name === "authentik_device");
  expect(device).toBeDefined();
  expect(device.secure).toBe(true);
  expect(device.httpOnly).toBe(true);
  const csrf = cookies.find((cookie) => cookie.name === "authentik_csrf");
  expect(csrf).toBeDefined();
  expect(csrf.secure).toBe(true);
  expect(csrf.httpOnly).toBe(false);
});

for (const styleMode of ["native", "fallback"]) {
  test(`Authentik proxy CSP preserves login, private APIs and ${styleMode} styles`, async ({
    page,
  }) => {
    const context = page.context();
    const violations = [];
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    if (styleMode === "fallback") {
      await context.addInitScript(() => {
        delete CSSStyleSheet.prototype.replace;
      });
    }
    await context.exposeBinding("reportCspViolation", (_source, detail) => violations.push(detail));
    await context.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (event) => {
        window.reportCspViolation({
          directive: event.effectiveDirective,
          blocked: event.blockedURI,
          document: event.documentURI,
        });
      });
    });
    for (let index = 0; index < 2; index += 1) {
      const response = await page.goto("/cockpit/");
      await expectLogin(page);
      const headers = response.headers();
      const csp = headers["content-security-policy"];
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'self'");
      expect(csp).not.toContain("unsafe-eval");
      expect(csp).not.toContain("unsafe-hashes");
      expect(headers["cross-origin-embedder-policy"]).toBe("require-corp");
      expect(headers["cross-origin-opener-policy"]).toBe("same-origin");
      expect(headers["cross-origin-resource-policy"]).toBe("same-origin");
    }
    // Keep the authenticated Cockpit tab alive while testing Authentik.
    // Navigating it away can cancel lazy imports in Cockpit's sibling frames.
    // Both tabs still report every page error and CSP violation.
    await openNasOverview(page);
    const identityPage = await context.newPage();
    identityPage.on("pageerror", (error) => errors.push(String(error)));
    const user = await identityPage.request.get("/identity/api/v3/core/users/me/");
    expect(user.status()).toBe(200);
    expect((await user.json()).user.username).toBe(username);
    await identityPage.goto("/identity/if/user/");
    await expect(identityPage.locator('[part="app-list"]').first()).toBeVisible();
    const columns = await identityPage
      .locator('[part="app-list"]')
      .first()
      .evaluate((element) => element.style.getPropertyValue("--app-list-column-count"));
    expect(columns).toMatch(/^[1-3]$/);
    const tooltipState = await identityPage.evaluate(async () => {
      await customElements.whenDefined("pf-tooltip");
      const tooltip = document.createElement("pf-tooltip");
      const trigger = document.createElement("button");
      trigger.textContent = "CSP tooltip probe";
      tooltip.append(trigger);
      tooltip.content = "Floating tooltip";
      document.body.append(tooltip);
      const states = [];
      try {
        for (const position of ["top", "bottom"]) {
          tooltip.position = position;
          await tooltip.show();
          await tooltip.updateComplete;
          await new Promise(requestAnimationFrame);
          const container = tooltip.shadowRoot.querySelector("#container");
          const content = tooltip.shadowRoot.querySelector("#tooltip");
          states.push({
            declared: container.style.getPropertyValue("--_floating-content-translate"),
            rendered: getComputedStyle(content).translate,
            display: getComputedStyle(container.querySelector('[role="tooltip"]')).display,
            open: container.classList.contains("open"),
          });
          await tooltip.hide();
        }
        return states;
      } finally {
        tooltip.remove();
      }
    });
    for (const state of tooltipState) {
      expect(state.declared).toMatch(/^-?[\d.]+px -?[\d.]+px$/);
      const declared = state.declared.split(" ").map(parseFloat);
      const rendered = state.rendered.split(" ").map(parseFloat);
      expect(rendered).toHaveLength(2);
      for (let index = 0; index < 2; index += 1) {
        expect(rendered[index]).toBeCloseTo(declared[index], 4);
      }
      expect(state.display).toBe("contents");
      expect(state.open).toBe(true);
    }
    await identityPage.goto("/identity/if/admin/#/identity/users");
    await expect(identityPage.locator("ak-user-list")).toBeVisible();
    const progressState = await identityPage.evaluate(async () => {
      const progress = document.createElement("ak-progress-bar");
      progress.style.width = "200px";
      progress.value = 25;
      document.body.append(progress);
      try {
        await progress.updateComplete;
        const indicator = progress.shadowRoot.querySelector(".pf-c-progress__indicator");
        const bar = progress.shadowRoot.querySelector(".pf-c-progress__bar");
        const first = indicator.style.width;
        const firstRatio =
          indicator.getBoundingClientRect().width / bar.getBoundingClientRect().width;
        progress.value = 75;
        await progress.updateComplete;
        const secondRatio =
          indicator.getBoundingClientRect().width / bar.getBoundingClientRect().width;
        await new Promise(requestAnimationFrame);
        return {
          widths: [first, indicator.style.width],
          ratios: [firstRatio, secondRatio],
        };
      } finally {
        progress.remove();
      }
    });
    expect(progressState.widths).toEqual(["25%", "75%"]);
    expect(progressState.ratios[0]).toBeCloseTo(0.25, 2);
    expect(progressState.ratios[1]).toBeCloseTo(0.75, 2);
    expect(violations).toEqual([]);
    expect(errors).toEqual([]);
  });
}

test("final VM component has no serious or critical accessibility violations", async ({page}) => {
  await openNasOverview(page);
  await expectNoSeriousAxeViolations(page);
});

test("final VM has no overlap overflow or clipping across common layouts and 200 percent text", async ({
  page,
}) => {
  const frame = await openNasOverview(page);
  await exerciseLayoutMatrix(page, frame);
});

test("final VM visible controls remain keyboard reachable and DOM ids are unique", async ({
  page,
}) => {
  await page.setViewportSize({width: 360, height: 740});
  const frame = await openNasOverview(page);
  const ids = await frame
    .locator("[id]")
    .evaluateAll((nodes) => nodes.map((node) => node.id).filter(Boolean));
  expect(new Set(ids).size).toBe(ids.length);

  const focusTrail = [];
  for (let index = 0; index < 16; index += 1) {
    await page.keyboard.press("Tab");
    const active = await frame.evaluate(() => {
      const node = document.activeElement;
      if (!node || node === document.body) return "";
      const rect = node.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return "";
      return `${node.tagName}:${node.id || node.getAttribute("aria-label") || node.textContent || ""}`.slice(
        0,
        120,
      );
    });
    if (active) focusTrail.push(active);
  }
  expect(focusTrail.length).toBeGreaterThan(4);
  expect(new Set(focusTrail).size).toBeGreaterThan(3);
});

test("final VM confirmation dialog stays usable at extreme zoom and restores focus", async ({
  page,
}) => {
  await page.setViewportSize({width: 320, height: 568});
  const frame = await openNasOverview(page);
  await openOperationsSection(frame);
  await frame.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  const trigger = frame.locator(".nas-actions button").first();
  await expect(trigger).toBeVisible();
  await trigger.focus();
  await trigger.click();
  const dialog = frame.getByRole("dialog");
  await expect(dialog).toBeVisible();
  const box = await dialog.boundingBox();
  expect(box).not.toBeNull();
  expect(box.x).toBeGreaterThanOrEqual(-1);
  expect(box.x + box.width).toBeLessThanOrEqual(321);
  const cancel = frame.getByRole("button", {name: "Cancel"});
  await cancel.focus();
  await expect(cancel).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(trigger).toBeFocused();
});

test("final VM rejects scriptable navigation schemes in NAS links", async ({page}) => {
  const frame = await openNasOverview(page);
  const hrefs = await frame
    .locator("a[href]")
    .evaluateAll((nodes) => nodes.map((node) => node.getAttribute("href") || ""));
  for (const href of hrefs) {
    const value = href.trim().toLowerCase();
    expect(value.startsWith("javascript:")).toBe(false);
    expect(value.startsWith("data:text/html")).toBe(false);
    expect(value.startsWith("vbscript:")).toBe(false);
  }
});

test("final VM CSP blocks inline script execution in the NAS component frame", async ({page}) => {
  const frame = await openNasOverview(page);
  const result = await frame.evaluate(() => {
    globalThis.__nas_inline_probe = 0;
    const script = document.createElement("script");
    script.textContent = "globalThis.__nas_inline_probe = 1";
    document.body.append(script);
    script.remove();
    return globalThis.__nas_inline_probe;
  });
  expect(result).toBe(0);
});

test("installed Services editor reconciles form changes and preserves rejected edits @installed-mutation", async ({
  page,
}, testInfo) => {
  const reconcileTimeout = 300_000;
  test.setTimeout(3 * reconcileTimeout + 240_000);
  const readback = process.env.NAS_VM_RECONCILE_READBACK;
  if (!readback)
    throw new Error("Run this test through scripts/qemu-final-browser.sh for guest SSH readback");
  const timeline = [];
  const record = (event, detail = {}) =>
    timeline.push(JSON.stringify({hostTime: new Date().toISOString(), event, ...detail}));
  const observeTransport = (target, label) => {
    target.on("framedetached", (frame) => {
      if (isNasComponentFrame(frame)) record("editor frame detached", {page: label});
    });
    target.on("websocket", (socket) => {
      if (!new URL(socket.url()).pathname.endsWith("/cockpit/socket")) return;
      record("Cockpit WebSocket opened", {page: label});
      socket.on("socketerror", (error) => record("Cockpit WebSocket error", {page: label, error}));
      socket.on("close", () => record("Cockpit WebSocket closed", {page: label}));
    });
  };
  const readGuest = async () => {
    try {
      const {stdout} = await runFile(readback, [], {timeout: 18_000});
      const state = JSON.parse(stdout);
      record("guest readback", {state});
      return state;
    } catch (error) {
      const detail = error.stderr?.trim() || error.message;
      record("guest readback error", {detail, exit: error.code, signal: error.signal});
      return {error: detail};
    }
  };
  const expectAppliedName = async (expected, previous) => {
    let state;
    await expect
      .poll(
        async () => {
          state = await readGuest();
          return {
            ...state,
            revisionsMatch:
              Boolean(state.applied) &&
              state.desired === state.applied &&
              state.plan === state.applied,
            documentMatches:
              Boolean(state.documentHash) && state.documentHash === state.appliedHash,
            revisionChanged: state.applied !== previous,
          };
        },
        {
          timeout: reconcileTimeout,
          intervals: [2_000, 5_000],
          message: `guest did not settle on ${JSON.stringify(expected)}`,
        },
      )
      .toMatchObject({
        name: expected,
        ActiveState: "inactive",
        Result: "success",
        pending: false,
        revisionsMatch: true,
        documentMatches: true,
        revisionChanged: true,
      });
    return state;
  };
  const openEditor = async (target) => {
    await target.goto("/cockpit/nas");
    if (/\/identity\//.test(target.url())) await login(target);
    const frame = await getNasComponentFrame(target);
    await frame.locator(".pf-v6-c-nav").getByText("Managed services", {exact: true}).click();
    await frame.getByRole("button", {name: "Edit services", exact: true}).click();
    await frame
      .getByRole("combobox", {name: "Application file", exact: true})
      .selectOption("vm-oci-persist");
    const app = frame.locator(".nas-schema-map-entry").filter({
      has: frame.getByRole("textbox", {name: "Key for vm-oci-persist", exact: true}),
    });
    const name = app.getByRole("textbox", {name: "name", exact: true});
    await expect(name).toBeVisible();
    return {
      frame,
      name,
      save: frame.getByRole("button", {name: "Validate, save, and reconcile", exact: true}),
    };
  };
  const openEditorEventually = async (target, timeout = 60_000) => {
    const deadline = Date.now() + timeout;
    for (;;) {
      try {
        return await openEditor(target);
      } catch (error) {
        if (Date.now() >= deadline) throw error;
        await target.waitForTimeout(5_000);
      }
    }
  };
  const submitEdit = async (editor, operation) => {
    record("submitting browser edit", {operation});
    await editor.save.click();
  };
  const editedName = "VM OCI edited through installed Cockpit";
  observeTransport(page, "rename");
  let original;
  let primaryError;
  let cleanupError;
  try {
    await login(page);
    const first = await openEditor(page);
    const originalName = await first.name.inputValue();
    expect(originalName).not.toBe(editedName);
    const baseline = await expectAppliedName(originalName);
    original = originalName;
    await first.name.fill(editedName);
    await submitEdit(first, "rename");
    const applied = await expectAppliedName(editedName, baseline.applied);

    // Caddy can close Cockpit's transport during reconcile. Keep the save page
    // alive until guest SSH has observed the committed change.
    const probe = await page.context().newPage();
    observeTransport(probe, "validation");
    const reconciled = await openEditorEventually(probe);
    await expect(reconciled.name).toHaveValue(editedName);
    await expect(reconciled.frame.locator(".nas-editor-card .pf-v6-c-alert")).toHaveCount(0);

    await reconciled.frame.getByRole("button", {name: "Advanced YAML", exact: true}).click();
    const yaml = reconciled.frame.locator(".nas-editor-card textarea");
    const invalid = "schemaVersion: 3\nservices: []\n";
    await yaml.fill(invalid);
    await submitEdit(reconciled, "invalid YAML");
    await expect(reconciled.frame.locator(".nas-editor-card .pf-v6-c-alert")).toContainText(
      /\$\.services: must be a mapping/,
      {
        timeout: 60_000,
      },
    );
    await expect(yaml).toHaveValue(invalid);
    expect(await readGuest()).toMatchObject({
      name: editedName,
      documentHash: applied.documentHash,
      desired: applied.desired,
      applied: applied.applied,
      plan: applied.plan,
      ActiveState: "inactive",
      Result: "success",
      pending: false,
    });
  } catch (error) {
    primaryError = error;
  } finally {
    try {
      if (original !== undefined) {
        const restorePage = await page.context().newPage();
        observeTransport(restorePage, "restore");
        const cleanup = await openEditorEventually(restorePage);
        if ((await cleanup.name.inputValue()) !== original) {
          await cleanup.name.fill(original);
          await submitEdit(cleanup, "restore");
        }
        await expectAppliedName(original);
      }
    } catch (error) {
      cleanupError = error;
    }
    await testInfo.attach("services-editor-reconcile-timeline", {
      body: timeline.join("\n") + "\n",
      contentType: "text/plain",
    });
  }
  if (primaryError && cleanupError) {
    throw new AggregateError(
      [primaryError, cleanupError],
      "Services editor flow and cleanup both failed",
    );
  }
  if (primaryError || cleanupError) throw primaryError || cleanupError;
});
