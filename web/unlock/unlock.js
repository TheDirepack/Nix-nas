"use strict";

(() => {
  const form = document.getElementById("unlock-form");
  const controls = document.getElementById("unlock-controls");
  const input = document.getElementById("unlock-password");
  const button = document.getElementById("unlock-submit");
  const status = document.getElementById("unlock-status");

  const show = (message, kind = "") => {
    status.textContent = message;
    status.dataset.kind = kind;
  };

  // "submitting" follows the attempt of this page, "busy" one of another page.
  // The button works only while "idle".
  let state = "idle";
  const enter = (next) => {
    state = next;
    button.disabled = next !== "idle";
    if (next !== "cooldown") button.textContent = "Unlock";
  };
  const following = () => state === "submitting" || state === "busy";

  let retryTimer;
  const waitToRetry = (seconds) => {
    window.clearTimeout(retryTimer);
    const until = Date.now() + seconds * 1000;
    enter("cooldown");
    show("Too many failed attempts. Wait before trying again.", "error");
    const tick = () => {
      const remaining = Math.ceil((until - Date.now()) / 1000);
      if (remaining > 0) {
        button.textContent = `Retry in ${remaining}s`;
        retryTimer = window.setTimeout(tick, 1000);
      } else {
        enter("idle");
        show("You can try unlocking again.");
      }
    };
    tick();
  };

  const finishUnlocked = (warning = "") => {
    window.clearTimeout(retryTimer);
    input.value = "";
    form.hidden = true;
    show(`Unlocked. Protected services are starting; you will be asked to sign in again. ${warning}`.trim(), "ok");
    window.setTimeout(() => window.location.assign("/"), warning ? 15000 : 5000);
  };

  const refusal = (response) => {
    if (response.status === 403) return "This account may not unlock the NAS. Sign in as an administrator.";
    if (response.status >= 500) return "The unlock service does not answer. Reload the page to try again.";
    return "Your sign-in expired. Reload the page to sign in again.";
  };

  const readJson = async (response) => {
    if (response.type === "opaqueredirect") return null;
    const type = response.headers.get("Content-Type") || "";
    if (!type.startsWith("application/json")) return null;
    try {
      return await response.json();
    } catch (_error) {
      return null;
    }
  };

  const refresh = async () => {
    try {
      const response = await fetch("/unlock/api/status", {credentials: "same-origin", redirect: "manual"});
      const body = await readJson(response);
      if (!body) {
        // An unlock restarts sign-in, which ends this session as well.
        if (following() && response.status < 500) window.location.reload();
        else if (following()) window.setTimeout(refresh, 3000);
        else show(refusal(response), "error");
      } else if (body.locked === false) {
        finishUnlocked();
      } else if (body.busy) {
        enter("busy");
        show("An unlock is already running. This page follows its progress.");
        window.setTimeout(refresh, 3000);
      } else if (body.retryAfterSeconds > 0) {
        waitToRetry(body.retryAfterSeconds);
      } else if (following()) {
        enter("idle");
        show(body.lastFailure || "The unlock did not succeed. Try again.", "error");
      } else if (body.lastFailure) {
        // A failed unlock can end the session, so the reason survives a sign-in.
        show(`The last unlock failed: ${body.lastFailure}`, "error");
      }
    } catch (_error) {
      // An unlock restarts Caddy. The page would be lost if it reloaded before
      // Caddy answers again.
      if (following()) window.setTimeout(refresh, 3000);
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = input.value;
    if (!password || state !== "idle") return;
    enter("submitting");
    show("Unlocking. Loading storage keys and starting services can take a few minutes…");
    try {
      const response = await fetch("/unlock/api/activate", {
        method: "POST",
        credentials: "same-origin",
        redirect: "manual",
        // The body is the password itself; a typed array keeps this exact type.
        headers: {"Content-Type": "application/octet-stream"},
        body: new TextEncoder().encode(password),
      });
      const body = await readJson(response);
      // A proxy can drop the header.
      const retryAfter = Number(response.headers.get("Retry-After") || body?.retryAfterSeconds);
      if (response.status === 429 && Number.isFinite(retryAfter) && retryAfter > 0) {
        waitToRetry(retryAfter);
        return;
      }
      if (!body && response.status >= 500) throw new Error("Caddy or the unlock service restarts");
      if (!body) {
        show(refusal(response), "error");
      } else if (response.ok && body.unlocked) {
        finishUnlocked(body.warning);
        return;
      } else {
        // An attempt that was not made keeps the password: 409 and 429.
        if (response.status !== 409 && response.status !== 429) input.value = "";
        show(body.error || `Unlock failed (HTTP ${response.status}).`, "error");
      }
    } catch (_error) {
      // An unlock restarts Caddy, which drops this response.
      show("Services are restarting. This page follows the unlock…");
      window.setTimeout(refresh, 3000);
      return;
    }
    enter("idle");
    input.focus();
  });

  // No attempt before the page knows whether one runs or has to wait.
  refresh().finally(() => {
    controls.disabled = false;
  });
})();
