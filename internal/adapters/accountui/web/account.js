// Account console: what plain HTML cannot do. Every page works without this
// file, except "Add a passkey" (the browser's WebAuthn API is JavaScript).
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);

  // Texts in the page's language: the omsso-i18n block holds the
  // translations of the "account.js." keys (package i18n), none in English.
  const dict = (() => { try { return JSON.parse($("omsso-i18n").textContent) || {}; } catch { return {}; } })();
  const t = (key, def) => dict[key] || def;
  const lang = document.documentElement.lang || "en";

  // --- language: right after a change, the same language for this
  // person's accounts in the other organizations signed in on this browser
  // (each one copies it from the omsso_locale cookie, with its own session).
  for (const url of (document.body.dataset.localeSync || "").split(" ").filter(Boolean)) {
    fetch(url, { method: "POST", credentials: "same-origin" }).catch(() => { /* best effort */ });
  }

  // --- times: shown in UTC by the server, here in the reader's time zone.
  const full = new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" });
  const date = new Intl.DateTimeFormat(lang, { dateStyle: "medium" });
  function localTimes(root) {
    for (const t of root.querySelectorAll("time[datetime]")) {
      const d = new Date(t.dateTime);
      if (Number.isNaN(d.getTime()) || t.dataset.local) continue;
      t.title = t.textContent;
      t.textContent = (t.dataset.format === "date" ? date : full).format(d);
      t.dataset.local = "1";
    }
  }
  localTimes(document);
  // Content swapped in by htmx.
  document.body.addEventListener("htmx:load", (ev) => localTimes(ev.detail.elt));

  // --- 6-digit codes: one box per digit; the sixth digit submits the form.
  // The original input stays (hidden, it carries the value and the name).
  function otpBoxes(input) {
    if (input.hidden) return; // already upgraded (htmx:load also fires at page load)
    input.required = false; // a hidden field cannot be validated
    const box = document.createElement("div");
    box.className = "otp";
    const cells = Array.from({ length: 6 }, (_, i) => {
      const c = document.createElement("input");
      c.className = "input";
      c.inputMode = "numeric";
      c.autocomplete = i ? "off" : "one-time-code";
      c.setAttribute("aria-label", `${input.labels[0] ? input.labels[0].textContent : ""} ${i + 1}/6`.trim());
      if (input.getAttribute("aria-invalid")) c.setAttribute("aria-invalid", "true");
      return c;
    });
    const sync = () => {
      input.value = cells.map((c) => c.value).join("");
      if (input.value.length === 6) input.form.requestSubmit();
    };
    cells.forEach((c, i) => {
      c.addEventListener("input", () => {
        // A paste or an autofill puts several digits in one box: spread them.
        const digits = c.value.replace(/\D/g, "").split("");
        c.value = "";
        digits.slice(0, 6 - i).forEach((d, k) => { cells[i + k].value = d; });
        cells[Math.min(i + digits.length, 5)].focus();
        sync();
      });
      c.addEventListener("keydown", (ev) => {
        if (ev.key === "Backspace" && !c.value && i) { cells[i - 1].value = ""; cells[i - 1].focus(); sync(); }
        if (ev.key === "ArrowLeft" && i) cells[i - 1].focus();
        if (ev.key === "ArrowRight" && i < 5) cells[i + 1].focus();
      });
      c.addEventListener("focus", () => c.select());
    });
    const sep = document.createElement("span");
    sep.className = "otp-sep";
    sep.setAttribute("aria-hidden", "true");
    box.append(...cells.slice(0, 3), sep, ...cells.slice(3));
    input.hidden = true;
    input.before(box);
    if (input.autofocus) cells[0].focus();
    return box;
  }
  // htmx:load also fires for the field a wrong code swaps in.
  document.body.addEventListener("htmx:load", (ev) => ev.detail.elt.querySelectorAll("input[data-otp]").forEach(otpBoxes));
  document.querySelectorAll("input[data-otp]").forEach(otpBoxes);

  // --- menus (<details>): one open at a time, closed by a click elsewhere
  // or Escape.
  document.addEventListener("click", (ev) => {
    for (const d of document.querySelectorAll("details.menu[open]")) {
      if (!d.contains(ev.target)) d.open = false;
    }
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    for (const d of document.querySelectorAll("details.menu[open]")) {
      d.open = false;
      d.querySelector("summary").focus();
    }
  });

  // --- theme: Light / Dark / System, as in the admin console
  // (console/theme-toggle.tsx). Applied at once on <html>, remembered for a
  // year in the cookie the server reads (no flash of the other theme).
  const toggle = $("theme-toggle");
  if (toggle) {
    toggle.hidden = false;
    toggle.addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-theme]");
      if (!b) return;
      const theme = b.dataset.theme;
      const html = document.documentElement;
      html.classList.remove("light", "dark");
      if (theme !== "system") html.classList.add(theme);
      for (const o of toggle.querySelectorAll("button[data-theme]")) o.setAttribute("aria-checked", String(o === b));
      const secure = location.protocol === "https:" ? "; Secure" : "";
      document.cookie = `omsso_theme=${theme}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
    });
  }

  // --- tabs: a route cache, in this page's memory only. A tab is fetched
  // as soon as the pointer or the focus reaches it, and kept 15 seconds: the
  // click then shows it at once, without reloading the page.
  //  - A change empties it: htmx requests below; a plain form reloads the
  //    page, and this memory with it. So does signing out.
  //  - Only the tabs go through it (a.nav-tab), and no copy is ever written
  //    anywhere: the pages under them can show backup codes.
  //  - Each fetch goes through the server's checks: what comes back without
  //    the tabs (the session ended: the sign-in page), or in error, is not
  //    used, and the click is a normal navigation.
  const ROUTE_TTL_MS = 15000;
  const ROUTE_WAIT_MS = 800; // then the browser's own navigation, with its own progress
  const routes = new Map();
  let routeEpoch = 0;
  let shownPath = location.pathname;

  function fetchRoute(url) {
    const hit = routes.get(url);
    if (hit && Date.now() - hit.at < ROUTE_TTL_MS) return hit.page;
    const epoch = routeEpoch;
    const page = fetch(url, { credentials: "same-origin", headers: { "X-Account-Prefetch": "1" } })
      .then(async (res) => {
        if (!res.ok || res.redirected) return null;
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        const main = doc.getElementById("main");
        const tabs = doc.querySelector(".nav-tabs-in");
        if (!main || !tabs || epoch !== routeEpoch) return null; // started before a change: stale
        return { title: doc.title, main: main.innerHTML, tabs: tabs.innerHTML };
      })
      .catch(() => null);
    routes.set(url, { at: Date.now(), page });
    return page;
  }

  function forgetRoutes() {
    routeEpoch++;
    routes.clear();
  }

  // Before a change, so that nothing started meanwhile is kept, and after it.
  for (const name of ["htmx:beforeRequest", "htmx:afterRequest"]) {
    document.body.addEventListener(name, (ev) => {
      if (ev.detail.requestConfig.verb !== "get") forgetRoutes();
    });
  }

  const tabOf = (target) => {
    const a = target instanceof Element ? target.closest("a.nav-tab") : null;
    return a && a.href !== location.href ? a : null;
  };
  const ahead = (ev) => {
    const a = tabOf(ev.target);
    if (a) fetchRoute(a.href);
  };
  document.addEventListener("pointerover", ahead);
  document.addEventListener("focusin", ahead);

  document.addEventListener("click", async (ev) => {
    const a = tabOf(ev.target);
    if (!a || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    const page = await Promise.race([
      fetchRoute(a.href),
      new Promise((done) => setTimeout(done, ROUTE_WAIT_MS, null)),
    ]);
    if (!page) {
      location.assign(a.href);
      return;
    }
    const main = $("main");
    document.title = page.title;
    main.innerHTML = page.main;
    document.querySelector(".nav-tabs-in").innerHTML = page.tabs;
    localTimes(main);
    if (window.htmx) window.htmx.process(main);
    history.pushState(null, "", a.href);
    shownPath = location.pathname;
    window.scrollTo(0, 0);
  });

  // Back and forward: the server shows the page again. Not for #main (the skip link).
  window.addEventListener("popstate", () => {
    if (location.pathname !== shownPath) location.reload();
  });

  // --- backup codes: copy, download.
  function codesText() {
    const list = $("codes");
    return list ? [...list.querySelectorAll("li")].map((li) => li.textContent.trim()).join("\n") + "\n" : "";
  }
  document.addEventListener("click", async (ev) => {
    const copy = ev.target.closest("[data-copy-codes]");
    if (copy) {
      try {
        await navigator.clipboard.writeText(codesText());
        copy.textContent = t("account.js.codes.copied", "Copied");
      } catch {
        copy.textContent = t("account.js.codes.copy_failed", "Select the codes to copy them");
      }
      return;
    }
    const dl = ev.target.closest("[data-download-codes]");
    if (dl) {
      const url = URL.createObjectURL(new Blob([codesText()], { type: "text/plain" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = "backup-codes.txt";
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  });

  // --- passkey or security key: the server speaks base64url JSON, the
  // browser API wants ArrayBuffers (same helpers as the sign-in page).
  const form = $("passkey-form");
  if (!form) return;
  const api = form.dataset.api;
  const base = form.dataset.base;
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
  const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const creationOptions = (o) => {
    const pk = o.publicKey;
    return { ...pk, challenge: dec(pk.challenge), user: { ...pk.user, id: dec(pk.user.id) },
      excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ ...c, id: dec(c.id) })) };
  };
  const credentialJSON = (cred) => {
    if (cred.toJSON) return cred.toJSON();
    const r = cred.response;
    return {
      id: cred.id, rawId: enc(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment,
      clientExtensionResults: cred.getClientExtensionResults(),
      response: {
        clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [],
      },
    };
  };
  const messages = {
    step_up_required: t("account.js.error.step_up_required", "For your security, confirm it's you first: reload this page."),
    recent_login_required: t("account.js.error.recent_login_required", "For your security, sign in again first: reload this page."),
    passkey_already_registered: t("account.js.error.passkey_already_registered", "This device or key is already on your account."),
    webauthn_rejected: t("account.js.error.webauthn_rejected", "Your device's answer was not accepted. Try again."),
    webauthn_ceremony_expired: t("account.js.error.webauthn_ceremony_expired", "This attempt has expired. Try again."),
    passkeys_disabled: t("account.js.error.passkeys_disabled", "Passkeys are not enabled on this server."),
    unauthenticated: t("account.js.error.unauthenticated", "Your session has ended. Reload the page to sign in again."),
    rate_limited: t("account.js.error.rate_limited", "Too many attempts. Wait a few minutes, then try again."),
    cancelled: t("account.js.error.cancelled", "The request was cancelled or timed out. Try again."),
    unsupported: t("account.js.error.unsupported", "This browser cannot use passkeys."),
  };
  const showError = (code) => {
    $("passkey-status").hidden = true;
    const el = $("passkey-error");
    el.textContent = messages[code] || t("account.js.error.generic", "Something went wrong. Please try again.");
    el.hidden = false;
  };
  const post = async (path, body) => {
    const res = await fetch(api + path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await res.json(); } catch { /* empty body */ }
    return { status: res.status, data: data || {} };
  };

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("passkey-error").hidden = true;
    if (!window.PublicKeyCredential) return showError("unsupported");
    const button = $("passkey-add");
    button.disabled = true;
    try {
      const kind = form.querySelector("input[name=kind]:checked").value;
      const opts = await post("/account/mfa/webauthn/register/options", { kind, name: $("passkey-name").value.trim() });
      if (opts.status !== 200) return showError(opts.data.error);
      const status = $("passkey-status");
      status.textContent = t("account.js.passkey.follow", "Follow the instructions of your browser or device...");
      status.hidden = false;
      let cred;
      try {
        cred = await navigator.credentials.create({ publicKey: creationOptions(opts.data) });
      } catch (e) {
        status.hidden = true;
        if (e && e.name === "InvalidStateError") return showError("passkey_already_registered");
        return showError(e && e.name === "NotAllowedError" ? "cancelled" : "");
      }
      const res = await post("/account/mfa/webauthn/register/verify", credentialJSON(cred));
      if (res.status !== 200) return showError(res.data.error);
      const codes = res.data.backup_codes || [];
      if (!codes.length) {
        location.assign(base + "/security?done=passkey");
        return;
      }
      // First second step: its backup codes, shown once.
      const list = $("codes");
      for (const c of codes) {
        const li = document.createElement("li");
        li.textContent = c;
        list.append(li);
      }
      form.hidden = true;
      $("passkey-codes").hidden = false;
      $("passkey-codes").querySelector("h2").focus();
    } finally {
      button.disabled = false;
    }
  });
})();
