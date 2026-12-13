(() => {
  "use strict";
  const app = document.getElementById("app");
  if (!app) return;
  const $ = (id) => document.getElementById(id);

  // Texts in the page's language: the omsso-i18n block holds the
  // translations of the "login.js." keys (package i18n), none in English.
  const dict = (() => { try { return JSON.parse($("omsso-i18n").textContent) || {}; } catch { return {}; } })();
  const t = (key, def, args) => {
    let s = dict[key] || def;
    for (const [k, v] of Object.entries(args || {})) s = s.split(`{${k}}`).join(String(v));
    return s;
  };
  const plural = new Intl.PluralRules(document.documentElement.lang || "en");
  const tn = (key, n, one, other) => (plural.select(n) === "one"
    ? t(`${key}.one`, one, { count: n }) : t(`${key}.other`, other, { count: n }));

  const base = app.dataset.base;

  // "Sign in with ...": the provider sends the browser back to this very
  // page. One of them can be the default: no form, straight to it, unless
  // the address says local=1 (the way back to the password if the provider is down).
  // Returns whether the browser is on its way there.
  function toDefaultProvider() {
    const here = location.pathname + location.search;
    // local=1 is also where signing out leads: whoever signs in next may be
    // somebody else, the provider must not take its open session without asking.
    const local = new URLSearchParams(location.search).get("local") === "1";
    document.querySelectorAll("a[data-idp]").forEach((a) => {
      a.href = `${a.getAttribute("href")}${local ? "select=1&" : ""}return=${encodeURIComponent(here)}`;
    });
    const idpDefault = document.querySelector("a[data-idp][data-default]");
    // A signed-in tile (continueUrl) is a choice the application asked for: no redirect.
    const firstPage = app.dataset.mode === "login" || (app.dataset.mode === "pick" && !app.dataset.continueUrl);
    if (!idpDefault || !firstPage || local) return false;
    app.hidden = true;
    location.replace(idpDefault.href);
    return true;
  }
  if (toDefaultProvider()) return;
  const clientParam = app.dataset.clientParam === "entity_id" ? "entity_id" : "client_id";
  const clientId = app.dataset.clientId;
  const passkeysOn = app.dataset.passkeys === "on";

  // One method on screen at a time, "Try another way" lists the others
  //   first   who are you: a passkey (or security key) alone, or the password
  //   second  after the password: passkey, authenticator app, backup code
  //   stepup  the session exists, the application wants a second factor
  let step = app.dataset.mode === "stepup" ? "stepup" : "first";
  let methods = firstStepMethods(null);
  let current = app.dataset.mode === "login" ? "password" : null;
  let tile = null; // the "Pick an account" tile being signed in: {account, identifier, methods}
  const skipped = new Set(); // methods the user moved away from with "Try another way"
  // The passkey prompt: at most one at a time, and it never holds the page.
  let prompt = null; // {ctrl, done}: the browser's prompt in progress
  let attempt = 0; // +1 at each screen change: an older prompt's result is ignored

  const messages = {
    invalid_credentials: t("login.js.error.invalid_credentials", "Wrong username or password."),
    invalid_request: t("login.js.error.invalid_request", "Please fill in every field."),
    invalid_mfa_code: t("login.js.error.invalid_mfa_code", "Wrong code. Try again."),
    mfa_challenge_expired: t("login.js.error.mfa_challenge_expired", "This attempt has expired. Please sign in again."),
    rate_limited: t("login.js.error.rate_limited", "Too many attempts. Wait a few minutes, then try again."),
    method_not_allowed: t("login.js.error.method_not_allowed", "This application does not accept this method."),
    webauthn_ceremony_expired: t("login.js.error.webauthn_ceremony_expired", "The passkey request has expired. Try again."),
    webauthn_rejected: t("login.js.error.webauthn_rejected", "The passkey was not accepted."),
    passkey_rejected: t("login.js.error.passkey_rejected", "This passkey or security key could not sign you in."),
    passkey_unavailable: t("login.js.error.passkey_unavailable", "This account cannot use a passkey here. Enter your password."),
    passkeys_disabled: t("login.js.error.passkeys_disabled", "Passkeys are not enabled on this server."),
    unauthenticated: t("login.js.error.unauthenticated", "Your session has ended. Please sign in again."),
    unknown_client: t("login.js.error.unknown_client", "This application is not available."),
    access_suspended: t("login.js.error.access_suspended", "Your access is temporarily suspended. Contact your administrator."),
    client_unavailable: t("login.js.error.client_unavailable", "This application is temporarily unavailable. Try again later."),
    wrong_current_password: t("login.js.error.wrong_current_password", "Your current password is not right."),
    password_too_short: t("login.js.error.password_too_short", "This password is too short."),
    password_too_long: t("login.js.error.password_too_long", "This password is too long."),
    password_matches_identity: t("login.js.error.password_matches_identity", "Your password must not be your username or e-mail."),
    password_compromised: t("login.js.error.password_compromised", "This password is too common or appeared in a data breach. Choose another one."),
    password_reused: t("login.js.error.password_reused", "You used this password recently. Choose another one."),
    password_unchanged: t("login.js.error.password_unchanged", "Choose a password different from the current one."),
    passwords_differ: t("login.js.error.passwords_differ", "The two passwords are not the same."),
    verification_too_soon: t("login.js.error.verification_too_soon", "A link was sent less than a minute ago. Check your mailbox, or try again in a moment."),
    verification_unavailable: t("login.js.error.verification_unavailable", "The e-mail cannot be sent right now. Try again later."),
    invalid_name: t("login.js.error.invalid_name", "This name cannot be used."),
    already_registered: t("login.js.error.already_registered", "This device or key is already on your account."),
    factor_not_accepted: t("login.js.error.factor_not_accepted", "Added to your account, but your device created a kind of key that is not accepted here. Try another device or key."),
    enrollment_expired: t("login.js.error.enrollment_expired", "This setup has expired. Start again."),
    unsupported: t("login.js.error.unsupported", "This browser cannot use passkeys."),
    recent_login_required: t("login.js.error.recent_login_required", "For your security, sign in again first."),
    network_not_allowed: t("login.js.error.network_not_allowed", "Your organization does not allow signing in from this network. Connect from an authorized network (office, VPN), or contact your administrator."),
  };

  // What "Try another way" offers, in the server's order (best first).
  const labels = {
    passkey: t("login.js.way.passkey", "Use a passkey or security key"),
    password: t("login.js.way.password", "Enter your password"),
    totp: t("login.js.way.totp", "Get a code from your authenticator app"),
    backup_code: t("login.js.way.backup_code", "Use a backup code"),
  };

  function showError(code, remaining) {
    let text = messages[code] || t("login.js.error.generic", "Something went wrong. Please try again.");
    if (typeof remaining === "number") {
      text += " " + tn("login.js.attempts_left", remaining, "({count} attempt left)", "({count} attempts left)");
    }
    $("error").textContent = text;
    $("error").hidden = false;
  }
  const clearError = () => { $("error").hidden = true; };

  const post = (path, body) => postURL(base + path, body);

  async function postURL(url, body) {
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await res.json(); } catch { /* empty body */ }
    return { status: res.status, data: data || {} };
  }

  // The server decides what comes next.
  const done = () => location.reload();
  // Signed out on purpose: stay here, do not go to the default provider, which
  // would sign the same user in again.
  const signedOut = () => {
    const u = new URL(location.href);
    u.searchParams.set("local", "1");
    location.replace(u);
  };

  function busy(form, on) {
    for (const b of form.querySelectorAll("button")) b.disabled = on;
  }

  // --- required actions: one per page. Once it is done the server tells what
  // comes next. The stale codes mean this page is out of date.
  const stale = new Set(["action_not_pending", "email_link_required", "unauthenticated"]);
  async function doAction(box, action, body) {
    clearError();
    busy(box, true);
    try {
      const { status, data } = await post("/auth/required-actions/" + action, body);
      if (status === 204) return true;
      if (stale.has(data.error)) done();
      else showError(data.error);
    } catch {
      showError();
    } finally {
      busy(box, false);
    }
    return false;
  }

  $("new-password-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const next = $("new-password").value;
    if (next !== $("confirm-password").value) return showError("passwords_differ");
    if ([...next].length < Number(form.dataset.min)) return showError("password_too_short");
    if (await doAction(form, "update_password", { current: $("current-password").value, new: next })) done();
  });

  $("profile-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (await doAction(ev.currentTarget, "complete_profile",
      { given_name: $("given-name").value, family_name: $("family-name").value })) done();
  });

  $("verify-send")?.addEventListener("click", async () => {
    $("verify-sent").hidden = true;
    const btn = $("verify-send");
    if (!(await doAction($("verify-email"), "verify_email", {}))) return;
    $("verify-sent").hidden = false;
    $("verify-continue").hidden = false;
    $("verify-continue").focus();
    btn.className = "btn btn-link";
    btn.textContent = t("login.js.verify_email.again", "Send it again");
  });
  $("verify-continue")?.addEventListener("click", done);

  // The session is open, and the account console, where one signs out, is not.
  $("switch-account")?.addEventListener("click", async (ev) => {
    ev.currentTarget.disabled = true;
    try { await post("/auth/logout"); } finally { signedOut(); }
  });


  // First step: a tile brings its account's methods ("passkey,password");
  // without a tile, the password, or any passkey of the browser.
  function firstStepMethods(fromTile) {
    const known = (fromTile || "").split(",").filter((m) => m === "password" || (m === "passkey" && passkeysOn));
    if (fromTile !== null && known.length) return known;
    return passkeysOn ? ["password", "passkey"] : ["password"];
  }

  // Second step and step-up: the server's methods, best first. A passkey and
  // a security key are one choice; backup codes are named "backup_code".
  function secondStepMethods(serverMethods) {
    const out = [];
    for (const m of serverMethods || []) {
      const ui = m === "passkey" || m === "webauthn" ? "passkey" : m === "backup_codes" ? "backup_code" : m;
      if (ui === "passkey" && !passkeysOn) continue;
      if (labels[ui] && !out.includes(ui)) out.push(ui);
    }
    return out;
  }

  // The method a step starts with: the best one the user did not move away
  // from, and never the backup codes while something else exists.
  function pickDefault() {
    const fresh = methods.filter((m) => !skipped.has(m) && m !== "backup_code");
    return fresh[0] || methods.find((m) => m !== "backup_code") || methods[0];
  }


  const accounts = $("accounts");
  const remember = $("remember");
  const rememberBox = $("remember-me");
  const rememberChecked = () => !!(rememberBox && rememberBox.checked);

  // "Don't ask again on this device" belongs to the second step, when the
  // server offers it (trust_device_days: the realm allows it and this
  // application does not require a second factor).
  const trust = $("trust");
  const trustBox = $("trust-device");
  let trustDays = 0;
  const trustChecked = () => step === "second" && trustDays > 0 && trustBox.checked;

  function placeTrust(section, before) {
    const on = step === "second" && trustDays > 0;
    trust.hidden = !on;
    if (on) section.insertBefore(trust, before);
  }

  function hideAll() {
    cancelPasskey(); // leaving the screen closes its passkey prompt
    trust.hidden = true;
    accounts.hidden = true;
    $("password-form").hidden = true;
    $("passkey-step").hidden = true;
    $("code-form").hidden = true;
    $("other-ways").hidden = true;
    if ($("enroll")) $("enroll").hidden = true;
    if ($("providers")) $("providers").hidden = true;
  }

  function updateLinks(choosing) {
    const another = $("try-another");
    another.hidden = choosing || methods.length < 2;
    const back = $("back-to-accounts");
    if (back) back.hidden = step !== "first" || !document.querySelector(".account");
    $("step-links").hidden = another.hidden && (!back || back.hidden);
  }

  // "Keep me signed in" belongs to the first step, whichever method.
  function placeRemember(section, before) {
    if (!remember) return;
    remember.hidden = step !== "first";
    if (step === "first") section.insertBefore(remember, before);
  }

  // show puts one method on screen. launch: start the passkey right away
  // (only after a click: browsers may refuse a passkey request otherwise).
  function show(method, launch) {
    clearError();
    hideAll();
    if ($("providers")) $("providers").hidden = step !== "first";
    current = method;
    $("title").textContent = step === "first" ? t("login.js.title.sign_in", "Sign in") : t("login.js.title.stepup", "Confirm it's you");

    if (method === "password") {
      const form = $("password-form");
      form.hidden = false;
      placeRemember(form, $("password-submit"));
      ($("identifier").value ? $("password") : $("identifier")).focus();
    } else if (method === "passkey") {
      const section = $("passkey-step");
      section.hidden = false;
      placeRemember(section, $("passkey-btn"));
      placeTrust(section, $("passkey-btn"));
      $("passkey-hint").textContent = step === "first" && tile
        ? t("login.js.passkey.hint_as", "Use your passkey or security key to sign in as {account}.", { account: tile.identifier })
        : step === "first" ? t("login.js.passkey.hint_sign_in", "Use your passkey or security key to sign in.")
          : t("login.js.passkey.hint_confirm", "Use your passkey or security key to confirm it's you.");
      $("passkey-status").hidden = true;
      $("passkey-btn").textContent = t("login.js.continue", "Continue");
      $("passkey-btn").disabled = false;
      // The prompt covers the page: with "Don't ask again on this device"
      // on screen, it waits for "Continue" so the box can be ticked first.
      if (launch && trust.hidden) runPasskey();
      else $("passkey-btn").focus();
    } else {
      const form = $("code-form");
      form.hidden = false;
      placeTrust(form, form.querySelector("button[type=submit]"));
      const backup = method === "backup_code";
      $("code-hint").textContent = backup ? t("login.js.code.hint_backup", "Enter one of your backup codes.")
        : t("login.js.code.hint_totp", "Enter the code from your authenticator app.");
      $("code-label").textContent = backup ? t("login.js.code.label_backup", "Backup code") : t("login.js.code.label", "Code");
      $("code").setAttribute("inputmode", backup ? "text" : "numeric");
      $("code").value = "";
      $("code").hidden = !backup;
      $("code").otp.hidden = backup;
      for (const c of $("code").otp.children) c.value = "";
      (backup ? $("code") : $("code").otp.firstChild).focus();
    }
    updateLinks(false);
  }

  // "Try another way": every method of this step, the current one marked.
  $("try-another").addEventListener("click", () => {
    clearError();
    hideAll();
    if (remember) remember.hidden = true;
    $("ways-hint").textContent = step === "first" ? t("login.js.ways.sign_in", "Choose how you want to sign in:")
      : t("login.js.ways.confirm", "Choose how you want to confirm it's you:");
    const list = $("ways");
    list.replaceChildren();
    for (const m of methods) {
      const li = document.createElement("li");
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn btn-secondary btn-md btn-block way";
      b.dataset.method = m;
      b.textContent = labels[m];
      if (m === current) b.setAttribute("aria-current", "true");
      b.addEventListener("click", () => {
        if (m !== current && current) skipped.add(current);
        show(m, true);
      });
      li.append(b);
      list.append(li);
    }
    $("other-ways").hidden = false;
    updateLinks(true);
    list.querySelector("button").focus();
  });

  function startSecondStep(serverMethods, nextStep, offerDays) {
    step = nextStep;
    methods = secondStepMethods(serverMethods);
    trustDays = nextStep === "second" ? offerDays || 0 : 0;
    trustBox.checked = false;
    $("trust-device-hint").textContent = tn("login.js.trust.hint", trustDays,
      "For {count} day, unless an application requires a second factor. Leave this unchecked on a shared or public computer.",
      "For {count} days, unless an application requires a second factor. Leave this unchecked on a shared or public computer.");
    if (!methods.length) {
      hideAll();
      updateLinks(true);
      return showError("method_not_allowed");
    }
    const m = pickDefault();
    show(m, m === "passkey" && nextStep === "second" && !skipped.has("passkey"));
  }

  // Back to the password when the attempt is over (challenge expired).
  function restart(code) {
    step = "first";
    tile = null;
    skipped.clear();
    methods = firstStepMethods(null);
    show("password", false);
    if (code) showError(code);
  }


  $("password-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearError();
    const form = ev.currentTarget;
    busy(form, true);
    const body = {
      identifier: $("identifier").value,
      password: $("password").value,
      remember_me: rememberChecked(),
      required_actions: true, // this page shows them
      [clientParam]: clientId,
    };
    // From a tile: the server remembers the password was chosen there.
    if (tile) body.account_id = tile.account;
    const { status, data } = await post("/auth/login", body);
    busy(form, false);
    if (status !== 200) return showError(data.error);
    if (data.status === "mfa_required") return startSecondStep(data.methods, "second", data.trust_device_days);
    done(); // "authenticated" or "mfa_enrollment_required"
  });

  document.querySelectorAll("input[data-otp]").forEach(window.omssoOtpBoxes);

  $("code-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearError();
    const form = ev.currentTarget;
    const method = current === "backup_code" ? "backup_code" : "totp";
    busy(form, true);
    const path = step === "stepup" ? "/auth/step-up" : "/auth/mfa/verify";
    const body = { method, code: $("code").value.trim() };
    if (trustChecked()) body.trust_device = true;
    const { status, data } = await post(path, body);
    busy(form, false);
    if (status === 200) return done();
    if (data.error === "mfa_challenge_expired") return restart(data.error);
    $("code").value = "";
    for (const c of $("code").otp.children) c.value = "";
    if (!$("code").otp.hidden) $("code").otp.firstChild.focus();
    showError(data.error, data.attempts_remaining);
  });

  const { requestOptions, creationOptions, credentialJSON } = window.omssoWebAuthn; // factors.js

  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  // cancelPasskey closes the prompt in progress, if any. The browser then
  // rejects it with an AbortError, which the old attempt ignores.
  function cancelPasskey() {
    attempt++;
    if (prompt) prompt.ctrl.abort();
  }

  // runPasskey starts a new prompt. A prompt that never answers (a passkey
  // app closed without telling the browser) does not block anything: "Try
  // again", "Try another way" and the other links stay usable and close it.
  async function runPasskey() {
    clearError();
    const old = prompt;
    cancelPasskey();
    const mine = attempt;
    if (old) await Promise.race([old.done, wait(1000)]); // the browser accepts one prompt at a time
    if (mine !== attempt) return; // the user went elsewhere meanwhile
    const ctrl = new AbortController();
    let finished;
    const p = { ctrl, done: new Promise((resolve) => { finished = resolve; }) };
    prompt = p;
    try {
      await passkeyCeremony(ctrl.signal, () => mine === attempt);
    } finally {
      finished();
      if (prompt === p) prompt = null;
    }
  }

  // passkeyCeremony: options, the browser's prompt, the answer. live() is
  // false once the user left this attempt: nothing it does then shows.
  async function passkeyCeremony(signal, live) {
    const btn = $("passkey-btn");
    const status = $("passkey-status");
    // first: sign in without password; second: the challenge of the
    // password (sso_mfa cookie); stepup: the current session.
    const prefix = step === "first" ? "/auth/passkey" : step === "second" ? "/auth/mfa/webauthn" : "/auth/step-up/webauthn";
    const body = step === "first" ? { [clientParam]: clientId } : {};
    if (step === "first" && tile) body.account_id = tile.account;
    if (step === "first" && !clientId) delete body[clientParam];

    btn.disabled = true; // only while we talk to the server
    const opts = await post(prefix + "/options", body);
    btn.disabled = false;
    if (!live()) return;
    if (opts.status !== 200) {
      if (step === "first" && (opts.data.error === "passkey_unavailable" || opts.data.error === "not_found")) {
        // Nothing this account can use here anymore: its password.
        methods = methods.filter((m) => m !== "passkey");
        show("password", false);
        return showError("passkey_unavailable");
      }
      if (opts.data.error === "mfa_challenge_expired") return restart(opts.data.error);
      return showError(opts.data.error);
    }

    // The prompt is open: "Try again" restarts it, whatever happened to it.
    btn.textContent = t("login.js.passkey.try_again", "Try again");
    status.textContent = t("login.js.passkey.waiting", "Waiting for your passkey or security key...");
    status.hidden = false;
    let cred;
    try {
      cred = await navigator.credentials.get({ publicKey: requestOptions(opts.data), signal });
    } catch {
      if (!live()) return; // closed on purpose: the user went elsewhere
      // Cancelled, timed out, or the browser wanted a click first: the
      // user tries again (a click) or takes another way.
      status.textContent = t("login.js.passkey.cancelled", "The request was cancelled or timed out.");
      btn.focus();
      return;
    }
    if (!live()) return; // answered too late: the user went elsewhere
    status.hidden = true;
    const answer = step === "first" ? { credential: credentialJSON(cred), remember_me: rememberChecked() }
      : step === "second" ? { credential: credentialJSON(cred), trust_device: trustChecked() }
      : credentialJSON(cred);
    btn.disabled = true;
    const res = await post(prefix + "/verify", answer);
    btn.disabled = false;
    if (res.status === 200) return done();
    if (!live()) return;
    if (res.data.error === "mfa_challenge_expired") return restart(res.data.error);
    showError(res.data.error, res.data.attempts_remaining);
  }

  $("passkey-btn").addEventListener("click", () => runPasskey());

  // A signed-out tile starts its account's best method: the passkey when
  // it has one this application accepts (like "Use a passkey or security
  // key"), else the password form with the account filled in. "Keep me
  // signed in" is ticked: it was ticked on this device before. The
  // signed-in tile goes on with this browser's session.

  function startFirstStep(fromTile, identifier, rememberOn) {
    step = "first";
    skipped.clear();
    tile = fromTile;
    methods = firstStepMethods(fromTile ? fromTile.methods : null);
    $("identifier").value = identifier || "";
    if (rememberBox) rememberBox.checked = !!rememberOn;
    const m = methods[0];
    show(m, m === "passkey");
  }

  function showAccounts() {
    clearError();
    hideAll();
    if (remember) remember.hidden = true;
    tile = null;
    accounts.hidden = false;
    if ($("providers")) $("providers").hidden = false;
    $("title").textContent = t("login.js.title.pick", "Pick an account");
    $("step-links").hidden = true;
  }

  for (const btn of document.querySelectorAll(".account-pick")) {
    btn.addEventListener("click", async () => {
      if (btn.dataset.signedIn !== "on") {
        return startFirstStep({ account: btn.dataset.account, identifier: btn.dataset.identifier, methods: btn.dataset.methods || "" },
          btn.dataset.identifier, true);
      }
      clearError();
      btn.disabled = true;
      const { status, data } = await postURL(app.dataset.continueUrl, {
        id: app.dataset.requestId,
        token: app.dataset.continueToken,
      });
      if (status === 204) return done();
      btn.disabled = false;
      showError(data.error);
    });
  }

  for (const btn of document.querySelectorAll(".forget")) {
    btn.addEventListener("click", async () => {
      clearError();
      btn.disabled = true;
      const { status, data } = await post("/auth/accounts/forget", { account_id: btn.dataset.account });
      if (status !== 204 && status !== 404) {
        btn.disabled = false;
        return showError(data.error);
      }
      if (btn.dataset.signedIn === "on") return signedOut();
      btn.closest("li").remove();
      if (!document.querySelector(".account")) startFirstStep(null, "", false);
    });
  }

  const other = $("other-account");
  if (other) other.addEventListener("click", () => startFirstStep(null, "", false));
  const back = $("back-to-accounts");
  if (back) back.addEventListener("click", showAccounts);

  // Signing in again as the browser's account (prompt=login, max_age,
  // ForceAuthn): start with its best method, like its tile. With a passkey
  // that is enough on its own: no password before it. No click yet, so the
  // passkey waits for "Continue".
  const hintMethods = app.dataset.hintMethods || "";
  if (app.dataset.mode === "login" && hintMethods) {
    tile = { account: app.dataset.hintAccount || "", identifier: $("identifier").value, methods: hintMethods };
    methods = firstStepMethods(hintMethods);
    show(methods[0], false);
  } else if (current === "password") updateLinks(false);

  // --- configure_mfa: add a factor here, then go on. The session is verified
  // with it, so the server goes on to the application (or the next action).
  const enroll = $("enroll");
  const enrollStatus = $("enroll-status");
  let totpMethod = ""; // the authenticator app being added

  // The server wants a fresh proof before a factor is added: the password, or
  // any factor the account has (the application accepts none of them).
  async function enrollError(code) {
    if (stale.has(code) || code === "required_action") return done();
    if (code === "recent_login_required") {
      restart(code);
      $("identifier").value = enroll.dataset.username;
      return $("password").focus();
    }
    if (code === "step_up_required") {
      const res = await fetch(base + "/auth/mfa/status", { credentials: "same-origin", headers: { Accept: "application/json" } });
      return startSecondStep(res.ok ? (await res.json()).enrolled_methods : [], "stepup");
    }
    if (code === "enrollment_expired") enrollChoice();
    showError(code);
  }

  function enrollChoice() {
    clearError();
    if ($("enroll-totp")) $("enroll-totp").hidden = true;
    $("enroll-choice").hidden = false;
    $("enroll-choice").querySelector("button").focus();
  }

  // The server keeps what the device created, which may be another kind than
  // the one asked: not accepted here, the choice comes back with the reason.
  let refused = false;
  function enrollNext() {
    if (!refused) return done();
    $("enroll-codes").hidden = true;
    $("switch-account").parentElement.hidden = false;
    $("title").textContent = t("login.js.title.enroll", "Add a second factor");
    enrollChoice();
    showError("factor_not_accepted");
  }

  // The first factor comes with the backup codes, shown once.
  function enrolled(data) {
    const asks = { passkey: "passkey", webauthn: "security_key", totp: "totp" }[data.method.type];
    refused = !document.querySelector(`[data-enroll="${asks}"]`);
    const codes = data.backup_codes || [];
    if (!codes.length) return enrollNext();
    window.omssoShowCodes(codes);
    clearError();
    $("enroll-choice").hidden = true;
    if ($("enroll-totp")) $("enroll-totp").hidden = true;
    $("switch-account").parentElement.hidden = true; // no way out before the codes are saved
    $("enroll-codes").hidden = false;
    $("title").textContent = t("login.js.title.codes", "Save your backup codes");
    $("enroll-codes").firstElementChild.focus();
  }

  async function enrollTOTP() {
    const { status, data } = await post("/account/mfa/totp", {});
    if (status !== 201) return enrollError(data.error);
    totpMethod = data.method_id;
    $("enroll-qr").src = data.qr_code_png;
    $("enroll-secret").textContent = data.secret;
    $("enroll-choice").hidden = true;
    $("enroll-totp").hidden = false;
    $("enroll-code").otp.firstChild.focus();
  }

  async function enrollPasskey(kind) {
    if (!window.PublicKeyCredential) return showError("unsupported");
    const opts = await post("/account/mfa/webauthn/register/options", { kind });
    if (opts.status !== 200) return enrollError(opts.data.error);
    enrollStatus.textContent = t("login.js.passkey.waiting", "Waiting for your passkey or security key...");
    enrollStatus.hidden = false;
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: creationOptions(opts.data) });
    } catch (e) {
      if (e?.name === "InvalidStateError") {
        enrollStatus.hidden = true;
        return showError("already_registered");
      }
      enrollStatus.textContent = t("login.js.passkey.cancelled", "The request was cancelled or timed out.");
      return;
    }
    enrollStatus.hidden = true;
    const res = await post("/account/mfa/webauthn/register/verify", credentialJSON(cred));
    if (res.status !== 200) return enrollError(res.data.error);
    enrolled(res.data);
  }

  document.querySelector("[data-enroll]")?.focus();
  for (const btn of document.querySelectorAll("[data-enroll]")) {
    btn.addEventListener("click", async () => {
      clearError();
      enrollStatus.hidden = true;
      busy(enroll, true);
      try {
        await (btn.dataset.enroll === "totp" ? enrollTOTP() : enrollPasskey(btn.dataset.enroll));
      } catch {
        showError();
      } finally {
        busy(enroll, false);
        // Disabled, it lost the focus: back, unless another screen took it.
        if (document.activeElement === document.body) btn.focus();
      }
    });
  }

  $("enroll-totp")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearError();
    const form = ev.currentTarget;
    busy(form, true);
    try {
      const { status, data } = await post(`/account/mfa/totp/${encodeURIComponent(totpMethod)}/confirm`, { code: $("enroll-code").value });
      if (status === 200) return enrolled(data);
      $("enroll-code").value = "";
      for (const c of $("enroll-code").otp.children) c.value = "";
      $("enroll-code").otp.firstChild.focus();
      await enrollError(data.error);
    } catch {
      showError();
    } finally {
      busy(form, false);
    }
  });
  $("enroll-back")?.addEventListener("click", enrollChoice);
  $("codes-done")?.addEventListener("click", enrollNext);

  // Step-up: the session exists, the application wants a (recent) second
  // factor. Offer the factors the user has AND the application accepts,
  // best first. No click yet: the passkey waits for "Continue".
  if (step === "stepup") {
    (async () => {
      let serverMethods = ["passkey", "webauthn", "totp", "backup_codes"];
      try {
        const res = await fetch(`${base}/auth/mfa/status?${clientParam}=${encodeURIComponent(clientId)}`,
          { credentials: "same-origin", headers: { Accept: "application/json" } });
        if (res.ok) {
          const st = await res.json();
          const allowed = st.allowed_methods || [];
          serverMethods = (st.enrolled_methods || []).filter((m) => !allowed.length || allowed.includes(m));
        }
      } catch { /* keep the defaults */ }
      startSecondStep(serverMethods, "stepup");
    })();
  }
})();
