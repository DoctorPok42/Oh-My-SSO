import fs from "node:fs";
import path from "node:path";
import { expect, test, type BrowserContext } from "@playwright/test";
import { account, signInOnIdP, STATE_DIR, stepUpIfAsked, STORAGE } from "./helpers";

// An external identity provider, for real: the realm "upstream" plays the
// company's provider, "federated" signs its users in there (e2e/run.sh). Set
// up in the console, then used by a browser that knows neither.

test.describe.configure({ mode: "serial" });

// A session of its own: console.spec.ts ends the shared one.
const SESSION = path.join(STATE_DIR, "federation.json");
test.use({ storageState: SESSION });
test.beforeAll(async ({ browser, baseURL }) => {
  const context = await browser.newContext({ storageState: STORAGE, baseURL });
  const page = await context.newPage();
  await page.goto("/auth/login?returnTo=%2Fr%2Fmaster%2Fdashboard");
  if (page.url().startsWith(account().idp)) await signInOnIdP(page, account(), baseURL!);
  await context.storageState({ path: SESSION });
  await context.close();
});

const CALLBACK = "http://localhost:9000/callback";
const UPSTREAM_PASSWORD = "e2e-Correct-Horse-Battery-Staple";
const noState = { storageState: { cookies: [], origins: [] } };

const authorize = (extra: Record<string, string> = {}) =>
  `${account().idp}/r/federated/oidc/authorize?${new URLSearchParams({
    response_type: "code",
    client_id: "demo",
    redirect_uri: CALLBACK,
    scope: "openid",
    state: "e2e",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    ...extra,
  })}`;

/** From the application to the provider, alice's password there, and back to the application with a code. */
async function signInAtProvider(context: BrowserContext, url: string) {
  const page = await context.newPage(); // ends on an application that does not run
  await page.goto(url, { waitUntil: "commit" }); // the page leaves for the provider by itself
  await page.waitForURL(/\/r\/upstream\/oidc\/login/);
  await page.locator("#identifier").fill("alice");
  await page.locator("#password").fill(UPSTREAM_PASSWORD);
  // Nothing listens there: what counts is that the browser is sent back with a code.
  const back = page.waitForRequest((r) => r.url().startsWith(`${CALLBACK}?`));
  await page.locator("#password-submit").click();
  expect(new URL((await back).url()).searchParams.get("code")).toBeTruthy();
  await page.close();
}

test("an administrator sets a provider up", async ({ page, baseURL }) => {
  const secret = fs.readFileSync(path.join(STATE_DIR, "upstream.txt"), "utf8").match(/secret[^:=]*[:=]\s*(\S+)/i)![1]!;
  await page.goto("/r/federated/identity-providers");
  await page.getByRole("button", { name: "New provider" }).click();
  await stepUpIfAsked(page, baseURL!);
  const drawer = page.getByRole("dialog");
  await drawer.getByLabel("Alias").fill("upstream");
  await drawer.getByLabel("Name", { exact: true }).fill("Upstream");
  await drawer.getByLabel("Issuer URL").fill(`${account().idp}/r/upstream`);
  await drawer.getByLabel("Client ID", { exact: true }).fill("demo");
  await drawer.getByLabel("Client secret").fill(secret);
  await drawer.getByLabel("Link to the account with the same e-mail address").click();
  await drawer.getByLabel("Send users straight to this provider").click();
  await drawer.getByRole("button", { name: "Create provider" }).click();
  await expect(drawer.getByText("/r/federated/federation/upstream/callback")).toBeVisible();
  await expect(drawer.getByLabel("Issuer URL")).not.toBeEditable();

  // A saved secret is no unsaved change: the drawer closes without a question.
  await drawer.getByLabel("Client secret").fill(secret);
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Provider saved")).toBeVisible();
  await expect(drawer.getByLabel("Client secret")).toHaveValue("");
  await drawer.getByRole("button", { name: "Save" }).waitFor();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("Discard your changes?")).toHaveCount(0);
});

test.describe("a user", () => {
  test.use(noState);

  test("signs in at the provider, again when asked, and can leave", async ({ page, context }) => {
    // Straight to the provider, then back to the application: alice is found
    // by her verified address.
    await signInAtProvider(context, authorize());

    // prompt=login: the provider asks for the password although it has a
    // session, and its auth_time proves it.
    await signInAtProvider(context, authorize({ prompt: "login" }));

    // Signing out stays out, and the provider does not take alice by itself.
    await page.goto(`${account().idp}/r/federated/account`);
    await page.locator("summary.avatar").click();
    await expect(page.locator(".who-email")).toHaveText("alice@example.test");
    await page.locator("#signout").click();
    await page.waitForURL(/\/r\/federated\/account\?local=1$/);
    await expect(page.locator("#password-form")).toBeVisible();
    await page.getByRole("link", { name: "Sign in with Upstream" }).click();
    await page.waitForURL(/\/r\/upstream\/oidc\/login/);
    await expect(page.getByRole("heading", { name: "Pick an account" })).toBeVisible();
  });
});

test("the link shows on the user, and can be removed", async ({ page, baseURL }) => {
  await page.goto("/r/federated/users");
  await page.getByRole("row", { name: /alice/ }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: "Linked accounts" })).toBeVisible();
  await stepUpIfAsked(page, baseURL!);
  await drawer.getByRole("button", { name: "Unlink" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Unlink" }).click();
  await expect(drawer.getByRole("heading", { name: "Linked accounts" })).toHaveCount(0);
});

test("the default provider can be turned off, and its client id changed", async ({ page }) => {
  await page.goto("/r/federated/identity-providers");
  await page.getByRole("row", { name: /Upstream/ }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByLabel("Unlink every user")).toHaveCount(0);
  await drawer.getByLabel("Client ID", { exact: true }).fill("another");
  await expect(drawer.getByLabel("Unlink every user")).toBeVisible();
  await drawer.getByLabel("Client ID", { exact: true }).fill("demo");
  await drawer.getByLabel("Enabled", { exact: true }).click();
  await expect(drawer.getByLabel("Send users straight to this provider")).not.toBeChecked();
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Provider saved")).toBeVisible();
  await page.keyboard.press("Escape"); // saved: no question
  await expect(page.getByRole("row", { name: /Upstream/ })).toContainText("Disabled");
});
