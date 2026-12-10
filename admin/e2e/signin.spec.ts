import { createHmac } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { account, loadKey } from "./helpers";

// The IdP's own sign-in page (internal/adapters/loginui): a user without a
// second factor, an application that requires one. The realms come from
// e2e/run.sh: "signin" accepts any factor, "signin-keys" security keys only.

test.use({ storageState: { cookies: [], origins: [] } });

const CALLBACK = "http://localhost:9000/callback";

/** The code an authenticator app shows now (RFC 6238, 30 s, 6 digits, SHA-1). */
function totp(secret: string): string {
  const bits = [...secret]
    .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  return String((mac.readUInt32BE(mac[19]! & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

/** From the application to the sign-in page, then alice's password. */
async function signIn(page: Page, realm: string) {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: "demo",
    redirect_uri: CALLBACK,
    scope: "openid",
    state: "e2e",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
  });
  await page.goto(`${account().idp}/r/${realm}/oidc/authorize?${query}`);
  await page.locator("#identifier").fill("alice");
  await page.locator("#password").fill("e2e-Correct-Horse-Battery-Staple");
  await page.locator("#password-submit").click();
  await expect(page.getByRole("heading", { name: "Add a second factor" })).toBeVisible();
}

test("adds an authenticator app, saves the backup codes and reaches the application", async ({ page }) => {
  await signIn(page, "signin");
  await expect(page.locator("[data-enroll]")).toHaveCount(3);
  await page.locator("[data-enroll=totp]").click();
  const code = page.locator("#enroll-totp .otp input").first();
  await expect(code).toBeFocused();

  const secret = (await page.locator("#enroll-secret").textContent())!;
  const right = totp(secret);
  await code.pressSequentially(right === "000000" ? "111111" : "000000");
  await expect(page.locator("#error")).toHaveText("Wrong code. Try again.");
  await code.pressSequentially(totp(secret));

  await expect(page.getByRole("heading", { name: "Save your backup codes" })).toBeVisible();
  await expect(page.locator("#codes li")).toHaveCount(10);
  const [download] = await Promise.all([page.waitForEvent("download"), page.locator("[data-download-codes]").click()]);
  expect(download.suggestedFilename()).toBe("backup-codes.txt");
  // Nothing listens there: what counts is that the browser is sent back with a code.
  const back = page.waitForRequest((r) => r.url().startsWith(`${CALLBACK}?`));
  await page.locator("#codes-done").click();
  expect(new URL((await back).url()).searchParams.get("code")).toBeTruthy();
});

test("a cancelled key is tried again with Enter, and one of the wrong kind is explained", async ({ page }) => {
  // First the user cancels; then the device creates a passkey instead of a
  // plain key, as some phones do.
  await page.addInitScript(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    let cancelled = false;
    navigator.credentials.create = (o) => {
      if (!cancelled) {
        cancelled = true;
        return Promise.reject(new DOMException("cancelled", "NotAllowedError"));
      }
      Object.assign(o!.publicKey!.authenticatorSelection!, { residentKey: "required", requireResidentKey: true });
      return create(o);
    };
  });
  await loadKey(page, { ...account(), key: undefined });
  await signIn(page, "signin-keys");
  const key = page.locator("[data-enroll]");
  await expect(key).toHaveText(/Security key/);
  await key.click();
  await expect(page.locator("#enroll-status")).toContainText("cancelled");
  await expect(key).toBeFocused();
  await page.keyboard.press("Enter");

  await page.locator("#codes-done").click();
  await expect(page.locator("#error")).toContainText("not accepted here");
  await expect(key).toBeFocused();
});
