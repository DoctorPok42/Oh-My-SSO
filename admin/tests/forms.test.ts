import { describe, expect, it } from "vitest";
import { realmMfaDraft, realmMfaPatch } from "@/lib/mfa-form";
import {
  auditRetentionChoices,
  fieldSection,
  MAIL_FIELDS,
  newWebhookSecret,
  NUMBERS,
  settingsDiff,
  settingsSection,
  shortensAuditRetention,
  type AlertsForm,
} from "@/lib/settings-form";
import type { MfaPolicies, Settings } from "@/lib/types";
import { attributeText, profileOf, profilePatch, sameSet, suggestKeys } from "@/lib/user-form";
import { sameContent } from "@/lib/utils";

describe("user form", () => {
  it("sends nothing for an untouched profile, whatever the type of its values", () => {
    const before = {
      name: "Alice",
      given_name: "", // stored empty by the API: shown empty, not "removed"
      employee_number: 1234,
      admin: true,
      address: { city: "Lyon" },
      gone: null,
    };
    const extra = Object.entries(before)
      .filter(([key]) => key !== "name" && key !== "given_name")
      .map(([key, value]) => ({ key, value: attributeText(value) }));
    expect(profilePatch(before, { name: "Alice", given_name: "", family_name: "" }, extra)).toEqual({});
    // A new key is sent even empty, as before.
    expect(profilePatch({}, { name: "", given_name: "", family_name: "" }, [{ key: "x", value: "" }])).toEqual({
      x: "",
    });
  });

  it("sends only profile changes, removed keys as null", () => {
    const none = { name: "", given_name: "", family_name: "" };
    const before = { name: "Alice", department: "R&D", phone: "1" };
    expect(
      profilePatch(before, { ...none, name: "Alice M." }, [
        { key: "department", value: "R&D" },
        { key: "site", value: "Lyon" },
        { key: " ", value: "ignored" },
      ]),
    ).toEqual({ name: "Alice M.", site: "Lyon", phone: null });
    expect(profilePatch({}, none, [])).toEqual({});
  });

  it("sends first and last name from their own fields, trimmed; emptied means removed", () => {
    const before = { given_name: "Al", family_name: "Moreau" };
    expect(profilePatch(before, { name: "", given_name: " Alice ", family_name: "" }, [])).toEqual({
      given_name: "Alice",
      family_name: null,
    });
    expect(
      profileOf({ name: "", given_name: "Alice", family_name: "Moreau" }, [{ key: "site", value: "Lyon" }]),
    ).toEqual({ given_name: "Alice", family_name: "Moreau", site: "Lyon" });
  });

  it("offers the keys in use that match, in the order given, minus those already on the user", () => {
    const all = [
      { key: "department", count: 12 },
      { key: "phone", count: 7 },
      { key: "Phone_ext", count: 1 },
    ];
    expect(suggestKeys(all, "", []).map((k) => k.key)).toEqual(["department", "phone", "Phone_ext"]);
    expect(suggestKeys(all, " PHO", []).map((k) => k.key)).toEqual(["phone", "Phone_ext"]);
    expect(suggestKeys(all, "", ["department"]).map((k) => k.key)).toEqual(["phone", "Phone_ext"]);
    expect(suggestKeys(all, "zzz", [])).toEqual([]); // nothing: the typed key is a new one
  });

  it("compares memberships in any order", () => {
    expect(sameSet(["a", "b"], ["b", "a"])).toBe(true);
    expect(sameSet(["a"], ["a", "b"])).toBe(false);
  });
});

describe("settings form", () => {
  const before = {
    managed_by: "ui",
    min_password_length: 12,
    password_expiry_days: 0,
    password_history_count: 0,
    password_breach_check_enabled: false,
    account_deletion_enabled: false,
    email_change_allowed: false,
    require_verified_email: false,
    required_profile_fields: [],
    require_par: false,
    password_reset_ttl_minutes: 30,
    invite_ttl_hours: 4,
    session_idle_minutes: 30,
    session_max_hours: 8,
    remember_me_enabled: true,
    remember_me_idle_days: 7,
    remember_me_max_days: 30,
    offline_session_idle_days: 30,
    offline_session_max_days: 365,
    device_code_lifetime_seconds: 600,
    device_poll_interval_seconds: 5,
    lockout_threshold: 5,
    lockout_duration_minutes: 15,
    ip_allowlist: ["10.0.0.0/8"],
    mfa_required_globally: false,
    mfa_step_up_max_age_minutes: 10,
    key_rotation_grace_hours: 24,
    key_rotation_interval_days: 90,
    saml_metadata_refresh_hours: 24,
    bulk_limit: 100,
    expired_data_retention_days: 90,
    audit_log_retention_days: 0,
    notification_email_enabled: true,
    suspicious_login_email_enabled: false,
    updated_at: "",
    updated_by: "",
    email_enabled: true,
    default_locale: "en",
    mail_from_name: "",
    mail_from_address: "",
    mail_reply_to: "",
    mail_logo_url: "",
    webhook_image_url: "",
    alert_emails: ["ops@example.test"],
    alert_webhook_url: "",
    alert_webhook_format: "json",
    alert_webhook_secret_set: true,
    languages: [
      { tag: "en", name: "English" },
      { tag: "fr", name: "Français" },
    ],
  } satisfies Settings;
  const form = {
    min_password_length: "12",
    password_history_count: "0",
    password_expiry_days: "0",
    password_reset_ttl_minutes: "30",
    invite_ttl_hours: "4",
    session_idle_minutes: "30",
    session_max_hours: "8",
    remember_me_idle_days: "7",
    remember_me_max_days: "30",
    offline_session_idle_days: "30",
    offline_session_max_days: "365",
    device_code_lifetime_seconds: "600",
    device_poll_interval_seconds: "5",
    lockout_threshold: "5",
    lockout_duration_minutes: "15",
    key_rotation_grace_hours: "24",
    key_rotation_interval_days: "90",
    saml_metadata_refresh_hours: "24",
    bulk_limit: "100",
    expired_data_retention_days: "90",
    audit_log_retention_days: "0",
  };

  it("sends nothing when nothing changed", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8\n", toggles)).toEqual({});
  });

  it("sends account deletion only when it changes", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, deletion: false })).toEqual({});
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, deletion: true })).toEqual({
      account_deletion_enabled: true,
    });
  });

  it("sends the e-mail change setting only when it changes", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, emailChange: false })).toEqual({});
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, emailChange: true })).toEqual({
      email_change_allowed: true,
    });
  });

  it("sends the required actions of the realm only when they change", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, verifiedEmail: false, profileFields: [] })).toEqual(
      {},
    );
    expect(
      settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, verifiedEmail: true, profileFields: ["family_name"] }),
    ).toEqual({ require_verified_email: true, required_profile_fields: ["family_name"] });
  });

  it("sends the alert settings only when they change", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    const diff = (alerts: Omit<AlertsForm, "format"> & Partial<AlertsForm>) =>
      settingsDiff(before, form, "10.0.0.0/8\n", toggles, { alerts: { format: "json", ...alerts } });
    expect(diff({ emails: " ops@example.test\n\n", url: " ", secret: null })).toEqual({});
    expect(
      diff({ emails: "ops@example.test\noncall@example.test", url: "https://hooks.example.test", secret: null }),
    ).toEqual({
      alert_emails: ["ops@example.test", "oncall@example.test"],
      alert_webhook_url: "https://hooks.example.test",
    });
    // The secret is write-only: sent when typed, "" removes it.
    expect(diff({ emails: "ops@example.test", url: "", secret: "s3cret-s3cret-s3cret" })).toEqual({
      alert_webhook_secret: "s3cret-s3cret-s3cret",
    });
    expect(diff({ emails: "ops@example.test", url: "", secret: "" })).toEqual({ alert_webhook_secret: "" });
    expect(diff({ emails: "ops@example.test", url: "", format: "discord", secret: null })).toEqual({
      alert_webhook_format: "discord",
    });
    expect(newWebhookSecret()).toMatch(/^[0-9a-f]{64}$/);
  });

  it("sends the image of the webhooks only when it changes", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    const diff = (image?: string) => settingsDiff(before, form, "10.0.0.0/8\n", toggles, { webhookImage: image });
    expect(diff()).toEqual({});
    expect(diff("  ")).toEqual({});
    expect(diff(" https://acme.example/logo.png ")).toEqual({ webhook_image_url: "https://acme.example/logo.png" });
    // Emptying it is a change too: no image.
    const saved = { ...before, webhook_image_url: "https://acme.example/logo.png" };
    expect(settingsDiff(saved, form, "10.0.0.0/8\n", toggles, { webhookImage: "" })).toEqual({
      webhook_image_url: "",
    });
  });

  it("sends the realm's require_par only when it changes", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, par: false })).toEqual({});
    expect(settingsDiff(before, form, "10.0.0.0/8\n", { ...toggles, par: true })).toEqual({ require_par: true });
  });

  it("sends the changed fields only", () => {
    expect(
      settingsDiff(before, { ...form, min_password_length: "14", lockout_threshold: "" }, "10.0.0.0/8\n192.168.1.1", {
        notif: true,
        suspicious: true,
        remember: true,
        breach: true,
      }),
    ).toEqual({
      min_password_length: 14,
      ip_allowlist: ["10.0.0.0/8", "192.168.1.1"],
      suspicious_login_email_enabled: true,
      password_breach_check_enabled: true,
    });
  });

  it("sends the password history and expiry", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(
      settingsDiff(
        before,
        { ...form, password_history_count: "5", password_expiry_days: "365" },
        "10.0.0.0/8",
        toggles,
      ),
    ).toEqual({ password_history_count: 5, password_expiry_days: 365 });
  });

  it("sends the keep-me-signed-in switch and its durations", () => {
    expect(
      settingsDiff(before, { ...form, remember_me_idle_days: "14", remember_me_max_days: "30" }, "10.0.0.0/8", {
        notif: true,
        suspicious: false,
        remember: false,
        breach: false,
      }),
    ).toEqual({ remember_me_enabled: false, remember_me_idle_days: 14 });
  });

  it("sends the bulk limit when it changed", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, { ...form, bulk_limit: "250" }, "10.0.0.0/8", toggles)).toEqual({ bulk_limit: 250 });
  });

  it("sends the data retention when it changed", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, { ...form, expired_data_retention_days: "365" }, "10.0.0.0/8", toggles)).toEqual({
      expired_data_retention_days: 365,
    });
  });

  it("sends the audit log retention when it changed, back to forever included", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, { ...form, audit_log_retention_days: "365" }, "10.0.0.0/8", toggles)).toEqual({
      audit_log_retention_days: 365,
    });
    const year = { ...before, audit_log_retention_days: 365 };
    expect(settingsDiff(year, form, "10.0.0.0/8", toggles)).toEqual({ audit_log_retention_days: 0 });
  });

  it("offers the usual audit retentions, and the saved one when it is another", () => {
    const usual = [30, 90, 180, 365, 730, 1095, 1825, 2555, 3650, 0];
    expect(auditRetentionChoices(0)).toEqual(usual);
    expect(auditRetentionChoices(365)).toEqual(usual);
    expect(auditRetentionChoices(200)).toEqual([30, 90, 180, 200, 365, 730, 1095, 1825, 2555, 3650, 0]);
  });

  it("warns when a new audit retention deletes entries kept today", () => {
    expect(shortensAuditRetention(0, 365)).toBe(true);
    expect(shortensAuditRetention(365, 90)).toBe(true);
    expect(shortensAuditRetention(90, 365)).toBe(false);
    expect(shortensAuditRetention(365, 365)).toBe(false);
    expect(shortensAuditRetention(90, 0)).toBe(false);
    expect(shortensAuditRetention(0, 0)).toBe(false);
    expect(shortensAuditRetention(0, Number.NaN)).toBe(false);
  });

  it("sends the default language when it changed", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    expect(settingsDiff(before, form, "10.0.0.0/8", toggles, { locale: "en" })).toEqual({});
    expect(settingsDiff(before, form, "10.0.0.0/8", toggles, { locale: "fr" })).toEqual({ default_locale: "fr" });
  });

  it("sends the e-mail sender fields that changed, empty ones included", () => {
    const toggles = { notif: true, suspicious: false, remember: true, breach: false };
    const blank = { mail_from_name: "", mail_from_address: "", mail_reply_to: "", mail_logo_url: "" };
    expect(settingsDiff(before, form, "10.0.0.0/8", toggles, { locale: "en", mail: blank })).toEqual({});
    expect(
      settingsDiff(before, form, "10.0.0.0/8", toggles, {
        locale: "en",
        mail: { ...blank, mail_from_name: " Acme ", mail_reply_to: "help@acme.test" },
      }),
    ).toEqual({ mail_from_name: "Acme", mail_reply_to: "help@acme.test" });
    const saved = { ...before, mail_from_name: "Acme", mail_logo_url: "https://acme.test/logo.png" };
    expect(
      settingsDiff(saved, form, "10.0.0.0/8", toggles, { locale: "en", mail: { ...blank, mail_from_name: "Acme" } }),
    ).toEqual({
      mail_logo_url: "",
    });
  });
});

describe("settings sub-pages", () => {
  it("reads ?tab=, the first sub-page otherwise", () => {
    expect(settingsSection("email")).toBe("email");
    expect(settingsSection("audit")).toBe("audit");
    expect(settingsSection(undefined)).toBe("general");
    expect(settingsSection("nope")).toBe("general");
    expect(settingsSection("constructor")).toBe("general");
  });

  it("knows the sub-page of every field of the form", () => {
    for (const k of [...NUMBERS, ...MAIL_FIELDS]) expect(fieldSection(k), k).toBeDefined();
    expect(fieldSection("default_locale")).toBe("general");
    expect(fieldSection("key_rotation_grace_hours")).toBe("security");
    expect(fieldSection("key_rotation_interval_days")).toBe("security");
    expect(fieldSection("saml_metadata_refresh_hours")).toBe("security");
    expect(fieldSection("remember_me_max_days")).toBe("sessions");
    expect(fieldSection("offline_session_max_days")).toBe("sessions");
    expect(fieldSection("device_poll_interval_seconds")).toBe("sessions");
    expect(fieldSection("mail_reply_to")).toBe("email");
    expect(fieldSection("audit_log_retention_days")).toBe("audit");
    expect(fieldSection("unknown")).toBeUndefined();
  });
});

describe("realm MFA form", () => {
  const before: MfaPolicies = {
    required_globally: false,
    step_up_max_age_minutes: 10,
    trusted_devices_enabled: true,
    trusted_device_days: 30,
    roles: [],
    clients: [],
    known_methods: [],
  };

  it("sends only what changed", () => {
    const d = realmMfaDraft(before);
    expect(realmMfaPatch(before, d, false)).toEqual({});
    expect(realmMfaPatch(before, { ...d, trustedDays: "14" }, false)).toEqual({ trusted_device_days: 14 });
    expect(realmMfaPatch(before, { ...d, trusted: false, trustedDays: "14" }, false)).toEqual({
      trusted_devices_enabled: false,
    });
    expect(realmMfaPatch(before, { ...d, required: true, maxAge: "5" }, false)).toEqual({
      required_globally: true,
      step_up_max_age_minutes: 5,
    });
  });

  it("never sends the locked switches of the master realm", () => {
    const master = { ...before, required_globally: true, trusted_devices_enabled: false };
    const d = { ...realmMfaDraft(master), required: false, trusted: true, maxAge: "60" };
    expect(realmMfaPatch(master, d, true)).toEqual({ step_up_max_age_minutes: 60 });
  });
});

describe("form content", () => {
  it("ignores surrounding spaces and the order of lists", () => {
    expect(sameContent({ name: " ops ", ids: ["b", "a"] }, { name: "ops", ids: ["a", "b"] })).toBe(true);
    expect(
      sameContent(
        {
          scopes: [
            { id: "x", required: true },
            { id: "y", required: false },
          ],
        },
        {
          scopes: [
            { required: false, id: "y" },
            { id: "x", required: true },
          ],
        },
      ),
    ).toBe(true);
  });

  it("sees a changed value, an added item, a nested change", () => {
    expect(sameContent({ name: "ops" }, { name: "dev" })).toBe(false);
    expect(sameContent({ ids: ["a"] }, { ids: ["a", "b"] })).toBe(false);
    expect(sameContent({ scopes: [{ id: "x", required: true }] }, { scopes: [{ id: "x", required: false }] })).toBe(
      false,
    );
    expect(sameContent({ active: true }, { active: false })).toBe(false);
  });
});
