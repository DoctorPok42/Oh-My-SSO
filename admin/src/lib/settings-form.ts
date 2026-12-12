import { lines } from "@/lib/format";
import type { Settings, WebhookFormat } from "@/lib/types";
import { sameSet } from "@/lib/user-form";

// The settings form's helpers (pure, unit-tested in tests/settings-form.test.ts).

export type SettingsPatch = Partial<
  Pick<
    Settings,
    | "min_password_length"
    | "password_expiry_days"
    | "password_history_count"
    | "password_breach_check_enabled"
    | "password_reset_ttl_minutes"
    | "invite_ttl_hours"
    | "session_idle_minutes"
    | "session_max_hours"
    | "remember_me_enabled"
    | "remember_me_idle_days"
    | "remember_me_max_days"
    | "offline_session_idle_days"
    | "offline_session_max_days"
    | "device_code_lifetime_seconds"
    | "device_poll_interval_seconds"
    | "lockout_threshold"
    | "lockout_duration_minutes"
    | "ip_allowlist"
    | "key_rotation_grace_hours"
    | "key_rotation_interval_days"
    | "saml_metadata_refresh_hours"
    | "notification_email_enabled"
    | "suspicious_login_email_enabled"
    | "default_locale"
    | "mail_from_name"
    | "mail_from_address"
    | "mail_reply_to"
    | "mail_logo_url"
    | "webhook_image_url"
    | "bulk_limit"
    | "expired_data_retention_days"
    | "audit_log_retention_days"
    | "account_deletion_enabled"
    | "email_change_allowed"
    | "require_verified_email"
    | "required_profile_fields"
    | "require_par"
    | "alert_emails"
    | "alert_webhook_url"
    | "alert_webhook_format"
  >
> & {
  /** Write-only: a new secret, or "" to remove it. */
  alert_webhook_secret?: string;
};

/** The alert settings of the master realm as typed. secret: null = unchanged, "" = removed. */
export type AlertsForm = { emails: string; url: string; format: WebhookFormat; secret: string | null };

/** A new webhook secret: 32 random bytes in hex. */
export function newWebhookSecret(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** expired_data_retention_days: its bounds and default (service.MinRetentionDays…). */
export const RETENTION_DAYS = { min: 7, max: 3650, default: 90 } as const;

/** audit_log_retention_days: the default (service.DefaultAuditLogRetentionDays). */
export const AUDIT_RETENTION_DEFAULT = 365;

/** The choices offered, in days (30 to 3650); 0 (unlimited) is always offered, last. */
export const AUDIT_RETENTION_CHOICES: readonly number[] = [30, 90, 180, 365, 730, 1095, 1825, 2555, 3650];

/**
 * The choices of the audit retention select: the usual ones, plus the saved
 * value when it is another one (set through the Admin API, 30 to 3650 days),
 * so that the select shows it. Shortest first, "forever" last.
 */
export function auditRetentionChoices(saved: number): number[] {
  const days = new Set(AUDIT_RETENTION_CHOICES);
  if (saved > 0) days.add(saved);
  return [...[...days].sort((a, b) => a - b), 0];
}

/**
 * Whether saving `after` (days, 0 = forever) in place of `before` deletes
 * audit log entries that are kept today: a shorter retention, or one where
 * there was none.
 */
export function shortensAuditRetention(before: number, after: number): boolean {
  if (!Number.isFinite(after) || after <= 0) return false;
  return before <= 0 || after < before;
}

/** The e-mail sender fields of the form (all optional). */
export const MAIL_FIELDS = ["mail_from_name", "mail_from_address", "mail_reply_to", "mail_logo_url"] as const;
export type MailKey = (typeof MAIL_FIELDS)[number];
export type MailForm = Record<MailKey, string>;

export const NUMBERS = [
  "min_password_length",
  "password_history_count",
  "password_expiry_days",
  "password_reset_ttl_minutes",
  "invite_ttl_hours",
  "session_idle_minutes",
  "session_max_hours",
  "remember_me_idle_days",
  "remember_me_max_days",
  "offline_session_idle_days",
  "offline_session_max_days",
  "device_code_lifetime_seconds",
  "device_poll_interval_seconds",
  "lockout_threshold",
  "lockout_duration_minutes",
  "key_rotation_grace_hours",
  "key_rotation_interval_days",
  "saml_metadata_refresh_hours",
  "bulk_limit",
  "expired_data_retention_days",
  "audit_log_retention_days",
] as const;
export type NumberKey = (typeof NUMBERS)[number];

/** The sub-pages of the settings (?tab=; no tab: the first one). One form across them. */
export const SETTINGS_SECTIONS = ["general", "security", "sessions", "email", "audit"] as const;
export type SettingsSection = (typeof SETTINGS_SECTIONS)[number];

export function settingsSection(tab?: string): SettingsSection {
  return SETTINGS_SECTIONS.find((s) => s === tab) ?? "general";
}

const SECTION_FIELDS: Record<SettingsSection, readonly string[]> = {
  general: [
    "default_locale",
    "bulk_limit",
    "expired_data_retention_days",
    "account_deletion_enabled",
    "email_change_allowed",
    "alert_emails",
    "alert_webhook_url",
    "alert_webhook_format",
    "alert_webhook_secret",
  ],
  security: [
    "min_password_length",
    "password_breach_check_enabled",
    "password_history_count",
    "password_expiry_days",
    "password_reset_ttl_minutes",
    "invite_ttl_hours",
    "lockout_threshold",
    "lockout_duration_minutes",
    "ip_allowlist",
    "key_rotation_grace_hours",
    "key_rotation_interval_days",
    "saml_metadata_refresh_hours",
    "require_par",
    "require_verified_email",
    "required_profile_fields",
  ],
  sessions: [
    "session_idle_minutes",
    "session_max_hours",
    "remember_me_enabled",
    "remember_me_idle_days",
    "remember_me_max_days",
    "offline_session_idle_days",
    "offline_session_max_days",
    "device_code_lifetime_seconds",
    "device_poll_interval_seconds",
  ],
  email: ["notification_email_enabled", "suspicious_login_email_enabled", ...MAIL_FIELDS],
  audit: ["audit_log_retention_days", "webhook_image_url"],
};

/** The section that shows a field: an error on another one must not go unseen. */
export function fieldSection(field: string): SettingsSection | undefined {
  return SETTINGS_SECTIONS.find((s) => SECTION_FIELDS[s].includes(field));
}

/** The on/off settings of the form. */
export type SettingsToggles = {
  notif: boolean;
  suspicious: boolean;
  remember: boolean;
  breach: boolean;
  /** account_deletion_enabled; undefined: unchanged. */
  deletion?: boolean;
  /** email_change_allowed; undefined: unchanged. */
  emailChange?: boolean;
  /** require_par; undefined: unchanged. */
  par?: boolean;
  /** require_verified_email; undefined: unchanged. */
  verifiedEmail?: boolean;
  /** required_profile_fields; undefined: unchanged. */
  profileFields?: string[];
};

/** The changed fields only (PATCH). */
export function settingsDiff(
  before: Settings,
  form: Record<NumberKey, string>,
  allowlist: string,
  toggles: SettingsToggles,
  {
    locale,
    mail,
    alerts,
    webhookImage,
  }: {
    locale?: string;
    mail?: MailForm;
    alerts?: AlertsForm;
    /** The image of the chat messages of the webhooks ("": none). */
    webhookImage?: string;
  } = {},
): SettingsPatch {
  const patch: SettingsPatch = {};
  for (const k of NUMBERS) {
    const v = Number(form[k]);
    if (form[k].trim() !== "" && v !== before[k]) patch[k] = v;
  }
  const ips = lines(allowlist);
  if (ips.join("\n") !== (before.ip_allowlist ?? []).join("\n")) patch.ip_allowlist = ips;
  if (toggles.notif !== before.notification_email_enabled) patch.notification_email_enabled = toggles.notif;
  if (toggles.suspicious !== before.suspicious_login_email_enabled)
    patch.suspicious_login_email_enabled = toggles.suspicious;
  if (toggles.remember !== before.remember_me_enabled) patch.remember_me_enabled = toggles.remember;
  if (toggles.breach !== before.password_breach_check_enabled) patch.password_breach_check_enabled = toggles.breach;
  if (toggles.deletion !== undefined && toggles.deletion !== before.account_deletion_enabled)
    patch.account_deletion_enabled = toggles.deletion;
  if (toggles.emailChange !== undefined && toggles.emailChange !== before.email_change_allowed)
    patch.email_change_allowed = toggles.emailChange;
  if (toggles.par !== undefined && toggles.par !== before.require_par) patch.require_par = toggles.par;
  if (toggles.verifiedEmail !== undefined && toggles.verifiedEmail !== before.require_verified_email)
    patch.require_verified_email = toggles.verifiedEmail;
  if (toggles.profileFields !== undefined && !sameSet(toggles.profileFields, before.required_profile_fields))
    patch.required_profile_fields = toggles.profileFields;
  if (locale && locale !== (before.default_locale || "en")) patch.default_locale = locale;
  if (mail) {
    // An empty field is a valid value (back to the server default), so it
    // is sent when it differs from what is saved.
    for (const k of MAIL_FIELDS) {
      const v = mail[k].trim();
      if (v !== (before[k] ?? "")) patch[k] = v;
    }
  }
  if (webhookImage !== undefined && webhookImage.trim() !== before.webhook_image_url)
    patch.webhook_image_url = webhookImage.trim();
  if (alerts) {
    const emails = lines(alerts.emails);
    if (emails.join("\n") !== (before.alert_emails ?? []).join("\n")) patch.alert_emails = emails;
    const url = alerts.url.trim();
    if (url !== (before.alert_webhook_url ?? "")) patch.alert_webhook_url = url;
    if (alerts.format !== before.alert_webhook_format) patch.alert_webhook_format = alerts.format;
    if (alerts.secret !== null) patch.alert_webhook_secret = alerts.secret;
  }
  return patch;
}
