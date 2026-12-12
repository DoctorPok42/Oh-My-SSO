"use client";

import { Send } from "lucide-react";
import { useEffect, useState } from "react";
import { useEditLock } from "@/components/console/drawer";
import { useAction } from "@/components/console/use-action";
import { WebhookFormatSelect } from "@/components/console/webhook-format-select";
import { Banner } from "@/components/ui/banner";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { ChipSelect } from "@/components/ui/chip-select";
import { CopyButton } from "@/components/ui/copy-button";
import { Field } from "@/components/ui/field";
import { Input, Textarea } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { TogglePill } from "@/components/ui/toggle-pill";
import { useT } from "@/i18n/client";
import { BULK_LIMIT, MAX_BULK_LIMIT } from "@/lib/bulk";
import { formatDateTime } from "@/lib/format";
import {
  auditRetentionChoices,
  fieldSection,
  MAIL_FIELDS,
  newWebhookSecret,
  NUMBERS,
  RETENTION_DAYS,
  settingsDiff,
  shortensAuditRetention,
  type AlertsForm,
  type MailForm,
  type NumberKey,
  type SettingsSection,
} from "@/lib/settings-form";
import type { Settings } from "@/lib/types";
import { WEBHOOK_FORMATS } from "@/lib/webhook-format";
import { sendTestEmail, updateSettings } from "./actions";

// One form across the five sub-pages (?tab=): only the cards change. The page
// is not remounted when just ?tab= changes, so what was typed on one sub-page
// is still there on the next, and "Save changes" sends it all.
/** Duration of the save bar's enter and exit animations (the class names below say duration-200). */
const BAR_MS = 200;

/** True while the save bar is shown, and for BAR_MS after, so its exit animation plays. */
function useBarMounted(show: boolean) {
  const [mounted, setMounted] = useState(show);
  if (show && !mounted) setMounted(true);
  useEffect(() => {
    if (show || !mounted) return;
    const timer = setTimeout(() => setMounted(false), BAR_MS);
    return () => clearTimeout(timer);
  }, [show, mounted]);
  return mounted;
}

export function SettingsForm({
  realm,
  settings,
  writable,
  section,
  realmCard,
  infrastructure,
}: {
  realm: string;
  settings: Settings;
  writable: boolean;
  section: SettingsSection;
  /** The two read-only cards of the "general" section (Server Components). */
  realmCard?: React.ReactNode;
  infrastructure?: React.ReactNode;
}) {
  const { t, tn, locale: uiLocale } = useT();
  const initial = Object.fromEntries(NUMBERS.map((k) => [k, String(settings[k])])) as Record<NumberKey, string>;
  const [form, setForm] = useState(initial);
  const [allowlist, setAllowlist] = useState((settings.ip_allowlist ?? []).join("\n"));
  const [notif, setNotif] = useState(settings.notification_email_enabled);
  const [suspicious, setSuspicious] = useState(settings.suspicious_login_email_enabled);
  const [remember, setRemember] = useState(settings.remember_me_enabled);
  const [breach, setBreach] = useState(settings.password_breach_check_enabled);
  const [deletion, setDeletion] = useState(settings.account_deletion_enabled);
  const [emailChange, setEmailChange] = useState(settings.email_change_allowed);
  const [par, setPar] = useState(settings.require_par);
  const [verifiedEmail, setVerifiedEmail] = useState(settings.require_verified_email);
  const [profileFields, setProfileFields] = useState(settings.required_profile_fields);
  const [locale, setLocale] = useState(settings.default_locale || "en");
  const [mail, setMail] = useState(Object.fromEntries(MAIL_FIELDS.map((k) => [k, settings[k] ?? ""])) as MailForm);
  // Administrator alerts: the master realm's settings only. secret: null = unchanged, "" = removed.
  const master = realm === "master";
  const [alerts, setAlerts] = useState<AlertsForm>({
    emails: (settings.alert_emails ?? []).join("\n"),
    url: settings.alert_webhook_url ?? "",
    format: settings.alert_webhook_format,
    secret: null,
  });
  const [webhookImage, setWebhookImage] = useState(settings.webhook_image_url);
  const [error, setError] = useState<FormError>(null);
  const [to, setTo] = useState("");
  const { locked, banner } = useEditLock({ canWrite: writable, managedByConfig: settings.managed_by === "config" });
  const { run, pending } = useAction();
  const testMail = useAction(); // its own spinner, apart from "Save changes"
  const patch = settingsDiff(
    settings,
    form,
    allowlist,
    { notif, suspicious, remember, breach, deletion, emailChange, par, verifiedEmail, profileFields },
    { locale, mail, alerts /* unchanged outside master: nothing sent */, webhookImage },
  );
  const dirty = Object.keys(patch).length > 0;
  // The save bar slides up when there is something to save and slides back down
  // when there is not: it stays mounted while its exit animation plays.
  const showBar = dirty || pending;
  const barMounted = useBarMounted(showBar);
  const languages = settings.languages?.length ? settings.languages : [{ tag: "en", name: "English" }];
  // Next to its field when it shows here, otherwise at the top of the page.
  const errorOnField = !!error?.field && fieldSection(error.field) === section;

  const num = (k: NumberKey, label: string, hint?: string) => (
    <Field label={label} htmlFor={`s-${k}`} hint={hint} error={error?.field === k ? error.message : undefined}>
      <Input
        id={`s-${k}`}
        type="number"
        inputMode="numeric"
        value={form[k]}
        onChange={(e) => setForm((f) => ({ ...f, [k]: e.target.value }))}
        aria-invalid={error?.field === k || undefined}
      />
    </Field>
  );

  const mailField = (
    k: keyof MailForm,
    label: string,
    hint: string,
    opts: { type?: string; placeholder?: string } = {},
  ) => (
    <Field label={label} htmlFor={`s-${k}`} optional hint={hint} error={error?.field === k ? error.message : undefined}>
      <Input
        id={`s-${k}`}
        type={opts.type ?? "text"}
        value={mail[k]}
        placeholder={opts.placeholder}
        onChange={(e) => setMail((m) => ({ ...m, [k]: e.target.value }))}
        aria-invalid={error?.field === k || undefined}
      />
    </Field>
  );
  const logoOk = /^https:\/\/\S+$/.test(mail.mail_logo_url.trim());
  const webhookImageOk = /^https:\/\/\S+$/.test(webhookImage.trim());

  // The audit log retention: a choice among a few periods (0 = forever).
  const auditPeriod = (days: number) =>
    days === 0
      ? t("settings.audit.forever", "Unlimited")
      : days % 365 === 0
        ? tn("settings.audit.years", days / 365, "{count} year", "{count} years")
        : tn("settings.audit.days", days, "{count} day", "{count} days");
  const auditDays = Number(form.audit_log_retention_days);
  const auditShortened = shortensAuditRetention(settings.audit_log_retention_days, auditDays);

  return (
    // Room under the last field while the save bar floats there, or it hides it.
    <div className={barMounted ? "space-y-4 pb-24" : "space-y-4"}>
      {banner}
      {error && !errorOnField && <Banner tone="danger">{error.message}</Banner>}
      <fieldset disabled={locked} className="grid gap-4 lg:grid-cols-2">
        {section === "general" && (
          <>
            {realmCard}
            <Card>
              <CardTitle>{t("settings.language.title", "Language")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.language.description",
                  "Language of the sign-in pages, account console and e-mails, for users who did not choose one.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                <Field
                  label={t("settings.language.default", "Default language")}
                  htmlFor="s-locale"
                  hint={t(
                    "settings.language.default_hint",
                    "English unless set. More languages: a translation file on the server (LOCALES_DIR).",
                  )}
                  error={error?.field === "default_locale" ? error.message : undefined}
                >
                  <NativeSelect
                    id="s-locale"
                    value={locale}
                    onChange={(e) => setLocale(e.target.value)}
                    wrapperClassName="max-w-xs"
                  >
                    {languages.map((l) => (
                      <option key={l.tag} value={l.tag} lang={l.tag}>
                        {l.name}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
              </div>
            </Card>
            <Card>
              <CardTitle>{t("settings.bulk.title", "Bulk actions")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.bulk.description",
                  "A larger selection is done in several confirmed passes, so a mistake stays small.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num(
                  "bulk_limit",
                  t("settings.bulk.limit", "Items per bulk action"),
                  t("settings.bulk.limit_hint", "From 1 to {max}. Default: {default}.", {
                    max: MAX_BULK_LIMIT,
                    default: BULK_LIMIT,
                  }),
                )}
              </div>
            </Card>
            <Card>
              <CardTitle>{t("settings.retention.title", "Data retention")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.retention.description",
                  "Ended data is deleted after this time: expired sessions and tokens, used links, sign-in attempts, unused trusted devices. The audit log has its own retention (Audit).",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num(
                  "expired_data_retention_days",
                  t("settings.retention.days", "Retention (days)"),
                  t(
                    "settings.retention.days_hint",
                    "From {min} to {max}. Default {default}: the history used to spot a sign-in from a new device.",
                    RETENTION_DAYS,
                  ),
                )}
              </div>
            </Card>
            {/* What users may do by themselves: not data retention, a card of its own. */}
            <Card className="lg:col-span-2">
              <CardTitle>{t("settings.self_service.title", "Self-service")}</CardTitle>
              <CardDescription>
                {t("settings.self_service.description", "What users may do themselves from their account console.")}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {realm !== "master" && (
                  <Toggle
                    label={t("settings.retention.account_deletion", "Let users delete their account")}
                    hint={t(
                      "settings.retention.account_deletion_hint",
                      "From their account console (GDPR art. 17). Deleted after 14 days: the user can cancel, applications refuse the account meanwhile. Off: they ask an administrator.",
                    )}
                    checked={deletion}
                    onChange={setDeletion}
                    locked={locked}
                  />
                )}
                <Toggle
                  label={t("settings.retention.email_change", "Let users change their e-mail address")}
                  hint={t(
                    "settings.retention.email_change_hint",
                    "Confirmed by a link sent to the new address; the old one is told. An application that identifies users by e-mail will see a new user. Off: they ask an administrator.",
                  )}
                  checked={emailChange}
                  onChange={setEmailChange}
                  // The new address is confirmed by e-mail: without it, it can only be turned off.
                  locked={locked || (!settings.email_enabled && !emailChange)}
                />
              </div>
            </Card>
            {master && <AlertsCard settings={settings} alerts={alerts} setAlerts={setAlerts} error={error} />}
            {infrastructure && <div className="lg:col-span-2">{infrastructure}</div>}
          </>
        )}

        {section === "security" && (
          <>
            <Card>
              <CardTitle>{t("settings.password.title", "Password policy")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.password.description",
                  "Passwords are hashed with Argon2id; these rules apply when one is chosen.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num(
                  "min_password_length",
                  t("settings.password.min_length", "Minimum length"),
                  t(
                    "settings.password.min_length_hint",
                    "8 at least. Length beats complexity rules (NIST SP 800-63B).",
                  ),
                )}
                <Toggle
                  label={t("settings.password.breach_check", "Refuse breached passwords")}
                  hint={t(
                    "settings.password.breach_check_hint",
                    "Checks new passwords against Have I Been Pwned; only 5 characters of their SHA-1 hash leave the server.",
                  )}
                  checked={breach}
                  onChange={setBreach}
                  locked={locked}
                />
                {num(
                  "password_history_count",
                  t("settings.password.history", "Password history"),
                  t(
                    "settings.password.history_hint",
                    "A new password must differ from the last N (0: off, 10 at most).",
                  ),
                )}
                {num(
                  "password_expiry_days",
                  t("settings.password.expiry", "Password expiry (days)"),
                  t(
                    "settings.password.expiry_hint",
                    "0: never (advised by NIST SP 800-63B). Otherwise an older password must be replaced at sign-in. Needs e-mail.",
                  ),
                )}
                {num(
                  "password_reset_ttl_minutes",
                  t("settings.password.reset_ttl", "Reset link validity (minutes)"),
                  t("settings.password.reset_ttl_hint", "5 to 1440."),
                )}
                {num(
                  "invite_ttl_hours",
                  t("settings.password.invite_ttl", "Invitation link validity (hours)"),
                  t(
                    "settings.password.invite_ttl_hint",
                    "1 to 720. Applies to new invitations and resent activation links.",
                  ),
                )}
              </div>
            </Card>
            <div className="space-y-4">
              <Card>
                <CardTitle>{t("settings.lockout.title", "Brute-force protection")}</CardTitle>
                <CardDescription>
                  {t("settings.lockout.description", "Accounts are locked after repeated failed sign-ins.")}
                </CardDescription>
                <div className="mt-4 space-y-4">
                  {num(
                    "lockout_threshold",
                    t("settings.lockout.threshold", "Lockout threshold (failed attempts, 0 = off)"),
                  )}
                  {num("lockout_duration_minutes", t("settings.lockout.duration", "Lockout duration (minutes)"))}
                  <Field
                    label={t("settings.lockout.allowlist", "IP allowlist")}
                    htmlFor="s-ips"
                    optional
                    hint={
                      realm === "master"
                        ? t(
                            "settings.lockout.allowlist_hint_master",
                            "One IP or CIDR per line. Administrators can only sign in from these addresses: include yours. Locked out? `idp-admin recover ip-allowlist` empties the list.",
                          )
                        : t(
                            "settings.lockout.allowlist_hint",
                            "One IP or CIDR per line. Users can only sign in from these addresses. Open sessions are not affected.",
                          )
                    }
                    error={error?.field === "ip_allowlist" ? error.message : undefined}
                  >
                    <Textarea
                      id="s-ips"
                      rows={3}
                      className="font-mono text-[13px]"
                      value={allowlist}
                      onChange={(e) => setAllowlist(e.target.value)}
                      placeholder={t("common.example", "e.g. {value}", { value: `${[10, 42, 0, 0].join(".")}/16` })}
                    />
                  </Field>
                </div>
              </Card>
              <Card>
                <CardTitle>{t("settings.rotation.title", "Signing key rotation")}</CardTitle>
                <CardDescription>
                  {t(
                    "settings.rotation.description",
                    "Applies when a key of this realm is rotated (Signing Keys tab or CLI).",
                  )}
                </CardDescription>
                <div className="mt-4 space-y-4">
                  {num(
                    "key_rotation_grace_hours",
                    t("settings.rotation.grace", "Default key rotation grace (hours)"),
                    t("settings.rotation.grace_hint", "How long a rotated signing key stays published."),
                  )}
                  {num(
                    "key_rotation_interval_days",
                    t("settings.rotation.interval", "Automatic key rotation (days)"),
                    t(
                      "settings.rotation.interval_hint",
                      "The key that signs tokens is rotated by itself when it reaches this age. 0: no automatic rotation.",
                    ),
                  )}
                  {num(
                    "saml_metadata_refresh_hours",
                    t("settings.rotation.saml_metadata", "SAML metadata refresh (hours)"),
                    t(
                      "settings.rotation.saml_metadata_hint",
                      "How often SAML clients with a metadata URL fetch it again to follow their provider. 0: never.",
                    ),
                  )}
                </div>
              </Card>
              <RequiredAtSignInCard
                verifiedEmail={verifiedEmail}
                setVerifiedEmail={setVerifiedEmail}
                // The address is confirmed by e-mail: without it, it can only be turned off.
                emailLocked={locked || (!settings.email_enabled && !verifiedEmail)}
                profileFields={profileFields}
                setProfileFields={setProfileFields}
                locked={locked}
                error={error}
              />
              <Card>
                <CardTitle>{t("settings.par.title", "Pushed authorization requests")}</CardTitle>
                <div className="mt-4">
                  <Toggle
                    label={t("settings.par.required", "Require PAR of every OIDC client")}
                    hint={t(
                      "settings.par.required_hint",
                      "Applications must post their sign-in requests to /par first (RFC 9126). A client can also require it on its own.",
                    )}
                    checked={par}
                    onChange={setPar}
                    locked={locked}
                  />
                </div>
              </Card>
            </div>
          </>
        )}

        {section === "sessions" && (
          <>
            <Card>
              <CardTitle>{t("settings.session.title", "Session policy")}</CardTitle>
              <CardDescription>
                {t("settings.session.description", "How long a sign-in lasts at the identity provider.")}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num("session_idle_minutes", t("settings.session.idle", "Idle timeout (minutes)"))}
                {num("session_max_hours", t("settings.session.max", "Maximum session duration (hours)"))}
              </div>
            </Card>
            <Card>
              <div className="flex items-start justify-between gap-4">
                <div>
                  <CardTitle>{t("settings.session.remember", "Keep me signed in")}</CardTitle>
                  <CardDescription>
                    {t(
                      "settings.session.remember_hint",
                      "Offer the option on the sign-in page: the session then survives a browser restart.",
                    )}
                  </CardDescription>
                </div>
                <TogglePill
                  checked={remember}
                  onCheckedChange={locked ? undefined : setRemember}
                  label={t("settings.session.remember", "Keep me signed in")}
                />
              </div>
              {remember && (
                <div className="mt-4 space-y-4">
                  {num(
                    "remember_me_idle_days",
                    t("settings.session.remember_idle", "Kept signed in: idle timeout (days)"),
                    t("settings.session.remember_idle_hint", "The session ends after this many days without use."),
                  )}
                  {num(
                    "remember_me_max_days",
                    t("settings.session.remember_max", "Kept signed in: maximum duration (days)"),
                    t("settings.session.remember_max_hint", "30 at most is advised (NIST SP 800-63B, AAL1). 1 to 365."),
                  )}
                </div>
              )}
            </Card>
            <Card>
              <CardTitle>{t("settings.session.offline", "Apps that stay signed in")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.session.offline_hint",
                  "Offline sessions (scope offline_access) keep a mobile or desktop app signed in without a browser.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num(
                  "offline_session_idle_days",
                  t("settings.session.offline_idle", "Offline session: idle timeout (days)"),
                  t(
                    "settings.session.offline_idle_hint",
                    "The session ends after this many days without a refresh. 1 to 3650.",
                  ),
                )}
                {num(
                  "offline_session_max_days",
                  t("settings.session.offline_max", "Offline session: maximum duration (days)"),
                  t(
                    "settings.session.offline_max_hint",
                    "Whatever the use, the app must sign in again after this long. 1 to 3650.",
                  ),
                )}
              </div>
            </Card>
            <Card>
              <CardTitle>{t("settings.session.device", "Devices without a browser")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.session.device_hint",
                  "For a TV, a command line or a connected object that shows a code to type on a phone. Only applications allowed the device code grant.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {num(
                  "device_code_lifetime_seconds",
                  t("settings.session.device_lifetime", "Code lifetime (seconds)"),
                  t(
                    "settings.session.device_lifetime_hint",
                    "How long the user has to type the code and sign in. 60 to 3600.",
                  ),
                )}
                {num(
                  "device_poll_interval_seconds",
                  t("settings.session.device_interval", "Polling interval (seconds)"),
                  t(
                    "settings.session.device_interval_hint",
                    "How often the device may ask whether it is signed in; a faster device is told to slow down. 1 to 60.",
                  ),
                )}
              </div>
            </Card>
          </>
        )}

        {section === "email" && (
          <>
            <Card>
              <CardTitle>{t("settings.notifications.title", "Notifications")}</CardTitle>
              <CardDescription>
                {t("settings.notifications.description", "Security e-mails sent to users of this realm.")}
              </CardDescription>
              <div className="mt-4 space-y-3">
                {!settings.email_enabled && (
                  <Banner tone="warning">
                    {t(
                      "settings.notifications.no_smtp",
                      "E-mail is not configured on the server (SMTP_HOST): nothing can be sent until it is.",
                    )}
                  </Banner>
                )}
                <Toggle
                  label={t("settings.notifications.alerts", "Security alerts")}
                  hint={t("settings.notifications.alerts_hint", "Password changed, new factor, new device...")}
                  checked={notif}
                  onChange={setNotif}
                  locked={locked}
                />
                <Toggle
                  label={t("settings.notifications.suspicious", "Suspicious sign-in alerts")}
                  hint={t("settings.notifications.suspicious_hint", "Sign-in from an unusual place or device.")}
                  checked={suspicious}
                  onChange={setSuspicious}
                  locked={locked}
                />
              </div>
            </Card>
            <Card>
              <CardTitle>{t("settings.mail.title", "E-mail sender")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.mail.description",
                  "How the e-mails of this realm appear in the inbox. Empty fields keep the server's default sender.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                {mailField(
                  "mail_from_name",
                  t("settings.mail.from_name", "Sender name"),
                  t("settings.mail.from_name_hint", 'Shown as the sender, for example "Acme Support".'),
                  { placeholder: t("common.example", "e.g. {value}", { value: "Acme Support" }) },
                )}
                {mailField(
                  "mail_from_address",
                  t("settings.mail.from_address", "Sender address"),
                  t(
                    "settings.mail.from_address_hint",
                    "The mail server must allow it (SPF/DKIM of its domain), or e-mails are rejected or land in spam.",
                  ),
                  {
                    type: "email",
                    placeholder: t("common.example", "e.g. {value}", { value: "no-reply@acme.example" }),
                  },
                )}
                {mailField(
                  "mail_reply_to",
                  t("settings.mail.reply_to", "Reply-to address"),
                  t("settings.mail.reply_to_hint", "Where replies go. Without it, replies go to the sender address."),
                  {
                    type: "email",
                    placeholder: t("common.example", "e.g. {value}", { value: "support@acme.example" }),
                  },
                )}
                {mailField(
                  "mail_logo_url",
                  t("settings.mail.logo", "Header image"),
                  t(
                    "settings.mail.logo_hint",
                    "An https:// address of a square image (shown at 28 px), in place of the product initial.",
                  ),
                  {
                    type: "url",
                    placeholder: t("common.example", "e.g. {value}", { value: "https://acme.example/logo.png" }),
                  },
                )}
                {logoOk && (
                  // eslint-disable-next-line @next/next/no-img-element -- an arbitrary external address typed by the admin
                  <img
                    src={mail.mail_logo_url.trim()}
                    alt=""
                    width={28}
                    height={28}
                    className="size-7 rounded-md border border-border"
                  />
                )}
              </div>
            </Card>
            <Card className="lg:col-span-2">
              <CardTitle>{t("settings.test.title", "Send a test e-mail")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.test.description",
                  "Checks the server's SMTP settings end to end, with the saved sender of this realm.",
                )}
              </CardDescription>
              <form
                className="mt-4 flex flex-wrap items-end gap-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  await testMail.run(() => sendTestEmail(realm, to.trim()), {
                    success: t("settings.test.sent", "Test e-mail sent to {to}", { to: to.trim() }),
                    refresh: false,
                  });
                }}
              >
                <Field label={t("settings.test.recipient", "Recipient")} htmlFor="s-to" className="w-72">
                  <Input
                    id="s-to"
                    placeholder={t("common.example", "e.g. {value}", { value: "ops@acme.example" })}
                    type="email"
                    required
                    value={to}
                    onChange={(e) => setTo(e.target.value)}
                    disabled={!settings.email_enabled || locked}
                  />
                </Field>
                <Button
                  type="submit"
                  variant="secondary"
                  loading={testMail.pending}
                  disabled={!settings.email_enabled || locked || !to.trim()}
                >
                  {!testMail.pending && <Send className="size-3.5" />}
                  {t("settings.test.send", "Send test e-mail")}
                </Button>
              </form>
            </Card>
          </>
        )}

        {section === "audit" && (
          <>
            <Card>
              <CardTitle>{t("settings.audit.title", "Audit log retention")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.audit.description",
                  "Older entries are deleted by the daily purge. Keep them as long as your obligations require, no longer: they hold personal data.",
                )}
              </CardDescription>
              <div className="mt-4 space-y-4">
                <Field
                  label={t("settings.audit.keep", "Keep entries for")}
                  htmlFor="s-audit_log_retention_days"
                  hint={t(
                    "settings.audit.keep_hint",
                    "1 year by default. To keep a copy of what will be deleted, export it first from the Audit Log page.",
                  )}
                  error={error?.field === "audit_log_retention_days" ? error.message : undefined}
                >
                  <NativeSelect
                    id="s-audit_log_retention_days"
                    value={form.audit_log_retention_days}
                    onChange={(e) => setForm((f) => ({ ...f, audit_log_retention_days: e.target.value }))}
                    aria-invalid={error?.field === "audit_log_retention_days" || undefined}
                    wrapperClassName="max-w-xs"
                  >
                    {auditRetentionChoices(settings.audit_log_retention_days).map((d) => (
                      <option key={d} value={String(d)}>
                        {auditPeriod(d)}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
                {auditShortened && (
                  <Banner tone="warning">
                    {t(
                      "settings.audit.shorter",
                      "Once saved, entries older than the new retention ({period}) are deleted for good at the next daily purge, within a day.",
                      { period: auditPeriod(auditDays) },
                    )}
                  </Banner>
                )}
              </div>
            </Card>
            <Card>
              <CardTitle>{t("settings.webhooks.title", "Webhook messages")}</CardTitle>
              <CardDescription>
                {t(
                  "settings.webhooks.description",
                  "The entries of this realm in Discord, Slack and Teams (Audit Log > Webhooks).",
                )}
              </CardDescription>
              <div className="mt-4 space-y-3">
                <Field
                  label={t("settings.webhooks.image", "Image")}
                  htmlFor="s-webhook_image_url"
                  optional
                  hint={t(
                    "settings.webhooks.image_hint",
                    "A square https:// image. Avatar in Discord, image in Slack and Teams.",
                  )}
                  error={error?.field === "webhook_image_url" ? error.message : undefined}
                >
                  <Input
                    id="s-webhook_image_url"
                    type="url"
                    value={webhookImage}
                    onChange={(e) => setWebhookImage(e.target.value)}
                    placeholder={t("common.example", "e.g. {value}", { value: "https://acme.example/logo.png" })}
                    aria-invalid={error?.field === "webhook_image_url" || undefined}
                  />
                </Field>
                {webhookImageOk && (
                  // eslint-disable-next-line @next/next/no-img-element -- an arbitrary external address typed by the admin
                  <img
                    src={webhookImage.trim()}
                    alt=""
                    width={40}
                    height={40}
                    className="size-10 rounded-md border border-border"
                  />
                )}
              </div>
            </Card>
          </>
        )}
      </fieldset>
      {/* The save bar floats at the bottom of the window while something is
          changed (or being saved): the button is in reach wherever the page is scrolled. */}
      {barMounted && (
        <div
          role="region"
          aria-label={t("settings.unsaved", "Unsaved changes")}
          data-state={showBar ? "open" : "closed"}
          className="fill-mode-forwards motion-reduce:animate-none data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:slide-out-to-bottom-4 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:slide-in-from-bottom-4 fixed bottom-6 left-1/2 z-40 flex w-max max-w-[calc(100%-2rem)] -translate-x-1/2 items-center gap-4 rounded-xl border border-border-strong bg-surface-alt py-2.5 pr-3 pl-5 shadow-[inset_0_1px_0_rgb(255_255_255/0.05),0_1px_2px_rgb(0_0_0/0.1),0_10px_24px_-10px_rgb(0_0_0/0.3)] duration-200"
        >
          <span className="text-[13px] font-medium text-warning">{t("settings.unsaved", "Unsaved changes")}</span>
          <Button
            loading={pending}
            disabled={locked || pending || !dirty}
            onClick={async () => {
              setError(null);
              const r = await run(() => updateSettings(realm, patch), {
                quiet: true,
                success: t("settings.saved", "Settings saved"),
              });
              if (!r.ok) setError({ field: r.field, message: r.message });
              else setAlerts((a) => ({ ...a, secret: null })); // saved: never shown again
            }}
          >
            {pending ? t("common.saving", "Saving…") : t("settings.save", "Save changes")}
          </Button>
        </div>
      )}
      {/* Never changed (no date): no "Last change —" line. */}
      {formatDateTime(settings.updated_at, uiLocale) !== "—" && (
        <div className="flex items-center">
          <span className="ml-auto text-[12px] text-text-muted">
            {settings.updated_by
              ? t("settings.last_change_by", "Last change {when} by {who}", {
                  when: formatDateTime(settings.updated_at, uiLocale),
                  who: settings.updated_by,
                })
              : t("settings.last_change", "Last change {when}", {
                  when: formatDateTime(settings.updated_at, uiLocale),
                })}
          </span>
        </div>
      )}
    </div>
  );
}

function Toggle({
  label,
  hint,
  checked,
  onChange,
  locked,
}: {
  label: string;
  hint: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  locked: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-lg border border-border px-4 py-3">
      <div>
        <p className="text-[14px] font-medium">{label}</p>
        <p className="text-[12px] text-text-muted">{hint}</p>
      </div>
      <TogglePill checked={checked} onCheckedChange={locked ? undefined : onChange} label={label} />
    </div>
  );
}

/** The realm's required actions at sign-in: a confirmed address, profile fields. */
function RequiredAtSignInCard({
  verifiedEmail,
  setVerifiedEmail,
  emailLocked,
  profileFields,
  setProfileFields,
  locked,
  error,
}: Readonly<{
  verifiedEmail: boolean;
  setVerifiedEmail: (v: boolean) => void;
  emailLocked: boolean;
  profileFields: string[];
  setProfileFields: (v: string[]) => void;
  locked: boolean;
  error: FormError;
}>) {
  const { t } = useT();
  return (
    <Card>
      <CardTitle>{t("settings.actions.title", "Required at sign-in")}</CardTitle>
      <CardDescription>
        {t(
          "settings.actions.description",
          "What every user must have done before an application accepts them. Users already signed in are asked at their next refresh.",
        )}
      </CardDescription>
      <div className="mt-4 space-y-4">
        <Toggle
          label={t("settings.actions.verified_email", "A confirmed e-mail address")}
          hint={t(
            "settings.actions.verified_email_hint",
            "Users open a link sent to their address, once. Needs e-mail.",
          )}
          checked={verifiedEmail}
          onChange={setVerifiedEmail}
          locked={emailLocked}
        />
        <Field
          label={t("settings.actions.profile", "Profile fields")}
          hint={t("settings.actions.profile_hint", "Users who miss one fill it themselves.")}
          error={error?.field === "required_profile_fields" ? error.message : undefined}
        >
          <ChipSelect
            label={t("settings.actions.profile", "Profile fields")}
            options={[
              { id: "given_name", name: t("users.field.given_name", "First name") },
              { id: "family_name", name: t("users.field.family_name", "Last name") },
            ]}
            value={profileFields}
            onChange={setProfileFields}
            disabled={locked}
          />
        </Field>
      </div>
    </Card>
  );
}

type FormError = { field?: string; message: string } | null;

/** Administrator alerts (master realm): the form keeps the values, for "Save changes". */
function AlertsCard({
  settings,
  alerts,
  setAlerts,
  error,
}: Readonly<{
  settings: Settings;
  alerts: AlertsForm;
  setAlerts: React.Dispatch<React.SetStateAction<AlertsForm>>;
  error: FormError;
}>) {
  const { t } = useT();
  const { secret } = alerts;
  const format = WEBHOOK_FORMATS[alerts.format];
  const set = (v: Partial<AlertsForm>) => setAlerts((a) => ({ ...a, ...v }));
  return (
    <Card className="lg:col-span-2">
      <CardTitle>{t("settings.alerts.title", "Administrator alerts")}</CardTitle>
      <CardDescription>
        {t(
          "settings.alerts.description",
          "Told when something is about to break (expiring certificate, failed key rotation, e-mails not leaving, locked administrator, key manager down). At most once a day per alert; always in the server log.",
        )}
      </CardDescription>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Field
          label={t("settings.alerts.emails", "Recipients")}
          htmlFor="s-alert_emails"
          optional
          hint={
            settings.email_enabled
              ? t(
                  "settings.alerts.emails_hint",
                  "One address per line, at most 20. When e-mails do not leave, only the webhook can tell.",
                )
              : t(
                  "settings.alerts.emails_no_smtp",
                  "E-mail is not configured on the server (SMTP_HOST): use the webhook.",
                )
          }
          error={error?.field === "alert_emails" ? error.message : undefined}
        >
          <Textarea
            id="s-alert_emails"
            rows={4}
            value={alerts.emails}
            placeholder="ops@acme.example"
            onChange={(e) => set({ emails: e.target.value })}
            disabled={!settings.email_enabled && !alerts.emails.trim()}
            aria-invalid={error?.field === "alert_emails" || undefined}
          />
        </Field>
        <div className="space-y-4">
          <Field
            label={t("settings.alerts.format", "Webhook format")}
            htmlFor="s-alert_webhook_format"
            error={error?.field === "alert_webhook_format" ? error.message : undefined}
          >
            {/* The secret field shows for a signed format only: what was typed in it goes with it. */}
            <WebhookFormatSelect
              id="s-alert_webhook_format"
              value={alerts.format}
              onChange={(v) => set({ format: v, secret: null })}
            />
          </Field>
          <Field
            label={t("settings.alerts.webhook", "Webhook URL")}
            htmlFor="s-alert_webhook_url"
            optional
            hint={t("settings.alerts.webhook_hint", "Each alert is posted to it.")}
            error={error?.field === "alert_webhook_url" ? error.message : undefined}
          >
            <Input
              id="s-alert_webhook_url"
              type="url"
              value={alerts.url}
              placeholder={t("common.example", "e.g. {value}", { value: format.example })}
              onChange={(e) => set({ url: e.target.value })}
              aria-invalid={error?.field === "alert_webhook_url" || undefined}
            />
          </Field>
          {format.signed && (
            <Field
              label={t("settings.alerts.secret", "Signing secret")}
              htmlFor="s-alert_webhook_secret"
              optional
              hint={
                secret === "" && settings.alert_webhook_secret_set
                  ? t("settings.alerts.secret_removed", "Saving removes the secret: the posts are no longer signed.")
                  : t("settings.alerts.secret_hint", "16 to 256 characters, shown once: copy it to the receiver.")
              }
              error={error?.field === "alert_webhook_secret" ? error.message : undefined}
            >
              <div className="flex gap-2">
                <Input
                  id="s-alert_webhook_secret"
                  className="font-mono"
                  autoComplete="off"
                  spellCheck={false}
                  value={secret ?? ""}
                  placeholder={
                    settings.alert_webhook_secret_set && secret === null
                      ? t("settings.alerts.secret_set", "A secret is set: type a new one to replace it")
                      : undefined
                  }
                  onChange={(e) => set({ secret: e.target.value === "" ? null : e.target.value })}
                  aria-invalid={error?.field === "alert_webhook_secret" || undefined}
                />
                <Button type="button" variant="secondary" onClick={() => set({ secret: newWebhookSecret() })}>
                  {t("settings.alerts.generate", "Generate")}
                </Button>
                {secret && <CopyButton value={secret} />}
              </div>
            </Field>
          )}
          {format.signed && settings.alert_webhook_secret_set && (
            <Button type="button" variant="ghost" onClick={() => set({ secret: secret === "" ? null : "" })}>
              {secret === ""
                ? t("settings.alerts.keep_secret", "Keep the secret")
                : t("settings.alerts.remove_secret", "Remove the secret")}
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}
