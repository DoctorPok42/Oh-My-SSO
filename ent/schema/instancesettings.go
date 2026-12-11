package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

type InstanceSettings struct {
	ent.Schema
}

type InstanceSettingsManagedBy string

const (
	InstanceSettingsManagedByUI     InstanceSettingsManagedBy = "ui"
	InstanceSettingsManagedByConfig InstanceSettingsManagedBy = "config"
)

func (InstanceSettings) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("managed_by").GoType(InstanceSettingsManagedBy("")).Default(string(InstanceSettingsManagedByUI)),
		field.Int("min_password_length").Default(12),
		// 0: passwords never expire.
		field.Int("password_expiry_days").Default(0),
		// A new password must differ from the last N ones (the current one
		// included); 0: off. 5 by default.
		field.Int("password_history_count").Default(5),
		// On by default; it sends a 5-character hash prefix to Have I Been Pwned.
		field.Bool("password_breach_check_enabled").Default(true),
		// Users may ask for their account to be deleted (account console,
		// GDPR article 17). Off by default: in an organization, accounts
		// usually belong to the employer. Never in the master realm.
		field.Bool("account_deletion_enabled").Default(false),
		// Users may change their e-mail address (account console), once the
		// new one is confirmed. Off by default: an application that matches
		// accounts by address (SAML NameID emailAddress, the email claim
		// instead of sub) would see a new user.
		field.Bool("email_change_allowed").Default(false),
		// Required actions at sign-in (service.RequiredActionService): no
		// application until the user has confirmed their address, or filled
		// these profile fields (domain.RequirableProfileFields).
		field.Bool("require_verified_email").Default(false),
		field.JSON("required_profile_fields", []string{}).Optional(),
		field.Int("session_idle_minutes").Default(10),
		field.Int("session_max_hours").Default(8),
		// "Keep me signed in" on the sign-in page. A remembered session
		// lasts remember_me_max_days at most and ends after
		// remember_me_idle_days without use. Off in the master realm (set
		// by its bootstrap and by the migration that added these columns).
		field.Bool("remember_me_enabled").Default(true),
		field.Int("remember_me_idle_days").Default(7),
		field.Int("remember_me_max_days").Default(30),
		// Offline sessions (scope offline_access): they end after
		// offline_session_idle_days without a refresh, and
		// offline_session_max_days after their creation at the latest.
		field.Int("offline_session_idle_days").Default(30),
		field.Int("offline_session_max_days").Default(365),
		field.Int("lockout_threshold").Default(5),
		field.Int("lockout_duration_minutes").Default(15),
		field.JSON("ip_allowlist", []string{}).Optional(),
		field.Bool("mfa_required_globally").Default(false),
		// Every OIDC client of the realm must push its authorization requests
		// (RFC 9126), whatever its own require_par.
		field.Bool("require_par").Default(false),
		// Device authorization grant (RFC 8628): how long a user code
		// works, and how often a device may poll /token.
		field.Int("device_code_lifetime_seconds").Default(600),
		field.Int("device_poll_interval_seconds").Default(5),
		field.Bool("notification_email_enabled").Default(false),
		// Grace period of a rotated signing key: how long the old public key
		// stays in the JWKS so tokens it signed can still be verified. Must
		// be longer than the longest token lifetime plus the JWKS cache time.
		field.Int("key_rotation_grace_hours").Default(24),
		// The jwt_signing key is rotated automatically once it is this old
		// (1 to 3650 days); 0 turns automatic rotation off.
		field.Int("key_rotation_interval_days").Default(90),
		// Held by the instance that is rotating the key, so that only one
		// does it (see InstanceSettingsRepository.ClaimKeyRotation). Past
		// value or nil: free.
		field.Time("key_rotation_claimed_until").Optional().Nillable(),
		// How often (hours, 1 to 8760) the metadata of the realm's SAML clients
		// that have a metadata_url is fetched again; 0 turns the refresh off.
		field.Int("saml_metadata_refresh_hours").Default(24),
		// How long a second-factor verification counts as "recent" for
		// sensitive actions (step-up), e.g. rotating a signing key or
		// removing an MFA factor.
		field.Int("mfa_step_up_max_age_minutes").Default(10),
		// "Don't ask again on this device": after a second factor, the user
		// may skip it on that device for mfa_trusted_device_days (1 to 90),
		// when no policy requires MFA. Off in the master realm (bootstrap
		// and the migration that added these columns).
		field.Bool("mfa_trusted_device_enabled").Default(true),
		field.Int("mfa_trusted_device_days").Default(30),
		field.Int("password_reset_ttl_minutes").Default(30),
		// How long an invitation / activation link stays valid.
		field.Int("invite_ttl_hours").Default(4),
		field.Bool("suspicious_login_email_enabled").Default(false),
		// Language of the sign-in pages and e-mails when the user has not
		// chosen one (package i18n): "en", or a language with a translation
		// file.
		field.String("default_locale").Default("en"),
		// Sender of the realm's e-mails. Empty = the server's SMTP_FROM.
		// mail_from_address must be an address the SMTP server may send
		// from (SPF/DKIM); mail_logo_url is an https image shown in the
		// header of every e-mail.
		field.String("mail_from_name").Default(""),
		field.String("mail_from_address").Default(""),
		field.String("mail_reply_to").Default(""),
		field.String("mail_logo_url").Default(""),
		// An https image shown in the chat messages (Discord, Slack, Teams) of the
		// realm's webhooks. Empty: none.
		field.String("webhook_image_url").Default(""),
		// The most items one bulk action of the admin console may touch
		// (1 to 500). A larger selection is done in several passes, so a
		// mistake stays small.
		field.Int("bulk_limit").Default(100),
		// How long data that has ended is kept before it is deleted (7 to
		// 3650 days): sessions and tokens after they expired or were
		// revoked, used or expired reset / activation links, sign-in
		// attempts, accounts of "Pick an account" and trusted devices
		// unused for that long. 90 days: the history the suspicious
		// sign-in check looks at.
		field.Int("expired_data_retention_days").Default(90),
		// How long the entries of the audit log are kept before they are
		// deleted (30 to 3650 days); 0 keeps them forever. One year by
		// default (service.DefaultAuditLogRetentionDays).
		field.Int("audit_log_retention_days").Default(365),
		// Administrator alerts (service.AlertService), read in the master
		// realm only: the addresses they are e-mailed to, and a URL they are
		// posted to. Neither: alerts are only logged. The webhook's HMAC
		// secret is sealed (EnvelopeService); "": posts are not signed.
		field.JSON("alert_emails", []string{}).Optional(),
		field.String("alert_webhook_url").Default(""),
		field.String("alert_webhook_format").Default("json"), // domain.WebhookFormat
		field.Text("alert_webhook_secret_sealed").Optional().Sensitive(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),
		field.String("updated_by").Optional(),
	}
}

func (InstanceSettings) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("instance_settings").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),
	}
}
