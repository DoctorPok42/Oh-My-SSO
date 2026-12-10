package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type User struct {
	ent.Schema
}

type UserStatus string

const (
	UserActive    UserStatus = "active"
	UserInactive  UserStatus = "inactive"
	UserSuspended UserStatus = "suspended"
)

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("username").NotEmpty(),
		field.String("password_hash").Optional(),
		// password_changed_at: when password_hash last got a new password (not
		// a rehash of the same one). The realm's password expiry counts from it.
		field.Time("password_changed_at").Default(func() time.Time { return time.Now() }),
		// password_history: hashes of the previous passwords, newest first,
		// only as many as the realm's password_history_count needs.
		field.JSON("password_history", []string{}).Optional(),
		// must_change_password: the required action update_password, asked by
		// an administrator. Cleared when the password changes.
		field.Bool("must_change_password").Default(false),
		// required_actions: what an administrator requires of this account
		// beyond the realm's rules (domain.RequiredAction), update_password
		// excepted. It stays: an action is pending while it is not satisfied.
		field.JSON("required_actions", []string{}).Optional(),
		field.String("email").NotEmpty(),
		// email_verified_at: when the account proved it reads this address (a
		// link e-mailed to it was used), or an administrator said so. Cleared
		// whenever the address changes. The OIDC claim email_verified.
		field.Time("email_verified_at").Optional().Nillable(),
		// pending_email: the address the user asked to switch to (account
		// console), waiting for the link e-mailed to it. email only changes
		// when that link is used: an application that matches accounts by
		// address never sees an unproven one. Cleared when email changes.
		field.String("pending_email").Optional(),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),
		field.Time("deleted_at").Optional().Nillable(),
		field.String("status").GoType(UserStatus("")).Default(string(UserActive)),
		field.Time("last_login_at").Optional().Nillable(),
		field.JSON("profile", map[string]interface{}{}).Optional(),

		field.Int("failed_login_count").Default(0),
		field.Time("last_failed_login_at").Optional().Nillable(),
		field.Time("locked_until").Optional().Nillable(),
		// Locks in a row, for the progressive lockout: each new lock within
		// 24 h of the previous one lasts twice as long (capped at 24 h).
		// Back to 0 after a successful login, an unlock or a password reset.
		field.Int("lockout_count").Default(0),
		field.Time("last_locked_at").Optional().Nillable(),
		// When the account is deleted for good, at the user's request
		// (account console, GDPR article 17); nil: not asked. Until then
		// applications refuse it, and the user may cancel.
		field.Time("deletion_scheduled_at").Optional().Nillable(),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("users").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),

		edge.To("roles", Role.Type),
		edge.To("groups", Group.Type),

		edge.To("sessions", Session.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("mfa_methods", MfaMethod.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("mfa_backup_codes", MfaBackupCode.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("password_reset_tokens", PasswordResetToken.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("known_accounts", KnownAccount.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("trusted_devices", TrustedDevice.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("consents", Consent.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("federated_identities", FederatedIdentity.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("email_outbox", EmailOutbox.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("email_verification_tokens", EmailVerificationToken.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("data_exports", DataExport.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("device_authorizations", DeviceAuthorization.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
	}
}

func (User) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("realm_id", "username").Unique(),
		index.Fields("realm_id", "email").Unique(),
		// The hourly list of the accounts due for deletion.
		index.Fields("deletion_scheduled_at"),
	}
}
