package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// DeviceAuthorization is a device authorization request (RFC 8628): a
// device without a browser (a CLI, a TV) asked for tokens, and a user
// approves or denies it on another device with its user code. It lives
// until it expires (minutes); the purge removes it afterwards.
type DeviceAuthorization struct {
	ent.Schema
}

type DeviceAuthorizationStatus string

const (
	DeviceAuthorizationPending  DeviceAuthorizationStatus = "pending"
	DeviceAuthorizationApproved DeviceAuthorizationStatus = "approved"
	DeviceAuthorizationDenied   DeviceAuthorizationStatus = "denied"
)

func (DeviceAuthorization) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("client_ref_id").NotEmpty().Immutable(),
		// SHA-256 of the codes: a dump of the table cannot be replayed.
		field.String("device_code_hash").NotEmpty().Unique().Immutable().Sensitive(),
		field.String("user_code_hash").NotEmpty().Immutable().Sensitive(),
		field.JSON("scopes", []string{}).Optional(),
		field.String("status").GoType(DeviceAuthorizationStatus("")).Default(string(DeviceAuthorizationPending)),
		// The device's request: shown to the administrators while it waits.
		field.String("ip_address").Optional().Immutable(),
		field.String("user_agent").Optional().Immutable(),
		// Set by the approval: who, through which session, how.
		field.String("user_id").Optional().Nillable(),
		field.String("session_id").Optional(),
		field.String("subject").Optional(),
		field.Time("auth_time").Optional().Nillable(),
		field.JSON("amr", []string{}).Optional(),
		field.Time("expires_at").Immutable(),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
	}
}

func (DeviceAuthorization) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("device_authorizations").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),
		edge.From("client_app", ClientApp.Type).
			Ref("device_authorizations").
			Field("client_ref_id").
			Immutable().
			Unique().
			Required(),
		edge.From("user", User.Type).
			Ref("device_authorizations").
			Field("user_id").
			Unique(),
	}
}

func (DeviceAuthorization) Indexes() []ent.Index {
	return []ent.Index{
		// Also the list of a realm (realm_id leads): a few rows at most.
		index.Fields("realm_id", "user_code_hash").Unique(),
		index.Fields("expires_at"), // the purge
	}
}
