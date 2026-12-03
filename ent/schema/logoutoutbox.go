package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// LogoutOutbox is the outbox of the back-channel logouts (OIDC Back-Channel
// Logout 1.0): one row per (ended session, OIDC client that took part in
// it and has a backchannel_logout_uri). The revocation writes the row, in
// its own transaction, whichever server revokes (idp or idp-admin); the
// idp servers deliver it (service.BackChannelLogoutService), try again
// later when the client does not answer, and delete it once delivered or
// given up (24 h). A restart or an unreachable client loses nothing.
//
// No edge on purpose: the row must outlive the session and the account it
// is about (an account deletion signs its user out of the applications),
// and it is gone within a day.
type LogoutOutbox struct {
	ent.Schema
}

func (LogoutOutbox) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "logout_outbox"}}
}

func (LogoutOutbox) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("client_ref_id").NotEmpty().Immutable(),
		// The "sid" and "sub" of the logout token: what the client got in
		// its id_token.
		field.String("session_id").NotEmpty().Immutable(),
		field.String("subject").NotEmpty().Immutable(),
		field.Int("attempts").Default(0),
		field.Time("next_attempt_at"),
		// Given up after this (24 h after the session ended).
		field.Time("deadline").Immutable(),
		// A server holds the row until then while it sends it; another one
		// takes it over afterwards (the first one died).
		field.Time("locked_until").Optional().Nillable(),
		// claim: the server's mark when it takes the row (see Claim).
		field.String("claim").Optional(),
		field.String("last_error").Optional(),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
	}
}

func (LogoutOutbox) Indexes() []ent.Index {
	return []ent.Index{
		// The workers' query: the rows that are due.
		index.Fields("next_attempt_at"),
		// A session ends once: a second revocation pass adds nothing.
		index.Fields("session_id", "client_ref_id").Unique(),
	}
}
