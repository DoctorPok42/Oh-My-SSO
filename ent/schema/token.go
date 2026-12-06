package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

type Token struct {
	ent.Schema
}

type TokenType string

const (
	TokenAccessToken  TokenType = "access_token"
	TokenRefreshToken TokenType = "refresh_token"
	TokenIDToken      TokenType = "id_token"
	TokenSAMLSession  TokenType = "saml_session"
)

func (Token) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		// Empty for a client_credentials token: a service account has no session.
		field.String("session_id").Optional().Immutable(),
		field.String("client_ref_id").NotEmpty().Immutable(),
		field.String("type").GoType(TokenType("")).Immutable(),
		field.String("jti").NotEmpty().Unique().Immutable(),
		field.Time("issued_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("expires_at").Immutable(),
		field.Bool("revoked").Default(false),
		field.JSON("scopes", []string{}).Optional(),
		// Audience: API resources (RFC 8707) by identifier. An access token's
		// "aud"; for a refresh token, every resource of the grant. Empty: the
		// token is for the client itself.
		field.JSON("audience", []string{}).Optional().Immutable(),

		field.String("token_hash").Optional().Unique().Immutable().Sensitive(),
		// FamilyID groups every token born from one authorization: the code
		// exchange and all the refreshes that follow. A replayed refresh token
		// revokes the whole family (RFC 9700, section 4.14).
		field.String("family_id").Optional().Immutable(),
		// UsedAt is set when a refresh token is exchanged for a new one
		// (rotation). Presenting it again is a replay.
		field.Time("used_at").Optional().Nillable(),

		field.String("subject").Optional().Immutable(),
		field.String("subject_format").Optional().Immutable(),
		// DPoPJKT: the SHA-256 thumbprint of the key the token is bound to
		// (RFC 9449). Empty: a bearer token.
		field.String("dpop_jkt").Optional().Immutable(),
	}
}

func (Token) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("session", Session.Type).
			Ref("tokens").
			Field("session_id").
			Immutable().
			Unique(),
		edge.From("client_app", ClientApp.Type).
			Ref("tokens").
			Field("client_ref_id").
			Immutable().
			Unique().
			Required(),
	}
}

func (Token) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("session_id", "revoked"),
		index.Fields("family_id"),
	}
}
