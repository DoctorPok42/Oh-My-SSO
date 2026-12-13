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

type IdentityProvider struct {
	ent.Schema
}

type IdentityProviderProtocol string

const (
	IdentityProviderOIDC  IdentityProviderProtocol = "oidc"
	IdentityProviderSAML2 IdentityProviderProtocol = "saml2"
)

// IdentityProviderKind: which provider an OIDC one is. A generic one is
// found by discovery at its issuer; the others need their own handling.
type IdentityProviderKind string

const (
	IdentityProviderKindOIDC   IdentityProviderKind = "oidc"
	IdentityProviderKindGitHub IdentityProviderKind = "github" // OAuth 2, no ID token
	IdentityProviderKindEntra  IdentityProviderKind = "entra"  // multi-tenant: one issuer per tenant
)

type IdentityProviderStatus string

const (
	IdentityProviderActive   IdentityProviderStatus = "active"
	IdentityProviderInactive IdentityProviderStatus = "inactive"
)

type IdentityProviderManagedBy string

const (
	IdentityProviderManagedByUI     IdentityProviderManagedBy = "ui"
	IdentityProviderManagedByConfig IdentityProviderManagedBy = "config"
)

func (IdentityProvider) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("managed_by").GoType(IdentityProviderManagedBy("")).Default(string(IdentityProviderManagedByUI)),
		// alias: the slug in the sign-in URLs (/r/<realm>/federation/<alias>/...)
		// and the redirect URI registered at the provider. Never changes.
		field.String("alias").NotEmpty().Immutable(),
		field.String("name").NotEmpty(), // shown on the sign-in button
		field.String("protocol").GoType(IdentityProviderProtocol("")).Immutable(),
		field.String("kind").GoType(IdentityProviderKind("")).Default(string(IdentityProviderKindOIDC)).Immutable(),
		field.String("status").GoType(IdentityProviderStatus("")).Default(string(IdentityProviderActive)),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),

		field.String("issuer_url").Optional(),
		field.String("client_id").Optional(),
		// sealed_client_secret: the client secret, encrypted (envelope) and
		// bound to the provider id. The provider needs it in clear to be called.
		field.String("sealed_client_secret").Optional().Sensitive(),
		field.String("authorization_endpoint").Optional(),
		field.String("token_endpoint").Optional(),
		field.String("userinfo_endpoint").Optional(),
		field.String("jwks_uri").Optional(),
		field.JSON("scopes_requested", []string{}).Optional(),

		field.String("idp_entity_id").Optional(),
		field.String("idp_sso_url").Optional(),
		field.Text("idp_certificate").Optional(),

		field.JSON("attribute_mapping", map[string]interface{}{}).Optional(),
		field.Bool("auto_provisioning").Default(false),
		field.JSON("default_roles", []string{}).Optional(),
		field.JSON("default_groups", []string{}).Optional(),
		// trust_email: the provider's e-mail addresses are verified, even when
		// it does not say so (an Entra ID or Google Workspace tenant).
		field.Bool("trust_email").Default(false),
		// link_by_email: a first sign-in links to the existing account that
		// has the same (verified) e-mail address, instead of being refused.
		field.Bool("link_by_email").Default(false),
		// allowed_domains: e-mail domains accepted to link or create an
		// account; empty: any.
		field.JSON("allowed_domains", []string{}).Optional(),
		// allowed_tenants: the Entra ID tenant ids (tid) accepted; empty: any.
		field.JSON("allowed_tenants", []string{}).Optional(),
		// redirect_by_default: the sign-in page sends the browser straight
		// to this provider. At most one per realm.
		field.Bool("redirect_by_default").Default(false),
	}
}

func (IdentityProvider) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("identity_providers").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),

		edge.To("federated_identities", FederatedIdentity.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
	}
}

func (IdentityProvider) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("realm_id", "name").Unique(),
		index.Fields("realm_id", "alias").Unique(),
	}
}
