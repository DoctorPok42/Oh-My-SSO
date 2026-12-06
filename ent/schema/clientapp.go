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

type ClientApp struct {
	ent.Schema
}

type ClientAppProtocol string

const (
	ClientAppProtocolOIDC  ClientAppProtocol = "oidc"
	ClientAppProtocolSAML2 ClientAppProtocol = "saml2"
)

type ClientAppStatus string

const (
	ClientAppActive    ClientAppStatus = "active"
	ClientAppInactive  ClientAppStatus = "inactive"
	ClientAppSuspended ClientAppStatus = "suspended"
)

type ClientAppManagedBy string

const (
	ClientAppManagedByUI     ClientAppManagedBy = "ui"
	ClientAppManagedByConfig ClientAppManagedBy = "config"
)

type ClientAppType string

const (
	ClientAppTypeConfidential ClientAppType = "confidential"
	ClientAppTypePublic       ClientAppType = "public"
)

// ClientAppSubjectType decides which subject identifier a client receives
// (OIDC Core §8). "public": the same value for every client (User.ID).
// "pairwise": a different, non-correlatable value per sector.
type ClientAppSubjectType string

// ACSEndpoint is an indexed AssertionConsumerService (HTTP-POST) of a SAML
// service provider, as its metadata numbers it.
type ACSEndpoint struct {
	Index int    `json:"index"`
	URL   string `json:"url"`
}

const (
	ClientAppSubjectPublic   ClientAppSubjectType = "public"
	ClientAppSubjectPairwise ClientAppSubjectType = "pairwise"
)

// ClientAppMFAPolicy decides whether this client requires a second factor.
// Policies combine (realm, client, roles): the strictest one wins, so a
// client can make MFA mandatory but never relax a realm or role requirement.
type ClientAppMFAPolicy string

const (
	// ClientAppMFAInherit: the client adds no requirement of its own.
	ClientAppMFAInherit ClientAppMFAPolicy = "inherit"
	// ClientAppMFARequired: a session needs a verified second factor to get
	// an assertion for this client.
	ClientAppMFARequired ClientAppMFAPolicy = "required"
)

func (ClientApp) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("managed_by").GoType(ClientAppManagedBy("")).Default(string(ClientAppManagedByUI)),
		field.String("name").NotEmpty(),
		field.String("protocol").NotEmpty().GoType(ClientAppProtocol("")).Immutable(),
		field.String("status").GoType(ClientAppStatus("")).Default(string(ClientAppActive)),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),
		field.Time("deleted_at").Optional(),
		field.String("owner_admin_id").Optional(),

		field.String("client_id").Optional(),
		field.String("client_secret_hash").Optional(),
		field.String("client_type").GoType(ClientAppType("")).Optional(),
		field.JSON("redirect_uris", []string{}).Optional(),
		field.JSON("post_logout_redirect_uris", []string{}).Optional(),
		// Browser origins (scheme://host[:port]) allowed to read this
		// client's responses cross-origin (CORS). Empty: the origins of
		// its redirect URIs.
		field.JSON("web_origins", []string{}).Optional(),
		// OIDC Back-Channel Logout 1.0: where the IdP POSTs a logout token
		// when a session the client took part in ends. "": not told.
		field.String("backchannel_logout_uri").Optional(),
		// OIDC Front-Channel Logout 1.0: the page the browser loads in an
		// iframe when the user signs out in it. "": not told.
		field.String("frontchannel_logout_uri").Optional(),
		field.JSON("allowed_grant_types", []string{}).Optional(),
		field.JSON("allowed_scopes", []string{}).Optional(),
		field.String("token_endpoint_auth_method").Optional(),
		// private_key_jwt (RFC 7523): the client's public keys as a JWKS
		// document, or the https URL it publishes them at. One of the two.
		field.Text("jwks").Optional(),
		field.String("jwks_uri").Optional(),
		field.String("id_token_signed_alg").Optional(),
		field.Int("access_token_ttl").Default(300),
		field.Int("refresh_token_ttl").Default(2592000),
		// Seconds during which a refresh token already exchanged still works
		// once more instead of revoking its family (lost response). 0: never.
		field.Int("refresh_token_reuse_interval").Default(0),
		field.Int("id_token_ttl").Default(3600),
		field.Bool("require_pkce").Default(true),
		// /authorize only through a pushed authorization request (RFC 9126).
		// The realm setting of the same name requires it of every client.
		field.Bool("require_par").Default(false),
		// Every token request must carry a DPoP proof (RFC 9449, section 5.2:
		// dpop_bound_access_tokens): the client only gets sender-constrained tokens.
		field.Bool("dpop_bound_access_tokens").Default(false),

		field.String("entity_id").Optional(),
		// acs_url is the default ACS; acs_endpoints the indexed ones an
		// AuthnRequest may name (it may repeat acs_url).
		field.String("acs_url").Optional(),
		field.JSON("acs_endpoints", []ACSEndpoint{}).Optional(),
		field.String("slo_url").Optional(),
		field.JSON("client_certificates", []map[string]interface{}{}).Optional(),
		// PEM certificate (RSA) of the service provider's encryption key.
		// "": assertions are sent in clear (inside TLS).
		field.Text("encryption_certificate").Optional(),
		field.String("name_id_format").Optional(),
		field.Bool("want_assertion_signed").Default(true),
		field.Bool("want_response_signed").Default(false),
		field.String("default_relay_state").Optional(),
		// The IdP may send unsolicited responses to the default ACS
		// (/saml/idp-init), and the account console's portal lists it.
		field.Bool("idp_initiated_sso").Default(false),

		field.JSON("attribute_mappings", map[string]interface{}{}).Optional(),
		field.Bool("require_consent").Default(false),
		field.String("metadata_url").Optional(),
		// SAML: true, the periodic refresh of metadata_url applies what the
		// provider published; false, it only keeps it in metadata_pending
		// until an administrator applies or discards it.
		field.Bool("metadata_auto_apply").Default(true),
		// Last attempt (the claim that keeps two instances from fetching at
		// once), last success, and the last error ("" when it worked).
		field.Time("metadata_checked_at").Optional().Nillable(),
		field.Time("metadata_refreshed_at").Optional().Nillable(),
		field.Text("metadata_error").Optional(),
		// The metadata document fetched but not applied yet (manual review).
		field.Text("metadata_pending").Optional(),

		// Changing either value changes every subject this client receives.
		field.String("subject_type").GoType(ClientAppSubjectType("")).Default(string(ClientAppSubjectPublic)),
		// Clients sharing a sector identifier receive the same pairwise
		// subject. Empty means "this client alone" (ClientApp.ID is used).
		field.String("sector_identifier").Optional(),

		field.Int("session_idle_minutes").Optional().Nillable().Positive(),
		field.Int("session_max_minutes").Optional().Nillable().Positive(),

		field.String("mfa_policy").GoType(ClientAppMFAPolicy("")).Default(string(ClientAppMFAInherit)),
		// Methods that satisfy an MFA requirement for this client ("totp",
		// "passkey", "webauthn", "backup_codes"). Empty means any method.
		field.JSON("mfa_allowed_methods", []string{}).Optional(),
	}
}

func (ClientApp) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("client_apps").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),

		edge.From("roles", Role.Type).
			Ref("client_apps").
			Through("client_roles", ClientRole.Type),
		edge.From("groups", Group.Type).
			Ref("client_apps").
			Through("client_groups", ClientGroup.Type),
		edge.To("client_scopes", ClientScope.Type).
			Through("client_scope_mappings", ClientScopeMapping.Type),
		// Roles held by the client's own service account (client_credentials
		// grant). Not to be confused with "roles": who may sign in to it.
		edge.To("service_roles", Role.Type),

		edge.To("tokens", Token.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("consents", Consent.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
		edge.To("device_authorizations", DeviceAuthorization.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
	}
}

func (ClientApp) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("realm_id", "client_id").Unique(),
		index.Fields("realm_id", "entity_id").Unique(),
	}
}
