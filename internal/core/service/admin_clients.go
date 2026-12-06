package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
)

type ClientSummary struct {
	ID        string                   `json:"id"`
	Name      string                   `json:"name"`
	Protocol  domain.ClientAppProtocol `json:"protocol"`
	Status    domain.ClientAppStatus   `json:"status"`
	ManagedBy string                   `json:"managed_by"`
	ClientID  string                   `json:"client_id,omitempty"`
	EntityID  string                   `json:"entity_id,omitempty"`
	CreatedAt time.Time                `json:"created_at"`
}

// ClientScopeChoice: a client scope mapped to a client.
type ClientScopeChoice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Required bool   `json:"required"`
}

// CertificateView: a SAML certificate of a service provider.
type CertificateView struct {
	Fingerprint string     `json:"fingerprint"` // SHA-256, hex
	Subject     string     `json:"subject"`
	NotBefore   *time.Time `json:"not_before"` // admin window
	NotAfter    *time.Time `json:"not_after"`
	ExpiresAt   time.Time  `json:"expires_at"` // X.509 NotAfter
	Status      string     `json:"status"`     // active | pending | expired
}

// ClientView: the client drawer. The secret is never part of it.
type ClientView struct {
	ClientSummary
	RequireConsent bool                `json:"require_consent"`
	SubjectType    string              `json:"subject_type"`
	MFAPolicy      string              `json:"mfa_policy"`
	MFAMethods     []string            `json:"mfa_methods"`
	ClientScopes   []ClientScopeChoice `json:"client_scopes"`
	AllowedRoles   []NameRef           `json:"allowed_roles"`
	AllowedGroups  []NameRef           `json:"allowed_groups"`
	// ServiceRoles: the roles of the client's own service account
	// (client_credentials grant), not who may sign in to it.
	ServiceRoles []NameRef              `json:"service_roles"`
	OIDC         *ClientOIDCView        `json:"oidc,omitempty"`
	SAML         *ClientSAMLView        `json:"saml,omitempty"`
	Mappings     map[string]interface{} `json:"attribute_mappings"`
}

type ClientOIDCView struct {
	ClientType              string   `json:"client_type"` // confidential | public
	HasSecret               bool     `json:"has_secret"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	WebOrigins              []string `json:"web_origins"`             // CORS; empty: those of the redirect URIs
	BackchannelLogoutURI    string   `json:"backchannel_logout_uri"`  // "": not told
	FrontchannelLogoutURI   string   `json:"frontchannel_logout_uri"` // "": not told
	StandardScopes          []string `json:"standard_scopes"`         // openid, profile, email, offline_access
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	JWKS                    string   `json:"jwks"`     // private_key_jwt: public keys, or
	JWKSURI                 string   `json:"jwks_uri"` // the URL the client publishes them at
	RequirePKCE             bool     `json:"require_pkce"`
	RequirePAR              bool     `json:"require_par"`      // pushed authorization requests only (RFC 9126)
	AccessTokenTTL          int      `json:"access_token_ttl"` // seconds, 0 = default
	RefreshTokenTTL         int      `json:"refresh_token_ttl"`
	// Seconds during which an exchanged refresh token still works (0: never).
	RefreshTokenReuseInterval int `json:"refresh_token_reuse_interval"`
	IDTokenTTL                int `json:"id_token_ttl"`
	// DPoP-bound tokens only (RFC 9449, section 5.2).
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens"`
}

type ClientSAMLView struct {
	EntityID string `json:"entity_id"`
	ACSURL   string `json:"acs_url"`
	// Indexed ACS an AuthnRequest may name instead of acs_url.
	ACSEndpoints        []domain.ACSEndpoint `json:"acs_endpoints"`
	SLOURL              string               `json:"slo_url"`
	NameIDFormat        string               `json:"name_id_format"`
	WantAssertionSigned bool                 `json:"want_assertion_signed"`
	WantResponseSigned  bool                 `json:"want_response_signed"`
	DefaultRelayState   string               `json:"default_relay_state"`
	IdPInitiatedSSO     bool                 `json:"idp_initiated_sso"`
	Certificates        []CertificateView    `json:"certificates"`
	// PEM of the provider's encryption key; "": assertions not encrypted.
	EncryptionCertificate string `json:"encryption_certificate"`
	// IdPInitiatedURL opens the application (portals); set by the admin
	// API, which knows the public URL. "": not allowed.
	IdPInitiatedURL string `json:"idp_initiated_url,omitempty"`
	// MetadataURL: where the provider publishes its metadata; "": never
	// fetched again. MetadataAutoApply: a refresh applies what it finds;
	// false, it waits for an administrator (MetadataPending lists what).
	MetadataURL            string     `json:"metadata_url"`
	MetadataAutoApply      bool       `json:"metadata_auto_apply"`
	MetadataRefreshedAt    *time.Time `json:"metadata_refreshed_at"`
	MetadataError          string     `json:"metadata_error"`
	MetadataPending        bool       `json:"metadata_pending"`
	MetadataPendingChanges []string   `json:"metadata_pending_changes"`
}

// ScopeChoiceInput: a client scope to map, by id.
type ScopeChoiceInput struct {
	ID       string
	Required bool
}

// ClientInput creates or changes a client. nil: unchanged (update) or
// default (create). Fields marked "create" are ignored on update.
type ClientInput struct {
	Protocol domain.ClientAppProtocol // create
	Name     *string
	Active   *bool

	ClientID                  *string // create; empty: generated from the name
	Public                    *bool   // create
	RedirectURIs              *[]string
	PostLogoutRedirectURIs    *[]string
	WebOrigins                *[]string
	BackchannelLogoutURI      *string // "": none
	FrontchannelLogoutURI     *string // "": none
	StandardScopes            *[]string
	TokenEndpointAuthMethod   *string
	JWKS                      *string // private_key_jwt only, one of the two
	JWKSURI                   *string
	RequirePKCE               *bool
	RequirePAR                *bool
	DPoPBoundAccessTokens     *bool
	GrantTypes                *[]string
	ServiceRoleIDs            *[]string
	AccessTokenTTL            *int
	RefreshTokenTTL           *int
	RefreshTokenReuseInterval *int
	IDTokenTTL                *int

	EntityID              *string
	ACSURL                *string
	ACSEndpoints          *[]domain.ACSEndpoint
	SLOURL                *string
	NameIDFormat          *string
	WantResponseSigned    *bool
	DefaultRelayState     *string
	IdPInitiatedSSO       *bool
	EncryptionCertificate *string // "": assertions not encrypted
	MetadataURL           *string // "": no refresh
	MetadataAutoApply     *bool
	Pairwise              *bool                      // create
	Certificates          []domain.ClientCertificate // create

	ClientScopes    *[]ScopeChoiceInput
	AllowedRoleIDs  *[]string
	AllowedGroupIDs *[]string
	RequireConsent  *bool
	MFAPolicy       *string
	MFAMethods      *[]string
}

// ClientCreated: the new client, and its secret (shown once).
type ClientCreated struct {
	Client ClientView `json:"client"`
	Secret string     `json:"secret,omitempty"`
}

func (s *AdminService) ListClients(ctx context.Context, realm *domain.Realm, protocol domain.ClientAppProtocol) ([]ClientSummary, error) {
	all, err := s.d.Clients.ListByRealm(ctx, realm.ID)
	if err != nil {
		return nil, err
	}
	out := make([]ClientSummary, 0, len(all))
	for _, c := range all {
		if c.IsDeleted() || (protocol != "" && c.Protocol != protocol) {
			continue
		}
		out = append(out, clientSummary(c))
	}
	slices.SortFunc(out, func(a, b ClientSummary) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, nil
}

func clientSummary(c *domain.ClientApp) ClientSummary {
	return ClientSummary{ID: c.ID, Name: c.Name, Protocol: c.Protocol, Status: c.Status, ManagedBy: string(c.ManagedBy),
		ClientID: c.ClientID, EntityID: c.EntityID, CreatedAt: c.CreatedAt}
}

func (s *AdminService) GetClient(ctx context.Context, realm *domain.Realm, id string) (ClientView, error) {
	c, err := s.clientInRealm(ctx, realm.ID, id)
	if err != nil {
		return ClientView{}, err
	}
	return s.clientView(ctx, c)
}

func (s *AdminService) clientView(ctx context.Context, c *domain.ClientApp) (ClientView, error) {
	grants, err := s.d.Admin.ClientGrants(ctx, c.ID)
	if err != nil {
		return ClientView{}, err
	}
	v := ClientView{
		ClientSummary:  clientSummary(c),
		RequireConsent: c.RequireConsent,
		SubjectType:    string(c.SubjectType),
		MFAPolicy:      string(c.MFAPolicy),
		MFAMethods:     methodNames(c.MFAAllowedMethods),
		ClientScopes:   []ClientScopeChoice{},
		AllowedRoles:   namedRefs(grants.RoleIDs, grants.Names),
		AllowedGroups:  namedRefs(grants.GroupIDs, grants.Names),
		ServiceRoles:   namedRefs(grants.ServiceRoleIDs, grants.Names),
		Mappings:       c.AttributeMappings,
	}
	if v.MFAPolicy == "" {
		v.MFAPolicy = string(domain.ClientAppMFAInherit)
	}
	if v.SubjectType == "" {
		v.SubjectType = string(domain.ClientAppSubjectPublic)
	}
	if v.Mappings == nil {
		v.Mappings = map[string]interface{}{}
	}
	for _, m := range grants.Scopes {
		if m.Name != "" { // loaded with the mapping
			v.ClientScopes = append(v.ClientScopes, ClientScopeChoice{ID: m.ClientScopeID, Name: m.Name, Protocol: m.Protocol, Required: m.Required})
		}
	}
	slices.SortFunc(v.ClientScopes, func(a, b ClientScopeChoice) int { return strings.Compare(a.Name, b.Name) })

	switch c.Protocol {
	case domain.ClientAppProtocolOIDC:
		std := []string{}
		for _, sc := range c.AllowedScopes {
			if slices.Contains(StandardOIDCScopes, sc) {
				std = append(std, sc)
			}
		}
		v.OIDC = &ClientOIDCView{
			ClientType: string(c.ClientType), HasSecret: c.ClientSecretHash != "",
			RedirectURIs: orEmpty(c.RedirectURIs), PostLogoutRedirectURIs: orEmpty(c.PostLogoutRedirectURIs),
			WebOrigins:           orEmpty(c.WebOrigins),
			BackchannelLogoutURI: c.BackchannelLogoutURI, FrontchannelLogoutURI: c.FrontchannelLogoutURI,
			StandardScopes: std, GrantTypes: orEmpty(c.AllowedGrantTypes),
			TokenEndpointAuthMethod: c.TokenEndpointAuthMethod, JWKS: c.JWKS, JWKSURI: c.JWKSURI, RequirePKCE: c.RequirePKCE,
			RequirePAR: c.RequirePAR, DPoPBoundAccessTokens: c.DPoPBoundAccessTokens,
			AccessTokenTTL: c.AccessTokenTTL, RefreshTokenTTL: c.RefreshTokenTTL, IDTokenTTL: c.IDTokenTTL,
			RefreshTokenReuseInterval: c.RefreshTokenReuseInterval,
		}
	case domain.ClientAppProtocolSAML2:
		v.SAML = &ClientSAMLView{EntityID: c.EntityID, ACSURL: c.ACSURL, ACSEndpoints: c.ACSEndpoints, SLOURL: c.SLOURL, NameIDFormat: c.NameIDFormat,
			WantAssertionSigned: c.WantAssertionSigned, WantResponseSigned: c.WantResponseSigned,
			DefaultRelayState: c.DefaultRelayState, IdPInitiatedSSO: c.IdPInitiatedSSO, Certificates: s.certificateViews(c),
			EncryptionCertificate: c.EncryptionCertificate,
			MetadataURL:           c.MetadataURL, MetadataAutoApply: c.MetadataAutoApply, MetadataRefreshedAt: c.MetadataRefreshedAt,
			MetadataError: c.MetadataError, MetadataPending: c.MetadataPending != "", MetadataPendingChanges: s.pendingMetadataChanges(c)}
	}
	return v, nil
}

func (s *AdminService) certificateViews(c *domain.ClientApp) []CertificateView {
	out := []CertificateView{}
	certs, err := c.Certificates()
	if err != nil {
		return out
	}
	now := s.d.Now()
	for _, cc := range certs {
		x, err := ParseCertificate(cc.PEM)
		if err != nil {
			continue
		}
		fp, _ := CertificateFingerprint(cc.PEM)
		v := CertificateView{Fingerprint: fp, Subject: x.Subject.String(), ExpiresAt: x.NotAfter}
		if !cc.NotBefore.IsZero() {
			t := cc.NotBefore
			v.NotBefore = &t
		}
		if !cc.NotAfter.IsZero() {
			t := cc.NotAfter
			v.NotAfter = &t
		}
		switch {
		case !now.Before(x.NotAfter) || (!cc.NotAfter.IsZero() && !now.Before(cc.NotAfter)):
			v.Status = "expired"
		case now.Before(x.NotBefore) || (!cc.NotBefore.IsZero() && now.Before(cc.NotBefore)):
			v.Status = "pending"
		default:
			v.Status = "active"
		}
		out = append(out, v)
	}
	return out
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// clientScopes checks scope choices (realm, protocol) and returns the
// mappings and the scope names.
func (s *AdminService) clientScopes(ctx context.Context, realmID string, protocol domain.ClientAppProtocol, in []ScopeChoiceInput) ([]repository.ScopeMapping, []string, error) {
	maps := []repository.ScopeMapping{}
	names := []string{}
	for _, ch := range in {
		cs, err := s.scopeInRealm(ctx, realmID, strings.TrimSpace(ch.ID))
		if err != nil {
			return nil, nil, adminInvalid("client_scopes", i18n.M("admin.error.scope_id_unknown", "unknown client scope id \"{id}\"", "id", ch.ID))
		}
		ok := cs.Protocol == domain.ClientScopeProtocolBoth ||
			(protocol == domain.ClientAppProtocolOIDC && cs.Protocol == domain.ClientScopeProtocolOIDC) ||
			(protocol == domain.ClientAppProtocolSAML2 && cs.Protocol == domain.ClientScopeProtocolSAML2)
		if !ok {
			return nil, nil, adminInvalid("client_scopes", i18n.M("admin.error.scope_protocol", "client scope \"{name}\" is for protocol \"{protocol}\"", "name", cs.Name, "protocol", cs.Protocol))
		}
		if slices.Contains(names, cs.Name) {
			continue
		}
		maps = append(maps, repository.ScopeMapping{ClientScopeID: cs.ID, Required: ch.Required})
		names = append(names, cs.Name)
	}
	return maps, names, nil
}

var slugPattern = regexp.MustCompile(`[^a-z0-9]+`)

// generatedClientID: "confluence-cloud-8a2f1c94" for "Confluence Cloud".
func generatedClientID(name string) string {
	slug := strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(slug) > 40 {
		slug = strings.Trim(slug[:40], "-")
	}
	if slug == "" {
		slug = "client"
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return slug + "-" + hex.EncodeToString(b)
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func listOr[T any](p *[]T, def []T) []T {
	if p == nil {
		return def
	}
	return *p
}

func checkTTL(field string, v *int) error {
	if v != nil && (*v < 0 || *v > 365*24*3600) {
		return adminInvalid(field, i18n.M("admin.error.seconds_range", "{field}: seconds between 0 (default) and one year", "field", field))
	}
	return nil
}

// checkGrantTypes: an empty list is refused (nil: unchanged or default).
func checkGrantTypes(v *[]string) error {
	if v != nil && len(*v) == 0 {
		return adminInvalid("grant_types", i18n.M("admin.error.grant_required", "choose at least one grant type"))
	}
	return nil
}

func mfaInput(policy *string, methods *[]string) (domain.ClientAppMFAPolicy, []domain.MfaMethodType) {
	p := domain.ClientAppMFAInherit
	if policy != nil && *policy != "" {
		p = domain.ClientAppMFAPolicy(*policy)
	}
	var ms []domain.MfaMethodType
	if methods != nil {
		ms = []domain.MfaMethodType{}
		for _, m := range *methods {
			ms = append(ms, domain.MfaMethodType(m))
		}
	}
	return p, ms
}

// newClientChecks is what a new client's input resolves to once validated.
type newClientChecks struct {
	roles, groups, serviceRoles []string
	scopeMaps                   []repository.ScopeMapping
	scopeNames                  []string
}

func (s *AdminService) checkNewClient(ctx context.Context, realm *domain.Realm, in ClientInput) (newClientChecks, error) {
	var c newClientChecks
	if in.Protocol != domain.ClientAppProtocolOIDC && in.Protocol != domain.ClientAppProtocolSAML2 {
		return c, adminInvalid("protocol", i18n.M("admin.error.protocol_oidc_saml2", "protocol must be oidc or saml2"))
	}
	var err error
	if c.roles, err = s.checkRoleIDs(ctx, realm.ID, listOr(in.AllowedRoleIDs, nil)); err != nil {
		return c, err
	}
	if c.groups, err = s.checkGroupIDs(ctx, realm.ID, listOr(in.AllowedGroupIDs, nil)); err != nil {
		return c, err
	}
	if c.serviceRoles, err = s.checkRoleIDs(ctx, realm.ID, listOr(in.ServiceRoleIDs, nil)); err != nil {
		return c, err
	}
	var choices []ScopeChoiceInput
	if in.ClientScopes != nil {
		choices = *in.ClientScopes
	}
	if c.scopeMaps, c.scopeNames, err = s.clientScopes(ctx, realm.ID, in.Protocol, choices); err != nil {
		return c, err
	}
	if err = checkTTLs(in); err != nil {
		return c, err
	}
	if in.Protocol == domain.ClientAppProtocolOIDC && (in.MetadataURL != nil && *in.MetadataURL != "" || in.MetadataAutoApply != nil) {
		return c, adminInvalid("metadata_url", i18n.M("admin.error.metadata_saml_only", "only SAML clients have metadata"))
	}
	if err = checkMetadataURL(in.MetadataURL); err != nil {
		return c, err
	}
	return c, checkGrantTypes(in.GrantTypes)
}

// checkMetadataURL: empty (no refresh), or an http(s) URL without credentials.
// The fetch itself only accepts https, unless the operator allows private networks.
func checkMetadataURL(v *string) error {
	if v == nil || *v == "" {
		return nil
	}
	u, err := url.Parse(*v)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || len(*v) > 2048 {
		return adminInvalid("metadata_url", i18n.M("admin.error.metadata_url_bad", "metadata_url must be an https URL"))
	}
	return nil
}

func checkTTLs(in ClientInput) error {
	for field, v := range map[string]*int{"access_token_ttl": in.AccessTokenTTL, "refresh_token_ttl": in.RefreshTokenTTL, "id_token_ttl": in.IDTokenTTL} {
		if err := checkTTL(field, v); err != nil {
			return err
		}
	}
	// A theft used within N seconds of the app's own refresh goes undetected:
	// with 5-minute access tokens, 10 s already lets about 6% through.
	if v := in.RefreshTokenReuseInterval; v != nil && (*v < 0 || *v > maxRefreshTokenReuseInterval) {
		return adminInvalid("refresh_token_reuse_interval", i18n.M("admin.error.reuse_interval_range",
			"refresh_token_reuse_interval: seconds between 0 (off) and {max}", "max", maxRefreshTokenReuseInterval))
	}
	return nil
}

const maxRefreshTokenReuseInterval = 10

// resolveClientID returns the given client_id, or one generated from the name.
func resolveClientID(name string, given *string) (string, error) {
	if id := strOr(given, ""); id != "" {
		return id, nil
	}
	if name == "" {
		return "", adminInvalid("name", i18n.M("admin.error.name_or_client_id", "a name or a client_id is required"))
	}
	return generatedClientID(name), nil
}

// setNewClientGrants stores the grants by id (the services that create the
// client resolve names; the console has ids).
func (s *AdminService) setNewClientGrants(ctx context.Context, actor AdminActor, app *domain.ClientApp, c newClientChecks) error {
	if err := s.d.Admin.SetClientRoles(ctx, app.ID, c.roles, actor.By()); err != nil {
		return err
	}
	if err := s.d.Admin.SetClientGroups(ctx, app.ID, c.groups, actor.By()); err != nil {
		return err
	}
	if err := s.d.Admin.SetClientScopes(ctx, app.ID, c.scopeMaps); err != nil {
		return err
	}
	if app.Protocol == domain.ClientAppProtocolOIDC && len(c.serviceRoles) > 0 {
		return s.d.Admin.SetServiceRoles(ctx, app.ID, c.serviceRoles)
	}
	return nil
}

// newClientUpdate holds the settings a create does not pass to the services.
func newClientUpdate(in ClientInput) repository.UpdateClientAppParams {
	upd := repository.UpdateClientAppParams{AccessTokenTTL: in.AccessTokenTTL, RefreshTokenTTL: in.RefreshTokenTTL, IDTokenTTL: in.IDTokenTTL,
		RefreshTokenReuseInterval: in.RefreshTokenReuseInterval}
	upd.DefaultRelayState = in.DefaultRelayState
	if in.Protocol == domain.ClientAppProtocolSAML2 {
		upd.IdPInitiatedSSO = in.IdPInitiatedSSO
	}
	upd.MetadataURL, upd.MetadataAutoApply = in.MetadataURL, in.MetadataAutoApply
	if in.Active != nil && !*in.Active {
		st := domain.ClientAppInactive
		upd.Status = &st
	}
	return upd
}

// CreateClient creates an OIDC or a SAML client from the drawer.
func (s *AdminService) CreateClient(ctx context.Context, actor AdminActor, realm *domain.Realm, in ClientInput) (*ClientCreated, error) {
	chk, err := s.checkNewClient(ctx, realm, in)
	if err != nil {
		return nil, err
	}
	name := strOr(in.Name, "")

	var app *domain.ClientApp
	var secret string
	switch in.Protocol {
	case domain.ClientAppProtocolOIDC:
		var clientID string
		if clientID, err = resolveClientID(name, in.ClientID); err != nil {
			return nil, err
		}
		app, secret, err = s.d.OIDCClients.Create(ctx, OIDCClientInput{
			RealmID: realm.ID, Name: name, ClientID: clientID, Public: boolOr(in.Public, false),
			RedirectURIs: listOr(in.RedirectURIs, nil), PostLogoutRedirectURIs: listOr(in.PostLogoutRedirectURIs, nil),
			WebOrigins:              listOr(in.WebOrigins, nil),
			BackchannelLogoutURI:    strOr(in.BackchannelLogoutURI, ""),
			FrontchannelLogoutURI:   strOr(in.FrontchannelLogoutURI, ""),
			GrantTypes:              listOr(in.GrantTypes, nil),
			Scopes:                  append(slices.Clone(listOr(in.StandardScopes, nil)), chk.scopeNames...),
			TokenEndpointAuthMethod: strOr(in.TokenEndpointAuthMethod, ""),
			JWKS:                    strOr(in.JWKS, ""),
			JWKSURI:                 strOr(in.JWKSURI, ""),
			DisablePKCE:             !boolOr(in.RequirePKCE, true),
			RequireConsent:          boolOr(in.RequireConsent, false),
			RequirePAR:              boolOr(in.RequirePAR, false),
			DPoPBoundAccessTokens:   boolOr(in.DPoPBoundAccessTokens, false),
			GrantedBy:               actor.By(),
		})
	case domain.ClientAppProtocolSAML2:
		app, err = s.d.SAMLClients.Create(ctx, SAMLClientInput{
			RealmID: realm.ID, Name: name, EntityID: strOr(in.EntityID, ""), ACSURL: strOr(in.ACSURL, ""),
			SLOURL: strOr(in.SLOURL, ""), NameIDFormat: strOr(in.NameIDFormat, ""), Certificates: in.Certificates,
			EncryptionCertificate: strOr(in.EncryptionCertificate, ""), ACSEndpoints: listOr(in.ACSEndpoints, nil),
			WantResponseSigned: boolOr(in.WantResponseSigned, false), Pairwise: boolOr(in.Pairwise, false),
			Scopes: chk.scopeNames, RequireConsent: boolOr(in.RequireConsent, false), GrantedBy: actor.By(),
		})
	}
	if err != nil {
		return nil, asAdminError(err)
	}

	if err := s.setNewClientGrants(ctx, actor, app, chk); err != nil {
		return nil, err
	}
	upd := newClientUpdate(in)
	if app, err = s.d.Clients.Update(ctx, app.ID, upd); err != nil {
		return nil, err
	}
	if in.MFAPolicy != nil || in.MFAMethods != nil {
		policy, methods := mfaInput(in.MFAPolicy, in.MFAMethods)
		if app, err = s.d.MFAPolicy.SetClientPolicy(ctx, SetClientMFAPolicyInput{RealmID: realm.ID, ClientRef: app.ID,
			Policy: policy, AllowedMethods: methods, Actor: PolicyActor{TriggeredBy: actor.By()}}); err != nil {
			return nil, asAdminError(err)
		}
	}

	s.auditAdmin(ctx, actor, realm.ID, audit.ClientCreated, "ClientApp", app.ID, domain.AuditLogInfo, map[string]interface{}{
		"name": app.Name, "protocol": string(app.Protocol), "client_id": app.ClientID, "entity_id": app.EntityID,
		"role_ids": chk.roles, "group_ids": chk.groups, "grant_types": app.AllowedGrantTypes, "service_role_ids": chk.serviceRoles,
	})
	view, err := s.clientView(ctx, app)
	if err != nil {
		return nil, err
	}
	return &ClientCreated{Client: view, Secret: secret}, nil
}

// UpdateClient applies the drawer's changes. The protocol rules are
// re-checked on the merged result, exactly as for a new client.
func (s *AdminService) UpdateClient(ctx context.Context, actor AdminActor, realm *domain.Realm, id string, in ClientInput) (ClientView, error) {
	app, err := s.clientInRealm(ctx, realm.ID, id)
	if err != nil {
		return ClientView{}, err
	}
	if app.ManagedBy == domain.ClientAppManagedByConfig {
		return ClientView{}, errManagedByConfig
	}
	if err := checkTTLs(in); err != nil {
		return ClientView{}, err
	}
	if err := checkGrantTypes(in.GrantTypes); err != nil {
		return ClientView{}, err
	}
	grants, err := s.d.Admin.ClientGrants(ctx, app.ID)
	if err != nil {
		return ClientView{}, err
	}

	// Client scopes: the new choice, or the current mappings.
	var scopeMaps []repository.ScopeMapping
	var scopeNames []string
	if in.ClientScopes != nil {
		if scopeMaps, scopeNames, err = s.clientScopes(ctx, realm.ID, app.Protocol, *in.ClientScopes); err != nil {
			return ClientView{}, err
		}
	} else {
		for _, m := range grants.Scopes {
			if cs, err := s.d.Scopes.GetByID(ctx, m.ClientScopeID); err == nil {
				scopeNames = append(scopeNames, cs.Name)
			}
		}
	}
	var roles, groups []string
	if in.AllowedRoleIDs != nil {
		if roles, err = s.checkRoleIDs(ctx, realm.ID, *in.AllowedRoleIDs); err != nil {
			return ClientView{}, err
		}
	}
	if in.AllowedGroupIDs != nil {
		if groups, err = s.checkGroupIDs(ctx, realm.ID, *in.AllowedGroupIDs); err != nil {
			return ClientView{}, err
		}
	}
	var serviceRoles []string
	if in.ServiceRoleIDs != nil {
		if serviceRoles, err = s.checkRoleIDs(ctx, realm.ID, *in.ServiceRoleIDs); err != nil {
			return ClientView{}, err
		}
	}

	upd := repository.UpdateClientAppParams{
		RequireConsent: in.RequireConsent, AccessTokenTTL: in.AccessTokenTTL,
		RefreshTokenTTL: in.RefreshTokenTTL, IDTokenTTL: in.IDTokenTTL,
		RefreshTokenReuseInterval: in.RefreshTokenReuseInterval,
	}
	changed := []string{}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" {
			return ClientView{}, adminInvalid("name", i18n.M("admin.error.name_empty", "name cannot be empty"))
		}
		upd.Name = &n
		changed = append(changed, "name")
	}
	if in.Active != nil {
		st := domain.ClientAppInactive
		if *in.Active {
			st = domain.ClientAppActive
		}
		upd.Status = &st
		changed = append(changed, "status")
	}

	switch app.Protocol {
	case domain.ClientAppProtocolOIDC:
		std := []string{}
		for _, sc := range app.AllowedScopes {
			if slices.Contains(StandardOIDCScopes, sc) {
				std = append(std, sc)
			}
		}
		requirePKCE := boolOr(in.RequirePKCE, app.RequirePKCE)
		// The keys are a JWKS or a jwks_uri: one given alone replaces the other.
		jwks, jwksURI := strOr(in.JWKS, app.JWKS), strOr(in.JWKSURI, app.JWKSURI)
		if in.JWKS != nil && in.JWKSURI == nil {
			jwksURI = ""
		}
		if in.JWKSURI != nil && in.JWKS == nil {
			jwks = ""
		}
		norm, err := NormalizeOIDCClient(OIDCClientInput{
			Name: strOr(upd.Name, app.Name), ClientID: app.ClientID, Public: app.ClientType == domain.ClientAppTypePublic,
			RedirectURIs:            listOr(in.RedirectURIs, app.RedirectURIs),
			PostLogoutRedirectURIs:  listOr(in.PostLogoutRedirectURIs, app.PostLogoutRedirectURIs),
			WebOrigins:              listOr(in.WebOrigins, app.WebOrigins),
			BackchannelLogoutURI:    strOr(in.BackchannelLogoutURI, app.BackchannelLogoutURI),
			FrontchannelLogoutURI:   strOr(in.FrontchannelLogoutURI, app.FrontchannelLogoutURI),
			Scopes:                  append(slices.Clone(listOr(in.StandardScopes, std)), scopeNames...),
			GrantTypes:              listOr(in.GrantTypes, app.AllowedGrantTypes),
			TokenEndpointAuthMethod: strOr(in.TokenEndpointAuthMethod, app.TokenEndpointAuthMethod),
			JWKS:                    jwks,
			JWKSURI:                 jwksURI,
			DisablePKCE:             !requirePKCE,
		})
		if err != nil {
			return ClientView{}, asAdminError(err)
		}
		upd.RedirectURIs = norm.RedirectURIs
		upd.PostLogoutRedirectURIs = norm.PostLogoutRedirectURIs
		upd.WebOrigins = norm.WebOrigins
		upd.BackchannelLogoutURI, upd.FrontchannelLogoutURI = &norm.BackchannelLogoutURI, &norm.FrontchannelLogoutURI
		upd.AllowedScopes = norm.AllowedScopes
		upd.AllowedGrantTypes = norm.GrantTypes
		upd.TokenEndpointAuthMethod = &norm.AuthMethod
		upd.JWKS, upd.JWKSURI = &norm.JWKS, &norm.JWKSURI
		upd.RequirePKCE = &requirePKCE
		upd.RequirePAR = in.RequirePAR
		upd.DPoPBoundAccessTokens = in.DPoPBoundAccessTokens
		for f, set := range map[string]bool{"redirect_uris": in.RedirectURIs != nil, "post_logout_redirect_uris": in.PostLogoutRedirectURIs != nil,
			"web_origins":     in.WebOrigins != nil,
			"standard_scopes": in.StandardScopes != nil, "token_endpoint_auth_method": in.TokenEndpointAuthMethod != nil, "require_pkce": in.RequirePKCE != nil,
			"grant_types": in.GrantTypes != nil, "jwks": in.JWKS != nil, "jwks_uri": in.JWKSURI != nil,
			// Compared, not just sent: the console sends them on every save.
			"refresh_token_reuse_interval": in.RefreshTokenReuseInterval != nil && *in.RefreshTokenReuseInterval != app.RefreshTokenReuseInterval,
			"backchannel_logout_uri":       in.BackchannelLogoutURI != nil && norm.BackchannelLogoutURI != app.BackchannelLogoutURI,
			"frontchannel_logout_uri":      in.FrontchannelLogoutURI != nil && norm.FrontchannelLogoutURI != app.FrontchannelLogoutURI,
			"require_par":                  in.RequirePAR != nil && *in.RequirePAR != app.RequirePAR,
			"dpop_bound_access_tokens":     in.DPoPBoundAccessTokens != nil && *in.DPoPBoundAccessTokens != app.DPoPBoundAccessTokens} {
			if set {
				changed = append(changed, f)
			}
		}

	case domain.ClientAppProtocolSAML2:
		if err := checkMetadataURL(in.MetadataURL); err != nil {
			return ClientView{}, err
		}
		upd.MetadataURL, upd.MetadataAutoApply = in.MetadataURL, in.MetadataAutoApply
		certs, err := app.Certificates()
		if err != nil {
			return ClientView{}, adminInvalid("certificates", i18n.M("admin.error.certs_unreadable", "stored certificates cannot be read: {error}", "error", err))
		}
		norm, err := NormalizeSAMLClient(SAMLClientInput{
			Name: strOr(upd.Name, app.Name), EntityID: strOr(in.EntityID, app.EntityID), ACSURL: strOr(in.ACSURL, app.ACSURL),
			SLOURL: strOr(in.SLOURL, app.SLOURL), NameIDFormat: strOr(in.NameIDFormat, app.NameIDFormat), Certificates: certs,
			EncryptionCertificate: strOr(in.EncryptionCertificate, app.EncryptionCertificate),
			ACSEndpoints:          listOr(in.ACSEndpoints, app.ACSEndpoints),
			WantResponseSigned:    boolOr(in.WantResponseSigned, app.WantResponseSigned),
			Pairwise:              app.SubjectType == domain.ClientAppSubjectPairwise,
		})
		if err != nil {
			return ClientView{}, asAdminError(err)
		}
		if norm.EntityID != app.EntityID {
			if other, err := s.d.Clients.GetByRealmAndEntityID(ctx, realm.ID, norm.EntityID); err == nil && other.ID != app.ID {
				return ClientView{}, adminConflict("entity_id_taken", i18n.M("admin.error.entity_id_taken", "entity_id \"{entity_id}\" is already used in this realm", "entity_id", norm.EntityID))
			}
		}
		upd.EntityID, upd.ACSURL, upd.SLOURL, upd.NameIDFormat = &norm.EntityID, &norm.ACSURL, &norm.SLOURL, &norm.NameIDFormat
		upd.EncryptionCertificate = &norm.EncryptionCertificate
		upd.ACSEndpoints = norm.ACSEndpoints
		upd.WantResponseSigned = in.WantResponseSigned
		upd.DefaultRelayState = in.DefaultRelayState
		upd.IdPInitiatedSSO = in.IdPInitiatedSSO
		for f, set := range map[string]bool{"entity_id": in.EntityID != nil, "acs_url": in.ACSURL != nil, "slo_url": in.SLOURL != nil,
			"name_id_format": in.NameIDFormat != nil, "want_response_signed": in.WantResponseSigned != nil, "default_relay_state": in.DefaultRelayState != nil,
			// Compared: the console sends it on every save.
			"encryption_certificate": in.EncryptionCertificate != nil && norm.EncryptionCertificate != app.EncryptionCertificate,
			"acs_endpoints":          in.ACSEndpoints != nil && !slices.Equal(norm.ACSEndpoints, app.ACSEndpoints),
			"idp_initiated_sso":      in.IdPInitiatedSSO != nil && *in.IdPInitiatedSSO != app.IdPInitiatedSSO,
			"metadata_url":           in.MetadataURL != nil && *in.MetadataURL != app.MetadataURL,
			"metadata_auto_apply":    in.MetadataAutoApply != nil && *in.MetadataAutoApply != app.MetadataAutoApply} {
			if set {
				changed = append(changed, f)
			}
		}
	}

	if _, err := s.d.Clients.Update(ctx, app.ID, upd); err != nil {
		return ClientView{}, fmt.Errorf("update client: %w", err)
	}
	if in.ClientScopes != nil {
		if err := s.d.Admin.SetClientScopes(ctx, app.ID, scopeMaps); err != nil {
			return ClientView{}, err
		}
		changed = append(changed, "client_scopes")
	}
	if in.AllowedRoleIDs != nil {
		if err := s.d.Admin.SetClientRoles(ctx, app.ID, roles, actor.By()); err != nil {
			return ClientView{}, err
		}
		changed = append(changed, "allowed_roles")
	}
	if in.AllowedGroupIDs != nil {
		if err := s.d.Admin.SetClientGroups(ctx, app.ID, groups, actor.By()); err != nil {
			return ClientView{}, err
		}
		changed = append(changed, "allowed_groups")
	}
	if in.ServiceRoleIDs != nil && app.Protocol == domain.ClientAppProtocolOIDC {
		if err := s.d.Admin.SetServiceRoles(ctx, app.ID, serviceRoles); err != nil {
			return ClientView{}, err
		}
		changed = append(changed, "service_roles")
	}
	if in.RequireConsent != nil {
		changed = append(changed, "require_consent")
	}
	if in.MFAPolicy != nil || in.MFAMethods != nil {
		policy, methods := mfaInput(in.MFAPolicy, in.MFAMethods)
		if in.MFAPolicy == nil {
			policy = app.MFAPolicy
			if policy == "" {
				policy = domain.ClientAppMFAInherit
			}
		}
		if in.MFAMethods == nil {
			methods = app.MFAAllowedMethods
		}
		if _, err := s.d.MFAPolicy.SetClientPolicy(ctx, SetClientMFAPolicyInput{RealmID: realm.ID, ClientRef: app.ID,
			Policy: policy, AllowedMethods: methods, Actor: PolicyActor{TriggeredBy: actor.By()}}); err != nil {
			return ClientView{}, asAdminError(err)
		}
		changed = append(changed, "mfa_policy")
	}
	slices.Sort(changed)
	s.auditAdmin(ctx, actor, realm.ID, audit.ClientUpdated, "ClientApp", app.ID, domain.AuditLogInfo, map[string]interface{}{"changed": changed})

	app, err = s.d.Clients.GetByID(ctx, app.ID)
	if err != nil {
		return ClientView{}, err
	}
	return s.clientView(ctx, app)
}

// DeleteClient removes a client (soft delete: its id is never reused, and
// tokens it holds stop working, since the client cannot be found any more).
func (s *AdminService) DeleteClient(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) error {
	app, err := s.clientInRealm(ctx, realm.ID, id)
	if err != nil {
		return err
	}
	if app.ManagedBy == domain.ClientAppManagedByConfig {
		return errManagedByConfig
	}
	if err := s.d.Clients.Delete(ctx, app.ID); err != nil {
		return fmt.Errorf("delete client: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.ClientDeleted, "ClientApp", app.ID, domain.AuditLogWarning, map[string]interface{}{
		"name": app.Name, "client_id": app.ClientID, "entity_id": app.EntityID,
	})
	return nil
}

// RotateClientSecret gives a confidential OIDC client a new secret, shown
// once. The old one stops working at once.
func (s *AdminService) RotateClientSecret(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) (string, error) {
	app, err := s.clientInRealm(ctx, realm.ID, id)
	if err != nil {
		return "", err
	}
	if app.ManagedBy == domain.ClientAppManagedByConfig {
		return "", errManagedByConfig
	}
	if app.Protocol != domain.ClientAppProtocolOIDC {
		return "", adminInvalid("protocol", i18n.M("admin.error.oidc_secret_only", "only OIDC clients have a secret"))
	}
	secret, err := s.d.OIDCClients.RotateSecret(ctx, realm.ID, app.ClientID)
	if err != nil {
		return "", asAdminError(err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.ClientSecretRotated, "ClientApp", app.ID, domain.AuditLogWarning, nil)
	return secret, nil
}

// AddClientCertificate registers a SAML certificate (rotation without
// downtime: add the new one with a window, then remove the old one).
func (s *AdminService) AddClientCertificate(ctx context.Context, actor AdminActor, realm *domain.Realm, id string, cert domain.ClientCertificate) (ClientView, error) {
	app, err := s.samlClientForCerts(ctx, realm, id)
	if err != nil {
		return ClientView{}, err
	}
	updated, err := s.d.SAMLClients.AddCertificate(ctx, realm.ID, app.EntityID, cert)
	if err != nil {
		return ClientView{}, asAdminError(err)
	}
	fp, _ := CertificateFingerprint(cert.PEM)
	s.auditAdmin(ctx, actor, realm.ID, audit.ClientCertificateAdded, "ClientApp", app.ID, domain.AuditLogWarning, map[string]interface{}{"fingerprint": fp})
	return s.clientView(ctx, updated)
}

func (s *AdminService) RemoveClientCertificate(ctx context.Context, actor AdminActor, realm *domain.Realm, id, fingerprint string) (ClientView, error) {
	app, err := s.samlClientForCerts(ctx, realm, id)
	if err != nil {
		return ClientView{}, err
	}
	updated, err := s.d.SAMLClients.RemoveCertificate(ctx, realm.ID, app.EntityID, fingerprint)
	if err != nil {
		return ClientView{}, asAdminError(err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.ClientCertificateRemoved, "ClientApp", app.ID, domain.AuditLogWarning, map[string]interface{}{"fingerprint": fingerprint})
	return s.clientView(ctx, updated)
}

func (s *AdminService) samlClientForCerts(ctx context.Context, realm *domain.Realm, id string) (*domain.ClientApp, error) {
	app, err := s.clientInRealm(ctx, realm.ID, id)
	if err != nil {
		return nil, err
	}
	if app.ManagedBy == domain.ClientAppManagedByConfig {
		return nil, errManagedByConfig
	}
	if app.Protocol != domain.ClientAppProtocolSAML2 {
		return nil, adminInvalid("protocol", i18n.M("admin.error.saml_certs_only", "only SAML clients have certificates"))
	}
	return app, nil
}

// pendingMetadataChanges names what the metadata waiting for review would
// change (nil: nothing waits, or it can no longer be read).
func (s *AdminService) pendingMetadataChanges(c *domain.ClientApp) []string {
	if c.MetadataPending == "" || s.d.SAMLMetadata == nil {
		return nil
	}
	changed, err := s.d.SAMLMetadata.PendingChanges(c)
	if err != nil {
		return nil
	}
	return changed
}

// RefreshClientMetadata fetches the metadata of a SAML client now. With
// manual review on, the changes it finds wait for ApplyClientMetadata.
func (s *AdminService) RefreshClientMetadata(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) (ClientView, error) {
	app, err := s.metadataClient(ctx, realm, id)
	if err != nil {
		return ClientView{}, err
	}
	if _, err := s.d.SAMLMetadata.Refresh(ctx, app, actor.By()); err != nil {
		// The failure is recorded on the client: show it with the drawer's other data.
		return ClientView{}, adminInvalid("metadata_url", i18n.M("admin.error.metadata_refresh", "metadata refresh failed: {error}", "error", err))
	}
	return s.reloadClientView(ctx, app.ID)
}

// ApplyClientMetadata applies the metadata that was kept for review.
func (s *AdminService) ApplyClientMetadata(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) (ClientView, error) {
	app, err := s.metadataClient(ctx, realm, id)
	if err != nil {
		return ClientView{}, err
	}
	updated, err := s.d.SAMLMetadata.ApplyPending(ctx, app, actor.By())
	if err != nil {
		return ClientView{}, s.metadataPendingError(err)
	}
	return s.clientView(ctx, updated)
}

// DiscardClientMetadata drops the metadata that was kept for review.
func (s *AdminService) DiscardClientMetadata(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) (ClientView, error) {
	app, err := s.metadataClient(ctx, realm, id)
	if err != nil {
		return ClientView{}, err
	}
	updated, err := s.d.SAMLMetadata.DiscardPending(ctx, app, actor.By())
	if err != nil {
		return ClientView{}, s.metadataPendingError(err)
	}
	return s.clientView(ctx, updated)
}

func (s *AdminService) metadataPendingError(err error) error {
	if errors.Is(err, ErrNoPendingMetadata) {
		return adminConflict("no_pending_metadata", i18n.M("admin.error.no_pending_metadata", "no metadata is waiting for review"))
	}
	return adminInvalid("metadata_url", i18n.M("admin.error.metadata_refresh", "metadata refresh failed: {error}", "error", err))
}

func (s *AdminService) metadataClient(ctx context.Context, realm *domain.Realm, id string) (*domain.ClientApp, error) {
	app, err := s.samlClientForCerts(ctx, realm, id)
	if err != nil {
		return nil, err
	}
	if app.MetadataURL == "" || s.d.SAMLMetadata == nil {
		return nil, adminInvalid("metadata_url", i18n.M("admin.error.metadata_url_missing", "this client has no metadata URL"))
	}
	return app, nil
}

func (s *AdminService) reloadClientView(ctx context.Context, id string) (ClientView, error) {
	app, err := s.d.Clients.GetByID(ctx, id)
	if err != nil {
		return ClientView{}, err
	}
	return s.clientView(ctx, app)
}
