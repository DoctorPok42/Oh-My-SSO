package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
)

// The external identity providers of a realm in the console (see FederationService).

// IdentityProviderView: a row of the providers table / the drawer. The
// client secret is never shown.
type IdentityProviderView struct {
	ID        string `json:"id"`
	Alias     string `json:"alias"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // oidc, github or entra
	Enabled   bool   `json:"enabled"`
	IssuerURL string `json:"issuer_url"`
	ClientID  string `json:"client_id"`
	HasSecret bool   `json:"has_secret"`
	// RedirectURI: what to register at the provider.
	RedirectURI       string            `json:"redirect_uri"`
	Scopes            []string          `json:"scopes"`
	ClaimMapping      map[string]string `json:"claim_mapping"`
	AutoProvisioning  bool              `json:"auto_provisioning"`
	DefaultRoles      []string          `json:"default_roles"`
	DefaultGroups     []string          `json:"default_groups"`
	TrustEmail        bool              `json:"trust_email"`
	LinkByEmail       bool              `json:"link_by_email"`
	AllowedDomains    []string          `json:"allowed_domains"`
	AllowedTenants    []string          `json:"allowed_tenants"`
	RedirectByDefault bool              `json:"redirect_by_default"`
	CreatedAt         time.Time         `json:"created_at"`
}

// IdentityProviderInput: nil fields are unchanged (update) or default
// (create). Alias and Kind are only read at creation.
type IdentityProviderInput struct {
	Alias             *string
	Kind              *string // oidc (default), github or entra
	Name              *string
	Enabled           *bool
	IssuerURL         *string
	ClientID          *string
	ClientSecret      *string // "": none (a public client)
	Scopes            *[]string
	ClaimMapping      *map[string]string
	AutoProvisioning  *bool
	DefaultRoles      *[]string
	DefaultGroups     *[]string
	TrustEmail        *bool
	LinkByEmail       *bool
	AllowedDomains    *[]string
	AllowedTenants    *[]string // Entra ID only
	RedirectByDefault *bool
	// RemoveLinks (update) unlinks every user. For a new client id at a
	// provider that names its users per application (Entra ID): nobody would
	// be recognized.
	RemoveLinks bool
}

var (
	providerAliasRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	scopeRE         = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,100}$`)
	domainRE        = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	// claimAttributes: what ClaimMapping may redirect to another claim.
	claimAttributes = []string{"username", "email", "given_name", "family_name"}
	// fixedIssuers: the issuer recorded for the providers that are not found
	// by discovery; the federation client knows their endpoints.
	fixedIssuers = map[domain.IdentityProviderKind]string{
		domain.IdentityProviderGitHub: "https://github.com",
		domain.IdentityProviderEntra:  "https://login.microsoftonline.com/common/v2.0",
	}
)

// FederationCallbackURL is the redirect URI to register at a provider.
func FederationCallbackURL(publicURL, realmName, alias string) string {
	return strings.TrimRight(publicURL, "/") + "/r/" + realmName + "/federation/" + alias + "/callback"
}

// The default roles and groups deleted since are not shown: saving the form
// would send them back.
func (s *AdminService) identityProviderView(ctx context.Context, realm *domain.Realm, p *domain.IdentityProvider) (IdentityProviderView, error) {
	roles, groups, err := s.d.Federation.liveAccess(ctx, p)
	if err != nil {
		return IdentityProviderView{}, fmt.Errorf("identity provider: %w", err)
	}
	return IdentityProviderView{
		ID: p.ID, Alias: p.Alias, Name: p.Name, Kind: string(p.Kind), Enabled: p.Enabled, IssuerURL: p.IssuerURL, ClientID: p.ClientID,
		HasSecret: p.SealedClientSecret != "", RedirectURI: FederationCallbackURL(s.d.PublicURL, realm.Name, p.Alias),
		Scopes: nonNil(p.Scopes), ClaimMapping: p.ClaimMapping, AutoProvisioning: p.AutoProvisioning,
		DefaultRoles: nonNil(roles), DefaultGroups: nonNil(groups), TrustEmail: p.TrustEmail,
		LinkByEmail: p.LinkByEmail, AllowedDomains: nonNil(p.AllowedDomains), AllowedTenants: nonNil(p.AllowedTenants), RedirectByDefault: p.RedirectByDefault,
		CreatedAt: p.CreatedAt,
	}, nil
}

func (s *AdminService) ListIdentityProviders(ctx context.Context, realm *domain.Realm) ([]IdentityProviderView, error) {
	all, err := s.d.Federation.d.Providers.ListByRealm(ctx, realm.ID)
	if err != nil {
		return nil, err
	}
	out := make([]IdentityProviderView, 0, len(all))
	for _, p := range all {
		v, err := s.identityProviderView(ctx, realm, p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *AdminService) GetIdentityProvider(ctx context.Context, realm *domain.Realm, id string) (IdentityProviderView, error) {
	p, err := s.providerInRealm(ctx, realm.ID, id)
	if err != nil {
		return IdentityProviderView{}, err
	}
	return s.identityProviderView(ctx, realm, p)
}

func (s *AdminService) providerInRealm(ctx context.Context, realmID, id string) (*domain.IdentityProvider, error) {
	p, err := s.d.Federation.d.Providers.Get(ctx, id)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && p.RealmID != realmID) {
		return nil, adminNotFound(i18n.M("admin.error.not_found.identity_provider", "identity provider not found"))
	}
	return p, err
}

// issuerURL checks the issuer of a provider: https (http too when the server
// allows private networks), nothing but a host and a path.
func (s *AdminService) issuerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(raw) > 2048 ||
		(u.Scheme != "https" && (u.Scheme != "http" || !s.d.Federation.d.AllowHTTP)) {
		return "", adminInvalid("issuer_url", i18n.M("admin.error.idp_issuer", "issuer_url: an https:// URL without user name, query or fragment"))
	}
	return raw, nil
}

func idpScopes(in []string) ([]string, error) {
	out := []string{}
	for _, sc := range in {
		sc = strings.TrimSpace(sc)
		if !scopeRE.MatchString(sc) {
			return nil, adminInvalid("scopes", i18n.M("admin.error.idp_scope", "scopes: \"{name}\" is not a valid scope", "name", sc))
		}
		if sc != "openid" && !slices.Contains(out, sc) { // openid is always asked
			out = append(out, sc)
		}
	}
	return out, nil
}

func idpClaimMapping(in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for attr, claim := range in {
		claim = strings.TrimSpace(claim)
		if !slices.Contains(claimAttributes, attr) || len(claim) > 100 {
			return nil, adminInvalid("claim_mapping", i18n.M("admin.error.idp_mapping", "claim_mapping: only {names}, each to a claim name", "names", strings.Join(claimAttributes, ", ")))
		}
		if claim != "" {
			out[attr] = claim
		}
	}
	return out, nil
}

func idpDomains(in []string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		if !domainRE.MatchString(d) || len(d) > 253 {
			return nil, adminInvalid("allowed_domains", i18n.M("admin.error.idp_domain", "allowed_domains: \"{name}\" is not a domain name", "name", d))
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// idpTenants: Entra ID tenant ids, GUIDs as Entra ID writes them.
func idpTenants(in []string) ([]string, error) {
	out := []string{}
	for _, t := range in {
		id, err := uuid.Parse(strings.TrimSpace(t))
		if err != nil {
			return nil, adminInvalid("allowed_tenants", i18n.M("admin.error.idp_tenant", "allowed_tenants: \"{name}\" is not a tenant id (a GUID)", "name", t))
		}
		if !slices.Contains(out, id.String()) {
			out = append(out, id.String())
		}
	}
	return out, nil
}

// providerStep copies some of the fields of in onto p, checked, and says which.
type providerStep func(ctx context.Context, realm *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error)

// applyProviderInput copies the fields of in that are set onto p, checked, and says which.
func (s *AdminService) applyProviderInput(ctx context.Context, realm *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	for _, step := range []providerStep{s.applyNameIssuer, s.applyCredentials, s.applyMappings, s.applyAccess, s.applyFlags} {
		c, err := step(ctx, realm, p, in)
		if err != nil {
			return nil, err
		}
		changed = append(changed, c...)
	}
	return changed, nil
}

func (s *AdminService) applyNameIssuer(_ context.Context, _ *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 100 {
			return nil, adminInvalid("name", i18n.M("admin.error.idp_name", "name: 1 to 100 characters"))
		}
		p.Name = name
		changed = append(changed, "name")
	}
	if in.IssuerURL != nil {
		u, err := s.issuerURL(*in.IssuerURL)
		if err != nil {
			return nil, err
		}
		// The links hold the users' ids at this issuer: at another one, the
		// same id may be somebody else.
		if p.IssuerURL != "" && u != p.IssuerURL {
			return nil, adminInvalid("issuer_url", i18n.M("admin.error.idp_issuer_fixed", "issuer_url: it cannot change, the linked accounts depend on it. Create another provider instead"))
		}
		p.IssuerURL = u
		changed = append(changed, "issuer_url")
	}
	return changed, nil
}

func (s *AdminService) applyCredentials(ctx context.Context, realm *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	if in.ClientID != nil {
		id := strings.TrimSpace(*in.ClientID)
		if id == "" || len(id) > 500 {
			return nil, adminInvalid("client_id", i18n.M("admin.error.idp_client_id", "client_id: required"))
		}
		p.ClientID = id
		changed = append(changed, "client_id")
	}
	if in.ClientSecret != nil {
		sealed := ""
		if *in.ClientSecret != "" {
			var err error
			if sealed, err = s.d.Federation.d.Envelope.Seal(ctx, realm.ID, []byte(*in.ClientSecret), []byte(p.ID)); err != nil {
				return nil, fmt.Errorf("seal the client secret: %w", err)
			}
		}
		p.SealedClientSecret = sealed
		changed = append(changed, "client_secret")
	}
	return changed, nil
}

func (s *AdminService) applyMappings(_ context.Context, _ *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	var err error
	if in.Scopes != nil {
		if p.Scopes, err = idpScopes(*in.Scopes); err != nil {
			return nil, err
		}
		changed = append(changed, "scopes")
	}
	if in.ClaimMapping != nil {
		if p.ClaimMapping, err = idpClaimMapping(*in.ClaimMapping); err != nil {
			return nil, err
		}
		changed = append(changed, "claim_mapping")
	}
	if in.AllowedDomains != nil {
		if p.AllowedDomains, err = idpDomains(*in.AllowedDomains); err != nil {
			return nil, err
		}
		changed = append(changed, "allowed_domains")
	}
	return changed, nil
}

func (s *AdminService) applyAccess(ctx context.Context, realm *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	var err error
	if in.AllowedTenants != nil {
		if p.AllowedTenants, err = idpTenants(*in.AllowedTenants); err != nil {
			return nil, err
		}
		if len(p.AllowedTenants) > 0 && p.Kind != domain.IdentityProviderEntra {
			return nil, adminInvalid("allowed_tenants", i18n.M("admin.error.idp_tenants_entra", "allowed_tenants: only for an Entra ID provider"))
		}
		changed = append(changed, "allowed_tenants")
	}
	if in.DefaultRoles != nil {
		if p.DefaultRoles, err = s.checkRoleIDs(ctx, realm.ID, *in.DefaultRoles); err != nil {
			return nil, err
		}
		changed = append(changed, "default_roles")
	}
	if in.DefaultGroups != nil {
		if p.DefaultGroups, err = s.checkGroupIDs(ctx, realm.ID, *in.DefaultGroups); err != nil {
			return nil, err
		}
		changed = append(changed, "default_groups")
	}
	return changed, nil
}

func (s *AdminService) applyFlags(_ context.Context, _ *domain.Realm, p *domain.IdentityProvider, in IdentityProviderInput) ([]string, error) {
	changed := []string{}
	for _, f := range []struct {
		in   *bool
		to   *bool
		name string
	}{
		{in.Enabled, &p.Enabled, "enabled"}, {in.AutoProvisioning, &p.AutoProvisioning, "auto_provisioning"},
		{in.TrustEmail, &p.TrustEmail, "trust_email"}, {in.LinkByEmail, &p.LinkByEmail, "link_by_email"},
		{in.RedirectByDefault, &p.RedirectByDefault, "redirect_by_default"},
	} {
		if f.in != nil {
			*f.to = *f.in
			changed = append(changed, f.name)
		}
	}
	if !p.Enabled { // the sign-in page cannot send anybody there
		p.RedirectByDefault = false
	}
	// Any tenant's administrator can give its users any address (nOAuth).
	if p.TrustEmail && p.Kind == domain.IdentityProviderEntra {
		return nil, adminInvalid("trust_email", i18n.M("admin.error.idp_trust_entra", "trust_email: not for Entra ID, whose addresses are not verified. Ask for the xms_edov claim instead"))
	}
	return changed, nil
}

func (s *AdminService) CreateIdentityProvider(ctx context.Context, actor AdminActor, realm *domain.Realm, in IdentityProviderInput) (IdentityProviderView, error) {
	alias := strings.ToLower(strOr(in.Alias, ""))
	if !providerAliasRE.MatchString(alias) {
		return IdentityProviderView{}, adminInvalid("alias", i18n.M("admin.error.idp_alias", "alias: lower-case letters, digits and dashes, 1 to 63 characters"))
	}
	kind := domain.IdentityProviderKind(strOr(in.Kind, string(domain.IdentityProviderOIDC)))
	if _, fixed := fixedIssuers[kind]; kind != domain.IdentityProviderOIDC && !fixed {
		return IdentityProviderView{}, adminInvalid("kind", i18n.M("admin.error.idp_kind", "kind: oidc, github or entra"))
	}
	scopes := []string{"profile", "email"}
	if kind == domain.IdentityProviderGitHub {
		scopes = []string{"read:user", "user:email"}
	}
	if in.Name == nil || in.ClientID == nil || (in.IssuerURL == nil && kind == domain.IdentityProviderOIDC) {
		return IdentityProviderView{}, adminInvalid("issuer_url", i18n.M("admin.error.idp_required", "name and client_id are required, and issuer_url for a generic OIDC provider"))
	}
	now := s.d.Now()
	// The issuer of GitHub and Entra ID is set here: another one in the input
	// is refused as a change of issuer.
	p := &domain.IdentityProvider{ID: uuid.NewString(), RealmID: realm.ID, Alias: alias, Kind: kind, Enabled: true,
		IssuerURL: fixedIssuers[kind], Scopes: scopes, ClaimMapping: map[string]string{}, CreatedAt: now, UpdatedAt: now}
	if _, err := s.applyProviderInput(ctx, realm, p, in); err != nil {
		return IdentityProviderView{}, err
	}
	err := s.d.Tx.InTx(ctx, func(ctx context.Context) error {
		if err := s.d.Federation.d.Providers.Create(ctx, p); err != nil {
			return err
		}
		if p.RedirectByDefault {
			return s.d.Federation.d.Providers.ClearRedirectByDefault(ctx, realm.ID, p.ID)
		}
		return nil
	})
	if errors.Is(err, repository.ErrConflict) {
		return IdentityProviderView{}, adminConflict("identity_provider_exists", i18n.M("admin.error.idp_exists", "a provider with this alias or name already exists"))
	}
	if err != nil {
		return IdentityProviderView{}, fmt.Errorf("create identity provider: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.IdentityProviderCreated, "IdentityProvider", p.ID, domain.AuditLogInfo, map[string]interface{}{
		"alias": p.Alias, "kind": p.Kind, "issuer": p.IssuerURL, "enabled": p.Enabled, "auto_provisioning": p.AutoProvisioning, "link_by_email": p.LinkByEmail,
	})
	return s.identityProviderView(ctx, realm, p)
}

func (s *AdminService) UpdateIdentityProvider(ctx context.Context, actor AdminActor, realm *domain.Realm, id string, in IdentityProviderInput) (IdentityProviderView, error) {
	p, err := s.providerInRealm(ctx, realm.ID, id)
	if err != nil {
		return IdentityProviderView{}, err
	}
	changed, err := s.applyProviderInput(ctx, realm, p, in)
	if err != nil {
		return IdentityProviderView{}, err
	}
	removed := 0
	err = s.d.Tx.InTx(ctx, func(ctx context.Context) error {
		if p, err = s.d.Federation.d.Providers.Update(ctx, p); err != nil {
			return err
		}
		if in.RemoveLinks {
			if removed, err = s.d.Federation.d.Providers.DeleteLinks(ctx, p.ID); err != nil {
				return err
			}
		}
		if p.RedirectByDefault {
			return s.d.Federation.d.Providers.ClearRedirectByDefault(ctx, realm.ID, p.ID)
		}
		return nil
	})
	if errors.Is(err, repository.ErrConflict) {
		return IdentityProviderView{}, adminConflict("identity_provider_exists", i18n.M("admin.error.idp_exists", "a provider with this alias or name already exists"))
	}
	if err != nil {
		return IdentityProviderView{}, fmt.Errorf("update identity provider: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.IdentityProviderUpdated, "IdentityProvider", p.ID, domain.AuditLogInfo, map[string]interface{}{
		"alias": p.Alias, "changed": changed, "enabled": p.Enabled, "links_removed": removed,
	})
	return s.identityProviderView(ctx, realm, p)
}

// DeleteIdentityProvider deletes it with the links to it: accounts made
// through it keep working with the other ways to sign in they have.
func (s *AdminService) DeleteIdentityProvider(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) error {
	p, err := s.providerInRealm(ctx, realm.ID, id)
	if err != nil {
		return err
	}
	if err := s.d.Federation.d.Providers.Delete(ctx, p.ID); err != nil {
		return fmt.Errorf("delete identity provider: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.IdentityProviderDeleted, "IdentityProvider", p.ID, domain.AuditLogInfo, map[string]interface{}{"alias": p.Alias})
	return nil
}

// LinkedAccountView: the account of a user at an identity provider.
type LinkedAccountView struct {
	ID           string     `json:"id"`
	ProviderName string     `json:"provider_name"`
	Subject      string     `json:"subject"` // the user's id there
	LinkedAt     time.Time  `json:"linked_at"`
	LastLoginAt  *time.Time `json:"last_login_at"`
}

func (s *AdminService) linkedAccounts(ctx context.Context, userID string) ([]LinkedAccountView, error) {
	out := []LinkedAccountView{}
	if s.d.Federation == nil {
		return out, nil
	}
	links, err := s.d.Federation.d.Providers.ListLinksByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("linked accounts: %w", err)
	}
	for _, l := range links {
		p, err := s.d.Federation.d.Providers.Get(ctx, l.IdentityProviderID)
		if err != nil {
			return nil, fmt.Errorf("linked accounts: provider: %w", err)
		}
		out = append(out, LinkedAccountView{ID: l.ID, ProviderName: p.Name, Subject: l.ExternalSubject, LinkedAt: l.LinkedAt, LastLoginAt: l.LastLoginAt})
	}
	return out, nil
}

// UnlinkAccount removes the link of a user to their account at a provider:
// the provider made that account again, or it is somebody else's now. The
// next sign-in there is a first one.
func (s *AdminService) UnlinkAccount(ctx context.Context, actor AdminActor, realm *domain.Realm, userID, linkID string) error {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return err
	}
	links, err := s.linkedAccounts(ctx, u.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(links, func(l LinkedAccountView) bool { return l.ID == linkID })
	if i < 0 {
		return adminNotFound(i18n.M("admin.error.not_found.linked_account", "linked account not found"))
	}
	if err := s.d.Federation.d.Providers.DeleteLink(ctx, linkID); err != nil {
		return fmt.Errorf("unlink account: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.FederationUnlinked, "User", u.ID, domain.AuditLogWarning, map[string]interface{}{
		"provider": links[i].ProviderName, "subject": links[i].Subject,
	})
	return nil
}
