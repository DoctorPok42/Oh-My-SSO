package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sso.internal/sso/internal/i18n"
	"strings"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

var ErrInvalidClientConfig = errors.New("service: invalid client configuration")

const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	// GrantDeviceCode: the device authorization grant (RFC 8628), for a
	// device without a browser (a CLI, a TV).
	GrantDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
	// GrantTokenExchange: token exchange (RFC 8693), for a service calling
	// another one on behalf of a user whose access token it received.
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// Client authentication methods at the token endpoint (RFC 7591 names).
const (
	AuthMethodClientSecretBasic = "client_secret_basic"
	AuthMethodClientSecretPost  = "client_secret_post"
	// AuthMethodPrivateKeyJWT: a JWT signed with the client's own key (RFC
	// 7523, OIDC Core section 9). No secret is shared.
	AuthMethodPrivateKeyJWT = "private_key_jwt"
	AuthMethodNone          = "none"
)

// maxClientKeys: keys in the JWKS of a private_key_jwt client (two during a
// rotation is the usual case).
const maxClientKeys = 10

// StandardOIDCScopes are handled natively by the OIDC adapter (no
// ClientScope row needed). offline_access asks for a refresh token.
var StandardOIDCScopes = []string{"openid", "profile", "email", "offline_access"}

var clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

// OIDCClientInput is what an admin provides to create an OIDC client.
type OIDCClientInput struct {
	RealmID  string
	Name     string
	ClientID string
	// Public: an app that cannot keep a secret (SPA, mobile, CLI). It has
	// no secret and must use PKCE.
	Public                 bool
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	// WebOrigins: browser origins (CORS) allowed to read the client's
	// responses. Empty: the origins of RedirectURIs.
	WebOrigins []string
	// BackchannelLogoutURI / FrontchannelLogoutURI: told when a session of
	// the client ends (OIDC Back- and Front-Channel Logout 1.0). "": not.
	BackchannelLogoutURI  string
	FrontchannelLogoutURI string
	// Scopes the client may request: standard ones and names of existing
	// ClientScopes of the realm. "openid" is always added.
	Scopes []string
	// GrantTypes: empty means authorization_code + refresh_token.
	GrantTypes []string
	// TokenEndpointAuthMethod for confidential clients: client_secret_basic
	// (default), client_secret_post or private_key_jwt.
	TokenEndpointAuthMethod string
	// JWKS / JWKSURI: the public keys of a private_key_jwt client, one of
	// the two (RFC 7591 "jwks" and "jwks_uri"). Ignored for other methods.
	JWKS    string
	JWKSURI string
	// DisablePKCE turns PKCE off for a confidential client. Refused for a
	// public client.
	DisablePKCE bool
	AllowRoles  []string
	AllowGroups []string
	// ServiceRoles: role names given to the client's own service account
	// (client_credentials grant); its tokens get the scopes of these roles.
	ServiceRoles []string
	// Secret supplied from outside (config-as-code). Empty: generated.
	Secret         string
	GrantedBy      string // written on ClientRole/ClientGroup rows ("cli:alice")
	RequireConsent bool
	// RequirePAR: /authorize only through a pushed authorization request.
	RequirePAR bool
	// DPoPBoundAccessTokens: token requests only with a DPoP proof (RFC 9449).
	DPoPBoundAccessTokens bool
}

// OIDCClientService creates and maintains OIDC clients.
type OIDCClientService struct {
	clients repository.ClientRepository
	scopes  repository.ClientScopeRepository
	roles   repository.RoleRepository
	groups  repository.GroupRepository
}

func NewOIDCClientService(clients repository.ClientRepository, scopes repository.ClientScopeRepository,
	roles repository.RoleRepository, groups repository.GroupRepository) *OIDCClientService {
	return &OIDCClientService{clients: clients, scopes: scopes, roles: roles, groups: groups}
}

// Create validates the input, creates the client and its grants, and returns
// the secret (empty for a public client). The secret is shown once: only its
// hash is stored.
func (s *OIDCClientService) Create(ctx context.Context, in OIDCClientInput) (*domain.ClientApp, string, error) {
	cfg, err := NormalizeOIDCClient(in)
	if err != nil {
		return nil, "", err
	}
	if _, err := s.clients.GetByRealmAndClientID(ctx, in.RealmID, cfg.ClientID); err == nil {
		return nil, "", fmt.Errorf("%w: client_id %q already exists in this realm", ErrInvalidClientConfig, cfg.ClientID)
	} else if !errors.Is(err, repository.ErrNotFound) {
		return nil, "", err
	}

	// Resolve every name BEFORE writing anything: a typo must not leave a
	// half-created client behind.
	custom, err := s.resolveScopes(ctx, in.RealmID, cfg.CustomScopes)
	if err != nil {
		return nil, "", err
	}
	roleIDs, err := s.resolveRoles(ctx, in.RealmID, in.AllowRoles)
	if err != nil {
		return nil, "", err
	}
	groupIDs, err := s.resolveGroups(ctx, in.RealmID, in.AllowGroups)
	if err != nil {
		return nil, "", err
	}
	serviceRoleIDs, err := s.resolveRoles(ctx, in.RealmID, in.ServiceRoles)
	if err != nil {
		return nil, "", err
	}

	secret, hash := "", ""
	if !in.Public && cfg.AuthMethod != AuthMethodPrivateKeyJWT {
		if in.Secret != "" {
			secret, hash = in.Secret, HashClientSecret(in.Secret)
		} else {
			secret, hash = NewClientSecret()
		}
	}

	app, err := s.clients.Create(ctx, repository.CreateClientAppParams{
		RealmID:  in.RealmID,
		Name:     cfg.Name,
		Protocol: domain.ClientAppProtocolOIDC,
	})
	if err != nil {
		return nil, "", fmt.Errorf("create client: %w", err)
	}
	clientType := domain.ClientAppTypeConfidential
	if in.Public {
		clientType = domain.ClientAppTypePublic
	}
	requirePKCE := !in.DisablePKCE
	upd := repository.UpdateClientAppParams{
		ClientID:                &cfg.ClientID,
		ClientType:              &clientType,
		RedirectURIs:            cfg.RedirectURIs,
		PostLogoutRedirectURIs:  cfg.PostLogoutRedirectURIs,
		WebOrigins:              cfg.WebOrigins,
		BackchannelLogoutURI:    &cfg.BackchannelLogoutURI,
		FrontchannelLogoutURI:   &cfg.FrontchannelLogoutURI,
		AllowedGrantTypes:       cfg.GrantTypes,
		AllowedScopes:           cfg.AllowedScopes,
		TokenEndpointAuthMethod: &cfg.AuthMethod,
		JWKS:                    &cfg.JWKS,
		JWKSURI:                 &cfg.JWKSURI,
		RequirePKCE:             &requirePKCE,
		RequireConsent:          &in.RequireConsent,
		RequirePAR:              &in.RequirePAR,
		DPoPBoundAccessTokens:   &in.DPoPBoundAccessTokens,
	}
	if hash != "" {
		upd.ClientSecretHash = &hash
	}
	if app, err = s.clients.Update(ctx, app.ID, upd); err != nil {
		return nil, "", fmt.Errorf("configure client: %w", err)
	}

	for _, id := range custom {
		if err := s.clients.MapScope(ctx, app.ID, id); err != nil {
			return nil, "", fmt.Errorf("map scope: %w", err)
		}
	}
	for _, id := range roleIDs {
		if err := s.clients.GrantRole(ctx, app.ID, id, in.GrantedBy); err != nil {
			return nil, "", fmt.Errorf("grant role: %w", err)
		}
	}
	for _, id := range groupIDs {
		if err := s.clients.GrantGroup(ctx, app.ID, id, in.GrantedBy); err != nil {
			return nil, "", fmt.Errorf("grant group: %w", err)
		}
	}
	for _, id := range serviceRoleIDs {
		if err := s.clients.AddServiceRole(ctx, app.ID, id); err != nil {
			return nil, "", fmt.Errorf("add service role: %w", err)
		}
	}
	return app, secret, nil
}

// RotateSecret replaces the secret of a confidential client. The old one
// stops working at once: deploy the new one to the application first.
func (s *OIDCClientService) RotateSecret(ctx context.Context, realmID, clientID string) (string, error) {
	app, err := s.clients.GetByRealmAndClientID(ctx, realmID, clientID)
	if errors.Is(err, repository.ErrNotFound) {
		return "", fmt.Errorf("%w: unknown client_id %q", ErrInvalidClientConfig, clientID)
	}
	if err != nil {
		return "", err
	}
	if app.ClientType == domain.ClientAppTypePublic {
		return "", fmt.Errorf("%w: %q is a public client, it has no secret", ErrInvalidClientConfig, clientID)
	}
	if app.TokenEndpointAuthMethod == AuthMethodPrivateKeyJWT {
		return "", fmt.Errorf("%w: %q signs with its own key (private_key_jwt), it has no secret", ErrInvalidClientConfig, clientID)
	}
	secret, hash := NewClientSecret()
	if _, err := s.clients.Update(ctx, app.ID, repository.UpdateClientAppParams{ClientSecretHash: &hash}); err != nil {
		return "", err
	}
	return secret, nil
}

// List returns the OIDC clients of a realm (deleted ones excluded).
func (s *OIDCClientService) List(ctx context.Context, realmID string) ([]*domain.ClientApp, error) {
	all, err := s.clients.ListByRealm(ctx, realmID)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ClientApp, 0, len(all))
	for _, c := range all {
		if c.Protocol == domain.ClientAppProtocolOIDC && !c.IsDeleted() {
			out = append(out, c)
		}
	}
	return out, nil
}

// NormalizedOIDCClient is the validated form of OIDCClientInput.
type NormalizedOIDCClient struct {
	Name                   string
	ClientID               string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	WebOrigins             []string // normalized: scheme://host[:port]
	BackchannelLogoutURI   string
	FrontchannelLogoutURI  string
	GrantTypes             []string
	AllowedScopes          []string // every allowed scope name, standard + custom
	CustomScopes           []string // the ones that need a ClientScope row
	AuthMethod             string
	// JWKS (re-encoded) or JWKSURI of a private_key_jwt client; both empty
	// for another method.
	JWKS    string
	JWKSURI string
}

// NormalizeOIDCClient checks an input without touching the database.
func NormalizeOIDCClient(in OIDCClientInput) (*NormalizedOIDCClient, error) {
	bad := func(t i18n.Text) error {
		return newTextError(ErrInvalidClientConfig, t)
	}
	out := &NormalizedOIDCClient{Name: strings.TrimSpace(in.Name), ClientID: strings.TrimSpace(in.ClientID)}
	if !clientIDPattern.MatchString(out.ClientID) {
		return nil, bad(i18n.M("admin.error.client_id_bad", "client_id must be 1-128 characters among A-Z a-z 0-9 . _ ~ -"))
	}
	if out.Name == "" {
		out.Name = out.ClientID
	}

	grants := in.GrantTypes
	if len(grants) == 0 {
		grants = []string{GrantAuthorizationCode, GrantRefreshToken}
	}
	for _, g := range grants {
		if g != GrantAuthorizationCode && g != GrantRefreshToken && g != GrantClientCredentials && g != GrantDeviceCode && g != GrantTokenExchange {
			return nil, bad(i18n.M("admin.error.grant_unsupported", "grant type \"{grant}\" is not supported (only authorization_code, refresh_token, client_credentials, the device code and token exchange)", "grant", g))
		}
		out.GrantTypes = appendUnique(out.GrantTypes, g)
	}
	// A machine client (client_credentials alone) has no user, so no code,
	// no redirect URI and no refresh token (RFC 6749, section 4.4.3). A
	// device (device code alone) has a user but no redirect URI.
	withCode := slices.Contains(out.GrantTypes, GrantAuthorizationCode)
	withUser := withCode || slices.Contains(out.GrantTypes, GrantDeviceCode)
	if !withUser && slices.Contains(out.GrantTypes, GrantRefreshToken) {
		return nil, bad(i18n.M("admin.error.code_grant_required", "the refresh_token grant needs the authorization_code or the device code grant"))
	}
	if in.Public && slices.Contains(out.GrantTypes, GrantClientCredentials) {
		return nil, bad(i18n.M("admin.error.client_credentials_public", "a public client cannot use the client_credentials grant"))
	}
	if in.Public && slices.Contains(out.GrantTypes, GrantTokenExchange) {
		return nil, bad(i18n.M("admin.error.token_exchange_public", "a public client cannot use the token exchange grant"))
	}
	// Its tokens carry admin rights: ExchangeToken refuses it anyway.
	if out.ClientID == domain.InternalAdminClientID && slices.Contains(out.GrantTypes, GrantTokenExchange) {
		return nil, bad(i18n.M("admin.error.token_exchange_console", "the admin console's client cannot use the token exchange grant"))
	}

	if withCode && len(in.RedirectURIs) == 0 {
		return nil, bad(i18n.M("admin.error.redirect_required", "at least one redirect URI is required"))
	}
	for _, u := range in.RedirectURIs {
		if err := validateRedirectURI(u, in.Public); err != nil {
			return nil, bad(i18n.M("admin.error.redirect_bad", "redirect URI \"{uri}\": {error}", "uri", u, "error", err))
		}
		out.RedirectURIs = appendUnique(out.RedirectURIs, u)
	}
	for _, u := range in.PostLogoutRedirectURIs {
		if err := validateRedirectURI(u, in.Public); err != nil {
			return nil, bad(i18n.M("admin.error.post_logout_bad", "post-logout redirect URI \"{uri}\": {error}", "uri", u, "error", err))
		}
		out.PostLogoutRedirectURIs = appendUnique(out.PostLogoutRedirectURIs, u)
	}
	if out.PostLogoutRedirectURIs == nil {
		out.PostLogoutRedirectURIs = []string{}
	}
	out.WebOrigins = []string{}
	for _, o := range in.WebOrigins {
		norm, err := normalizeWebOrigin(strings.TrimSpace(o))
		if err != nil {
			return nil, bad(i18n.M("admin.error.web_origin_bad", "web origin \"{origin}\": {error}", "origin", o, "error", err))
		}
		out.WebOrigins = appendUnique(out.WebOrigins, norm)
	}
	if u := strings.TrimSpace(in.BackchannelLogoutURI); u != "" {
		if err := validateLogoutURI(u); err != nil {
			return nil, bad(i18n.M("admin.error.backchannel_bad", "back-channel logout URI \"{uri}\": {error}", "uri", u, "error", err))
		}
		out.BackchannelLogoutURI = u
	}
	if u := strings.TrimSpace(in.FrontchannelLogoutURI); u != "" {
		if err := validateLogoutURI(u); err != nil {
			return nil, bad(i18n.M("admin.error.frontchannel_bad", "front-channel logout URI \"{uri}\": {error}", "uri", u, "error", err))
		}
		if !sameOriginAsOne(u, out.RedirectURIs) {
			// Front-Channel Logout 1.0, section 2: it is the application's own
			// page, never another site framed by the IdP.
			return nil, bad(i18n.M("admin.error.frontchannel_origin",
				"front-channel logout URI \"{uri}\" must have the scheme, host and port of a redirect URI", "uri", u))
		}
		out.FrontchannelLogoutURI = u
	}

	out.AllowedScopes = []string{"openid"}
	for _, sc := range in.Scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if strings.ContainsAny(sc, " \"\\") {
			return nil, bad(i18n.M("admin.error.scope_char", "scope \"{scope}\" contains a forbidden character", "scope", sc))
		}
		out.AllowedScopes = appendUnique(out.AllowedScopes, sc)
		if !slices.Contains(StandardOIDCScopes, sc) {
			out.CustomScopes = appendUnique(out.CustomScopes, sc)
		}
	}
	if slices.Contains(out.AllowedScopes, "offline_access") && !slices.Contains(out.GrantTypes, GrantRefreshToken) {
		return nil, bad(i18n.M("admin.error.offline_needs_refresh", "offline_access needs the refresh_token grant"))
	}

	switch {
	case in.Public:
		if in.DisablePKCE {
			return nil, bad(i18n.M("admin.error.pkce_public", "PKCE cannot be disabled for a public client"))
		}
		if in.Secret != "" {
			return nil, bad(i18n.M("admin.error.public_no_secret", "a public client has no secret"))
		}
		if in.TokenEndpointAuthMethod != "" && in.TokenEndpointAuthMethod != AuthMethodNone {
			return nil, bad(i18n.M("admin.error.public_auth_only", "a public client authenticates with \"{method}\" only", "method", AuthMethodNone))
		}
		out.AuthMethod = AuthMethodNone
	default:
		switch in.TokenEndpointAuthMethod {
		case "", AuthMethodClientSecretBasic:
			out.AuthMethod = AuthMethodClientSecretBasic
		case AuthMethodClientSecretPost:
			out.AuthMethod = AuthMethodClientSecretPost
		case AuthMethodPrivateKeyJWT:
			out.AuthMethod = AuthMethodPrivateKeyJWT
			if in.Secret != "" {
				return nil, bad(i18n.M("admin.error.private_key_jwt_secret", "a private_key_jwt client has no secret"))
			}
			var err error
			if out.JWKS, out.JWKSURI, err = normalizeClientKeys(in.JWKS, in.JWKSURI); err != nil {
				return nil, err
			}
		default:
			return nil, bad(i18n.M("admin.error.auth_method_unsupported", "token endpoint auth method \"{method}\" is not supported", "method", in.TokenEndpointAuthMethod))
		}
		if in.Secret != "" && len(in.Secret) < MinClientSecretLength {
			return nil, bad(i18n.M("admin.error.secret_min", "a supplied secret needs at least {min} characters", "min", MinClientSecretLength))
		}
	}
	return out, nil
}

// validateRedirectURI applies OAuth 2.0 Security BCP (RFC 9700, section 4.1)
// and RFC 8252 (native apps): exact absolute URIs, no fragment, no wildcard,
// https, or http on the loopback interface only. Custom schemes
// ("com.example.app:/cb") are for native, i.e. public, apps.
func validateRedirectURI(raw string, public bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !u.IsAbs() {
		return errors.New("must be absolute")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must not contain a fragment")
	}
	if strings.Contains(raw, "*") {
		return errors.New("wildcards are not allowed")
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return errors.New("missing host")
		}
		return nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return errors.New("http is only allowed for localhost / loopback addresses")
		}
		return nil
	case "javascript", "data", "file", "vbscript":
		return fmt.Errorf("scheme %q is not allowed", u.Scheme)
	default:
		if !public {
			return errors.New("custom schemes are for public (native) clients")
		}
		if !strings.Contains(u.Scheme, ".") {
			return errors.New("a custom scheme must be a reverse domain name, e.g. com.example.app (RFC 8252, section 7.1)")
		}
		return nil
	}
}

// normalizeWebOrigin checks a CORS origin: the rules of a confidential
// redirect URI (https, or http on loopback; no wildcard), and nothing after
// the host and port. It returns it as a browser sends it.
func normalizeWebOrigin(raw string) (string, error) {
	if err := validateRedirectURI(raw, false); err != nil {
		return "", err
	}
	u, _ := url.Parse(raw)
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.User != nil {
		return "", errors.New("an origin is scheme://host[:port], without path, query or user")
	}
	// A browser sends an IDN host in its ASCII form: a Unicode one would never match.
	if strings.ContainsFunc(u.Host, func(c rune) bool { return c > 0x7f }) {
		return "", errors.New("use the ASCII (punycode, xn--) form of the host")
	}
	o, ok := domain.WebOriginOf(raw)
	if !ok {
		return "", errors.New("missing host")
	}
	return o, nil
}

// validateLogoutURI: a back- or front-channel logout URI is an http(s) URL
// of the application, like a confidential client's redirect URI (https, or
// http on the loopback interface), without user info.
func validateLogoutURI(raw string) error {
	if err := validateRedirectURI(raw, false); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	if u.User != nil {
		return errors.New("must not contain user info")
	}
	return nil
}

// sameOriginAsOne: raw has the scheme, host and port of one of uris.
func sameOriginAsOne(raw string, uris []string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	for _, r := range uris {
		v, err := url.Parse(r)
		if err == nil && strings.EqualFold(v.Scheme, u.Scheme) && strings.EqualFold(v.Host, u.Host) {
			return true
		}
	}
	return false
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func appendUnique(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func (s *OIDCClientService) resolveScopes(ctx context.Context, realmID string, names []string) ([]string, error) {
	ids := make([]string, 0, len(names))
	for _, n := range names {
		cs, err := s.scopes.GetByRealmAndName(ctx, realmID, n)
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown client scope %q (create it first, or use a standard scope: %s)",
				ErrInvalidClientConfig, n, strings.Join(StandardOIDCScopes, ", "))
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, cs.ID)
	}
	return ids, nil
}

func (s *OIDCClientService) resolveRoles(ctx context.Context, realmID string, names []string) ([]string, error) {
	ids := make([]string, 0, len(names))
	for _, n := range names {
		r, err := s.roles.GetByRealmAndName(ctx, realmID, n)
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown role %q", ErrInvalidClientConfig, n)
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, r.ID)
	}
	return ids, nil
}

func (s *OIDCClientService) resolveGroups(ctx context.Context, realmID string, names []string) ([]string, error) {
	ids := make([]string, 0, len(names))
	for _, n := range names {
		g, err := s.groups.GetByRealmAndName(ctx, realmID, n)
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown group %q", ErrInvalidClientConfig, n)
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, g.ID)
	}
	return ids, nil
}
