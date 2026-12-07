package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

const (
	// Used when the client row has no usable value.
	defaultAccessTokenTTL  = 5 * time.Minute
	defaultRefreshTokenTTL = 30 * 24 * time.Hour

	scopeOfflineAccess = "offline_access"
)

func (s *IdentityCoreService) LookupClient(ctx context.Context, realmID string, protocol domain.ClientAppProtocol, protocolID string) (*core.ProtocolClient, error) {
	if realmID == "" || protocolID == "" {
		return nil, core.ErrClientNotFound
	}
	var (
		app *domain.ClientApp
		err error
	)
	switch protocol {
	case domain.ClientAppProtocolOIDC:
		app, err = s.clients.GetByRealmAndClientID(ctx, realmID, protocolID)
	case domain.ClientAppProtocolSAML2:
		app, err = s.clients.GetByRealmAndEntityID(ctx, realmID, protocolID)
	default:
		return nil, core.ErrClientNotFound
	}
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrClientNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup client: %w", err)
	}
	if app.IsDeleted() || app.Status != domain.ClientAppActive || app.Protocol != protocol || app.RealmID != realmID {
		return nil, core.ErrClientNotFound
	}
	scopes, err := s.clients.ListScopes(ctx, app.ID)
	if err != nil {
		return nil, fmt.Errorf("lookup client: scopes: %w", err)
	}
	return &core.ProtocolClient{App: app, Scopes: scopes}, nil
}

// RealmRequiresPAR reads the setting through the one-minute cache. Strict: a
// database error must not turn the realm's rule off.
func (s *IdentityCoreService) RealmRequiresPAR(ctx context.Context, realmID string) (bool, error) {
	st, err := s.settings.getStrict(ctx, realmID)
	if err != nil {
		return false, fmt.Errorf("realm settings: %w", err)
	}
	return st.RequirePAR, nil
}

func (s *IdentityCoreService) RealmWebOrigins(ctx context.Context, realmID string) ([]string, error) {
	apps, err := s.clients.ListByRealm(ctx, realmID)
	if err != nil {
		return nil, fmt.Errorf("realm web origins: %w", err)
	}
	var out []string
	for _, app := range apps {
		if !app.IsDeleted() && app.Status == domain.ClientAppActive && app.Protocol == domain.ClientAppProtocolOIDC {
			out = append(out, app.AllowedWebOrigins()...)
		}
	}
	return out, nil
}

func (s *IdentityCoreService) ClientByRef(ctx context.Context, clientRef string) (*core.ProtocolClient, error) {
	if clientRef == "" {
		return nil, core.ErrClientNotFound
	}
	app, err := s.clients.GetByID(ctx, clientRef)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrClientNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("client by ref: %w", err)
	}
	if app.IsDeleted() || app.Status != domain.ClientAppActive {
		return nil, core.ErrClientNotFound
	}
	scopes, err := s.clients.ListScopes(ctx, app.ID)
	if err != nil {
		return nil, fmt.Errorf("client by ref: scopes: %w", err)
	}
	return &core.ProtocolClient{App: app, Scopes: scopes}, nil
}

func (s *IdentityCoreService) AuthenticateClient(ctx context.Context, clientRef, secret string) error {
	app, err := s.clients.GetByID(ctx, clientRef)
	if errors.Is(err, repository.ErrNotFound) {
		return core.ErrInvalidClientSecret
	}
	if err != nil {
		return fmt.Errorf("authenticate client: %w", err)
	}
	// A private_key_jwt client proves itself with a signed assertion: an old
	// secret left from before the switch must not work any more.
	if app.IsDeleted() || app.Status != domain.ClientAppActive || app.ClientType == domain.ClientAppTypePublic ||
		app.TokenEndpointAuthMethod == AuthMethodPrivateKeyJWT || !verifyClientSecret(secret, app.ClientSecretHash) {
		return core.ErrInvalidClientSecret
	}
	return nil
}

func (s *IdentityCoreService) IssueTokens(ctx context.Context, req core.TokenRequest) (*core.IssuedTokens, error) {
	sess, client, err := s.tokenContext(ctx, req.SessionID, req.ClientRef)
	if err != nil {
		return nil, err
	}
	if err := checkDPoPRequired(client, req.DPoPJKT); err != nil {
		return nil, err
	}
	g, err := s.newTokenGrant(ctx, client.RealmID, req.Scopes, req.Resources, req.Audience)
	if err != nil {
		return nil, err
	}
	g.dpopJKT = req.DPoPJKT
	// offline_access: the refresh token belongs to a session of its own, not
	// to the browser session, so that it outlives the latter.
	refreshSess := sess
	if req.WithRefreshToken && slices.Contains(g.scopes, scopeOfflineAccess) {
		if refreshSess, err = s.sessions.CreateOffline(ctx, sess, client.ID); err != nil {
			return nil, err
		}
	}
	issued, err := s.issueTokens(ctx, sess, refreshSess, client, g, uuid.NewString(), req.WithRefreshToken)
	if err != nil && refreshSess != sess {
		// Nothing was handed out: do not leave an offline session behind.
		if rerr := s.sessions.Revoke(ctx, refreshSess.ID, domain.SessionRevokedExpired); rerr != nil {
			s.logger.WarnContext(ctx, "issue tokens: could not close the offline session", "session_id", refreshSess.ID, "error", rerr)
		}
	}
	return issued, err
}

func (s *IdentityCoreService) IssueServiceAccountToken(ctx context.Context, clientRef string, requested, resources []string, dpopJKT string) (*domain.Token, error) {
	client, err := s.clients.GetByID(ctx, clientRef)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrClientNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("issue service account token: load client: %w", err)
	}
	if client.IsDeleted() || client.Status != domain.ClientAppActive || client.ClientType == domain.ClientAppTypePublic ||
		!slices.Contains(client.AllowedGrantTypes, GrantClientCredentials) {
		return nil, core.ErrForbidden
	}
	// An application suspended by an administrator (timeout on the client)
	// is suspended for its service account too. Its tokens were revoked when
	// the timeout started; no new one while it lasts.
	if err := checkTimeout(ctx, s.timeouts, "", client.ID); err != nil {
		return nil, err
	}
	if err := checkDPoPRequired(client, dpopJKT); err != nil {
		return nil, err
	}

	held, required, err := s.rbac.ServiceAccountClientScopes(ctx, client.ID)
	if err != nil {
		return nil, fmt.Errorf("issue service account token: %w", err)
	}
	scopes, err := serviceAccountScopes(held, required, requested)
	if err != nil {
		return nil, err
	}
	var audience []string
	if len(resources) > 0 {
		if audience, err = s.allowedResources(ctx, client.RealmID, resources, held); err != nil {
			return nil, err
		}
		g, err := s.newTokenGrant(ctx, client.RealmID, scopes, audience, nil)
		if err != nil {
			return nil, err
		}
		scopes = g.accessScopes
	}

	tok, err := s.tokens.Create(ctx, repository.CreateTokenParams{
		ClientRefID: client.ID,
		Type:        domain.TokenAccessToken,
		JTI:         uuid.NewString(),
		ExpiresAt:   s.now().Add(seconds(client.AccessTokenTTL, defaultAccessTokenTTL)),
		Scopes:      scopes,
		Audience:    audience,
		Subject:     client.ClientID,
		DPoPJKT:     dpopJKT,
	})
	if err != nil {
		return nil, fmt.Errorf("issue service account token: %w", err)
	}

	s.auditServiceAccountToken(ctx, client, tok)
	return tok, nil
}

// serviceAccountScopes: the scopes of a service account token, those asked
// (all of them if none), each one held by the account.
func serviceAccountScopes(held []*domain.ClientScope, required, requested []string) ([]string, error) {
	for _, sc := range requested {
		if !slices.ContainsFunc(held, func(cs *domain.ClientScope) bool { return cs.Name == sc }) {
			return nil, fmt.Errorf("%w: %q", core.ErrScopeNotGranted, sc)
		}
	}
	scopes := []string{}
	for _, cs := range filterRequestedScopes(held, requested, required) {
		scopes = append(scopes, cs.Name)
	}
	return scopes, nil
}

// auditServiceAccountToken records token.issued. The token stands if it
// fails: losing one trace beats refusing a service.
func (s *IdentityCoreService) auditServiceAccountToken(ctx context.Context, client *domain.ClientApp, tok *domain.Token) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID:      client.RealmID,
		ActorType:    domain.AuditActorClient,
		Action:       audit.TokenIssued,
		ResourceType: "Token",
		ResourceID:   tok.JTI,
		Level:        domain.AuditLogInfo,
		Status:       domain.AuditLogSuccess,
		Details: map[string]interface{}{
			"client_ref": client.ID,
			"client_id":  client.ClientID,
			"scopes":     tok.Scopes,
			"audience":   tok.Audience,
			"expires_at": tok.ExpiresAt,
		},
	}); err != nil {
		s.logger.ErrorContext(ctx, "issue service account token: could not write the audit log", "error", err)
	}
}

func (s *IdentityCoreService) ExchangeToken(ctx context.Context, req core.TokenExchange) (*domain.Token, error) {
	subject, err := s.liveUserAccessToken(ctx, req.SubjectJTI)
	if err != nil {
		return nil, err
	}
	sess, client, err := s.tokenContext(ctx, subject.SessionID, req.ClientRef)
	if err != nil {
		return nil, err
	}
	// The admin console's tokens carry the admin's rights (entitlements):
	// never minted from a token given to another application.
	if client.ClientType == domain.ClientAppTypePublic || client.ClientID == domain.InternalAdminClientID ||
		!slices.Contains(client.AllowedGrantTypes, GrantTokenExchange) {
		return nil, core.ErrForbidden
	}
	if err := checkDPoPRequired(client, req.DPoPJKT); err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(req.Scopes, func(sc string) bool { return !slices.Contains(subject.Scopes, sc) }); i >= 0 {
		return nil, fmt.Errorf("%w: %q is not a scope of the subject token", core.ErrScopeNotGranted, req.Scopes[i])
	}
	g, err := s.newTokenGrant(ctx, client.RealmID, req.Scopes, req.Resources, nil)
	if err != nil {
		return nil, err
	}
	// Exchanging again and again must not keep a user's access alive.
	exp := capToSession(s.now().Add(seconds(client.AccessTokenTTL, defaultAccessTokenTTL)), s.sessionEnd(ctx, sess))
	if subject.ExpiresAt.Before(exp) {
		exp = subject.ExpiresAt
	}
	// Audited once per client and grant: a service exchanges again each time
	// its token expires.
	seen, err := s.tokens.ExistsInFamily(ctx, subject.FamilyID, client.ID)
	if err != nil {
		return nil, fmt.Errorf("exchange token: %w", err)
	}
	tok, err := s.tokens.Create(ctx, repository.CreateTokenParams{
		SessionID:   sess.ID,
		ClientRefID: client.ID,
		Type:        domain.TokenAccessToken,
		JTI:         uuid.NewString(),
		ExpiresAt:   exp,
		Scopes:      g.accessScopes,
		Audience:    g.audience,
		FamilyID:    subject.FamilyID, // revoking the grant revokes this token too
		DPoPJKT:     req.DPoPJKT,
	})
	if err != nil {
		return nil, fmt.Errorf("exchange token: %w", err)
	}
	if err := s.closeExchangeRace(ctx, subject, tok); err != nil {
		return nil, err
	}
	if !seen {
		s.auditTokenExchange(ctx, sess, client, subject, tok)
	}
	return tok, nil
}

// liveUserAccessToken: an access token of a user, neither revoked nor
// expired. A service account token has no user to act for.
func (s *IdentityCoreService) liveUserAccessToken(ctx context.Context, jti string) (*domain.Token, error) {
	tok, err := s.LookupToken(ctx, jti)
	if err != nil {
		return nil, err
	}
	if tok.Type != domain.TokenAccessToken || tok.SessionID == "" || tok.Revoked || !s.now().Before(tok.ExpiresAt) {
		return nil, core.ErrTokenInvalid
	}
	return tok, nil
}

// closeExchangeRace: the subject token's grant or session revoked since it
// was checked. The revocation may have run before tok was inserted, so tok
// escaped it: revoke it now.
func (s *IdentityCoreService) closeExchangeRace(ctx context.Context, subject, tok *domain.Token) error {
	if cur, err := s.tokens.GetByID(ctx, subject.ID); err == nil && !cur.Revoked {
		return nil
	}
	if err := s.tokens.Revoke(ctx, tok.ID); err != nil {
		s.logger.ErrorContext(ctx, "exchange token: could not revoke the token after a revocation race", "error", err)
	}
	return core.ErrTokenInvalid
}

// auditTokenExchange records token.exchanged: the client acted for the
// user. As for token.issued, the token stands if the entry is lost.
func (s *IdentityCoreService) auditTokenExchange(ctx context.Context, sess *domain.Session, client *domain.ClientApp, subject, tok *domain.Token) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID:      client.RealmID,
		ActorType:    domain.AuditActorClient,
		TargetUserID: sess.UserID,
		Action:       audit.TokenExchanged,
		ResourceType: "Token",
		ResourceID:   tok.JTI,
		Level:        domain.AuditLogInfo,
		Status:       domain.AuditLogSuccess,
		Details: map[string]interface{}{
			"client_ref":         client.ID,
			"client_id":          client.ClientID,
			"session_id":         sess.ID,
			"subject_jti":        subject.JTI,
			"subject_client_ref": subject.ClientRefID,
			"scopes":             tok.Scopes,
			"audience":           tok.Audience,
			"expires_at":         tok.ExpiresAt,
		},
	}); err != nil {
		s.logger.ErrorContext(ctx, "exchange token: could not write the audit log", "error", err)
	}
}

func (s *IdentityCoreService) InspectRefreshToken(ctx context.Context, rawToken string) (*domain.Token, error) {
	if rawToken == "" {
		return nil, core.ErrTokenInvalid
	}
	tok, err := s.tokens.GetByHash(ctx, HashSessionToken(rawToken))
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrTokenInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("inspect refresh token: %w", err)
	}
	if tok.Type != domain.TokenRefreshToken {
		return nil, core.ErrTokenInvalid
	}
	if tok.IsUsed() && !s.inReuseInterval(ctx, tok) {
		// Checked before "revoked": after a replay the family is revoked, and
		// a second replay must still be reported (and audited) as one.
		s.refreshTokenReplayed(ctx, tok)
		return nil, core.ErrTokenReused
	}
	if tok.Revoked || !s.now().Before(tok.ExpiresAt) {
		return nil, core.ErrTokenInvalid
	}
	return tok, nil
}

func (s *IdentityCoreService) RotateRefreshToken(ctx context.Context, rawToken, clientRef string, scopes, audience []string, dpopJKT string) (*core.IssuedTokens, error) {
	old, err := s.InspectRefreshToken(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if old.ClientRefID != clientRef {
		// A client presenting another client's token: refuse, but do not
		// consume it (the rightful owner may still use it).
		return nil, core.ErrTokenInvalid
	}
	if old.DPoPJKT != "" && old.DPoPJKT != dpopJKT {
		// Stolen without its key: refused, not consumed (RFC 9449, section 5).
		return nil, core.ErrDPoPRequired
	}
	if scopes, err = narrowScopes(old.Scopes, scopes); err != nil {
		return nil, err
	}

	sess, client, err := s.tokenContext(ctx, old.SessionID, clientRef)
	if err != nil {
		return nil, err
	}
	if err := checkDPoPRequired(client, dpopJKT); err != nil {
		return nil, err
	}
	// Before the claim: a wrong "resource" must not consume the token.
	g, err := s.newTokenGrant(ctx, client.RealmID, scopes, old.Audience, audience)
	if err != nil {
		return nil, err
	}
	g.dpopJKT = dpopJKT
	if err := s.claimRefreshToken(ctx, old); err != nil {
		return nil, err
	}

	// Refresh tokens are bound to the SSO session: using one is activity,
	// it keeps the session's idle timer from running out (Keycloak does the
	// same). The session's maximum lifetime still applies.
	if sess, err = s.sessions.TouchActive(ctx, sess.ID); err != nil {
		return nil, err
	}
	issued, err := s.issueTokens(ctx, sess, sess, client, g, old.FamilyID, true)
	if err != nil {
		return nil, err
	}
	if err := s.closeReplayRace(ctx, old); err != nil {
		return nil, err
	}
	return issued, nil
}

// narrowScopes: nil asks for every scope of the grant; otherwise each one
// asked must have been granted.
func narrowScopes(granted, asked []string) ([]string, error) {
	if asked == nil {
		return granted, nil
	}
	for _, sc := range asked {
		if !slices.Contains(granted, sc) {
			return nil, fmt.Errorf("%w: scope %q was not granted", core.ErrTokenInvalid, sc)
		}
	}
	return asked, nil
}

// claimRefreshToken is the one atomic step of a rotation: whoever marks the
// token first owns it.
func (s *IdentityCoreService) claimRefreshToken(ctx context.Context, old *domain.Token) error {
	won, err := s.tokens.MarkUsed(ctx, old.ID, s.now())
	if err != nil {
		return fmt.Errorf("rotate refresh token: %w", err)
	}
	if won {
		return nil
	}
	// Another request exchanged (or revoked) it a moment ago. If it was
	// exchanged, two parties hold the same token: treat it as a replay,
	// unless the client's reuse interval still covers it.
	cur, err := s.tokens.GetByID(ctx, old.ID)
	if err != nil || !cur.IsUsed() {
		return core.ErrTokenInvalid
	}
	if s.inReuseInterval(ctx, cur) {
		if cur.Revoked {
			return core.ErrTokenInvalid
		}
		// A retry after a lost response: issue again, in the same family.
		s.logger.InfoContext(ctx, "refresh token exchanged again within the client's reuse interval",
			"family_id", cur.FamilyID, "client_ref", cur.ClientRefID)
		return nil
	}
	s.refreshTokenReplayed(ctx, cur)
	return core.ErrTokenReused
}

// inReuseInterval: tok was exchanged less than its client's
// refresh_token_reuse_interval ago (0, the default, disables it).
func (s *IdentityCoreService) inReuseInterval(ctx context.Context, tok *domain.Token) bool {
	client, err := s.clients.GetByID(ctx, tok.ClientRefID)
	if err != nil || client.RefreshTokenReuseInterval <= 0 {
		return false
	}
	return s.now().Before(tok.UsedAt.Add(time.Duration(client.RefreshTokenReuseInterval) * time.Second))
}

// closeReplayRace: a loser of MarkUsed revokes the family, maybe just BEFORE
// our new tokens were inserted (so they escaped it). It always revokes the
// old row too, so check it again.
func (s *IdentityCoreService) closeReplayRace(ctx context.Context, old *domain.Token) error {
	if cur, err := s.tokens.GetByID(ctx, old.ID); err != nil || cur.Revoked {
		if _, rerr := s.tokens.RevokeFamily(ctx, old.FamilyID); rerr != nil {
			s.logger.ErrorContext(ctx, "rotate refresh token: could not revoke the family after a replay", "error", rerr)
		}
		return core.ErrTokenReused
	}
	return nil
}

func (s *IdentityCoreService) LookupToken(ctx context.Context, jti string) (*domain.Token, error) {
	if jti == "" {
		return nil, core.ErrTokenInvalid
	}
	tok, err := s.tokens.GetByJTI(ctx, jti)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrTokenInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("lookup token: %w", err)
	}
	return tok, nil
}

func (s *IdentityCoreService) RevokeTokenFamily(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	if _, err := s.tokens.RevokeFamily(ctx, familyID); err != nil {
		return fmt.Errorf("revoke token family: %w", err)
	}
	return nil
}

// tokenContext loads and checks what every token issuance needs: an active
// session, an active client of the same realm, and a user still allowed to
// use that client (RBAC + timeouts). The MFA policy is checked by
// IssueIdentityAssertion, which adapters call first.
func (s *IdentityCoreService) tokenContext(ctx context.Context, sessionID, clientRef string) (*domain.Session, *domain.ClientApp, error) {
	sess, err := s.sessions.GetActive(ctx, sessionID)
	if err != nil {
		return nil, nil, err
	}
	client, err := s.clients.GetByID(ctx, clientRef)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, nil, core.ErrClientNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("issue tokens: load client: %w", err)
	}
	if client.IsDeleted() || client.Status != domain.ClientAppActive {
		return nil, nil, core.ErrClientNotFound
	}
	if client.RealmID != sess.RealmID {
		return nil, nil, core.ErrForbidden
	}
	ok, err := s.IsAuthorizedForClient(ctx, sess.UserID, client.ID)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, core.ErrForbidden
	}
	return sess, client, nil
}

// checkDPoPRequired: a client that takes DPoP-bound tokens only (RFC 9449,
// section 5.2) gets none without a proof.
func checkDPoPRequired(client *domain.ClientApp, dpopJKT string) error {
	if client.DPoPBoundAccessTokens && dpopJKT == "" {
		return core.ErrDPoPRequired
	}
	return nil
}

// issueTokens: the access token is tied to sess, the refresh token to
// refreshSess (the same session, except for an offline grant). g.dpopJKT
// binds the access token, and a public client's refresh token: RFC 9449,
// section 5 (a confidential client's is already bound by its credentials).
func (s *IdentityCoreService) issueTokens(ctx context.Context, sess, refreshSess *domain.Session, client *domain.ClientApp,
	g tokenGrant, familyID string, withRefresh bool) (*core.IssuedTokens, error) {
	now := s.now()

	access, err := s.tokens.Create(ctx, repository.CreateTokenParams{
		SessionID:   sess.ID,
		ClientRefID: client.ID,
		Type:        domain.TokenAccessToken,
		JTI:         uuid.NewString(),
		ExpiresAt:   capToSession(now.Add(seconds(client.AccessTokenTTL, defaultAccessTokenTTL)), s.sessionEnd(ctx, sess)),
		Scopes:      g.accessScopes,
		Audience:    g.audience,
		FamilyID:    familyID,
		DPoPJKT:     g.dpopJKT,
	})
	if err != nil {
		return nil, fmt.Errorf("issue tokens: access token: %w", err)
	}
	out := &core.IssuedTokens{FamilyID: familyID, Access: access}
	if !withRefresh {
		return out, nil
	}

	refreshJKT := ""
	if client.ClientType == domain.ClientAppTypePublic {
		refreshJKT = g.dpopJKT
	}
	// 2 x 130 random bits, base32. Only the hash is stored.
	raw := rand.Text() + rand.Text()
	refresh, err := s.tokens.Create(ctx, repository.CreateTokenParams{
		SessionID:   refreshSess.ID,
		ClientRefID: client.ID,
		Type:        domain.TokenRefreshToken,
		JTI:         uuid.NewString(),
		ExpiresAt:   s.refreshExpiry(ctx, now, client, refreshSess),
		Scopes:      g.scopes,
		Audience:    g.resources,
		TokenHash:   HashSessionToken(raw),
		FamilyID:    familyID,
		DPoPJKT:     refreshJKT,
	})
	if err != nil {
		return nil, fmt.Errorf("issue tokens: refresh token: %w", err)
	}
	out.RefreshToken, out.Refresh = raw, refresh
	return out, nil
}

// refreshTokenReplayed revokes the family and leaves a trace. A replay means
// the token leaked: the legitimate app and the thief both lose their tokens
// and the user has to log in again (RFC 9700, section 4.14.2).
func (s *IdentityCoreService) refreshTokenReplayed(ctx context.Context, tok *domain.Token) {
	revoked := 0
	var err error
	if tok.FamilyID != "" {
		revoked, err = s.tokens.RevokeFamily(ctx, tok.FamilyID)
	} else {
		err = s.tokens.Revoke(ctx, tok.ID)
	}
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		s.logger.ErrorContext(ctx, "refresh token replay: could not revoke the token family",
			"family_id", tok.FamilyID, "error", err)
	}
	s.logger.WarnContext(ctx, "refresh token replay detected, token family revoked",
		"family_id", tok.FamilyID, "client_ref", tok.ClientRefID, "session_id", tok.SessionID, "revoked", revoked)

	if s.audit == nil {
		return
	}
	entry := repository.CreateAuditLogParams{
		Action:       audit.TokenReuseDetected,
		ActorType:    domain.AuditActorSystem, // detected by the server; the owner is the target
		ResourceType: "Token",
		ResourceID:   tok.FamilyID,
		Level:        domain.AuditLogWarning,
		Status:       domain.AuditLogFailure,
		Details: map[string]interface{}{
			"client_ref":     tok.ClientRefID,
			"session_id":     tok.SessionID,
			"token_jti":      tok.JTI,
			"tokens_revoked": revoked,
		},
	}
	// The session row outlives its revocation: it tells whose token it was.
	if sess, err := s.sessions.sessions.GetByID(ctx, tok.SessionID); err == nil {
		entry.RealmID, entry.TargetUserID = sess.RealmID, sess.UserID
	} else if c, err := s.clients.GetByID(ctx, tok.ClientRefID); err == nil {
		entry.RealmID = c.RealmID
	}
	if _, err := s.audit.Create(ctx, entry); err != nil {
		s.logger.ErrorContext(ctx, "refresh token replay: could not write the audit log", "error", err)
	}
}

func seconds(v int, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return time.Duration(v) * time.Second
}

// capToSession: no token outlives the session it was issued for (end).
func capToSession(t, end time.Time) time.Time {
	if end.Before(t) {
		return end
	}
	return t
}

// sessionEnd: when sess ends at the latest, idle timeout apart.
func (s *IdentityCoreService) sessionEnd(ctx context.Context, sess *domain.Session) time.Time {
	if !sess.Offline {
		return sess.ExpiresAt
	}
	_, end := s.sessions.policy(ctx, sess.RealmID).Limits(sess)
	return end
}

// refreshExpiry: a refresh token lasts what its client says, but an offline
// one lasts the realm's idle timeout of offline sessions (each refresh
// issues a new one, so the session stays open as long as it is used). Never
// beyond the session.
func (s *IdentityCoreService) refreshExpiry(ctx context.Context, now time.Time, client *domain.ClientApp, sess *domain.Session) time.Time {
	ttl := seconds(client.RefreshTokenTTL, defaultRefreshTokenTTL)
	if sess.Offline {
		ttl, _ = s.sessions.policy(ctx, sess.RealmID).Limits(sess)
	}
	return capToSession(now.Add(ttl), s.sessionEnd(ctx, sess))
}
