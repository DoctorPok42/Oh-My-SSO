package service_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
)

func (f *fakeTokenRepo) Create(_ context.Context, p repository.CreateTokenParams) (*domain.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, dup := f.byJTI[p.JTI]; dup {
		return nil, errors.New("duplicate jti")
	}
	t := &domain.Token{
		ID: "tok-" + p.JTI, SessionID: p.SessionID, ClientRefID: p.ClientRefID, Type: p.Type,
		JTI: p.JTI, ExpiresAt: p.ExpiresAt, Scopes: p.Scopes, Audience: p.Audience, TokenHash: p.TokenHash, FamilyID: p.FamilyID,
		Subject: p.Subject, SubjectFormat: p.SubjectFormat, DPoPJKT: p.DPoPJKT,
		IssuedAt: time.Now(),
	}
	f.byJTI[p.JTI] = t
	cp := *t
	if f.onCreate != nil {
		f.mu.Unlock()
		f.onCreate(&cp)
		f.mu.Lock()
	}
	return &cp, nil
}

func (f *fakeTokenRepo) GetByID(_ context.Context, id string) (*domain.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.byJTI {
		if t.ID == id {
			cp := *t
			return &cp, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (f *fakeTokenRepo) GetByHash(_ context.Context, h string) (*domain.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.byJTI {
		if h != "" && t.TokenHash == h {
			cp := *t
			return &cp, nil
		}
	}
	return nil, repository.ErrNotFound
}

// MarkUsed mimics the conditional UPDATE of the real repository.
func (f *fakeTokenRepo) MarkUsed(_ context.Context, id string, at time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.byJTI {
		if t.ID == id {
			if t.IsUsed() || t.Revoked {
				return false, nil
			}
			t.UsedAt = at
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeTokenRepo) RevokeFamily(_ context.Context, familyID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, t := range f.byJTI {
		if t.FamilyID == familyID && !t.Revoked {
			t.Revoked = true
			n++
		}
	}
	return n, nil
}

func (f *fakeTokenRepo) ExistsInFamily(_ context.Context, familyID, clientRefID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.byJTI {
		if familyID != "" && t.FamilyID == familyID && t.ClientRefID == clientRefID {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeTokenRepo) get(jti string) domain.Token {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.byJTI[jti]
}

func (f *fakeClientAppRepo) GetByRealmAndClientID(_ context.Context, realmID, clientID string) (*domain.ClientApp, error) {
	for _, c := range f.byID {
		if c.RealmID == realmID && c.ClientID == clientID {
			return c, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (f *fakeClientAppRepo) ListScopes(context.Context, string) ([]*domain.ClientScope, error) {
	return []*domain.ClientScope{{ID: "s-groups", RealmID: realmA, Name: "groups"}}, nil
}

func (f *fakeAuditRepo) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.entries))
	for _, e := range f.entries {
		out = append(out, e.Action)
	}
	return out
}

func issue(t *testing.T, f *coreFixture, sessionID string, withRefresh bool) *core.IssuedTokens {
	t.Helper()
	out, err := f.core.IssueTokens(context.Background(), core.TokenRequest{
		SessionID: sessionID, ClientRef: clientOIDC, Scopes: []string{"openid", "email"}, WithRefreshToken: withRefresh,
	})
	require.NoError(t, err)
	return out
}

func TestIdentityCore_IssueTokens(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	sess := f.aliceSession(t)

	t.Run("access + refresh, one family, hashed refresh token", func(t *testing.T) {
		out := issue(t, f, sess.Session.ID, true)
		require.NotEmpty(t, out.FamilyID)
		require.NotEmpty(t, out.Access.JTI)
		require.Equal(t, domain.TokenAccessToken, out.Access.Type)
		require.Equal(t, f.now.Add(5*time.Minute), out.Access.ExpiresAt, "default access token lifetime")
		require.Equal(t, []string{"openid", "email"}, out.Access.Scopes)

		require.Len(t, out.RefreshToken, 52)
		require.Equal(t, domain.TokenRefreshToken, out.Refresh.Type)
		require.Equal(t, out.FamilyID, out.Refresh.FamilyID)
		require.Equal(t, out.FamilyID, out.Access.FamilyID)
		require.Equal(t, service.HashSessionToken(out.RefreshToken), out.Refresh.TokenHash)
		require.NotContains(t, out.Refresh.TokenHash, out.RefreshToken, "only the hash is stored")
		// No refresh token outlives the session (8 h), even if the client asks 30 days.
		require.Equal(t, sess.Session.ExpiresAt, out.Refresh.ExpiresAt)
	})

	t.Run("access token only", func(t *testing.T) {
		out := issue(t, f, sess.Session.ID, false)
		require.Empty(t, out.RefreshToken)
		require.Nil(t, out.Refresh)
	})

	t.Run("lifetimes come from the client, capped by the session", func(t *testing.T) {
		f.clients.byID[clientOIDC].AccessTokenTTL = 60
		defer func() { f.clients.byID[clientOIDC].AccessTokenTTL = 0 }()
		out := issue(t, f, sess.Session.ID, false)
		require.Equal(t, f.now.Add(time.Minute), out.Access.ExpiresAt)

		f.clients.byID[clientOIDC].AccessTokenTTL = 48 * 3600
		out = issue(t, f, sess.Session.ID, false)
		require.Equal(t, sess.Session.ExpiresAt, out.Access.ExpiresAt)
	})

	t.Run("refused when the user may not use the client", func(t *testing.T) {
		f.clients.byID[clientOther] = &domain.ClientApp{ID: clientOther, RealmID: realmA,
			Protocol: domain.ClientAppProtocolOIDC, Status: domain.ClientAppActive, ClientID: "other"}
		_, err := f.core.IssueTokens(ctx, core.TokenRequest{SessionID: sess.Session.ID, ClientRef: clientOther})
		require.ErrorIs(t, err, core.ErrForbidden)
	})

	t.Run("refused for a revoked session", func(t *testing.T) {
		other := f.aliceSession(t)
		require.NoError(t, f.core.RevokeSession(ctx, other.Session.ID, domain.SessionRevokedUserLogout))
		_, err := f.core.IssueTokens(ctx, core.TokenRequest{SessionID: other.Session.ID, ClientRef: clientOIDC})
		require.ErrorIs(t, err, core.ErrSessionInvalid)
	})
}

// DPoP (RFC 9449): the access token is bound to the proved key, a public
// client's refresh token too; a client may take bound tokens only.
func TestIdentityCore_DPoP(t *testing.T) {
	ctx := context.Background()
	const keyA, keyB = "jkt-a", "jkt-b"
	issueDPoP := func(f *coreFixture, jkt string) (*core.IssuedTokens, error) {
		return f.core.IssueTokens(ctx, core.TokenRequest{SessionID: f.aliceSession(t).Session.ID, ClientRef: clientOIDC,
			Scopes: []string{"openid"}, WithRefreshToken: true, DPoPJKT: jkt})
	}

	t.Run("confidential client: bound access token, bearer refresh token", func(t *testing.T) {
		f := newCoreFixture(t)
		out, err := issueDPoP(f, keyA)
		require.NoError(t, err)
		require.Equal(t, keyA, out.Access.DPoPJKT)
		require.Empty(t, out.Refresh.DPoPJKT, "its credentials already bind it")

		next, err := f.core.RotateRefreshToken(ctx, out.RefreshToken, clientOIDC, nil, nil, keyB)
		require.NoError(t, err)
		require.Equal(t, keyB, next.Access.DPoPJKT)
	})

	t.Run("public client: the refresh token needs the same key, and is kept otherwise", func(t *testing.T) {
		f := newCoreFixture(t)
		f.clients.byID[clientOIDC].ClientType = domain.ClientAppTypePublic
		out, err := issueDPoP(f, keyA)
		require.NoError(t, err)
		require.Equal(t, keyA, out.Refresh.DPoPJKT)

		for _, other := range []string{"", keyB} {
			_, err = f.core.RotateRefreshToken(ctx, out.RefreshToken, clientOIDC, nil, nil, other)
			require.ErrorIs(t, err, core.ErrDPoPRequired)
		}
		next, err := f.core.RotateRefreshToken(ctx, out.RefreshToken, clientOIDC, nil, nil, keyA)
		require.NoError(t, err, "not consumed by the refused attempts")
		require.Equal(t, keyA, next.Access.DPoPJKT)
		require.Equal(t, keyA, next.Refresh.DPoPJKT)
	})

	t.Run("a client that takes bound tokens only gets none without a proof", func(t *testing.T) {
		f := newCoreFixture(t)
		out, err := issueDPoP(f, "")
		require.NoError(t, err)
		require.Empty(t, out.Access.DPoPJKT)

		f.clients.byID[clientOIDC].DPoPBoundAccessTokens = true
		_, err = issueDPoP(f, "")
		require.ErrorIs(t, err, core.ErrDPoPRequired)
		_, err = f.core.RotateRefreshToken(ctx, out.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrDPoPRequired)
		next, err := f.core.RotateRefreshToken(ctx, out.RefreshToken, clientOIDC, nil, nil, keyA)
		require.NoError(t, err)
		require.Equal(t, keyA, next.Access.DPoPJKT)
	})
}

// offline_access: the refresh token belongs to a session of its own, with
// its own durations, that the browser session does not end.
func TestIdentityCore_OfflineSession(t *testing.T) {
	ctx := context.Background()
	const idle, maxLife = 30 * 24 * time.Hour, 365 * 24 * time.Hour
	offline := func(f *coreFixture, sessionID string) *core.IssuedTokens {
		t.Helper()
		out, err := f.core.IssueTokens(ctx, core.TokenRequest{SessionID: sessionID, ClientRef: clientOIDC,
			Scopes: []string{"openid", "email", "offline_access"}, WithRefreshToken: true})
		require.NoError(t, err)
		return out
	}

	t.Run("its own session, outliving the browser one", func(t *testing.T) {
		f := newCoreFixture(t)
		browser := f.aliceSession(t).Session
		first := offline(f, browser.ID)

		require.NotEqual(t, browser.ID, first.Refresh.SessionID)
		require.Equal(t, browser.ID, first.Access.SessionID, "the access token stays with the browser session")
		sess, err := f.sessions.GetByID(ctx, first.Refresh.SessionID)
		require.NoError(t, err)
		require.True(t, sess.Offline)
		require.Equal(t, clientOIDC, sess.ClientRefID)
		require.Equal(t, aliceID, sess.UserID)
		require.Equal(t, f.now.Add(maxLife), sess.ExpiresAt)
		require.Equal(t, f.now.Add(idle), first.Refresh.ExpiresAt)
		require.Contains(t, f.audit.actions(), "session.offline_started")

		// The user signs out of the browser: the application keeps its access.
		require.NoError(t, f.core.RevokeSession(ctx, browser.ID, domain.SessionRevokedUserLogout))
		f.advance(20 * 24 * time.Hour)
		next, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err)
		require.Equal(t, first.Refresh.SessionID, next.Refresh.SessionID)
		require.Equal(t, f.now.Add(idle), next.Refresh.ExpiresAt, "each refresh starts the idle period again")
		require.Equal(t, next.Refresh.SessionID, next.Access.SessionID)
	})

	t.Run("ends after the idle timeout", func(t *testing.T) {
		f := newCoreFixture(t)
		first := offline(f, f.aliceSession(t).Session.ID)
		f.advance(idle + time.Minute)
		_, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("ends at its maximum duration, however often it is used", func(t *testing.T) {
		f := newCoreFixture(t)
		cur := offline(f, f.aliceSession(t).Session.ID)
		start := f.now
		for range 18 { // every 20 days, 360 days in all
			f.advance(20 * 24 * time.Hour)
			var err error
			cur, err = f.core.RotateRefreshToken(ctx, cur.RefreshToken, clientOIDC, nil, nil, "")
			require.NoError(t, err)
			require.False(t, cur.Refresh.ExpiresAt.After(start.Add(maxLife)), "never past the maximum")
		}
		f.advance(10 * 24 * time.Hour)
		_, err := f.core.RotateRefreshToken(ctx, cur.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("revoked with the user's other sessions", func(t *testing.T) {
		f := newCoreFixture(t)
		first := offline(f, f.aliceSession(t).Session.ID)
		require.NoError(t, f.sessionSvc.RevokeAllForUser(ctx, aliceID, domain.SessionRevokedPasswordReset))
		_, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.Error(t, err)
	})

	t.Run("no offline_access: the refresh token stays with the browser session", func(t *testing.T) {
		f := newCoreFixture(t)
		browser := f.aliceSession(t).Session
		out := issue(t, f, browser.ID, true)
		require.Equal(t, browser.ID, out.Refresh.SessionID)
	})
}

func TestIdentityCore_RefreshTokenRotation(t *testing.T) {
	ctx := context.Background()

	t.Run("rotation gives a new pair in the same family", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		first := issue(t, f, sess.Session.ID, true)

		next, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err)
		require.NotEqual(t, first.RefreshToken, next.RefreshToken)
		require.Equal(t, first.FamilyID, next.FamilyID)
		require.Equal(t, first.Refresh.Scopes, next.Refresh.Scopes, "nil scopes: same as before")
		require.True(t, f.tokens.get(first.Refresh.JTI).IsUsed())
		require.False(t, f.tokens.get(next.Refresh.JTI).IsUsed())

		narrower, err := f.core.RotateRefreshToken(ctx, next.RefreshToken, clientOIDC, []string{"openid"}, nil, "")
		require.NoError(t, err)
		require.Equal(t, []string{"openid"}, narrower.Access.Scopes, "a refresh can narrow the scopes")

		_, err = f.core.RotateRefreshToken(ctx, narrower.RefreshToken, clientOIDC, []string{"openid", "email"}, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid, "...but never widen them")
	})

	t.Run("a replayed refresh token revokes the whole family", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		first := issue(t, f, sess.Session.ID, true)
		next, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err)

		_, err = f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenReused)

		for _, jti := range []string{first.Access.JTI, first.Refresh.JTI, next.Access.JTI, next.Refresh.JTI} {
			require.True(t, f.tokens.get(jti).Revoked, "token %s must be revoked", jti)
		}
		_, err = f.core.RotateRefreshToken(ctx, next.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid, "the thief's (or the app's) newer token is dead too")
		require.Contains(t, f.audit.actions(), "token.reuse_detected")

		// The session itself is not revoked: the user just logs in again.
		_, err = f.core.GetSession(ctx, sess.Session.ID)
		require.NoError(t, err)
	})

	t.Run("within the client's reuse interval, a used token works again", func(t *testing.T) {
		f := newCoreFixture(t)
		f.clients.byID[clientOIDC].RefreshTokenReuseInterval = 10
		first := issue(t, f, f.aliceSession(t).Session.ID, true)
		lost, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err)

		f.advance(5 * time.Second)
		retry, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err, "a retry after a lost response is not a replay")
		require.Equal(t, first.FamilyID, retry.FamilyID)
		require.NotContains(t, f.audit.actions(), "token.reuse_detected")
		for _, tok := range []*core.IssuedTokens{lost, retry} {
			_, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
			require.NoError(t, err, "both new tokens work")
		}

		f.advance(6 * time.Second) // 11 s after the first use
		_, err = f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenReused, "past the interval, it is a replay")
		require.True(t, f.tokens.get(retry.Refresh.JTI).Revoked)
		require.Contains(t, f.audit.actions(), "token.reuse_detected")
	})

	t.Run("the reuse interval does not revive a revoked token", func(t *testing.T) {
		f := newCoreFixture(t)
		f.clients.byID[clientOIDC].RefreshTokenReuseInterval = 10
		first := issue(t, f, f.aliceSession(t).Session.ID, true)
		_, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err)
		require.NoError(t, f.core.RevokeTokenFamily(ctx, first.FamilyID))
		_, err = f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("another client cannot use (nor burn) the token", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		first := issue(t, f, sess.Session.ID, true)
		_, err := f.core.RotateRefreshToken(ctx, first.RefreshToken, clientLongTTL, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid)
		_, err = f.core.RotateRefreshToken(ctx, first.RefreshToken, clientOIDC, nil, nil, "")
		require.NoError(t, err, "the rightful client can still use it")
	})

	t.Run("garbage, access tokens and expired tokens are invalid", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		first := issue(t, f, sess.Session.ID, true)
		for _, raw := range []string{"", "nope", first.Access.JTI} {
			_, err := f.core.InspectRefreshToken(ctx, raw)
			require.ErrorIs(t, err, core.ErrTokenInvalid, "raw=%q", raw)
		}
		f.advance(9 * time.Hour) // past the session's 8 h, and so past the token
		_, err := f.core.InspectRefreshToken(ctx, first.RefreshToken)
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("refreshing is activity: it keeps the SSO session alive", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		tok := issue(t, f, sess.Session.ID, true)
		// Idle timeout is 10 minutes: three refreshes 9 minutes apart keep
		// the session alive for 27 minutes.
		for i := 0; i < 3; i++ {
			f.advance(9 * time.Minute)
			next, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
			require.NoError(t, err, "refresh #%d", i+1)
			tok = next
		}
		// Then the app stops refreshing: the session idles out, and so do its refresh tokens.
		f.advance(11 * time.Minute)
		_, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrSessionInvalid)
	})

	t.Run("logout ends every refresh token of the session", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		tok := issue(t, f, sess.Session.ID, true)
		require.NoError(t, f.core.RevokeSession(ctx, sess.Session.ID, domain.SessionRevokedUserLogout))
		_, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("concurrent refreshes with the same token: a replay, the family dies", func(t *testing.T) {
		f := newCoreFixture(t)
		sess := f.aliceSession(t)
		tok := issue(t, f, sess.Session.ID, true)

		var wins, reused atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, core.ErrTokenReused), errors.Is(err, core.ErrTokenInvalid):
					reused.Add(1)
				default:
					panic(fmt.Sprintf("unexpected error: %v", err))
				}
			}()
		}
		wg.Wait()
		// At most one request got a new pair (and even that one may have
		// lost the race against the replay check)...
		require.LessOrEqual(t, wins.Load(), int32(1))
		require.Equal(t, int32(20), wins.Load()+reused.Load())
		// ...and in every interleaving, nothing of the family survives.
		f.tokens.mu.Lock()
		defer f.tokens.mu.Unlock()
		for _, tk := range f.tokens.byJTI {
			if tk.FamilyID == tok.FamilyID {
				require.True(t, tk.Revoked, "token %s of the family survived", tk.JTI)
			}
		}
	})

	t.Run("concurrent refreshes within the reuse interval all succeed", func(t *testing.T) {
		f := newCoreFixture(t)
		f.clients.byID[clientOIDC].RefreshTokenReuseInterval = 10
		tok := issue(t, f, f.aliceSession(t).Session.ID, true)

		var wg sync.WaitGroup
		errs := make(chan error, 20)
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := f.core.RotateRefreshToken(ctx, tok.RefreshToken, clientOIDC, nil, nil, "")
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		require.NotContains(t, f.audit.actions(), "token.reuse_detected")
	})
}

func TestIdentityCore_ProtocolClients(t *testing.T) {
	ctx := context.Background()
	f := newCoreFixture(t)
	secret, hash := service.NewClientSecret()
	conf := f.clients.byID[clientOIDC]
	conf.ClientType, conf.ClientSecretHash = domain.ClientAppTypeConfidential, hash

	pc, err := f.core.LookupClient(ctx, realmA, domain.ClientAppProtocolOIDC, "app-public-id")
	require.NoError(t, err)
	require.Equal(t, clientOIDC, pc.App.ID)
	require.Equal(t, []string{"groups"}, scopeNames(pc.Scopes))

	for name, call := range map[string]func() error{
		"unknown client_id": func() error {
			_, err := f.core.LookupClient(ctx, realmA, domain.ClientAppProtocolOIDC, "nope")
			return err
		},
		"other realm": func() error {
			_, err := f.core.LookupClient(ctx, "realm-b", domain.ClientAppProtocolOIDC, "app-public-id")
			return err
		},
		"empty id": func() error {
			_, err := f.core.LookupClient(ctx, realmA, domain.ClientAppProtocolOIDC, "")
			return err
		},
	} {
		require.ErrorIs(t, call(), core.ErrClientNotFound, name)
	}

	require.NoError(t, f.core.AuthenticateClient(ctx, clientOIDC, secret))
	require.ErrorIs(t, f.core.AuthenticateClient(ctx, clientOIDC, secret+"x"), core.ErrInvalidClientSecret)
	require.ErrorIs(t, f.core.AuthenticateClient(ctx, clientOIDC, ""), core.ErrInvalidClientSecret)
	require.ErrorIs(t, f.core.AuthenticateClient(ctx, "nope", secret), core.ErrInvalidClientSecret)

	conf.Status = domain.ClientAppSuspended
	_, err = f.core.LookupClient(ctx, realmA, domain.ClientAppProtocolOIDC, "app-public-id")
	require.ErrorIs(t, err, core.ErrClientNotFound, "a suspended client is invisible")
	require.ErrorIs(t, f.core.AuthenticateClient(ctx, clientOIDC, secret), core.ErrInvalidClientSecret)

	conf.Status, conf.ClientType = domain.ClientAppActive, domain.ClientAppTypePublic
	require.ErrorIs(t, f.core.AuthenticateClient(ctx, clientOIDC, secret), core.ErrInvalidClientSecret,
		"a public client never authenticates with a secret, even a leftover one")
}

func TestIdentityCore_AssertionGroupsAndRoles(t *testing.T) {
	f := newCoreFixture(t)
	sess := f.aliceSession(t)
	a, err := f.core.IssueIdentityAssertion(context.Background(), sess.Session.ID, clientOIDC, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"role-app"}, a.UserAttributes["roles"])
	require.Equal(t, []string{}, a.UserAttributes["groups"])
}
