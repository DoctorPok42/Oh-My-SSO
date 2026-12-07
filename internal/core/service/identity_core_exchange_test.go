package service_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
)

// Token exchange (RFC 8693): clientLongTTL, a confidential client allowed
// the grant, trades alice's clientOIDC access token for one of its own.
func TestIdentityCore_ExchangeToken(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*coreFixture, *core.IssuedTokens) {
		f := newCoreFixture(t)
		exchanger := f.clients.byID[clientLongTTL]
		exchanger.ClientType = domain.ClientAppTypeConfidential
		exchanger.AllowedGrantTypes = []string{service.GrantTokenExchange}
		exchanger.AccessTokenTTL = 3600 // longer than the subject token's
		return f, issue(t, f, f.aliceSession(t).Session.ID, true)
	}
	exchange := func(f *coreFixture, subjectJTI, clientRef string, scopes ...string) (*domain.Token, error) {
		return f.core.ExchangeToken(ctx, core.TokenExchange{SubjectJTI: subjectJTI, ClientRef: clientRef, Scopes: scopes})
	}

	t.Run("a token of the exchanger for the same user and session", func(t *testing.T) {
		f, subject := setup(t)
		tok, err := exchange(f, subject.Access.JTI, clientLongTTL, "email")
		require.NoError(t, err)
		require.Equal(t, subject.Access.SessionID, tok.SessionID)
		require.Equal(t, clientLongTTL, tok.ClientRefID)
		require.Equal(t, subject.FamilyID, tok.FamilyID)
		require.Equal(t, []string{"email"}, tok.Scopes)
		require.Equal(t, subject.Access.ExpiresAt, tok.ExpiresAt, "never outlives the subject token")

		e := f.audit.entries[len(f.audit.entries)-1]
		require.Equal(t, audit.TokenExchanged, e.Action)
		require.Equal(t, domain.AuditActorClient, e.ActorType)
		require.Equal(t, aliceID, e.TargetUserID)
		_, err = exchange(f, subject.Access.JTI, clientLongTTL)
		require.NoError(t, err)
		require.Equal(t, 1, f.exchanges(), "once per client and grant, not per call")
		other := issue(t, f, subject.Access.SessionID, false)
		_, err = exchange(f, other.Access.JTI, clientLongTTL)
		require.NoError(t, err)
		require.Equal(t, 2, f.exchanges(), "another grant")

		// Revoking the grant (a refresh token replayed, say) revokes it too.
		require.NoError(t, f.core.RevokeTokenFamily(ctx, subject.FamilyID))
		require.True(t, f.tokens.get(tok.JTI).Revoked)
		_, err = exchange(f, subject.Access.JTI, clientLongTTL)
		require.ErrorIs(t, err, core.ErrTokenInvalid)
	})

	t.Run("for an API: its audience, its scopes", func(t *testing.T) {
		f, _ := setup(t)
		withAPIs(f)
		subject, err := f.core.IssueTokens(ctx, core.TokenRequest{SessionID: f.aliceSession(t).Session.ID, ClientRef: clientOIDC,
			Scopes: []string{"openid", "email", "groups", "reports"}})
		require.NoError(t, err)
		tok, err := f.core.ExchangeToken(ctx, core.TokenExchange{SubjectJTI: subject.Access.JTI, ClientRef: clientLongTTL,
			Scopes: subject.Access.Scopes, Resources: []string{ordersAPI}})
		require.NoError(t, err)
		require.Equal(t, []string{ordersAPI}, tok.Audience)
		require.Equal(t, []string{"openid", "email", "groups"}, tok.Scopes, "reports is no scope of the API")
	})

	t.Run("a revocation racing the exchange revokes the new token", func(t *testing.T) {
		f, subject := setup(t)
		var created *domain.Token
		f.tokens.onCreate = func(tok *domain.Token) {
			created = tok
			_, _ = f.tokens.RevokeFamily(ctx, subject.FamilyID) // ran before the insert in real life
			f.tokens.mu.Lock()
			f.tokens.byJTI[tok.JTI].Revoked = false // ... so the new token escaped it
			f.tokens.mu.Unlock()
		}
		_, err := exchange(f, subject.Access.JTI, clientLongTTL)
		require.ErrorIs(t, err, core.ErrTokenInvalid)
		require.True(t, f.tokens.get(created.JTI).Revoked)
		require.Zero(t, f.exchanges(), "nothing handed out, nothing audited")
	})

	t.Run("no scope beyond the subject token's", func(t *testing.T) {
		f, subject := setup(t)
		_, err := exchange(f, subject.Access.JTI, clientLongTTL, "email", "profile")
		require.ErrorIs(t, err, core.ErrScopeNotGranted)
	})

	t.Run("refused", func(t *testing.T) {
		f, subject := setup(t)
		_, err := exchange(f, subject.Refresh.JTI, clientLongTTL)
		require.ErrorIs(t, err, core.ErrTokenInvalid, "a refresh token is not a subject token")
		_, err = exchange(f, "unknown", clientLongTTL)
		require.ErrorIs(t, err, core.ErrTokenInvalid)

		_, err = exchange(f, subject.Access.JTI, clientOIDC)
		require.ErrorIs(t, err, core.ErrForbidden, "a client without the grant")

		f.clients.byID[clientOther] = &domain.ClientApp{ID: clientOther, RealmID: realmA, Protocol: domain.ClientAppProtocolOIDC,
			Status: domain.ClientAppActive, ClientID: "other", AllowedGrantTypes: []string{service.GrantTokenExchange}}
		_, err = exchange(f, subject.Access.JTI, clientOther)
		require.ErrorIs(t, err, core.ErrForbidden, "a client the user may not use")

		f.access.clients[clientAdmin] = activeClient(clientAdmin, []string{"role-app"}, nil, nil) // alice may use it
		f.clients.byID[clientAdmin].ClientType = domain.ClientAppTypeConfidential
		f.clients.byID[clientAdmin].AllowedGrantTypes = []string{service.GrantTokenExchange}
		_, err = exchange(f, subject.Access.JTI, clientAdmin)
		require.ErrorIs(t, err, core.ErrForbidden, "the admin console's client: its tokens carry admin rights")

		f.clients.byID[clientLongTTL].ClientType = domain.ClientAppTypePublic
		_, err = exchange(f, subject.Access.JTI, clientLongTTL)
		require.ErrorIs(t, err, core.ErrForbidden, "a public client")
	})
}

// exchanges counts the token.exchanged entries.
func (f *coreFixture) exchanges() int {
	f.audit.mu.Lock()
	defer f.audit.mu.Unlock()
	n := 0
	for _, e := range f.audit.entries {
		if e.Action == audit.TokenExchanged {
			n++
		}
	}
	return n
}
