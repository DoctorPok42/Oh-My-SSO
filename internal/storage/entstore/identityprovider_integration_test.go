package entstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/sessioncache"
	"sso.internal/sso/internal/storage/entstore"
)

func newProvider(realmID, alias string) *domain.IdentityProvider {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &domain.IdentityProvider{ID: uuid.NewString(), RealmID: realmID, Alias: alias, Name: "Provider " + alias, Enabled: true,
		IssuerURL: "https://login.example/" + alias, ClientID: "cid", SealedClientSecret: "sealed", Scopes: []string{"profile", "email"},
		ClaimMapping: map[string]string{"username": "upn"}, AutoProvisioning: true, DefaultRoles: []string{}, DefaultGroups: []string{},
		AllowedDomains: []string{"corp.example"}, Kind: domain.IdentityProviderEntra,
		AllowedTenants: []string{"72f988bf-86f1-41af-91ab-2d7cd011db47"}, CreatedAt: now, UpdatedAt: now}
}

// The providers of a realm, their unique alias and name, the default one,
// and the links to accounts.
func TestIdentityProviders_CRUDLinksAndCascade(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	realm := newTestRealm(t, ctx, client)
	repo := entstore.NewIdentityProviderRepository(client)

	a := newProvider(realm.ID, "entra")
	require.NoError(t, repo.Create(ctx, a))
	got, err := repo.GetByAlias(ctx, realm.ID, "entra")
	require.NoError(t, err)
	require.Equal(t, a.ID, got.ID)
	require.Equal(t, map[string]string{"username": "upn"}, got.ClaimMapping)
	require.Equal(t, []string{"corp.example"}, got.AllowedDomains)
	require.Equal(t, domain.IdentityProviderEntra, got.Kind)
	require.Equal(t, []string{"72f988bf-86f1-41af-91ab-2d7cd011db47"}, got.AllowedTenants)
	require.True(t, got.Enabled)

	_, err = repo.GetByAlias(ctx, realm.ID, "nope")
	require.ErrorIs(t, err, repository.ErrNotFound)

	dup := newProvider(realm.ID, "entra")
	require.ErrorIs(t, repo.Create(ctx, dup), repository.ErrConflict, "alias is unique per realm")
	sameName := newProvider(realm.ID, "other")
	sameName.Name = a.Name
	require.ErrorIs(t, repo.Create(ctx, sameName), repository.ErrConflict, "name is unique per realm")
	other := newTestRealm(t, ctx, client)
	require.NoError(t, repo.Create(ctx, newProvider(other.ID, "entra")), "another realm may use the alias")

	b := newProvider(realm.ID, "google")
	b.RedirectByDefault = true
	require.NoError(t, repo.Create(ctx, b))
	a.RedirectByDefault, a.Enabled, a.SealedClientSecret = true, false, ""
	a.UpdatedAt = time.Now()
	got, err = repo.Update(ctx, a)
	require.NoError(t, err)
	require.False(t, got.Enabled)
	require.Empty(t, got.SealedClientSecret)
	require.NoError(t, repo.ClearRedirectByDefault(ctx, realm.ID, a.ID))
	list, err := repo.ListByRealm(ctx, realm.ID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	for _, p := range list {
		require.Equal(t, p.ID == a.ID, p.RedirectByDefault, "only the kept one stays the default")
	}

	user, err := entstore.NewUserRepository(client).Create(ctx, repository.CreateUserParams{
		RealmID: realm.ID, Username: "alice-" + uuid.NewString(), Email: uuid.NewString() + "@corp.example", Status: domain.UserActive})
	require.NoError(t, err)
	link := &domain.FederatedIdentity{ID: uuid.NewString(), UserID: user.ID, IdentityProviderID: a.ID, ExternalSubject: "ext-1", LinkedAt: time.Now()}
	require.NoError(t, repo.CreateLink(ctx, link))
	require.ErrorIs(t, repo.CreateLink(ctx, &domain.FederatedIdentity{ID: uuid.NewString(), UserID: user.ID,
		IdentityProviderID: a.ID, ExternalSubject: "ext-1", LinkedAt: time.Now()}), repository.ErrConflict, "a subject is linked once")
	require.ErrorIs(t, repo.CreateLink(ctx, &domain.FederatedIdentity{ID: uuid.NewString(), UserID: user.ID,
		IdentityProviderID: a.ID, ExternalSubject: "ext-2", LinkedAt: time.Now()}), repository.ErrConflict, "one person per account and provider")
	sess, err := entstore.NewSessionRepository(client).Create(ctx, repository.CreateSessionParams{RealmID: realm.ID, UserID: user.ID,
		TokenHash: uuid.NewString(), ExpiresAt: time.Now().Add(time.Hour), AuthMethod: domain.AuthMethodFederated, Unproven: true, TrustedDevice: true})
	require.NoError(t, err)
	sess, err = entstore.NewSessionRepository(client).GetByID(ctx, sess.ID)
	require.NoError(t, err)
	require.True(t, sess.Unproven, "kept with the session")
	cached := sessioncache.EntryFromSession(sess).ToSession("h")
	require.True(t, cached.Unproven && cached.TrustedDevice, "and in its cache entry")
	found, err := repo.GetLink(ctx, a.ID, "ext-1")
	require.NoError(t, err)
	require.Equal(t, user.ID, found.UserID)
	require.Nil(t, found.LastLoginAt)
	require.NoError(t, repo.TouchLink(ctx, link.ID, time.Now()))
	links, err := repo.ListLinksByUser(ctx, user.ID)
	require.NoError(t, err)
	require.Len(t, links, 1)
	require.NotNil(t, links[0].LastLoginAt)

	require.NoError(t, repo.DeleteLink(ctx, link.ID))
	require.ErrorIs(t, repo.DeleteLink(ctx, link.ID), repository.ErrNotFound)
	elsewhere := &domain.FederatedIdentity{ID: uuid.NewString(), UserID: user.ID, IdentityProviderID: b.ID, ExternalSubject: "ext-1", LinkedAt: time.Now()}
	require.NoError(t, repo.CreateLink(ctx, elsewhere))
	require.NoError(t, repo.CreateLink(ctx, link))
	n, err := repo.DeleteLinks(ctx, a.ID)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	_, err = repo.GetLink(ctx, b.ID, "ext-1")
	require.NoError(t, err, "the links of another provider stay")
	require.NoError(t, repo.CreateLink(ctx, link))

	require.NoError(t, repo.Delete(ctx, a.ID))
	_, err = repo.GetLink(ctx, a.ID, "ext-1")
	require.ErrorIs(t, err, repository.ErrNotFound, "the links go with their provider")
	_, err = entstore.NewUserRepository(client).GetByID(ctx, user.ID)
	require.NoError(t, err, "not the account")
}
