package service_test

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/oidcstore"
)

// fakeProviders: the provider repository in memory.
type fakeProviders struct {
	mu    sync.Mutex
	byID  map[string]*domain.IdentityProvider
	links map[string]*domain.FederatedIdentity // provider|subject
}

func newFakeProviders(ps ...*domain.IdentityProvider) *fakeProviders {
	f := &fakeProviders{byID: map[string]*domain.IdentityProvider{}, links: map[string]*domain.FederatedIdentity{}}
	for _, p := range ps {
		f.byID[p.ID] = p
	}
	return f
}

func (f *fakeProviders) Create(context.Context, *domain.IdentityProvider) error { return nil }
func (f *fakeProviders) Get(_ context.Context, id string) (*domain.IdentityProvider, error) {
	if p, ok := f.byID[id]; ok {
		return p, nil
	}
	return nil, repository.ErrNotFound
}
func (f *fakeProviders) GetByAlias(_ context.Context, realmID, alias string) (*domain.IdentityProvider, error) {
	for _, p := range f.byID {
		if p.RealmID == realmID && p.Alias == alias {
			return p, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (f *fakeProviders) ListByRealm(_ context.Context, realmID string) ([]*domain.IdentityProvider, error) {
	var out []*domain.IdentityProvider
	for _, p := range f.byID {
		if p.RealmID == realmID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeProviders) Update(context.Context, *domain.IdentityProvider) (*domain.IdentityProvider, error) {
	return nil, nil
}
func (f *fakeProviders) Delete(context.Context, string) error                         { return nil }
func (f *fakeProviders) ClearRedirectByDefault(context.Context, string, string) error { return nil }
func (f *fakeProviders) GetLink(_ context.Context, providerID, subject string) (*domain.FederatedIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[providerID+"|"+subject]; ok {
		return l, nil
	}
	return nil, repository.ErrNotFound
}
func (f *fakeProviders) CreateLink(_ context.Context, l *domain.FederatedIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.links { // the two unique indexes
		if x.IdentityProviderID == l.IdentityProviderID && (x.UserID == l.UserID || x.ExternalSubject == l.ExternalSubject) {
			return repository.ErrConflict
		}
	}
	f.links[l.IdentityProviderID+"|"+l.ExternalSubject] = l
	return nil
}
func (f *fakeProviders) LinkedUsers(context.Context, []string) (map[string]bool, error) {
	return nil, nil
}
func (f *fakeProviders) DeleteLink(_ context.Context, id string) error {
	maps.DeleteFunc(f.links, func(_ string, l *domain.FederatedIdentity) bool { return l.ID == id })
	return nil
}
func (f *fakeProviders) DeleteLinks(context.Context, string) (int, error) { return 0, nil }
func (f *fakeProviders) TouchLink(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.links {
		if l.ID == id {
			l.LastLoginAt = &at
		}
	}
	return nil
}
func (f *fakeProviders) ListLinksByUser(_ context.Context, userID string) ([]*domain.FederatedIdentity, error) {
	var out []*domain.FederatedIdentity
	for _, l := range f.links {
		if l.UserID == userID {
			out = append(out, l)
		}
	}
	return out, nil
}

// fakeFedUsers: the few user methods the federation uses.
type fakeFedUsers struct {
	repository.UserRepository
	users []*domain.User
}

func (f *fakeFedUsers) GetByID(_ context.Context, id string) (*domain.User, error) {
	for _, u := range f.users {
		if u.ID == id {
			return u, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (f *fakeFedUsers) GetByRealmAndEmail(_ context.Context, realmID, email string) (*domain.User, error) {
	for _, u := range f.users {
		if u.RealmID == realmID && u.Email == email {
			return u, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (f *fakeFedUsers) GetByRealmAndUsername(_ context.Context, realmID, name string) (*domain.User, error) {
	for _, u := range f.users {
		if u.RealmID == realmID && u.Username == name {
			return u, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (f *fakeFedUsers) Create(_ context.Context, p repository.CreateUserParams) (*domain.User, error) {
	u := &domain.User{ID: uuid.NewString(), RealmID: p.RealmID, Username: p.Username, Email: p.Email, Status: p.Status}
	f.users = append(f.users, u)
	return u, nil
}
func (f *fakeFedUsers) Update(_ context.Context, id string, p repository.UpdateUserParams) (*domain.User, error) {
	u, _ := f.GetByID(context.Background(), id)
	if p.EmailVerified != nil && *p.EmailVerified {
		now := time.Now()
		u.EmailVerifiedAt = &now
	}
	return u, nil
}

type fakeFedAdmin struct {
	repository.AdminRepository
	profile map[string]interface{}
	groups  []string
	roles   []string
}

func (f *fakeFedAdmin) SetUserProfile(_ context.Context, _ string, p map[string]interface{}) error {
	f.profile = p
	return nil
}
func (f *fakeFedAdmin) SetUserGroups(_ context.Context, _ string, g []string) error {
	f.groups = g
	return nil
}
func (f *fakeFedAdmin) SetUserRoles(_ context.Context, _ string, r []string) error {
	f.roles = r
	return nil
}

// fakeIdP answers the exchange with claims, once the flow it was given
// (nonce, verifier) is the one AuthURL got.
type fakeIdP struct {
	claims core.FederationClaims
	seen   core.FederationFlow
	got    core.FederationProvider // what Exchange was given
	// anyFlow: several sign-ins at once, their flows are not compared.
	anyFlow bool
}

func (f *fakeIdP) AuthURL(_ context.Context, _ core.FederationProvider, redirectURI string, fl core.FederationFlow) (string, error) {
	f.seen = fl
	return "https://idp.example/authorize?state=" + url.QueryEscape(fl.State) + "&redirect_uri=" + url.QueryEscape(redirectURI), nil
}

func (f *fakeIdP) Exchange(_ context.Context, p core.FederationProvider, _, code string, fl core.FederationFlow) (core.FederationClaims, error) {
	f.got = p
	if code != "good" || (!f.anyFlow && (fl.Nonce != f.seen.Nonce || fl.Verifier != f.seen.Verifier)) {
		return nil, errors.New("rejected")
	}
	return f.claims, nil
}

// fakeFedRoles and fakeFedGroups: the ids that still exist.
type fakeFedRoles struct {
	repository.RoleRepository
	ids map[string]bool
}

func (f fakeFedRoles) GetByID(_ context.Context, id string) (*domain.Role, error) {
	if !f.ids[id] {
		return nil, repository.ErrNotFound
	}
	return &domain.Role{ID: id}, nil
}

type fakeFedGroups struct {
	repository.GroupRepository
	ids map[string]bool
}

func (f fakeFedGroups) GetByID(_ context.Context, id string) (*domain.Group, error) {
	if !f.ids[id] {
		return nil, repository.ErrNotFound
	}
	return &domain.Group{ID: id}, nil
}

// fedTimeouts: the suspended users.
type fedTimeouts map[string]bool

func (f fedTimeouts) ActiveTimeout(_ context.Context, userID, _ string) (*domain.Timeout, error) {
	if f[userID] {
		return &domain.Timeout{}, nil
	}
	return nil, nil
}

type fedEnv struct {
	roles    map[string]bool
	groups   map[string]bool
	timeouts fedTimeouts
	reauth   bool   // the next signIn asks for a new sign-in
	browser  string // the browser's cookie, kept from one sign-in to the next
	svc      *service.FederationService
	idp      *fakeIdP
	users    *fakeFedUsers
	admin    *fakeFedAdmin
	prov     *fakeProviders
	p        *domain.IdentityProvider
	realm    *domain.Realm
	audit    *captureAudit
}

type captureAudit struct {
	repository.AuditLogRepository
	actions []string
}

func (c *captureAudit) Create(_ context.Context, p repository.CreateAuditLogParams) (*domain.AuditLog, error) {
	c.actions = append(c.actions, p.Action)
	return &domain.AuditLog{}, nil
}

func newFedEnv(t *testing.T, mutate func(p *domain.IdentityProvider)) *fedEnv {
	t.Helper()
	realm := &domain.Realm{ID: "realm-1", Name: "acme"}
	p := &domain.IdentityProvider{ID: "idp-1", RealmID: realm.ID, Alias: "entra", Name: "Entra", Enabled: true,
		IssuerURL: "https://login.example/tenant/v2.0", ClientID: "cid", AutoProvisioning: true, TrustEmail: true,
		DefaultRoles: []string{"role-1"}, DefaultGroups: []string{"group-1"}}
	if mutate != nil {
		mutate(p)
	}
	e := &fedEnv{idp: &fakeIdP{claims: core.FederationClaims{"sub": "ext-1", "email": "Alice@Corp.example", "given_name": "Alice",
		"family_name": "Martin", "preferred_username": "alice"}},
		roles: map[string]bool{"role-1": true}, groups: map[string]bool{"group-1": true}, timeouts: fedTimeouts{},
		users: &fakeFedUsers{}, admin: &fakeFedAdmin{}, prov: newFakeProviders(p), p: p, realm: realm, audit: &captureAudit{}}
	e.svc = service.NewFederationService(service.FederationDeps{
		Providers: e.prov, Users: e.users, Admin: e.admin, Tx: repository.NoTransaction{},
		Roles: fakeFedRoles{ids: e.roles}, Groups: fakeFedGroups{ids: e.groups}, Timeouts: e.timeouts,
		Client: e.idp, Store: oidcstore.NewMemory(nil), Audit: e.audit,
	})
	return e
}

// signIn runs Begin then End the way a browser would.
func (e *fedEnv) signIn(t *testing.T, mutate func(*service.FederationEnd)) (*service.FederationResult, error) {
	t.Helper()
	authURL, browser, err := e.svc.Begin(context.Background(), service.FederationBegin{
		Realm: e.realm, Alias: "entra", Return: "/r/acme/oidc/login?id=abc", RedirectURI: "https://sso.example/r/acme/federation/entra/callback",
		Reauth: e.reauth, BrowserToken: e.browser})
	require.NoError(t, err)
	e.browser = browser
	u, err := url.Parse(authURL)
	require.NoError(t, err)
	in := service.FederationEnd{Realm: e.realm, Alias: "entra", State: u.Query().Get("state"), Code: "good", BrowserToken: browser}
	if mutate != nil {
		mutate(&in)
	}
	return e.svc.End(context.Background(), in)
}

// The client checks the kind and the tenants: they must reach it.
func TestFederation_ClientGetsKindAndTenants(t *testing.T) {
	e := newFedEnv(t, func(p *domain.IdentityProvider) {
		p.Kind, p.AllowedTenants = domain.IdentityProviderEntra, []string{"72f988bf-86f1-41af-91ab-2d7cd011db47"}
	})
	_, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.Equal(t, domain.IdentityProviderEntra, e.idp.got.Kind)
	require.Equal(t, []string{"72f988bf-86f1-41af-91ab-2d7cd011db47"}, e.idp.got.AllowedTenants)
}

// GitHub cannot prove a new sign-in: refused before the trip there.
func TestFederation_GitHubCannotReauth(t *testing.T) {
	e := newFedEnv(t, func(p *domain.IdentityProvider) { p.Kind = domain.IdentityProviderGitHub })
	_, _, err := e.svc.Begin(context.Background(), service.FederationBegin{Realm: e.realm, Alias: "entra",
		Return: "/r/acme/account", RedirectURI: "https://sso.example/cb", Reauth: true})
	require.Equal(t, service.FederationNotReauth, denied(t, err))
	var d *service.FederationDenied
	require.ErrorAs(t, err, &d)
	require.Equal(t, "/r/acme/account", d.Return, "the error page links back")
	require.Empty(t, e.idp.seen.State, "the provider was not asked")
}

func denied(t *testing.T, err error) string {
	t.Helper()
	var d *service.FederationDenied
	require.ErrorAs(t, err, &d)
	return d.Reason
}

func TestFederation_FirstSignInCreatesTheAccount(t *testing.T) {
	e := newFedEnv(t, nil)
	res, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.Equal(t, "/r/acme/oidc/login?id=abc", res.Return)
	require.Equal(t, "alice", res.User.Username)
	require.Equal(t, "alice@corp.example", res.User.Email)
	require.NotNil(t, res.User.EmailVerifiedAt, "the provider's addresses are trusted")
	require.Equal(t, map[string]interface{}{"given_name": "Alice", "family_name": "Martin"}, e.admin.profile)
	require.Equal(t, []string{"role-1"}, e.admin.roles)
	require.Equal(t, []string{"group-1"}, e.admin.groups)
	require.Equal(t, []string{audit.UserProvisioned}, e.audit.actions)

	// The second one finds the account by its link, whatever the address became.
	e.idp.claims["email"] = "alice.new@corp.example"
	again, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.Equal(t, res.User.ID, again.User.ID)
	require.Len(t, e.users.users, 1)
}

func TestFederation_LinkingByEmail(t *testing.T) {
	existing := &domain.User{ID: "u-1", RealmID: "realm-1", Username: "alice", Email: "alice@corp.example", Status: domain.UserActive}

	t.Run("refused when linking is off", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.LinkByEmail = false })
		e.users.users = []*domain.User{existing}
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationAccountExists, denied(t, err))
	})
	t.Run("refused when the provider does not vouch for the address", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.LinkByEmail, p.TrustEmail = true, false })
		e.users.users = []*domain.User{existing}
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationNotVerified, denied(t, err))

		e.idp.claims["email_verified"] = true // it says so itself
		res, err := e.signIn(t, nil)
		require.NoError(t, err)
		require.Equal(t, "u-1", res.User.ID)
	})
	t.Run("email_verified does not vouch for another claim", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) {
			p.LinkByEmail, p.TrustEmail = true, false
			p.ClaimMapping = map[string]string{"email": "preferred_username"}
		})
		e.users.users = []*domain.User{existing}
		e.idp.claims["email"], e.idp.claims["email_verified"] = "mallory@evil.example", true
		e.idp.claims["preferred_username"] = "alice@corp.example"
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationNotVerified, denied(t, err))
	})
	t.Run("linked when verified", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.LinkByEmail = true })
		e.users.users = []*domain.User{existing}
		res, err := e.signIn(t, nil)
		require.NoError(t, err)
		require.Equal(t, "u-1", res.User.ID)
		require.Equal(t, []string{audit.FederationLinked}, e.audit.actions)
	})
	t.Run("a disabled account is not linked", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.LinkByEmail = true })
		e.users.users = []*domain.User{{ID: "u-2", RealmID: "realm-1", Username: "alice", Email: "alice@corp.example", Status: domain.UserSuspended}}
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationInactive, denied(t, err))
	})
}

func TestFederation_Refusals(t *testing.T) {
	t.Run("no account and no creation", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.AutoProvisioning = false })
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationNoAccount, denied(t, err))
		require.Empty(t, e.users.users)
	})
	t.Run("domain not allowed", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.AllowedDomains = []string{"other.example"} })
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationDomain, denied(t, err))
		require.Empty(t, e.users.users)
	})
	t.Run("no e-mail address", func(t *testing.T) {
		e := newFedEnv(t, nil)
		delete(e.idp.claims, "email")
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationNoEmail, denied(t, err))
	})
	t.Run("user name taken by someone else", func(t *testing.T) {
		e := newFedEnv(t, nil)
		e.users.users = []*domain.User{{ID: "u-9", RealmID: "realm-1", Username: "alice", Email: "other@x.example", Status: domain.UserActive}}
		_, err := e.signIn(t, nil)
		require.Equal(t, service.FederationUsernameTaken, denied(t, err))
	})
	t.Run("the provider failed", func(t *testing.T) {
		e := newFedEnv(t, nil)
		_, err := e.signIn(t, func(in *service.FederationEnd) { in.Code = "bad" })
		require.Equal(t, service.FederationProviderFailed, denied(t, err))
		_, err = e.signIn(t, func(in *service.FederationEnd) { in.Code, in.ProviderErr = "", "access_denied" })
		require.Equal(t, service.FederationProviderFailed, denied(t, err))
	})
	t.Run("a disabled provider does not exist", func(t *testing.T) {
		e := newFedEnv(t, func(p *domain.IdentityProvider) { p.Enabled = false })
		_, _, err := e.svc.Begin(context.Background(), service.FederationBegin{Realm: e.realm, Alias: "entra", Return: "/r/acme/x"})
		require.ErrorIs(t, err, repository.ErrNotFound)
	})
}

func TestFederation_FlowIsBoundToItsBrowserAndUsedOnce(t *testing.T) {
	e := newFedEnv(t, nil)
	_, err := e.signIn(t, func(in *service.FederationEnd) { in.BrowserToken = "another-browser" })
	require.Equal(t, service.FederationInvalidFlow, denied(t, err))
	require.Empty(t, e.users.users, "login CSRF creates nothing")

	authURL, browser, err := e.svc.Begin(context.Background(), service.FederationBegin{Realm: e.realm, Alias: "entra", Return: "/r/acme/x"})
	require.NoError(t, err)
	u, _ := url.Parse(authURL)
	in := service.FederationEnd{Realm: e.realm, Alias: "entra", State: u.Query().Get("state"), Code: "good", BrowserToken: browser}
	_, err = e.svc.End(context.Background(), in)
	require.NoError(t, err)
	_, err = e.svc.End(context.Background(), in) // the callback replayed
	require.Equal(t, service.FederationInvalidFlow, denied(t, err))

	_, err = e.svc.End(context.Background(), service.FederationEnd{Realm: e.realm, Alias: "entra", State: "unknown", Code: "good", BrowserToken: browser})
	require.Equal(t, service.FederationInvalidFlow, denied(t, err))
}

// An address the company gives to somebody else does not open the account of
// its former holder.
func TestFederation_AddressThatChangedHands(t *testing.T) {
	e := newFedEnv(t, func(p *domain.IdentityProvider) { p.LinkByEmail = true })
	_, err := e.signIn(t, nil)
	require.NoError(t, err)
	e.idp.claims["sub"] = "ext-somebody-else"
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationAccountExists, denied(t, err))
}

// Anybody can claim an address of an accepted domain: it must be verified.
func TestFederation_NoAccountForAnUnverifiedAddress(t *testing.T) {
	e := newFedEnv(t, func(p *domain.IdentityProvider) { p.TrustEmail, p.AllowedDomains = false, []string{"corp.example"} })
	_, err := e.signIn(t, nil)
	require.Equal(t, service.FederationNotVerified, denied(t, err))
	require.Empty(t, e.users.users)
	e.idp.claims["email_verified"] = true
	_, err = e.signIn(t, nil)
	require.NoError(t, err)
}

func TestFederation_DomainsHoldForLinkedAccounts(t *testing.T) {
	e := newFedEnv(t, nil)
	_, err := e.signIn(t, nil)
	require.NoError(t, err)
	e.p.AllowedDomains = []string{"other.example"}
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationDomain, denied(t, err))
	delete(e.idp.claims, "email")
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationNoEmail, denied(t, err))
}

func TestFederation_DeletedRolesAndGroupsAreSkipped(t *testing.T) {
	e := newFedEnv(t, func(p *domain.IdentityProvider) {
		p.DefaultRoles, p.DefaultGroups = []string{"gone", "role-1"}, []string{"group-1", "gone"}
	})
	_, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"role-1"}, e.admin.roles)
	require.Equal(t, []string{"group-1"}, e.admin.groups)
}

func TestFederation_SuspendedUser(t *testing.T) {
	e := newFedEnv(t, nil)
	res, err := e.signIn(t, nil)
	require.NoError(t, err)
	e.timeouts[res.User.ID] = true
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationSuspended, denied(t, err))
}

func TestFederation_Identifiers(t *testing.T) {
	// The sign-in form takes a user name or an address in one field.
	e := newFedEnv(t, nil)
	e.users.users = []*domain.User{{ID: "u-9", RealmID: "realm-1", Username: "alice@corp.example", Email: "x@x.example", Status: domain.UserActive}}
	_, err := e.signIn(t, nil)
	require.Equal(t, service.FederationUsernameTaken, denied(t, err))

	e = newFedEnv(t, nil)
	e.idp.claims["preferred_username"] = "not a user name"
	res, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.Equal(t, "alice@corp.example", res.User.Username, "the address instead")
}

// Only auth_time, signed by the provider, proves a new sign-in.
func TestFederation_SignInAgain(t *testing.T) {
	e := newFedEnv(t, nil)
	res, err := e.signIn(t, nil)
	require.NoError(t, err)
	require.False(t, res.Unproven, "a new account may add its first factor")

	old := newFedEnv(t, nil)
	old.idp.claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
	res, err = old.signIn(t, nil)
	require.NoError(t, err)
	require.True(t, res.Unproven, "unless the provider says nobody just signed in: perhaps not its user")

	res, err = e.signIn(t, nil)
	require.NoError(t, err)
	require.True(t, res.Unproven, "the provider may have answered from its own session")

	e.reauth = true
	_, err = e.signIn(t, nil)
	require.True(t, e.idp.seen.Reauth, "the provider is asked")
	require.Equal(t, service.FederationNotReauth, denied(t, err), "no auth_time")
	e.idp.claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationNotReauth, denied(t, err), "an old one")
	e.idp.claims["auth_time"] = time.Now().Unix()
	res, err = e.signIn(t, nil)
	require.NoError(t, err)
	require.False(t, res.Unproven)
}

// Two tabs start a sign-in: both end.
func TestFederation_TwoTabs(t *testing.T) {
	e := newFedEnv(t, nil)
	begin := func() service.FederationEnd {
		raw, browser, err := e.svc.Begin(context.Background(), service.FederationBegin{Realm: e.realm, Alias: "entra",
			Return: "/r/acme/x", BrowserToken: e.browser})
		require.NoError(t, err)
		e.browser = browser
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return service.FederationEnd{Realm: e.realm, Alias: "entra", State: u.Query().Get("state"), Code: "good", BrowserToken: browser}
	}
	first, second := begin(), begin()
	require.Equal(t, first.BrowserToken, second.BrowserToken)
	e.idp.anyFlow = true // the stub remembers the last flow only
	for _, in := range []service.FederationEnd{first, second} {
		_, err := e.svc.End(context.Background(), in)
		require.NoError(t, err)
	}
	require.Len(t, e.users.users, 1)
}

// A linked account that an administrator disabled stays out.
func TestFederation_DisabledLinkedAccount(t *testing.T) {
	e := newFedEnv(t, nil)
	res, err := e.signIn(t, nil)
	require.NoError(t, err)
	res.User.Status = domain.UserSuspended
	_, err = e.signIn(t, nil)
	require.Equal(t, service.FederationInactive, denied(t, err))
}

// A sign-in started at a provider does not end at another one.
func TestFederation_AnotherProviderCannotEndTheFlow(t *testing.T) {
	e := newFedEnv(t, nil)
	other := *e.p
	other.ID, other.Alias = "idp-2", "other"
	e.prov.byID[other.ID] = &other
	_, err := e.signIn(t, func(in *service.FederationEnd) { in.Alias = "other" })
	require.Equal(t, service.FederationInvalidFlow, denied(t, err))
	require.Empty(t, e.users.users)
}

func TestIdentityProvider_IssuerURL(t *testing.T) {
	for _, tc := range []struct {
		issuer    string
		allowHTTP bool
		refused   bool
	}{
		{"http://plain.example", false, true},
		{"http://plain.example", true, false},
		{"https://user:pw@x.example", true, true},
		{"https://x.example/?q=1", true, true},
		{"https://x.example/#f", true, true},
		{"ftp://x.example", true, true},
		{"https://x.example/t/v2.0", false, false},
	} {
		realm := &domain.Realm{ID: "realm-1", Name: "acme"}
		a := service.NewAdminService(service.AdminDeps{Tx: repository.NoTransaction{}, Now: time.Now, Federation: service.NewFederationService(
			service.FederationDeps{Providers: newFakeProviders(), AllowHTTP: tc.allowHTTP})})
		text := "x"
		_, err := a.CreateIdentityProvider(context.Background(), service.AdminActor{}, realm,
			service.IdentityProviderInput{Alias: &text, Name: &text, ClientID: &text, IssuerURL: &tc.issuer})
		if !tc.refused {
			require.NoError(t, err, tc.issuer)
			continue
		}
		var ae *service.AdminError
		require.ErrorAs(t, err, &ae, tc.issuer)
		require.Equal(t, "issuer_url", ae.Field)
	}
}

// GitHub and Entra ID: their issuer is set by the server, the tenants and
// trust_email are checked.
func TestIdentityProvider_Kinds(t *testing.T) {
	realm := &domain.Realm{ID: "realm-1", Name: "acme"}
	text, issuer, yes := "x", "https://x.example", true
	create := func(in service.IdentityProviderInput) (service.IdentityProviderView, error) {
		a := service.NewAdminService(service.AdminDeps{Tx: repository.NoTransaction{}, Now: time.Now, Federation: service.NewFederationService(
			service.FederationDeps{Providers: newFakeProviders()})})
		in.Alias, in.Name, in.ClientID = &text, &text, &text
		return a.CreateIdentityProvider(context.Background(), service.AdminActor{}, realm, in)
	}
	field := func(t *testing.T, err error) string {
		t.Helper()
		var ae *service.AdminError
		require.ErrorAs(t, err, &ae)
		return ae.Field
	}
	kind := func(k string) *string { return &k }
	tenants := func(ts ...string) *[]string { return &ts }

	v, err := create(service.IdentityProviderInput{Kind: kind("github")})
	require.NoError(t, err)
	require.Equal(t, "github", v.Kind)
	require.Equal(t, "https://github.com", v.IssuerURL)
	require.Equal(t, []string{"read:user", "user:email"}, v.Scopes)

	v, err = create(service.IdentityProviderInput{Kind: kind("entra"), AllowedTenants: tenants(" 72F988BF-86F1-41AF-91AB-2D7CD011DB47 ")})
	require.NoError(t, err)
	require.Equal(t, "https://login.microsoftonline.com/common/v2.0", v.IssuerURL)
	require.Equal(t, []string{"72f988bf-86f1-41af-91ab-2d7cd011db47"}, v.AllowedTenants)

	v, err = create(service.IdentityProviderInput{IssuerURL: &issuer})
	require.NoError(t, err)
	require.Equal(t, "oidc", v.Kind, "the default")

	_, err = create(service.IdentityProviderInput{Kind: kind("github"), IssuerURL: &issuer})
	require.Equal(t, "issuer_url", field(t, err), "GitHub's issuer is not another one")
	_, err = create(service.IdentityProviderInput{})
	require.Equal(t, "issuer_url", field(t, err), "a generic provider needs its issuer")
	_, err = create(service.IdentityProviderInput{Kind: kind("saml2")})
	require.Equal(t, "kind", field(t, err))
	_, err = create(service.IdentityProviderInput{Kind: kind("entra"), AllowedTenants: tenants("contoso.onmicrosoft.com")})
	require.Equal(t, "allowed_tenants", field(t, err))
	_, err = create(service.IdentityProviderInput{IssuerURL: &issuer, AllowedTenants: tenants("72f988bf-86f1-41af-91ab-2d7cd011db47")})
	require.Equal(t, "allowed_tenants", field(t, err), "only Entra ID has tenants")
	_, err = create(service.IdentityProviderInput{Kind: kind("entra"), TrustEmail: &yes})
	require.Equal(t, "trust_email", field(t, err), "nOAuth")
}

func TestSafeReturn(t *testing.T) {
	for ret, want := range map[string]bool{
		"/r/acme/oidc/login?id=1": true,
		"/r/acme/account/":        true,
		"":                        false,
		"https://evil.example/":   false,
		"//evil.example/r/acme/":  false,
		"/r/other/oidc/login":     false,
		"/r/acme/../../evil":      true, // a path of the same host: nothing leaves the site
		"/r/acme/\\evil":          false,
		"/r/acme/x\r\nSet-Cookie": false,
	} {
		require.Equal(t, want, service.SafeReturn("acme", ret), ret)
	}
}
