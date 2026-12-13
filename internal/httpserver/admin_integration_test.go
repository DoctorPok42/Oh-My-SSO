package httpserver_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	vk "github.com/valkey-io/valkey-go"
	"golang.org/x/oauth2"

	"sso.internal/sso/ent"
	oidcadapter "sso.internal/sso/internal/adapters/oidc"
	"sso.internal/sso/internal/adminapi"
	valkeycache "sso.internal/sso/internal/cache/valkey"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/httpserver"
	localdev "sso.internal/sso/internal/keymanager/local_dev"
	"sso.internal/sso/internal/passkey"
	"sso.internal/sso/internal/passkey/passkeytest"
	"sso.internal/sso/internal/storage/entstore"
)

const (
	adminConsoleURL = "https://admin.example.test"
	adminPassword   = "admin-console-password-42"
)

type recordingNotifier struct {
	mu     sync.Mutex
	events []domain.NotificationEvent
	// onNotify, when set, runs after the event is recorded.
	onNotify func(domain.NotificationEvent)
}

func (n *recordingNotifier) Notify(_ context.Context, e domain.NotificationEvent) {
	n.mu.Lock()
	n.events = append(n.events, e)
	hook := n.onNotify
	n.mu.Unlock()
	if hook != nil {
		hook(e)
	}
}

func (n *recordingNotifier) kinds(k domain.NotificationKind) []domain.NotificationEvent {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []domain.NotificationEvent
	for _, e := range n.events {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

type adminTestEnv struct {
	idp      *httptest.Server
	api      *httptest.Server
	admin    *service.AdminService
	sessions *service.SessionService
	audit    repository.AuditLogRepository
	users    repository.UserRepository
	clock    *fakeClock
	notifier *recordingNotifier
	oidc     *oidcTestEnv // reuses its browser helpers and TOTP clock
	valkey   vk.Client
	devices  repository.TrustedDeviceRepository
	ent      *ent.Client
	timeouts *service.TimeoutService
	webhooks *service.WebhookService
	// fedClient stands for the external identity providers (federation_integration_test.go).
	fedClient *stubFederation
	keys      map[string]*passkeytest.Authenticator // passkey of each master account, by username (see signIn)
}

func setupAdminTestEnv(t *testing.T, options ...func(*service.AdminDeps)) *adminTestEnv {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test skipped in -short mode")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", startTestPostgres(t, ctx))
	require.NoError(t, err)
	tx := entstore.NewDriver(db) // as in app.BuildCore: resets and account changes are transactions
	client := ent.NewClient(ent.Driver(tx))
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Schema.Create(ctx))
	valkeyClient, err := valkeycache.New(startTestValkey(t, ctx))
	require.NoError(t, err)
	t.Cleanup(valkeyClient.Close)

	clock := &fakeClock{}
	notifier := &recordingNotifier{}
	km := localdev.New("test")
	realms := entstore.NewRealmRepository(client)
	users := entstore.NewUserRepository(client)
	clients := entstore.NewClientRepository(client)
	settings := entstore.NewInstanceSettingsRepository(client)
	attempts := entstore.NewLoginAttemptRepository(client)
	envelope := service.NewEnvelopeService(entstore.NewSigningKeyRepository(client), km, "local_dev")
	auditLog := entstore.NewAuditLogRepository(client)
	// As in app.Core: each entry is queued for the realm's webhooks (http
	// allowed: the test endpoints are httptest servers).
	webhooks := service.NewWebhookService(service.WebhookDeps{Webhooks: entstore.NewWebhookRepository(client), Audit: auditLog,
		Users: entstore.NewAdminRepository(client), Envelope: envelope, Realms: realms, Settings: settings, AllowHTTP: true, Now: clock.Now})
	audit := service.BatchedAuditLog(service.WebhookAuditLog(auditLog, webhooks)) // as in app.Core
	tokens := entstore.NewTokenRepository(client)
	signingKeys := entstore.NewSigningKeyRepository(client)
	access := entstore.NewAccessRepository(client)
	roles := entstore.NewRoleRepository(client)
	groups := entstore.NewGroupRepository(client)
	scopes := entstore.NewClientScopeRepository(client)
	limiter := valkeycache.NewRateLimiter(valkeyClient)

	devices := entstore.NewTrustedDeviceRepository(client)
	trusted := service.NewTrustedDeviceService(service.TrustedDeviceDeps{Devices: devices, Settings: settings, Audit: audit, Now: clock.Now})
	sessionRepo := entstore.NewSessionRepository(client)
	// As in app.BuildCore, so that a sign-in from a new device alerts the account.
	loginSecurity := service.NewLoginSecurityService(service.LoginSecurityDeps{Sessions: sessionRepo,
		Methods: entstore.NewMfaMethodRepository(client), Audit: audit, Notifier: notifier, Synchronous: true})
	sessions := service.NewSessionService(sessionRepo, settings, tokens,
		valkeycache.NewSessionCache(valkeyClient), service.WithClock(clock.Now), service.WithRevocationObserver(trusted),
		service.WithLoginObserver(loginSecurity))
	policy := service.NewMFAPolicyService(service.MFAPolicyDeps{Realms: realms, Settings: settings, Clients: clients, Roles: roles,
		Policies: entstore.NewMfaPolicyRepository(client), Access: access, Audit: audit, Now: clock.Now})
	passkeys, err := passkey.New(passkey.Config{RPID: "sso.test", RPOrigins: []string{passkeyTestOrigin}})
	require.NoError(t, err)
	mfa := service.NewMFAService(service.MFADeps{
		Users: users, Methods: entstore.NewMfaMethodRepository(client), BackupCodes: entstore.NewMfaBackupCodeRepository(client),
		Sessions: sessions, Policy: policy, Envelope: envelope,
		Store: valkeycache.NewMFAStore(valkeyClient), Limiter: limiter, LoginAttempts: attempts, Audit: audit,
		Realms: realms, Clients: clients, Passkeys: passkeys, Now: clock.Now, Notifier: notifier,
	})
	timeouts := service.NewTimeoutService(service.TimeoutDeps{Timeouts: entstore.NewTimeoutRepository(client), Users: users,
		Groups: groups, Clients: clients, Tokens: tokens, Sessions: sessions, Audit: audit, Now: clock.Now})
	auth := service.NewAuthService(users, attempts, service.WithTimeoutChecker(timeouts))
	rbac := service.NewRBACService(access, audit)
	consent := service.NewConsentService(service.ConsentDeps{Consents: entstore.NewConsentRepository(client), Clients: clients,
		Sessions: sessions, Tokens: tokens, Audit: audit}, service.WithConsentClock(clock.Now))
	idp := service.NewIdentityCore(service.IdentityCoreDeps{Auth: auth, Sessions: sessions, RBAC: rbac, Users: users,
		Clients: clients, Realms: realms, Tokens: tokens, SigningKeys: signingKeys, KeyManager: km, MFA: mfa,
		Consent: consent, Audit: audit, Timeouts: timeouts}, service.WithIdentityCoreClock(clock.Now))
	rotation := service.NewKeyRotationService(signingKeys, entstore.NewKeyRotationLogRepository(client), settings, km, "local_dev")
	reset := service.NewPasswordResetService(service.PasswordResetDeps{Tx: tx, Users: users,
		Tokens: entstore.NewPasswordResetTokenRepository(client), Sessions: sessions, Settings: settings, Audit: audit, Now: clock.Now, Notifier: notifier})

	fedClient := &stubFederation{}
	fed := service.NewFederationService(service.FederationDeps{Providers: entstore.NewIdentityProviderRepository(client), Users: users,
		Admin: entstore.NewAdminRepository(client), Tx: tx, Envelope: envelope, Client: fedClient,
		Roles: roles, Groups: groups, Timeouts: timeouts,
		Store: valkeycache.NewOIDCStore(valkeyClient), Audit: audit, AllowHTTP: true, Now: clock.Now})

	var router http.Handler
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	adapter, err := oidcadapter.New(oidcadapter.Config{PublicURL: ts.URL, SessionCookieName: httpserver.SessionCookieName, Now: clock.Now,
		Providers: httpserver.FederationProviders(fed)},
		idp, valkeycache.NewOIDCStore(valkeyClient))
	require.NoError(t, err)
	router = httpserver.New(auth, sessions, rbac, realms, clients, limiter,
		httpserver.WithMFA(mfa), httpserver.WithJWKS(idp), httpserver.WithOIDC(adapter), httpserver.WithPasswordReset(reset),
		httpserver.WithFederation(fed)).Router()

	deps := service.AdminDeps{
		Tx:     tx,
		Realms: realms, Users: users, Clients: clients, Scopes: scopes, Roles: roles, Groups: groups,
		Resources:   entstore.NewApiResourceRepository(client),
		Permissions: entstore.NewPermissionRepository(client), Settings: settings, Audit: audit, Access: access,
		MfaMethods: entstore.NewMfaMethodRepository(client), Admin: entstore.NewAdminRepository(client),
		Sessions: sessions, KeyRotation: rotation, MFA: mfa, MFAPolicy: policy, PasswordReset: reset,
		Lockout:     service.NewLockoutService(service.LockoutDeps{Users: users, Settings: settings}),
		OIDCClients: service.NewOIDCClientService(clients, scopes, roles, groups),
		SAMLClients: service.NewSAMLClientService(clients, scopes, roles, groups),
		Timeouts:    timeouts,
		Notifier:    notifier, PublicURL: ts.URL,
		UserImports: entstore.NewUserImportRepository(client), ConsoleURL: adminConsoleURL,
		BulkJobs: entstore.NewBulkJobRepository(client),
		// The in-memory KeyManager is shared by everything in this test
		// process, so realms may get their keys here (see ensureSigningKey).
		KMSBackend: "test", Now: clock.Now,
		TrustedDevices: trusted,
		Outbox:         entstore.NewEmailOutboxRepository(client),
		Webhooks:       webhooks,
		Federation:     fed,
	}
	// As in app.BuildCore: a deleted account takes what still names it along.
	deps.Erasure = service.NewErasureService(service.ErasureDeps{
		Users: users, Erasure: entstore.NewErasureRepository(client), Sessions: sessions, SessionRows: sessionRepo,
		Tokens: tokens, Consents: entstore.NewConsentRepository(client), Clients: clients, Audit: audit, Now: clock.Now,
	})
	deps.EmailVerification = service.NewEmailVerificationService(service.EmailVerificationDeps{
		Tx: tx, Users: users, Links: entstore.NewEmailVerificationRepository(client), Notifier: notifier, Audit: audit, Now: clock.Now,
	})
	for _, option := range options {
		option(&deps)
	}
	admin := service.NewAdminService(deps)
	api := httptest.NewServer(adminapi.New(adminapi.Config{PublicURL: ts.URL, Now: clock.Now}, adminapi.Deps{
		Admin: admin, Realms: realms, Users: users, Clients: clients, Tokens: tokens, Sessions: sessions,
		RBAC: rbac, MFA: mfa, Keys: idp, KeyRotation: rotation, Rights: valkeycache.NewRightsEpoch(valkeyClient),
	}).Router())
	t.Cleanup(api.Close)

	return &adminTestEnv{idp: ts, api: api, admin: admin, sessions: sessions, audit: audit, users: users,
		clock: clock, notifier: notifier, oidc: &oidcTestEnv{ts: ts, clock: clock, realmURL: ts.URL + "/r/master"},
		valkey: valkeyClient, devices: devices, ent: client, timeouts: timeouts, webhooks: webhooks, fedClient: fedClient, keys: map[string]*passkeytest.Authenticator{}}
}

// call sends one Admin API request with the admin's access token. A bulk
// action answers 202 with its job: call then waits for the job to end, as
// the console does, and returns its report (200), so that a test reads the
// items of a bulk action like it always did. send does not wait.
func (e *adminTestEnv) call(t *testing.T, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	status, out := e.send(t, token, method, path, body)
	if status != http.StatusAccepted || method != http.MethodPost || !strings.HasSuffix(path, "/bulk") {
		return status, out
	}
	return e.awaitBulk(t, token, path, out)
}

// awaitBulk polls a bulk job started by POST path (.../realms/{realm}/.../bulk).
func (e *adminTestEnv) awaitBulk(t *testing.T, token, path string, started map[string]any) (int, map[string]any) {
	t.Helper()
	id, _ := started["id"].(string)
	require.NotEmpty(t, id, "a bulk action answers with its job: %v", started)
	realm := path[:strings.Index(path, "/realms/")+len("/realms/")]
	realm += strings.SplitN(path[len(realm):], "/", 2)[0]
	var status int
	var job map[string]any
	require.Eventually(t, func() bool {
		status, job = e.send(t, token, http.MethodGet, realm+"/bulk-jobs/"+id, nil)
		return status != http.StatusOK || job["status"] != "running"
	}, 30*time.Second, 10*time.Millisecond, "the bulk action never ended")
	return status, job
}

// send sends one Admin API request with the admin's access token.
func (e *adminTestEnv) send(t *testing.T, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.api.URL+path, r)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// signIn runs the admin console's login: OIDC code flow + PKCE on the
// master realm. The first time for an account, the login page asks for a
// second factor, and master only takes a passkey or a security key: the
// passkey enrolled then is kept in e.keys for the next sign-ins.
func (e *adminTestEnv) signIn(t *testing.T, cfg *oauth2.Config, username string, opts ...oauth2.AuthCodeOption) *oauth2.Token {
	t.Helper()
	b := e.oidc.newBrowser(t)
	verifier := oauth2.GenerateVerifier()
	resp := b.get(cfg.AuthCodeURL("st", append(opts, oauth2.S256ChallengeOption(verifier))...))
	loginURL := resp.Request.URL.String()
	require.Contains(t, loginURL, "/r/master/oidc/login?client=")

	status, body := b.postJSON(e.oidc.realmURL+"/auth/login", map[string]any{"identifier": username, "password": adminPassword, "client_id": "sso-admin"})
	require.Equal(t, http.StatusOK, status, "%v", body)
	key := e.keys[username]
	if key == nil {
		require.Equal(t, "mfa_enrollment_required", body["status"])
		require.Equal(t, []any{"webauthn", "passkey"}, body["allowed_methods"])
		key = passkeytest.New(passkeyTestOrigin)
		e.keys[username] = key
		e.oidc.registerPasskey(t, b, key, "passkey")
	} else {
		require.Equal(t, "mfa_required", body["status"])
		status, opts := b.postJSON(e.oidc.realmURL+"/auth/mfa/webauthn/options", map[string]any{})
		require.Equal(t, http.StatusOK, status, "%v", opts)
		cred, err := key.Get(rawJSON(t, opts))
		require.NoError(t, err)
		status, out := b.postJSON(e.oidc.realmURL+"/auth/mfa/webauthn/verify", json.RawMessage(cred))
		require.Equal(t, http.StatusOK, status, "%v", out)
	}
	code := codeFromRedirect(t, b.get(loginURL), cfg.RedirectURL, "st")
	tok, err := cfg.Exchange(context.WithValue(context.Background(), oauth2.HTTPClient, e.idp.Client()), code, oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	return tok
}

// consoleConfig is the OAuth client of the admin console (master realm).
func (e *adminTestEnv) consoleConfig(clientSecret string) *oauth2.Config {
	return &oauth2.Config{ClientID: "sso-admin", ClientSecret: clientSecret,
		RedirectURL: adminConsoleURL + "/auth/callback", Scopes: []string{"openid", "profile", "email", "offline_access"},
		Endpoint: oauth2.Endpoint{AuthURL: e.idp.URL + "/r/master/oidc/authorize", TokenURL: e.idp.URL + "/r/master/oidc/token",
			AuthStyle: oauth2.AuthStyleInHeader}}
}

// activate chooses the password with an activation link (the reset page's JSON call).
func (e *adminTestEnv) activate(t *testing.T, link string) {
	t.Helper()
	u, err := url.Parse(link)
	require.NoError(t, err)
	token := strings.TrimPrefix(u.Fragment, "token=")
	raw, _ := json.Marshal(map[string]string{"token": token, "password": adminPassword})
	resp, err := e.idp.Client().Post(e.idp.URL+u.Path, "application/json", bytes.NewReader(raw))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAdmin_Integration_DefinitionOfDone(t *testing.T) {
	e := setupAdminTestEnv(t)
	ctx := context.Background()

	res, err := e.admin.Bootstrap(ctx, service.BootstrapInput{AdminEmail: "root@example.test",
		AdminConsoleURL: adminConsoleURL, Actor: "cli:test@host"})
	require.NoError(t, err)
	require.NotEmpty(t, res.ClientSecret)
	require.Contains(t, res.ActivationURL, "/r/master/auth/reset-password#token=")
	require.Empty(t, res.SigningKeyWarning)

	// Before activation, bootstrap may run again (unfinished setup): new link,
	// client unchanged (no new secret).
	again, err := e.admin.Bootstrap(ctx, service.BootstrapInput{AdminEmail: "root@example.test",
		AdminConsoleURL: "https://evil.example.test", Actor: "cli:test@host"})
	require.NoError(t, err)
	require.Empty(t, again.ClientSecret, "an existing client is never changed")
	require.NotEqual(t, res.ActivationURL, again.ActivationURL)

	// The first link stopped working; the new one works.
	e.activate(t, again.ActivationURL)

	// Once an account chose its password: never again.
	_, err = e.admin.Bootstrap(ctx, service.BootstrapInput{AdminEmail: "other@example.test",
		AdminConsoleURL: adminConsoleURL, Actor: "cli:test@host"})
	require.ErrorIs(t, err, service.ErrAlreadyBootstrapped)

	console := e.consoleConfig(res.ClientSecret)
	tok := e.signIn(t, console, "root")
	at := tok.AccessToken

	status, me := e.call(t, at, http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusOK, status, "%v", me)
	require.Equal(t, "root", me["user"].(map[string]any)["username"])
	require.Contains(t, me["permissions"], "client:write")
	require.Contains(t, me["permissions"], "realm:write")
	require.NotNil(t, me["step_up_fresh_until"])

	status, out := e.call(t, at, http.MethodPost, "/api/v1/realms", map[string]any{"name": "demo", "display_name": "Demo Corp"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms", map[string]any{"name": "master"})
	require.Equal(t, http.StatusConflict, status, "%v", out)

	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/demo/groups", map[string]any{"name": "employees"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	groupID := out["id"].(string)

	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/demo/clients", map[string]any{
		"protocol": "oidc", "name": "Payroll", "redirect_uris": []string{"https://payroll.example.test/callback"},
		"standard_scopes": []string{"profile", "email"}, "allowed_group_ids": []string{groupID}, "require_consent": true,
	})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	require.NotEmpty(t, out["secret"], "the secret is shown once, at creation")
	created := out["client"].(map[string]any)
	clientRef := created["id"].(string)
	require.True(t, strings.HasPrefix(created["client_id"].(string), "payroll-"), created["client_id"])
	require.Equal(t, true, created["require_consent"])
	require.Len(t, created["allowed_groups"], 1)

	// The secret never comes back.
	status, out = e.call(t, at, http.MethodGet, "/api/v1/realms/demo/clients/"+clientRef, nil)
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, out, "secret")
	require.Equal(t, true, out["oidc"].(map[string]any)["has_secret"])

	// A rule of the protocol is checked here too: http is only for localhost.
	status, out = e.call(t, at, http.MethodPatch, "/api/v1/realms/demo/clients/"+clientRef,
		map[string]any{"redirect_uris": []string{"http://payroll.example.test/callback"}})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)

	// The audit log of demo tells who did it: an admin of master.
	status, out = e.call(t, at, http.MethodGet, "/api/v1/realms/demo/audit-logs?action=client.created", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.EqualValues(t, 1, out["total"])
	entry := out["items"].([]any)[0].(map[string]any)
	require.Equal(t, "root", entry["actor"].(map[string]any)["username"])
	require.Equal(t, true, entry["actor"].(map[string]any)["admin"])
	require.Equal(t, "master", entry["details"].(map[string]any)["admin_realm"])

	status, users := e.call(t, at, http.MethodGet, "/api/v1/realms/master/users?q=root", nil)
	require.Equal(t, http.StatusOK, status)
	rootID := users["items"].([]any)[0].(map[string]any)["id"].(string)

	status, out = e.call(t, at, http.MethodPatch, "/api/v1/realms/master/users/"+rootID, map[string]any{"status": "suspended"})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "self_change", out["error"])
	status, out = e.call(t, at, http.MethodPatch, "/api/v1/realms/master", map[string]any{"status": "inactive"})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "system_realm", out["error"])

	status, list := e.call(t, at, http.MethodGet, "/api/v1/realms/master/clients", nil)
	require.Equal(t, http.StatusOK, status)
	adminClient := list["items"].([]any)[0].(map[string]any)
	require.Equal(t, "config", adminClient["managed_by"])
	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/master/clients/"+adminClient["id"].(string)+"/secret", nil)
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "managed_by_config", out["error"])

	status, groupsOut := e.call(t, at, http.MethodGet, "/api/v1/realms/master/groups", nil)
	require.Equal(t, http.StatusOK, status)
	for _, g := range groupsOut["items"].([]any) {
		g := g.(map[string]any)
		status, _ = e.call(t, at, http.MethodDelete, "/api/v1/realms/master/groups/"+g["id"].(string), nil)
		require.Equal(t, http.StatusConflict, status, "group %s is a system group", g["name"])
	}

	// A second admin, invited (no e-mail here: the link comes back once).
	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/master/users", map[string]any{
		"email": "alice@example.test", "profile": map[string]any{"given_name": "Alice"}, "send_email": false,
	})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	require.Equal(t, false, out["user"].(map[string]any)["has_password"])
	require.Contains(t, out["activation_url"], "#token=")
	aliceID := out["user"].(map[string]any)["id"].(string)

	// root cannot leave "admins" (self), and alice is not active admin yet.
	var adminsID string
	for _, g := range groupsOut["items"].([]any) {
		if g.(map[string]any)["name"] == "admins" {
			adminsID = g.(map[string]any)["id"].(string)
		}
	}
	status, out = e.call(t, at, http.MethodPut, "/api/v1/realms/master/users/"+rootID+"/groups", map[string]any{"group_ids": []string{}})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "self_change", out["error"])
	status, out = e.call(t, at, http.MethodPut, "/api/v1/realms/master/users/"+aliceID+"/groups", map[string]any{"group_ids": []string{adminsID}})
	require.Equal(t, http.StatusOK, status, "%v", out)

	// An activated account never gets an activation link from an admin.
	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/master/users/"+rootID+"/activation-link", map[string]any{})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "already_activated", out["error"])

	status, out = e.call(t, at, http.MethodPatch, "/api/v1/realms/master/settings", map[string]any{"mfa_step_up_max_age_minutes": 1})
	require.Equal(t, http.StatusOK, status, "%v", out)
	e.clock.Advance(2 * time.Minute) // the second factor is too old now
	status, _ = e.call(t, at, http.MethodGet, "/api/v1/realms/demo/groups", nil)
	require.Equal(t, http.StatusOK, status, "reading needs no step-up")
	status, out = e.call(t, at, http.MethodPost, "/api/v1/realms/demo/groups", map[string]any{"name": "contractors"})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "step_up_required", out["error"])

	// The console sends the admin through the login page again (prompt=login).
	tok = e.signIn(t, console, "root", oauth2.SetAuthURLParam("prompt", "login"))
	// A second browser is a device the account never used: the administrator
	// is alerted (the security e-mails are on in master since the bootstrap).
	alerted := false
	for _, kind := range []domain.NotificationKind{domain.NotificationNewDeviceLogin, domain.NotificationSuspiciousLogin} {
		for _, ev := range e.notifier.kinds(kind) {
			alerted = alerted || (ev.NewDevice && ev.RealmID == claimsRealm(t, e, "master") && ev.UserID == jwtClaims(t, tok.AccessToken)["sub"])
		}
	}
	require.True(t, alerted, "an administrator signing in from a new device is alerted: %v", e.notifier.events)
	status, out = e.call(t, tok.AccessToken, http.MethodPost, "/api/v1/realms/demo/groups", map[string]any{"name": "contractors"})
	require.Equal(t, http.StatusCreated, status, "%v", out)

	// "Keep me signed in": off in master after the bootstrap, on in a new
	// realm, and its durations are checked against each other.
	status, out = e.call(t, tok.AccessToken, http.MethodGet, "/api/v1/realms/master/settings", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, false, out["remember_me_enabled"])
	require.Equal(t, true, out["notification_email_enabled"], "security e-mails (sign-in from a new device...) are on in master")
	status, out = e.call(t, tok.AccessToken, http.MethodGet, "/api/v1/realms/demo/settings", nil)
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, true, out["remember_me_enabled"])
	require.EqualValues(t, 30, out["remember_me_max_days"])
	require.EqualValues(t, 7, out["remember_me_idle_days"])
	status, out = e.call(t, tok.AccessToken, http.MethodPatch, "/api/v1/realms/demo/settings", map[string]any{"remember_me_idle_days": 40})
	require.Equal(t, http.StatusBadRequest, status, "%v", out)
	require.Equal(t, "remember_me_idle_days", out["field"])
	status, out = e.call(t, tok.AccessToken, http.MethodPatch, "/api/v1/realms/demo/settings",
		map[string]any{"remember_me_max_days": 14, "remember_me_idle_days": 3})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.EqualValues(t, 14, out["remember_me_max_days"])

	// A revoked session cuts the API at once (the JWT itself is still valid).
	claims := jwtClaims(t, tok.AccessToken)
	require.NoError(t, e.sessions.Revoke(ctx, claims["sid"].(string), domain.SessionRevokedAdminRevoked))
	status, out = e.call(t, tok.AccessToken, http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_token", out["error"])
	// No token, garbage token.
	status, _ = e.call(t, "", http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = e.call(t, "eyJhbGciOiJub25lIn0.e30.", http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusUnauthorized, status)

	_, err = e.admin.RecoverAdmin(ctx, service.RecoverAdminInput{Email: "root@example.test", Actor: "cli:test@host"})
	require.Error(t, err, "recovery never touches an existing account")
	rec, err := e.admin.RecoverAdmin(ctx, service.RecoverAdminInput{Email: "breakglass@example.test", Actor: "cli:test@host"})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(rec.Username, "recovery-"))
	alerts := e.notifier.kinds(domain.NotificationAdminRecovery)
	require.Len(t, alerts, 2, "root and alice (both in admins) are alerted")
	logs, err := e.audit.ListByRealm(ctx, claimsRealm(t, e, "master"))
	require.NoError(t, err)
	found := false
	for _, l := range logs {
		if l.Action == "recovery.admin" {
			found = true
			require.Equal(t, domain.AuditLogCritical, l.Level)
			require.Equal(t, "cli:test@host", l.Details["triggered_by"])
		}
	}
	require.True(t, found)
}

// An account of master with an authenticator app alone gets no code for the
// admin console: only a passkey or a security key opens it (audit F-19).
func TestAdmin_Integration_MasterNeedsPhishingResistantFactor(t *testing.T) {
	e := setupAdminTestEnv(t)
	res, err := e.admin.Bootstrap(context.Background(), service.BootstrapInput{AdminEmail: "root@example.test",
		AdminConsoleURL: adminConsoleURL, Actor: "cli:test@host"})
	require.NoError(t, err)
	e.activate(t, res.ActivationURL)
	console := e.consoleConfig(res.ClientSecret)

	b := e.oidc.newBrowser(t)
	verifier := oauth2.GenerateVerifier()
	loginURL := b.get(console.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier))).Request.URL.String()
	status, body := b.postJSON(e.oidc.realmURL+"/auth/login", map[string]any{"identifier": "root", "password": adminPassword, "client_id": "sso-admin"})
	require.Equal(t, http.StatusOK, status, "%v", body)
	require.Equal(t, "mfa_enrollment_required", body["status"])

	status, out := b.postJSON(e.oidc.realmURL+"/account/mfa/totp", map[string]string{"name": "phone"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	status, out = b.postJSON(e.oidc.realmURL+"/account/mfa/totp/"+out["method_id"].(string)+"/confirm",
		map[string]string{"code": e.oidc.totpCode(t, out["secret"].(string))})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, http.StatusOK, b.get(loginURL).StatusCode, "TOTP alone: the login page again, no code")

	e.oidc.registerPasskey(t, b, passkeytest.New(passkeyTestOrigin), "passkey")
	code := codeFromRedirect(t, b.get(loginURL), console.RedirectURL, "st")
	_, err = console.Exchange(context.WithValue(context.Background(), oauth2.HTTPClient, e.idp.Client()), code, oauth2.VerifierOption(verifier))
	require.NoError(t, err)
}

func TestAdmin_Integration_RightsFromToken(t *testing.T) {
	e := setupAdminTestEnv(t)
	ctx := context.Background()

	res, err := e.admin.Bootstrap(ctx, service.BootstrapInput{AdminEmail: "root@example.test",
		AdminConsoleURL: adminConsoleURL, Actor: "cli:test@host"})
	require.NoError(t, err)
	e.activate(t, res.ActivationURL)
	console := &oauth2.Config{ClientID: "sso-admin", ClientSecret: res.ClientSecret,
		RedirectURL: adminConsoleURL + "/auth/callback", Scopes: []string{"openid", "profile", "email", "offline_access"},
		Endpoint: oauth2.Endpoint{AuthURL: e.idp.URL + "/r/master/oidc/authorize", TokenURL: e.idp.URL + "/r/master/oidc/token",
			AuthStyle: oauth2.AuthStyleInHeader}}
	root := e.signIn(t, console, "root").AccessToken

	// alice: a second administrator.
	status, out := e.call(t, root, http.MethodPost, "/api/v1/realms/master/users", map[string]any{
		"email": "alice@example.test", "send_email": false,
	})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	aliceID := out["user"].(map[string]any)["id"].(string)
	e.activate(t, out["activation_url"].(string))
	status, groups := e.call(t, root, http.MethodGet, "/api/v1/realms/master/groups", nil)
	require.Equal(t, http.StatusOK, status)
	var adminsID string
	for _, g := range groups["items"].([]any) {
		if g.(map[string]any)["name"] == "admins" {
			adminsID = g.(map[string]any)["id"].(string)
		}
	}
	status, out = e.call(t, root, http.MethodPut, "/api/v1/realms/master/users/"+aliceID+"/groups",
		map[string]any{"group_ids": []string{adminsID}})
	require.Equal(t, http.StatusOK, status, "%v", out)
	aliceTok := e.signIn(t, console, "alice")
	alice := aliceTok.AccessToken

	// The access token carries the permissions; the ID token never does.
	ents, ok := jwtClaims(t, alice)["entitlements"].([]any)
	require.True(t, ok, "the admin console's access token has an entitlements claim")
	require.Contains(t, ents, "user:write")
	require.Contains(t, ents, "audit_log:read")
	require.NotContains(t, jwtClaims(t, aliceTok.Extra("id_token").(string)), "entitlements")

	// Nothing changed in master for an hour: the tokens are trusted.
	setRightsEpoch(t, e, time.Now().Add(-time.Hour))
	status, me := e.call(t, alice, http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusOK, status, "%v", me)
	require.Contains(t, me["permissions"], "user:write")

	// A change that does NOT go through the Admin API (here: the service
	// directly, like an edit in the database) is not seen: alice's token is
	// trusted and the database is not asked. This proves the token is used.
	master, err := e.admin.RealmByName(ctx, "master")
	require.NoError(t, err)
	actor := service.AdminActor{UserID: "test", Username: "test", RealmID: master.ID}
	_, err = e.admin.SetUserGroups(ctx, actor, master, aliceID, []string{})
	require.NoError(t, err)
	status, _ = e.call(t, alice, http.MethodGet, "/api/v1/realms/master/users", nil)
	require.Equal(t, http.StatusOK, status, "token trusted: the out-of-band change is not seen")

	// Deleting the epoch (what the documentation says to do after such an
	// edit) makes every token be checked again: refused, and audited.
	require.NoError(t, e.valkey.Do(ctx, e.valkey.B().Del().Key("omsso:admin:rights_epoch").Build()).Error())
	status, out = e.call(t, alice, http.MethodGet, "/api/v1/realms/master/users", nil)
	require.Equal(t, http.StatusForbidden, status, "%v", out)
	status, me = e.call(t, alice, http.MethodGet, "/api/v1/me", nil)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, me["permissions"], "/me reads the database too")

	// The normal case: alice is an admin again, nothing changed for an hour,
	// then root removes her through the Admin API. Her token, still valid,
	// stops working at once: no sign-out, no refresh needed.
	_, err = e.admin.SetUserGroups(ctx, actor, master, aliceID, []string{adminsID})
	require.NoError(t, err)
	setRightsEpoch(t, e, time.Now().Add(-time.Hour))
	status, _ = e.call(t, alice, http.MethodGet, "/api/v1/realms/master/users", nil)
	require.Equal(t, http.StatusOK, status)
	status, out = e.call(t, root, http.MethodPut, "/api/v1/realms/master/users/"+aliceID+"/groups",
		map[string]any{"group_ids": []string{}})
	require.Equal(t, http.StatusOK, status, "%v", out)
	status, out = e.call(t, alice, http.MethodGet, "/api/v1/realms/master/users", nil)
	require.Equal(t, http.StatusForbidden, status, "%v", out)

	denied, err := e.audit.ListByRealm(ctx, master.ID)
	require.NoError(t, err)
	n := 0
	for _, l := range denied {
		if l.Action == "auth.access_denied" && l.UserID == aliceID {
			n++
		}
	}
	require.Equal(t, 2, n, "every refusal is decided and audited by the RBAC service")

	// Changes elsewhere than master leave the tokens trusted.
	setRightsEpoch(t, e, time.Now().Add(-time.Hour))
	status, out = e.call(t, root, http.MethodPost, "/api/v1/realms", map[string]any{"name": "demo"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	status, out = e.call(t, root, http.MethodPost, "/api/v1/realms/demo/groups", map[string]any{"name": "staff"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	last := rightsEpoch(t, e)
	require.True(t, last.Before(time.Now().Add(-50*time.Minute)), "a change in demo does not move the epoch: %v", last)
	status, out = e.call(t, root, http.MethodPost, "/api/v1/realms/master/groups", map[string]any{"name": "helpdesk"})
	require.Equal(t, http.StatusCreated, status, "%v", out)
	require.WithinDuration(t, time.Now(), rightsEpoch(t, e), 5*time.Second, "a change in master moves it")
}

func setRightsEpoch(t *testing.T, e *adminTestEnv, at time.Time) {
	t.Helper()
	require.NoError(t, e.valkey.Do(context.Background(), e.valkey.B().Set().Key("omsso:admin:rights_epoch").
		Value(strconv.FormatInt(at.UnixMilli(), 10)).Build()).Error())
}

func rightsEpoch(t *testing.T, e *adminTestEnv) time.Time {
	t.Helper()
	ms, err := e.valkey.Do(context.Background(), e.valkey.B().Get().Key("omsso:admin:rights_epoch").Build()).AsInt64()
	require.NoError(t, err)
	return time.UnixMilli(ms)
}

func jwtClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	require.NoError(t, err)
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims))
	return claims
}

func claimsRealm(t *testing.T, e *adminTestEnv, name string) string {
	t.Helper()
	r, err := e.admin.RealmByName(context.Background(), name)
	require.NoError(t, err)
	return r.ID
}

// The rotation endpoint takes the RSA key size (rsa_bits) and refuses the ones
// no wallet creates, or a size for an EC key.
func TestAdmin_Integration_RotateKeySize(t *testing.T) {
	e := setupAdminTestEnv(t)
	res, err := e.admin.Bootstrap(context.Background(), service.BootstrapInput{AdminEmail: "root@example.test",
		AdminConsoleURL: adminConsoleURL, Actor: "cli:test@host"})
	require.NoError(t, err)
	e.activate(t, res.ActivationURL)
	at := e.signIn(t, e.consoleConfig(res.ClientSecret), "root").AccessToken
	const rotate = "/api/v1/realms/master/signing-keys/rotate"

	for name, body := range map[string]map[string]any{
		"unsupported size":     {"rsa_bits": 1024},
		"negative size":        {"rsa_bits": -1},
		"a size for an EC key": {"key_type": "EC", "rsa_bits": 3072},
	} {
		status, out := e.call(t, at, http.MethodPost, rotate, body)
		require.Equal(t, http.StatusBadRequest, status, "%s: %v", name, out)
		require.Equal(t, "invalid_rsa_bits", out["error"], name)
	}

	status, out := e.call(t, at, http.MethodPost, rotate, map[string]any{"rsa_bits": 3072})
	require.Equal(t, http.StatusOK, status, "%v", out)
	require.Equal(t, "RSA", out["new_key"].(map[string]any)["key_type"])
}
