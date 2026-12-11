package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sso.internal/sso/ent"
	"sso.internal/sso/internal/adapters/loginui"
	oidcadapter "sso.internal/sso/internal/adapters/oidc"
	samladapter "sso.internal/sso/internal/adapters/saml"
	"sso.internal/sso/internal/app"
	"sso.internal/sso/internal/cache/fallback"
	valkeycache "sso.internal/sso/internal/cache/valkey"
	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/httpserver"
	"sso.internal/sso/internal/httptimeout"
	"sso.internal/sso/internal/keymanager"
	"sso.internal/sso/internal/logging"
	"sso.internal/sso/internal/oidcstore"
)

func buildKeyManager() (keymanager.KeyManager, string) { return app.KeyManager() }

func buildEntClient() *ent.Client { return app.EntClient() }

func buildOIDC(publicURL string, idp core.IdentityCore, store oidcstore.Store, passkeys, passwordReset bool, providers loginui.ProviderSource) *oidcadapter.Adapter {
	appEnv := os.Getenv("APP_ENV")
	a, err := oidcadapter.New(oidcadapter.Config{
		PublicURL:         publicURL,
		AllowInsecureHTTP: appEnv != "production",
		SessionCookieName: httpserver.SessionCookieName,
		DeviceCookieName:  httpserver.DeviceCookieName,
		PasskeysEnabled:   passkeys,
		PasswordReset:     passwordReset,
		Providers:         providers,
		I18n:              app.Languages(),
		// Logout tokens to applications on the private network.
		BackChannelLogoutPrivateNetworks: app.BackChannelLogoutPrivateNetworks(),
	}, idp, store)
	if err != nil {
		logging.Fatal("oidc: cannot start", "error", err)
	}
	slog.Info("oidc: issuer of realm <name> is " + strings.TrimRight(publicURL, "/") + "/r/<name>")
	return a
}

func buildSAML(publicURL string, idp core.IdentityCore, store oidcstore.Store, passkeys, passwordReset bool, providers loginui.ProviderSource) *samladapter.Adapter {
	appEnv := os.Getenv("APP_ENV")
	a, err := samladapter.New(samladapter.Config{
		PublicURL:         publicURL,
		AllowInsecureHTTP: appEnv != "production",
		SessionCookieName: httpserver.SessionCookieName,
		DeviceCookieName:  httpserver.DeviceCookieName,
		PasskeysEnabled:   passkeys,
		PasswordReset:     passwordReset,
		Providers:         providers,
		I18n:              app.Languages(),
	}, idp, store)
	if err != nil {
		logging.Fatal("saml: cannot start", "error", err)
	}
	slog.Info("saml: IdP metadata of realm <name> is " + strings.TrimRight(publicURL, "/") + "/r/<name>/saml/metadata")
	return a
}

const backendLocalDev = app.BackendLocalDev

// main dispatches between the two modes of the binary:
//
//	idp            (or "idp serve") start the HTTP server
//	idp keys ...   manage signing keys from the command line (see keys.go)
//	idp mfa ...    manage second factors and MFA policies (see mfa.go)
//	idp oidc ...   manage OIDC clients (see oidc.go)
//	idp saml ...   manage SAML clients (see saml.go)
//	idp consents . consent screen setting, users' consents (see consents.go)
//	idp users ...  account lockout: status, unlock (see users.go)
//	idp timeouts . suspend a user, a group or a client for a while (see timeouts.go)
//	idp settings . realm settings: e-mails, lockout, passwords (see settings.go)
//	idp mail test  send a test e-mail with the SMTP_* settings (see mail.go)
//	idp dev seed   demo realm, user and OIDC client (development only, see dev.go)
//	idp healthcheck  exit 0 when this server is ready (HEALTHCHECK of the image)
//	idp doctor     check every setting and dependency at once (see doctor.go)
//	idp audit verify  check the integrity chain of the audit log (see audit.go)
func main() {
	logging.Setup()
	if err := guardMasterRealm(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
		case "keys":
			os.Exit(runKeysCommand(os.Args[2:]))
		case "mfa":
			os.Exit(runMFACommand(os.Args[2:]))
		case "oidc":
			os.Exit(runOIDCCommand(os.Args[2:]))
		case "saml":
			os.Exit(runSAMLCommand(os.Args[2:]))
		case "consents":
			os.Exit(runConsentsCommand(os.Args[2:]))
		case "users":
			os.Exit(runUsersCommand(os.Args[2:]))
		case "timeouts":
			os.Exit(runTimeoutsCommand(os.Args[2:]))
		case "settings":
			os.Exit(runSettingsCommand(os.Args[2:]))
		case "mail":
			os.Exit(runMailCommand(os.Args[2:]))
		case "dev":
			os.Exit(runDevCommand(os.Args[2:]))
		case "healthcheck":
			os.Exit(runHealthcheck())
		case "doctor":
			os.Exit(runDoctor(os.Args[2:], os.Stdout))
		case "audit":
			os.Exit(runAuditCommand(os.Args[2:]))
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n\nusage:\n  idp [serve]\n  idp keys <rotate|activate|retire|list> [flags]\n  idp mfa <list|reset|policy> [flags]\n  idp oidc clients <create|list|rotate-secret> [flags]\n  idp saml clients <create|list|add-cert|remove-cert> [flags]\n  idp consents <set-client|list|revoke> [flags]\n  idp users <status|unlock> [flags]\n  idp timeouts <list|create|update|lift> [flags]\n  idp settings <show|set> [flags]\n  			idp mail test --to <address> [--all]\n  idp dev seed [flags]\n  idp healthcheck\n  idp doctor\n  idp audit verify [--realm <name>]\n", os.Args[1])
			os.Exit(2)
		}
	}
	serve()
}

func serve() {
	port := app.IdPPort()

	c := app.BuildCore()
	defer c.Close()
	// Scheduled timeouts: their targets are signed out when they start.
	c.StartTimeoutEnforcer()
	c.ServeMetrics()

	// OIDC and SAML flows: in memory too while Valkey is down.
	flowStore := fallback.NewFlowStore(valkeycache.NewOIDCStore(c.Valkey), nil)
	providers := httpserver.FederationProviders(c.Federation) // "Sign in with ..." on the pages
	oidcProvider := buildOIDC(c.PublicURL, c.IdentityCore, flowStore, c.MFA.PasskeysEnabled(), c.EmailEnabled(), providers)
	samlProvider := buildSAML(c.PublicURL, c.IdentityCore, flowStore, c.MFA.PasskeysEnabled(), c.EmailEnabled(), providers)
	// The applications are told when a session ends (back-channel logout).
	c.StartBackChannelLogout(oidcProvider)
	// The audit entries are posted to the realms' webhooks.
	c.StartWebhooks()

	opts := []httpserver.Option{
		httpserver.WithClientIP(app.ClientIP()),
		httpserver.WithProtocolLimits(app.ProtocolRateLimits()),
		httpserver.WithJWKS(c.IdentityCore),
		httpserver.WithMFA(c.MFA),
		httpserver.WithAccountConsole(c.Account),
		httpserver.WithRequiredActions(c.RequiredActions),
		httpserver.WithOIDC(oidcProvider),
		httpserver.WithSAML(samlProvider),
		httpserver.WithPasswordReset(c.PasswordReset),
		httpserver.WithForgotPassword(c.EmailEnabled()),
		httpserver.WithEmailVerification(c.EmailVerification),
		httpserver.WithKnownAccounts(c.KnownAccounts),
		httpserver.WithSignInNetworks(c.SignInNetworks), // the realms' IP allowlists
		httpserver.WithPublicURL(c.PublicURL),           // https: __Host- cookies
		httpserver.WithFederation(c.Federation),         // sign-in at external identity providers
		httpserver.WithSecurityContact(os.Getenv("SECURITY_CONTACT")),
		httpserver.WithI18n(app.Languages()),
		httpserver.WithReadiness(c.ReadinessChecks()...),
	}
	srv := httpserver.New(
		c.Auth,
		c.Sessions,
		c.RBAC,
		c.Realms,
		c.Clients,
		c.RateLimiter,
		opts...,
	)

	httpSrv := httptimeout.NewServer(":"+port, srv.Router(), httptimeout.Public)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-stop
		slog.Info("shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	slog.Info("server listening", "port", port)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logging.Fatal("server stopped", "error", err)
	}
	// ListenAndServe returns as soon as Shutdown starts: wait for the requests
	// in flight to end before c.Close takes the database from under them.
	<-drained
	// Also before c.Close: a copy of a user's data being made (account
	// console) ends and is saved, within the container's stop_grace_period.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c.Account.StopDataExports(ctx)
}
