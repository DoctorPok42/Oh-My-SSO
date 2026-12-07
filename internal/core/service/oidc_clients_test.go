package service_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
)

func TestNormalizeOIDCClient(t *testing.T) {
	base := func(mod func(*service.OIDCClientInput)) service.OIDCClientInput {
		in := service.OIDCClientInput{ClientID: "payroll", RedirectURIs: []string{"https://payroll.example.com/cb"}}
		if mod != nil {
			mod(&in)
		}
		return in
	}

	t.Run("defaults", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(nil))
		require.NoError(t, err)
		require.Equal(t, "payroll", got.Name)
		require.Equal(t, []string{"openid"}, got.AllowedScopes, "openid is always allowed")
		require.Equal(t, []string{"authorization_code", "refresh_token"}, got.GrantTypes)
		require.Equal(t, "client_secret_basic", got.AuthMethod)
		require.Equal(t, []string{}, got.PostLogoutRedirectURIs)
	})

	t.Run("web origins", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.WebOrigins = []string{"https://SPA.example.com/", " https://spa.example.com:443", "http://localhost:5173", "https://[::1]:8443"}
		}))
		require.NoError(t, err)
		require.Equal(t, []string{"https://spa.example.com", "http://localhost:5173", "https://[::1]:8443"}, got.WebOrigins,
			"as a browser sends them: lower case, no default port, no duplicate")
		got, err = service.NormalizeOIDCClient(base(nil))
		require.NoError(t, err)
		require.Equal(t, []string{}, got.WebOrigins)
	})

	t.Run("standard and custom scopes", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.Scopes = []string{"profile", "email", "groups", "profile", " "}
		}))
		require.NoError(t, err)
		require.Equal(t, []string{"openid", "profile", "email", "groups"}, got.AllowedScopes)
		require.Equal(t, []string{"groups"}, got.CustomScopes, "only custom scopes need a ClientScope row")
	})

	t.Run("public client", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.Public = true
			in.RedirectURIs = []string{"http://127.0.0.1:5173/cb", "com.example.app:/oauth2redirect"}
		}))
		require.NoError(t, err)
		require.Equal(t, "none", got.AuthMethod)
	})

	t.Run("machine client: client_credentials alone, no redirect URI", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.GrantTypes = []string{"client_credentials"}
			in.RedirectURIs = nil
		}))
		require.NoError(t, err)
		require.Equal(t, []string{"client_credentials"}, got.GrantTypes)
	})

	t.Run("device client: device code and refresh, public, no redirect URI", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.Public = true
			in.GrantTypes = []string{service.GrantDeviceCode, "refresh_token"}
			in.RedirectURIs = nil
		}))
		require.NoError(t, err)
		require.Equal(t, []string{service.GrantDeviceCode, "refresh_token"}, got.GrantTypes)
		require.Empty(t, got.RedirectURIs)
	})

	t.Run("token exchange: an API without redirect URI, never a public client", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.GrantTypes = []string{service.GrantTokenExchange}
			in.RedirectURIs = nil
		}))
		require.NoError(t, err)
		require.Equal(t, []string{service.GrantTokenExchange}, got.GrantTypes)
		_, err = service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.Public = true
			in.GrantTypes = []string{service.GrantTokenExchange}
		}))
		require.ErrorIs(t, err, service.ErrInvalidClientConfig)
		_, err = service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.ClientID = domain.InternalAdminClientID
			in.GrantTypes = []string{"authorization_code", service.GrantTokenExchange}
		}))
		require.ErrorIs(t, err, service.ErrInvalidClientConfig, "the admin console's client")
	})

	t.Run("web client that also has a service account", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.GrantTypes = []string{"authorization_code", "client_credentials"}
		}))
		require.NoError(t, err)
		require.Equal(t, []string{"authorization_code", "client_credentials"}, got.GrantTypes)
	})

	t.Run("logout URIs", func(t *testing.T) {
		got, err := service.NormalizeOIDCClient(base(func(in *service.OIDCClientInput) {
			in.BackchannelLogoutURI = " https://api.payroll.example.com/oidc/backchannel?x=1 "
			in.FrontchannelLogoutURI = "https://payroll.example.com/oidc/front-logout"
		}))
		require.NoError(t, err)
		require.Equal(t, "https://api.payroll.example.com/oidc/backchannel?x=1", got.BackchannelLogoutURI,
			"any host: the IdP posts to it, the browser never sees it")
		require.Equal(t, "https://payroll.example.com/oidc/front-logout", got.FrontchannelLogoutURI)

		got, err = service.NormalizeOIDCClient(base(nil))
		require.NoError(t, err)
		require.Empty(t, got.BackchannelLogoutURI)
		require.Empty(t, got.FrontchannelLogoutURI)
	})

	refused := map[string]func(*service.OIDCClientInput){
		"client_credentials, public client": func(in *service.OIDCClientInput) {
			in.Public = true
			in.RedirectURIs = []string{"http://127.0.0.1:5173/cb"}
			in.GrantTypes = []string{"authorization_code", "client_credentials"}
		},
		"refresh without code": func(in *service.OIDCClientInput) {
			in.GrantTypes = []string{"client_credentials", "refresh_token"}
			in.RedirectURIs = nil
		},
		"bad client_id":               func(in *service.OIDCClientInput) { in.ClientID = "has space" },
		"no redirect URI":             func(in *service.OIDCClientInput) { in.RedirectURIs = nil },
		"relative URI":                func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"/cb"} },
		"fragment":                    func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"https://a.example/cb#x"} },
		"wildcard":                    func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"https://*.example.com/cb"} },
		"http on a real host":         func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"http://app.example.com/cb"} },
		"javascript URI":              func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"javascript:alert(1)"} },
		"custom scheme, confidential": func(in *service.OIDCClientInput) { in.RedirectURIs = []string{"com.example.app:/cb"} },
		"custom scheme not reverse-DNS": func(in *service.OIDCClientInput) {
			in.Public = true
			in.RedirectURIs = []string{"myapp:/cb"}
		},
		"implicit grant": func(in *service.OIDCClientInput) { in.GrantTypes = []string{"implicit"} },
		"password grant": func(in *service.OIDCClientInput) { in.GrantTypes = []string{"password"} },
		"refresh only":   func(in *service.OIDCClientInput) { in.GrantTypes = []string{"refresh_token"} },
		"offline_access without refresh": func(in *service.OIDCClientInput) {
			in.GrantTypes = []string{"authorization_code"}
			in.Scopes = []string{"offline_access"}
		},
		"public without PKCE":      func(in *service.OIDCClientInput) { in.Public = true; in.DisablePKCE = true },
		"public with a secret":     func(in *service.OIDCClientInput) { in.Public = true; in.Secret = strings.Repeat("x", 40) },
		"short supplied secret":    func(in *service.OIDCClientInput) { in.Secret = "too-short" },
		"unknown auth method":      func(in *service.OIDCClientInput) { in.TokenEndpointAuthMethod = "tls_client_auth" },
		"bad post-logout URI":      func(in *service.OIDCClientInput) { in.PostLogoutRedirectURIs = []string{"http://evil.example/"} },
		"web origin with a path":   func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://spa.example.com/app"} },
		"web origin with a query":  func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://spa.example.com/?a=1"} },
		"web origin with a user":   func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://u@spa.example.com"} },
		"web origin wildcard":      func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://*.example.com"} },
		"web origin star":          func(in *service.OIDCClientInput) { in.WebOrigins = []string{"*"} },
		"web origin plain http":    func(in *service.OIDCClientInput) { in.WebOrigins = []string{"http://spa.example.com"} },
		"web origin custom scheme": func(in *service.OIDCClientInput) { in.WebOrigins = []string{"com.example.app://cb"} },
		"web origin null":          func(in *service.OIDCClientInput) { in.WebOrigins = []string{"null"} },
		"web origin unicode host":  func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://bücher.example"} },
		"web origin escaped host":  func(in *service.OIDCClientInput) { in.WebOrigins = []string{"https://b%C3%BCcher.example"} },
		"back-channel over http": func(in *service.OIDCClientInput) {
			in.BackchannelLogoutURI = "http://payroll.example.com/bc"
		},
		"back-channel with user info": func(in *service.OIDCClientInput) {
			in.BackchannelLogoutURI = "https://user:pass@payroll.example.com/bc"
		},
		"back-channel with a fragment": func(in *service.OIDCClientInput) {
			in.BackchannelLogoutURI = "https://payroll.example.com/bc#x"
		},
		"front-channel on another site": func(in *service.OIDCClientInput) {
			in.FrontchannelLogoutURI = "https://evil.example/frame"
		},
		"front-channel on another port": func(in *service.OIDCClientInput) {
			in.FrontchannelLogoutURI = "https://payroll.example.com:8443/front-logout"
		},
		"front-channel javascript": func(in *service.OIDCClientInput) { in.FrontchannelLogoutURI = "javascript:alert(1)" },
	}
	for name, mod := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			_, err := service.NormalizeOIDCClient(base(mod))
			require.ErrorIs(t, err, service.ErrInvalidClientConfig)
		})
	}
}
