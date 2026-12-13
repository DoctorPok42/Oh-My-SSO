package federation

import (
	"fmt"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"sso.internal/sso/internal/core"
)

// Entra ID multi-tenant: the application is signed in to at
// <base>/common, but each tenant issues its tokens as <base>/<tid>/v2.0.

// entraTenant returns the tenant id of an Entra ID issuer.
func entraTenant(base, iss string) (string, bool) {
	tid, ok := strings.CutPrefix(iss, base+"/")
	if !ok {
		return "", false
	}
	tid, ok = strings.CutSuffix(tid, "/v2.0")
	return tid, ok && tid != "" && !strings.Contains(tid, "/")
}

// entraIssuer accepts the issuer of any tenant, or only of allowed ones.
func entraIssuer(base string, allowed []string) oidc.ISSVerifier {
	return func(iss string) error {
		tid, ok := entraTenant(base, iss)
		if !ok {
			return fmt.Errorf("%w: %s is not an Entra ID tenant", oidc.ErrIssuerInvalid, iss)
		}
		if len(allowed) > 0 && !slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, tid) }) {
			return fmt.Errorf("%w: tenant %s is not allowed", oidc.ErrIssuerInvalid, tid)
		}
		return nil
	}
}

// entraTenantMatches: the token's tid must be the tenant of its issuer, as
// Microsoft asks of multi-tenant applications.
func entraTenantMatches(base, iss string, claims core.FederationClaims) error {
	tid, _ := entraTenant(base, iss)
	if got, _ := claims["tid"].(string); !strings.EqualFold(got, tid) {
		return fmt.Errorf("%w: tid %q is not the tenant of %s", oidc.ErrIssuerInvalid, got, iss)
	}
	return nil
}

// entraEmailVerified: Entra ID does not verify the email claim, which any
// tenant's administrator can set (nOAuth). Only xms_edov, an optional claim,
// says the address's domain belongs to the tenant.
func entraEmailVerified(claims core.FederationClaims) bool {
	switch v := claims["xms_edov"].(type) {
	case bool:
		return v
	case string:
		return v == "1" || strings.EqualFold(v, "true")
	case float64:
		return v == 1
	}
	return false
}
