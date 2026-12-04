package saml

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

// handleIdPInit starts an IdP-initiated sign-in (SAML Profiles §4.1.5), the
// link of the account console's portal: the user signs in here as for an
// AuthnRequest, then an unsolicited response goes to the default ACS.
// Only for a service provider whose administrator allowed it.
//
//	GET /r/{realm}/saml/idp-init?entity_id=<SP entity ID>[&RelayState=<page>]
func (a *Adapter) handleIdPInit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	q := r.URL.Query()
	if len(q["entity_id"]) != 1 || len(q["RelayState"]) > 1 {
		a.refuse(w, r, "", fmt.Errorf("%w: IdP-initiated sign-in needs one entity_id and at most one RelayState", errInvalidRequest))
		return
	}
	entityID := q.Get("entity_id")

	pc, err := a.core.LookupClient(ctx, realm.ID, domain.ClientAppProtocolSAML2, entityID)
	if err != nil && !errors.Is(err, core.ErrClientNotFound) {
		a.logger.ErrorContext(ctx, "saml: lookup service provider", "error", err)
		a.renderMessage(w, r, http.StatusInternalServerError, msgBadRequest)
		return
	}
	// Unknown, disabled and not allowed look the same: the page does not
	// tell which entity IDs exist.
	if err != nil || !pc.App.IdPInitiatedSSO || pc.App.ACSURL == "" {
		a.logger.WarnContext(ctx, "saml: IdP-initiated sign-in refused: unknown service provider, or not allowed for it", "entity_id", entityID)
		a.renderMessage(w, r, http.StatusNotFound, msgUnknownApp)
		return
	}
	app := pc.App

	relayState, err := relayStateFor(q.Get("RelayState"), app)
	if err != nil {
		a.refuse(w, r, entityID, err)
		return
	}
	a.startSignIn(w, r, realm, &pendingRequest{
		ID:         rand.Text() + rand.Text(),
		RealmID:    realm.ID,
		ClientRef:  app.ID,
		EntityID:   app.EntityID,
		ACSURL:     app.ACSURL, // no request to name another one: the default
		RelayState: relayState,
		CreatedAt:  a.now(),
	})
}

// relayStateFor is the RelayState of an IdP-initiated sign-in. A link may
// name a page of the application: a path, or a URL on the origin of its ACS
// or of its default RelayState. Anything else is refused, so that a link to
// this server cannot send the user on to another site through the
// application. Without one: the default RelayState the administrator set.
func relayStateFor(asked string, app *domain.ClientApp) (string, error) {
	if asked == "" {
		return app.DefaultRelayState, nil
	}
	bad := fmt.Errorf("%w: RelayState %q is not a page of the service provider", errInvalidRequest, asked)
	if len(asked) > maxRelayState || strings.IndexFunc(asked, unicode.IsControl) >= 0 || strings.Contains(asked, `\`) {
		return "", bad
	}
	u, err := url.Parse(asked)
	if err != nil || u.User != nil {
		return "", bad
	}
	// "/path", never "//host" (a URL relative to the scheme).
	if u.Scheme == "" && u.Host == "" && strings.HasPrefix(asked, "/") && !strings.HasPrefix(asked, "//") {
		return asked, nil
	}
	for _, allowed := range []string{app.ACSURL, app.DefaultRelayState} {
		o, err := url.Parse(allowed)
		if err == nil && o.Host != "" && u.Host != "" && strings.EqualFold(o.Scheme, u.Scheme) && strings.EqualFold(o.Host, u.Host) {
			return asked, nil
		}
	}
	return "", bad
}
