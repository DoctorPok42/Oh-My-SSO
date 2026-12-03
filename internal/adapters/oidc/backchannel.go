package oidc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

// OIDC Back-Channel Logout 1.0, the IdP side: the core queues the logouts
// and calls SendBackChannelLogout for each one: a logout token, signed like
// the id_tokens, POSTed to the client's backchannel_logout_uri.

const (
	// backChannelTimeout: one attempt; a client slower than that is tried
	// again later.
	backChannelTimeout = 5 * time.Second
	// logoutTokenLifetime: the spec recommends a short one (section 2.4);
	// each attempt signs a new token.
	logoutTokenLifetime = 2 * time.Minute
	// backChannelLogoutEvent is an identifier fixed by the spec (section 2.4),
	// never a URL that is fetched: it must stay "http".
	backChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout" // NOSONAR
)

var _ core.BackChannelLogoutSender = (*Adapter)(nil)

// SendBackChannelLogout implements core.BackChannelLogoutSender.
func (a *Adapter) SendBackChannelLogout(ctx context.Context, realm *domain.Realm, client *domain.ClientApp, sessionID, subject string) error {
	token, err := a.logoutToken(WithRealm(ctx, Realm{ID: realm.ID, Name: realm.Name, DisplayName: realm.DisplayName}),
		realm.Name, client.ClientID, sessionID, subject)
	if err != nil {
		return fmt.Errorf("sign logout token: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, backChannelTimeout)
	defer cancel()
	form := url.Values{"logout_token": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.BackchannelLogoutURI, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: %v", core.ErrLogoutRejected, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.logoutHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) // reuse the connection; the body says nothing we use

	switch code := resp.StatusCode; {
	case code == http.StatusOK || code == http.StatusNoContent:
		return nil
	case code == http.StatusRequestTimeout || code == http.StatusTooEarly || code == http.StatusTooManyRequests:
		return fmt.Errorf("HTTP %d", code)
	case code >= 300 && code < 500:
		// Section 2.8: 400 when the client could not validate the token or
		// sign the user out. The same token would get the same answer, and a
		// redirect (not followed) the same redirect: a URI to correct.
		return fmt.Errorf("%w: HTTP %d", core.ErrLogoutRejected, code)
	default:
		return fmt.Errorf("HTTP %d", code)
	}
}

// logoutToken signs a logout token (section 2.4) with the realm's key, the
// one of the id_tokens. "sid" is always there: the client finds the session
// by it (backchannel_logout_session_supported).
func (a *Adapter) logoutToken(ctx context.Context, realmName, clientID, sessionID, subject string) (string, error) {
	key, err := a.storage.SigningKey(ctx)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: key.SignatureAlgorithm(),
		Key:       &jose.JSONWebKey{Key: key.Key(), KeyID: key.ID()},
	}, (&jose.SignerOptions{}).WithType("logout+jwt")) // section 2.4: explicit typing
	if err != nil {
		return "", err
	}
	now := a.now()
	payload, err := json.Marshal(&oidc.LogoutTokenClaims{
		Issuer:     a.issuer(realmName),
		Subject:    subject,
		Audience:   oidc.Audience{clientID},
		IssuedAt:   oidc.FromTime(now),
		Expiration: oidc.FromTime(now.Add(logoutTokenLifetime)),
		JWTID:      rand.Text(),
		Events:     map[string]any{backChannelLogoutEvent: struct{}{}},
		SessionID:  sessionID,
	})
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}
