package core

import (
	"context"
	"errors"

	"sso.internal/sso/internal/core/domain"
)

// ErrLogoutRejected: the client answered that it will not accept this
// logout token (an HTTP 4xx). Trying again would not change its mind.
var ErrLogoutRejected = errors.New("core: back-channel logout rejected by the client")

// BackChannelLogoutSender delivers one logout token (OIDC Back-Channel
// Logout 1.0). Implemented by the OIDC adapter; service.BackChannelLogoutService
// decides when, and what to do with a failure.
type BackChannelLogoutSender interface {
	// SendBackChannelLogout signs a logout token about sessionID (the "sid"
	// the client knows) and subject (its "sub") and POSTs it to the
	// client's backchannel_logout_uri. An error wrapping ErrLogoutRejected
	// is final; any other one is tried again later.
	SendBackChannelLogout(ctx context.Context, realm *domain.Realm, client *domain.ClientApp, sessionID, subject string) error
}
