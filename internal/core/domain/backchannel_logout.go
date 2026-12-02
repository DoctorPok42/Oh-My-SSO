package domain

import "time"

// BackChannelLogout is a logout token waiting to be delivered to an OIDC
// client (OIDC Back-Channel Logout 1.0): a row of the logout outbox.
type BackChannelLogout struct {
	ID          string
	RealmID     string
	ClientRefID string
	SessionID   string // the "sid" the client got in its id_token
	Subject     string // the "sub" the client got in its id_token
	Attempts    int    // including the one in progress once claimed
	// NextAttemptAt: due then. Deadline: given up after it.
	NextAttemptAt time.Time
	Deadline      time.Time
	LastError     string
	CreatedAt     time.Time
}
