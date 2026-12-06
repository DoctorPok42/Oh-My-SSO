package domain

import "time"

type DeviceAuthorizationStatus string

const (
	DeviceAuthorizationPending  DeviceAuthorizationStatus = "pending"
	DeviceAuthorizationApproved DeviceAuthorizationStatus = "approved"
	DeviceAuthorizationDenied   DeviceAuthorizationStatus = "denied"
)

// DeviceAuthorization is a device authorization request (RFC 8628): a
// device without a browser (a CLI, a TV) asked for tokens; a user approves
// or denies it on another device by typing its user code. The codes are
// only kept as SHA-256 hashes.
type DeviceAuthorization struct {
	ID             string
	RealmID        string
	ClientRefID    string // ClientApp.ID
	DeviceCodeHash string
	UserCodeHash   string
	Scopes         []string
	Status         DeviceAuthorizationStatus
	IPAddress      string // of the device's request
	UserAgent      string
	// Set by the decision. UserID stays empty for a request denied before
	// anybody signed in. SessionID, Subject, AuthTime and AMR: the sign-in
	// that approved it, which the tokens belong to.
	UserID    string
	SessionID string
	Subject   string
	AuthTime  time.Time
	AMR       []string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// Expired at now: the device gets expired_token, the user code works no more.
func (d *DeviceAuthorization) Expired(now time.Time) bool { return !now.Before(d.ExpiresAt) }
