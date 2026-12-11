package domain

import (
	"slices"
	"time"
)

// WebhookFormat is how the body of a webhook post is written (package
// webhookformat).
type WebhookFormat string

const (
	WebhookFormatJSON    WebhookFormat = "json" // the whole entry or alert, signed
	WebhookFormatDiscord WebhookFormat = "discord"
	WebhookFormatSlack   WebhookFormat = "slack"
	WebhookFormatTeams   WebhookFormat = "teams"
)

// Webhook is an HTTPS endpoint of a realm that receives its audit entries,
// signed with HMAC-SHA256 (Standard Webhooks).
type Webhook struct {
	ID      string
	RealmID string
	URL     string
	Format  WebhookFormat
	// Events: the audit actions it receives; empty: all of them.
	Events  []string
	Enabled bool
	// SealedSecret: the signing secret ("whsec_…"), encrypted (envelope)
	// and bound to ID.
	SealedSecret string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Listens tells whether the webhook receives the entries of action.
func (w *Webhook) Listens(action string) bool {
	return w.Enabled && (len(w.Events) == 0 || slices.Contains(w.Events, action))
}

// WebhookDeliveryStatus is where a delivery stands.
type WebhookDeliveryStatus string

const (
	WebhookPending   WebhookDeliveryStatus = "pending" // waiting for its next attempt
	WebhookDelivered WebhookDeliveryStatus = "delivered"
	WebhookFailed    WebhookDeliveryStatus = "failed" // given up at its deadline
)

// WebhookDelivery is one audit entry to post to one webhook: a row of the
// webhook outbox, and a line of its delivery log.
type WebhookDelivery struct {
	ID         string
	WebhookID  string
	AuditLogID string
	RealmID    string
	Action     string
	Status     WebhookDeliveryStatus
	Attempts   int // including the one in progress once claimed
	// NextAttemptAt: due then (pending). Deadline: given up after it.
	NextAttemptAt time.Time
	Deadline      time.Time
	// ResponseStatus: the HTTP status of the last attempt (0: no answer).
	ResponseStatus int
	LastError      string
	CreatedAt      time.Time
	DeliveredAt    *time.Time
}
