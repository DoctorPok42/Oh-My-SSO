package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// WebhookDelivery is one audit entry to post to one webhook: the outbox of
// the webhooks, and their delivery log in the console. Writing the audit
// entry queues it; the idp servers post it, try again later when the
// endpoint fails (growing delays, up to 24 h), and record the outcome.
//
// The body is built from the audit entry when it is posted, not copied
// here: a GDPR erasure of the entry applies, and the row goes with it.
type WebhookDelivery struct {
	ent.Schema
}

type WebhookDeliveryStatus string

const (
	WebhookDeliveryPending   WebhookDeliveryStatus = "pending" // waiting for its next attempt
	WebhookDeliveryDelivered WebhookDeliveryStatus = "delivered"
	// WebhookDeliveryFailed: given up at its deadline.
	WebhookDeliveryFailed WebhookDeliveryStatus = "failed"
)

func (WebhookDelivery) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("webhook_id").NotEmpty().Immutable(),
		field.String("audit_log_id").NotEmpty().Immutable(),
		field.String("realm_id").NotEmpty().Immutable(),
		// The audit action, shown in the log without loading the entry.
		field.String("action").NotEmpty().Immutable(),
		field.String("status").GoType(WebhookDeliveryStatus("")).Default(string(WebhookDeliveryPending)),
		field.Int("attempts").Default(0),
		field.Time("next_attempt_at"),
		// Given up after this: 24 h after the entry was written.
		field.Time("deadline"),
		// A server holds the row until then while it posts it; another one
		// takes it over afterwards (the first one died).
		field.Time("locked_until").Optional().Nillable(),
		// claim: the server's mark when it takes the row (see Claim).
		field.String("claim").Optional(),
		// The HTTP status of the last attempt (0: no answer).
		field.Int("response_status").Default(0),
		field.String("last_error").Optional(),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),
		field.Time("delivered_at").Optional().Nillable(),
	}
}

func (WebhookDelivery) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("webhook", Webhook.Type).
			Ref("deliveries").
			Field("webhook_id").
			Immutable().
			Unique().
			Required(),
		edge.From("audit_log", AuditLog.Type).
			Ref("webhook_deliveries").
			Field("audit_log_id").
			Immutable().
			Unique().
			Required(),
	}
}

func (WebhookDelivery) Indexes() []ent.Index {
	return []ent.Index{
		// The workers' query: the pending deliveries that are due.
		index.Fields("status", "next_attempt_at"),
		// The log of a webhook (console), newest first.
		index.Fields("webhook_id", "created_at"),
		// The purge: the deliveries of a realm that ended.
		index.Fields("realm_id", "updated_at"),
		// The audit purge deletes the deliveries of its entries.
		index.Fields("audit_log_id"),
	}
}
