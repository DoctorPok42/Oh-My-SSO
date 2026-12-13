package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// Webhook is an HTTPS endpoint of a realm that receives its audit entries,
// signed with HMAC (Standard Webhooks). Each entry it listens to queues a
// WebhookDelivery (service.WebhookService).
type Webhook struct {
	ent.Schema
}

func (Webhook) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Immutable(),
		field.String("url").NotEmpty(),
		// How the body is written (domain.WebhookFormat).
		field.String("format").Default("json"),
		// The audit actions it receives (audit catalogue); empty: all.
		field.Strings("events").Optional(),
		field.Bool("enabled").Default(true),
		// The HMAC secret, sealed (envelope encryption) and bound to the id.
		field.Text("sealed_secret").NotEmpty().Sensitive(),
		field.Time("created_at").Default(func() time.Time { return time.Now() }).Immutable(),
		field.Time("updated_at").Default(func() time.Time { return time.Now() }).UpdateDefault(func() time.Time { return time.Now() }),
	}
}

func (Webhook) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("webhooks").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),
		edge.To("deliveries", WebhookDelivery.Type).Annotations(entsql.OnDelete(entsql.Cascade)),
	}
}
