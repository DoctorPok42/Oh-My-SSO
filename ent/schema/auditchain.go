package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// AuditChain is where the chain of a realm's audit log stands (audit F-38):
// its last sealed entry (the head), the last entry the retention deleted,
// and the last entry sent to the SIEM. The head and the purge bound carry
// a MAC (audit.ChainMAC): with a key set, rewinding them to hide the last
// entries, or to pass a deletion off as the retention, shows.
type AuditChain struct {
	ent.Schema
}

func (AuditChain) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").
			NotEmpty().
			Unique().
			Immutable().
			DefaultFunc(uuid.NewString),
		field.String("realm_id").NotEmpty().Unique().Immutable(),
		// The last sealed entry: its seq and chain_hash (0, "": none yet).
		field.Int64("head_seq").Default(0),
		field.String("head_hash").Optional(),
		field.String("head_mac").Optional(),
		// The retention deleted the entries up to purged_seq, the last one
		// with the chain_hash purged_hash: the first entry left links to it.
		field.Int64("purged_seq").Default(0),
		field.String("purged_hash").Optional(),
		field.String("purged_mac").Optional(),
		// The entries up to shipped_seq were sent to the SIEM.
		field.Int64("shipped_seq").Default(0),
	}
}

func (AuditChain) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("realm", Realm.Type).
			Ref("audit_chain").
			Field("realm_id").
			Immutable().
			Unique().
			Required(),
	}
}
