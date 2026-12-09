package entstore

import (
	"context"
	"fmt"
	"hash/fnv"

	entsql "entgo.io/ent/dialect/sql"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/auditchain"
	"sso.internal/sso/ent/auditlog"
	"sso.internal/sso/ent/predicate"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

type entAuditChainRepository struct {
	client *ent.Client
	drv    *Driver
}

// NewAuditChainRepository: client must be built on drv (Locked takes its
// lock in the transaction the client's queries join).
func NewAuditChainRepository(client *ent.Client, drv *Driver) repository.AuditChainRepository {
	return &entAuditChainRepository{client: client, drv: drv}
}

// lockID: the advisory lock of a name, the same on every server.
func lockID(name string) int64 {
	h := fnv.New64a()
	h.Write([]byte("omsso.audit." + name))
	return int64(h.Sum64()) // #nosec G115 -- any 64 bits will do
}

// Locked: pg_try_advisory_xact_lock, released with the transaction, so a
// server that dies mid-way frees it at once.
func (r *entAuditChainRepository) Locked(ctx context.Context, name string, fn func(ctx context.Context) error) (bool, error) {
	ran := false
	err := r.drv.InTx(ctx, func(ctx context.Context) error {
		var rows entsql.Rows
		if err := r.drv.Query(ctx, "SELECT pg_try_advisory_xact_lock($1)", []any{lockID(name)}, &rows); err != nil {
			return fmt.Errorf("lock %s: %w", name, err)
		}
		got := false
		for rows.Next() {
			if err := rows.Scan(&got); err != nil {
				_ = rows.Close()
				return err
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !got {
			return nil
		}
		ran = true
		return fn(ctx)
	})
	return ran, err
}

// Unsealed walks the partial index (timestamp) WHERE seq IS NULL. Inside
// a transaction it locks the rows and skips those a GDPR erasure holds
// (sealed at the next pass): neither waits for the other.
func (r *entAuditChainRepository) Unsealed(ctx context.Context, limit int) ([]*domain.AuditLog, error) {
	rows, err := r.client.AuditLog.Query().
		Where(auditlog.SeqIsNil(), predicate.AuditLog(func(s *entsql.Selector) {
			s.ForUpdate(entsql.WithLockAction(entsql.SkipLocked))
		})).
		Order(ent.Asc(auditlog.FieldTimestamp), ent.Asc(auditlog.FieldID)).
		Limit(limit).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLogs(rows), nil
}

func (r *entAuditChainRepository) MaxSeq(ctx context.Context) (int64, error) {
	e, err := r.client.AuditLog.Query().
		Where(auditlog.SeqNotNil()).
		Order(ent.Desc(auditlog.FieldSeq)).
		Select(auditlog.FieldSeq).
		First(ctx)
	if ent.IsNotFound(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return *e.Seq, nil
}

func (r *entAuditChainRepository) Seal(ctx context.Context, id string, seq int64, chainHash, entryHash string) error {
	u := r.client.AuditLog.Update().
		Where(auditlog.ID(id), auditlog.SeqIsNil()).
		SetSeq(seq).
		SetChainHash(chainHash)
	if entryHash != "" {
		u.SetEntryHash(entryHash)
	}
	n, err := u.Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return repository.ErrNotFound
	}
	return nil
}

// Chain locks the row (FOR UPDATE) inside a transaction: the purge does
// not move its bound while the sealer looks at the head.
func (r *entAuditChainRepository) Chain(ctx context.Context, realmID string) (*domain.AuditChain, error) {
	c, err := r.client.AuditChain.Query().
		Where(auditchain.RealmID(realmID), predicate.AuditChain(func(s *entsql.Selector) { s.ForUpdate() })).
		Only(ctx)
	if ent.IsNotFound(err) {
		return &domain.AuditChain{RealmID: realmID}, nil
	}
	if err != nil {
		return nil, err
	}
	return toDomainAuditChain(c), nil
}

func (r *entAuditChainRepository) Chains(ctx context.Context) ([]*domain.AuditChain, error) {
	rows, err := r.client.AuditChain.Query().Order(ent.Asc(auditchain.FieldRealmID)).All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.AuditChain, 0, len(rows))
	for _, c := range rows {
		out = append(out, toDomainAuditChain(c))
	}
	return out, nil
}

func (r *entAuditChainRepository) SetHead(ctx context.Context, realmID string, seq int64, hash, mac string) error {
	n, err := r.client.AuditChain.Update().Where(auditchain.RealmID(realmID)).
		SetHeadSeq(seq).SetHeadHash(hash).SetHeadMAC(mac).
		Save(ctx)
	if err != nil || n > 0 {
		return err
	}
	return r.client.AuditChain.Create().SetRealmID(realmID).
		SetHeadSeq(seq).SetHeadHash(hash).SetHeadMAC(mac).
		Exec(ctx)
}

func (r *entAuditChainRepository) SetBounds(ctx context.Context, realmID string, headSeq int64, headMAC string, purgedSeq int64, purgedMAC string) error {
	return r.client.AuditChain.Update().
		Where(auditchain.RealmID(realmID), auditchain.HeadSeq(headSeq), auditchain.PurgedSeq(purgedSeq)).
		SetHeadMAC(headMAC).SetPurgedMAC(purgedMAC).
		Exec(ctx)
}

func (r *entAuditChainRepository) SetShipped(ctx context.Context, realmID string, seq int64) error {
	return r.client.AuditChain.Update().
		Where(auditchain.RealmID(realmID), auditchain.ShippedSeqLT(seq)).
		SetShippedSeq(seq).
		Exec(ctx)
}

func (r *entAuditChainRepository) EntryAt(ctx context.Context, seq int64) (*domain.AuditLog, error) {
	e, err := r.client.AuditLog.Query().Where(auditlog.Seq(seq)).Only(ctx)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return toDomainAuditLog(e), nil
}

// Entries walks the partial index (realm_id, seq).
func (r *entAuditChainRepository) Entries(ctx context.Context, realmID string, afterSeq int64, limit int) ([]*domain.AuditLog, error) {
	rows, err := r.client.AuditLog.Query().
		Where(auditlog.RealmID(realmID), auditlog.SeqGT(afterSeq)).
		Order(ent.Asc(auditlog.FieldSeq)).
		Limit(limit).
		All(ctx)
	if err != nil {
		return nil, err
	}
	return toDomainAuditLogs(rows), nil
}

func toDomainAuditChain(c *ent.AuditChain) *domain.AuditChain {
	return &domain.AuditChain{
		RealmID: c.RealmID, HeadSeq: c.HeadSeq, HeadHash: c.HeadHash, HeadMAC: c.HeadMAC,
		PurgedSeq: c.PurgedSeq, PurgedHash: c.PurgedHash, PurgedMAC: c.PurgedMAC, ShippedSeq: c.ShippedSeq,
	}
}
