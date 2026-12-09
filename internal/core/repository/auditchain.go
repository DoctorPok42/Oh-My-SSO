package repository

import (
	"context"

	"sso.internal/sso/internal/core/domain"
)

// AuditChainRepository reads and writes the integrity of the audit log
// (audit F-38): the entries waiting for their seq, and audit_chains.
type AuditChainRepository interface {
	// Locked runs fn in one transaction holding the lock name for the whole
	// instance (a PostgreSQL advisory lock), so that one server at a time
	// does it. ran=false: another server holds it, fn did not run.
	Locked(ctx context.Context, name string, fn func(ctx context.Context) error) (ran bool, err error)
	// Unsealed: entries without seq, oldest first.
	Unsealed(ctx context.Context, limit int) ([]*domain.AuditLog, error)
	// MaxSeq: the largest seq given (0: none).
	MaxSeq(ctx context.Context) (int64, error)
	// Seal sets the seq and chain_hash of an unsealed entry, and its
	// entry_hash when it had none. ErrNotFound: the entry is gone, or was
	// sealed meanwhile.
	Seal(ctx context.Context, id string, seq int64, chainHash, entryHash string) error
	// Chain: where the realm's chain stands (zero: nothing sealed yet).
	Chain(ctx context.Context, realmID string) (*domain.AuditChain, error)
	// Chains: every realm's.
	Chains(ctx context.Context) ([]*domain.AuditChain, error)
	// SetHead moves the realm's head, creating its row if needed.
	SetHead(ctx context.Context, realmID string, seq int64, hash, mac string) error
	// SetBounds replaces the MACs of the realm's head and purge bound, only
	// if both are still at headSeq and purgedSeq (a purge or a seal that
	// moved one meanwhile wins).
	SetBounds(ctx context.Context, realmID string, headSeq int64, headMAC string, purgedSeq int64, purgedMAC string) error
	// SetShipped records the last entry sent to the SIEM.
	SetShipped(ctx context.Context, realmID string, seq int64) error
	// EntryAt: the sealed entry seq. ErrNotFound when none.
	EntryAt(ctx context.Context, seq int64) (*domain.AuditLog, error)
	// Entries: the realm's sealed entries after seq, by seq.
	Entries(ctx context.Context, realmID string, afterSeq int64, limit int) ([]*domain.AuditLog, error)
}
