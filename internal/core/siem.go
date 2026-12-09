package core

import (
	"context"

	"sso.internal/sso/internal/core/domain"
)

// AuditSink sends sealed audit entries to a SIEM (internal/siem: syslog or
// OTLP). service.AuditIntegrityService decides what and when.
type AuditSink interface {
	// SendAudit sends entries of the realm named realm, in seq order. An
	// error: none counts as received, they are all sent again (at least
	// once; the SIEM tells them apart by id).
	SendAudit(ctx context.Context, realm string, entries []*domain.AuditLog) error
}
