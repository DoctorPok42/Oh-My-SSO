package entstore_test

import (
	"bytes"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/ent"
	"sso.internal/sso/ent/auditlog"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/storage/entstore"
)

// The chain end to end on PostgreSQL: entries written, sealed under the
// advisory lock, erased (GDPR), purged by the retention, then tampered with.
func TestAuditChain_Integration(t *testing.T) {
	f := newRBACFixture(t)
	db, err := sql.Open("pgx", testDSN)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	drv := entstore.NewDriver(db)
	c := ent.NewClient(ent.Driver(drv))
	require.NoError(t, audit.SetChainKeys([][]byte{bytes.Repeat([]byte{9}, 32)}))
	t.Cleanup(func() { _ = audit.SetChainKeys(nil) })

	svc := service.NewAuditIntegrityService(service.AuditIntegrityDeps{Chains: entstore.NewAuditChainRepository(c, drv)})
	audits := entstore.NewAuditLogRepository(c)
	dana := f.user()
	write := func(action string, details map[string]interface{}) {
		_, err := audits.Create(f.ctx, repository.CreateAuditLogParams{
			RealmID: f.realm.ID, UserID: dana.ID, Action: action, IPAddress: "203.0.113.9", UserAgent: "Firefox", Details: details,
		})
		require.NoError(t, err)
	}
	write("user.updated", map[string]interface{}{"email": dana.Email, "count": 3, "ratio": 0.5, "list": []string{"b", "a"}})
	write("auth.login", nil)
	write("user.updated", map[string]interface{}{})
	write("auth.login", map[string]interface{}{"username": dana.Username})
	_, err = svc.Seal(f.ctx)
	require.NoError(t, err)

	verify := func() []service.AuditAnomalyKind {
		t.Helper()
		v, err := svc.VerifyRealm(f.ctx, f.realm.ID)
		require.NoError(t, err)
		var kinds []service.AuditAnomalyKind
		for _, a := range v.Anomalies {
			kinds = append(kinds, a.Kind)
		}
		return kinds
	}
	v, err := svc.VerifyRealm(f.ctx, f.realm.ID)
	require.NoError(t, err)
	require.Equal(t, 4, v.Entries)
	require.Empty(t, v.Anomalies, "the hashes computed when written match the rows read back")

	// A GDPR erasure clears her address and names: the chain still holds.
	erased, err := entstore.NewErasureRepository(c).EraseAccount(f.ctx, dana, nil)
	require.NoError(t, err)
	require.True(t, erased)
	rows, err := c.AuditLog.Query().Where(auditlog.RealmID(f.realm.ID)).Order(ent.Asc(auditlog.FieldSeq)).All(f.ctx)
	require.NoError(t, err)
	for _, r := range rows {
		require.Empty(t, r.IPAddress)
	}
	require.Empty(t, verify())

	// The retention: the bound is recorded, then the first entry goes.
	purge := service.NewPurgeService(service.PurgeDeps{Purge: entstore.NewPurgeRepository(c)})
	n, err := purge.PurgeAuditLogs(f.ctx, f.realm.ID, rows[0].Timestamp.Add(time.Microsecond))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Empty(t, verify())

	// Tampering: a field changed, then an entry deleted in the middle.
	require.NoError(t, c.AuditLog.UpdateOneID(rows[1].ID).SetAction("user.created").Exec(f.ctx))
	require.ElementsMatch(t, []service.AuditAnomalyKind{service.AuditModified, service.AuditChainBroken}, verify())
	require.NoError(t, c.AuditLog.UpdateOneID(rows[1].ID).SetAction("auth.login").Exec(f.ctx))
	require.Empty(t, verify())
	require.NoError(t, c.AuditLog.DeleteOneID(rows[2].ID).Exec(f.ctx))
	require.Equal(t, []service.AuditAnomalyKind{service.AuditChainBroken}, verify())

	// The last entry deleted: the tail is missing.
	require.NoError(t, c.AuditLog.DeleteOneID(rows[3].ID).Exec(f.ctx))
	require.Contains(t, verify(), service.AuditTailDeleted)
}
