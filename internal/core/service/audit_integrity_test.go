package service_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
)

// chainRepo: audit_logs and audit_chains in memory, as the sealer sees them.
type chainRepo struct {
	rows   map[string]*domain.AuditLog
	chains map[string]*domain.AuditChain
	locked bool // another server holds the lock
}

func newChainRepo() *chainRepo {
	return &chainRepo{rows: map[string]*domain.AuditLog{}, chains: map[string]*domain.AuditChain{}}
}

func (r *chainRepo) Locked(ctx context.Context, _ string, fn func(context.Context) error) (bool, error) {
	if r.locked {
		return false, nil
	}
	return true, fn(ctx)
}

func (r *chainRepo) sorted(keep func(*domain.AuditLog) bool, less func(a, b *domain.AuditLog) bool) []*domain.AuditLog {
	var out []*domain.AuditLog
	for _, e := range r.rows {
		if keep(e) {
			c := *e
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func (r *chainRepo) Unsealed(_ context.Context, limit int) ([]*domain.AuditLog, error) {
	out := r.sorted(func(e *domain.AuditLog) bool { return e.Seq == 0 },
		func(a, b *domain.AuditLog) bool { return a.Timestamp.Before(b.Timestamp) })
	return out[:min(limit, len(out))], nil
}

func (r *chainRepo) MaxSeq(context.Context) (int64, error) {
	var m int64
	for _, e := range r.rows {
		m = max(m, e.Seq)
	}
	return m, nil
}

func (r *chainRepo) Seal(_ context.Context, id string, seq int64, chainHash, entryHash string) error {
	e, ok := r.rows[id]
	if !ok || e.Seq != 0 {
		return repository.ErrNotFound
	}
	e.Seq, e.ChainHash = seq, chainHash
	if entryHash != "" {
		e.EntryHash = entryHash
	}
	return nil
}

func (r *chainRepo) Chain(_ context.Context, realmID string) (*domain.AuditChain, error) {
	if c, ok := r.chains[realmID]; ok {
		cp := *c
		return &cp, nil
	}
	return &domain.AuditChain{RealmID: realmID}, nil
}

func (r *chainRepo) Chains(context.Context) ([]*domain.AuditChain, error) {
	var out []*domain.AuditChain
	for _, c := range r.chains {
		cp := *c
		out = append(out, &cp)
	}
	return out, nil
}

func (r *chainRepo) chain(realmID string) *domain.AuditChain {
	if r.chains[realmID] == nil {
		r.chains[realmID] = &domain.AuditChain{RealmID: realmID}
	}
	return r.chains[realmID]
}

func (r *chainRepo) SetHead(_ context.Context, realmID string, seq int64, hash, mac string) error {
	c := r.chain(realmID)
	c.HeadSeq, c.HeadHash, c.HeadMAC = seq, hash, mac
	return nil
}

func (r *chainRepo) SetBounds(_ context.Context, realmID string, headSeq int64, headMAC string, purgedSeq int64, purgedMAC string) error {
	if c := r.chains[realmID]; c != nil && c.HeadSeq == headSeq && c.PurgedSeq == purgedSeq {
		c.HeadMAC, c.PurgedMAC = headMAC, purgedMAC
	}
	return nil
}

func (r *chainRepo) SetShipped(_ context.Context, realmID string, seq int64) error {
	r.chain(realmID).ShippedSeq = seq
	return nil
}

func (r *chainRepo) EntryAt(_ context.Context, seq int64) (*domain.AuditLog, error) {
	for _, e := range r.rows {
		if e.Seq == seq {
			c := *e
			return &c, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (r *chainRepo) Entries(_ context.Context, realmID string, after int64, limit int) ([]*domain.AuditLog, error) {
	out := r.sorted(func(e *domain.AuditLog) bool { return e.RealmID == realmID && e.Seq > after },
		func(a, b *domain.AuditLog) bool { return a.Seq < b.Seq })
	return out[:min(limit, len(out))], nil
}

// write is entstore's Create: entry_hash computed at once.
func (r *chainRepo) write(realmID, action string, at time.Time) *domain.AuditLog {
	e := &domain.AuditLog{
		ID: action + at.Format(time.RFC3339Nano) + realmID, RealmID: realmID, Action: action, Timestamp: at,
		ActorType: domain.AuditActorSystem, Level: domain.AuditLogInfo, Status: domain.AuditLogSuccess,
		IPAddress: "203.0.113.7", Details: map[string]interface{}{"n": 1},
	}
	e.EntryHash = audit.EntryHash(e)
	r.rows[e.ID] = e
	return e
}

func (r *chainRepo) bySeq(seq int64) *domain.AuditLog {
	for _, e := range r.rows {
		if e.Seq == seq {
			return e
		}
	}
	return nil
}

// purge is PurgeService.PurgeAuditLogs: the bound first, then the rows.
func (r *chainRepo) purge(realmID string, through int64) {
	e := r.bySeq(through)
	c := r.chain(realmID)
	c.PurgedSeq, c.PurgedHash, c.PurgedMAC = through, e.ChainHash, audit.BoundMAC(audit.BoundPurged, realmID, through, e.ChainHash)
	for id, x := range r.rows {
		if x.RealmID == realmID && x.Seq <= through {
			delete(r.rows, id)
		}
	}
}

type integrityFixture struct {
	repo   *chainRepo
	alerts *recordingAlerter
	svc    *service.AuditIntegrityService
	now    time.Time
	sink   *recordingSink
	logs   *lockedBuffer
	clock  atomic.Int64 // the service's Now; starts at now
}

// lockedBuffer: logs written by Run's goroutine, read by the test.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newIntegrityFixture(t *testing.T, keyed bool) *integrityFixture {
	t.Helper()
	if keyed {
		require.NoError(t, audit.SetChainKeys([][]byte{bytes.Repeat([]byte{7}, 32)}))
		t.Cleanup(func() { _ = audit.SetChainKeys(nil) })
	}
	f := &integrityFixture{repo: newChainRepo(), alerts: &recordingAlerter{}, sink: &recordingSink{}, logs: &lockedBuffer{},
		now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	f.svc = service.NewAuditIntegrityService(service.AuditIntegrityDeps{
		Chains: f.repo, Alerts: f.alerts, Sink: f.sink,
		ListRealms: func(context.Context) ([]*domain.Realm, error) {
			return []*domain.Realm{{ID: "r1", Name: "one"}, {ID: "r2", Name: "two"}}, nil
		},
		Logger: slog.New(slog.NewTextHandler(f.logs, nil)),
		Now:    func() time.Time { return time.Unix(0, f.clock.Load()).UTC() },
	})
	f.clock.Store(f.now.UnixNano())
	return f
}

// fill writes n entries per realm, a minute apart, and seals them.
func (f *integrityFixture) fill(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		at := f.now.Add(time.Duration(i-n) * time.Minute)
		f.repo.write("r1", "user.updated", at)
		f.repo.write("r2", "auth.login", at)
	}
	sealed, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Equal(t, 2*n, sealed)
}

func (f *integrityFixture) verify(t *testing.T, realmID string) []service.AuditAnomalyKind {
	t.Helper()
	v, err := f.svc.VerifyRealm(context.Background(), realmID)
	require.NoError(t, err)
	var kinds []service.AuditAnomalyKind
	for _, a := range v.Anomalies {
		kinds = append(kinds, a.Kind)
	}
	return kinds
}

func TestAuditIntegrity_SealedChainsVerify(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		f := newIntegrityFixture(t, keyed)
		f.fill(t, 5)
		require.Empty(t, f.verify(t, "r1"))
		require.Empty(t, f.verify(t, "r2"))
		c, _ := f.repo.Chain(context.Background(), "r1")
		require.NotZero(t, c.HeadSeq)
		require.Equal(t, keyed, audit.Keyed(c.HeadMAC))

		// More entries chain on the head.
		f.repo.write("r1", "user.deleted", f.now)
		_, err := f.svc.Seal(context.Background())
		require.NoError(t, err)
		require.Empty(t, f.verify(t, "r1"))
		require.Empty(t, f.alerts.kinds)
	}
}

func TestAuditIntegrity_DeletionInTheMiddle(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 5)
	victim := f.repo.Entries
	rows, _ := victim(context.Background(), "r1", 0, 10)
	delete(f.repo.rows, rows[2].ID)
	require.Equal(t, []service.AuditAnomalyKind{service.AuditChainBroken}, f.verify(t, "r1"))
	require.Empty(t, f.verify(t, "r2"), "the other realm's chain is its own")
}

func TestAuditIntegrity_ModifiedEntry(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 3)
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	f.repo.rows[rows[1].ID].Details = map[string]interface{}{"n": 2}
	require.Equal(t, []service.AuditAnomalyKind{service.AuditModified}, f.verify(t, "r1"))

	f.repo.rows[rows[1].ID].Details = map[string]interface{}{"n": 1}
	f.repo.rows[rows[1].ID].Action = "user.created" // a field the link covers too
	require.ElementsMatch(t, []service.AuditAnomalyKind{service.AuditModified, service.AuditChainBroken}, f.verify(t, "r1"))
}

func TestAuditIntegrity_TailDeletedShowsAtTheNextSeal(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 4)
	c, _ := f.repo.Chain(context.Background(), "r1")
	delete(f.repo.rows, f.repo.bySeq(c.HeadSeq).ID)
	require.Equal(t, []service.AuditAnomalyKind{service.AuditTailDeleted}, f.verify(t, "r1"))

	f.repo.write("r1", "user.updated", f.now)
	_, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.True(t, f.alerts.has(domain.AlertAuditTampered), "the sealer saw the head gone")
	require.Contains(t, f.verify(t, "r1"), service.AuditChainBroken, "the new entry links to the deleted one")
}

func TestAuditIntegrity_RewoundHeadNeedsTheKey(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 4)
	c := f.repo.chains["r1"]
	last := f.repo.bySeq(c.HeadSeq)
	delete(f.repo.rows, last.ID)
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	prev := rows[len(rows)-1]
	// The head moved back to the entry left, without the key: a plain MAC.
	c.HeadSeq, c.HeadHash = prev.Seq, prev.ChainHash
	c.HeadMAC = "sha256:" + string(bytes.Repeat([]byte("0"), 64))
	require.Contains(t, f.verify(t, "r1"), service.AuditBoundChanged)
}

func TestAuditIntegrity_RetentionIsNotADeletion(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 6)
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	f.repo.purge("r1", rows[2].Seq)
	require.Empty(t, f.verify(t, "r1"))

	// Deleting the oldest entries left is not the retention.
	delete(f.repo.rows, rows[3].ID)
	require.Equal(t, []service.AuditAnomalyKind{service.AuditChainBroken}, f.verify(t, "r1"))

	// Everything purged, the head with it: nothing is missing.
	g := newIntegrityFixture(t, true)
	g.fill(t, 2)
	c, _ := g.repo.Chain(context.Background(), "r1")
	g.repo.purge("r1", c.HeadSeq)
	require.Empty(t, g.verify(t, "r1"))
	g.repo.write("r1", "user.updated", g.now)
	_, err := g.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Empty(t, g.alerts.kinds)
	require.Empty(t, g.verify(t, "r1"))
}

func TestAuditIntegrity_EntriesWrittenOutsideTheServer(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 2)
	// A row inserted in the database: no entry_hash, after the start.
	f.now = f.now.Add(time.Hour)
	f.clock.Store(f.now.UnixNano())
	f.repo.rows["forged"] = &domain.AuditLog{ID: "forged", RealmID: "r1", Action: "user.updated", Timestamp: f.now}
	// A row backdated by a day: inserted afterwards.
	backdated := f.repo.write("r1", "user.updated", f.now.Add(-24*time.Hour))
	backdated.EntryHash = ""
	_, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.True(t, f.alerts.has(domain.AlertAuditTampered))
	require.Contains(t, f.logs.String(), "kind=unsigned")
	require.Contains(t, f.logs.String(), "kind=inserted_late")
}

func TestAuditIntegrity_DowngradedLinks(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 3)
	// Rebuilt without the key from the second entry: plain links.
	require.NoError(t, audit.SetChainKeys(nil))
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	prev := rows[0].ChainHash
	for _, e := range rows[1:] {
		x := f.repo.rows[e.ID]
		x.ChainHash = audit.LinkHash(prev, x.Seq, x)
		prev = x.ChainHash
	}
	require.NoError(t, audit.SetChainKeys([][]byte{bytes.Repeat([]byte{7}, 32)}))
	kinds := f.verify(t, "r1")
	require.Contains(t, kinds, service.AuditDowngraded)
	require.Contains(t, kinds, service.AuditTailDeleted, "the keyed head still names the old last link")
}

// Someone who can only write to the database rewrites the whole log, the
// head and the purge bound included, in plain SHA-256: no keyed hash is left
// in it, and the check must still refuse it.
func TestAuditIntegrity_WholeLogRewrittenWithoutTheKey(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	f := newIntegrityFixture(t, true)
	f.fill(t, 4)
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	f.repo.purge("r1", rows[0].Seq)
	rows, _ = f.repo.Entries(context.Background(), "r1", 0, 10)
	require.Empty(t, f.verify(t, "r1"))

	require.NoError(t, audit.SetChainKeys(nil))
	delete(f.repo.rows, rows[1].ID) // the deletion to hide
	c := f.repo.chains["r1"]
	prev := ""
	for _, e := range slices.DeleteFunc(rows, func(e *domain.AuditLog) bool { return e.ID == rows[1].ID }) {
		x := f.repo.rows[e.ID]
		x.EntryHash = audit.EntryHash(x)
		x.ChainHash = audit.LinkHash(prev, x.Seq, x)
		prev = x.ChainHash
		c.HeadSeq, c.HeadHash = x.Seq, x.ChainHash
	}
	c.HeadMAC = audit.BoundMAC(audit.BoundHead, "r1", c.HeadSeq, c.HeadHash)
	c.PurgedSeq, c.PurgedHash = 0, "" // no purge: nothing explains the first entry
	c.PurgedMAC = ""
	require.NoError(t, audit.SetChainKeys([][]byte{key}))
	require.Contains(t, f.verify(t, "r1"), service.AuditDowngraded)
}

// The key is set on a log sealed without one: the sealer signs the bounds
// again, and the check is clean (no alert for a quiet realm).
func TestAuditIntegrity_KeySetLaterIsNotAnAnomaly(t *testing.T) {
	f := newIntegrityFixture(t, false)
	f.fill(t, 3)
	rows, _ := f.repo.Entries(context.Background(), "r1", 0, 10)
	f.repo.purge("r1", rows[0].Seq)
	require.Empty(t, f.verify(t, "r1"))

	require.NoError(t, audit.SetChainKeys([][]byte{bytes.Repeat([]byte{7}, 32)}))
	t.Cleanup(func() { _ = audit.SetChainKeys(nil) })
	_, err := f.svc.Seal(context.Background()) // nothing new to seal
	require.NoError(t, err)
	c := f.repo.chains["r1"]
	require.True(t, audit.Keyed(c.HeadMAC) && audit.Keyed(c.PurgedMAC))
	require.Empty(t, f.verify(t, "r1"))
	require.Empty(t, f.alerts.kinds)
}

// A quiet instance: the retention deletes every sealed entry, then the next
// one must not be numbered again from 1 (below the purge bound).
func TestAuditIntegrity_NumbersNeverGoBackAfterAFullPurge(t *testing.T) {
	f := newIntegrityFixture(t, true)
	f.fill(t, 3)
	c, _ := f.repo.Chain(context.Background(), "r1")
	bound := f.repo.chains["r2"].HeadSeq
	f.repo.purge("r1", c.HeadSeq)
	f.repo.purge("r2", bound) // the table holds no sealed entry now
	e := f.repo.write("r1", "audit_log.purged", f.now)
	_, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Greater(t, f.repo.rows[e.ID].Seq, bound)
	require.Empty(t, f.verify(t, "r1"))
}

func TestAuditIntegrity_SealRoundIsCapped(t *testing.T) {
	f := newIntegrityFixture(t, false)
	for i := range 500*20 + 10 {
		f.repo.write("r1", "auth.login", f.now.Add(time.Duration(i-20000)*time.Second))
	}
	n, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Equal(t, 500*20, n, "the rest waits for the next pass")
	n, err = f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Equal(t, 10, n)
}

func TestAuditIntegrity_AnotherServerSeals(t *testing.T) {
	f := newIntegrityFixture(t, false)
	f.repo.write("r1", "user.updated", f.now)
	f.repo.locked = true
	n, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Zero(t, n)
}

// recordingSink is the SIEM.
type recordingSink struct {
	got  []int64
	fail error
}

func (s *recordingSink) SendAudit(_ context.Context, _ string, entries []*domain.AuditLog) error {
	if s.fail != nil {
		return s.fail
	}
	for _, e := range entries {
		s.got = append(s.got, e.Seq)
	}
	return nil
}

func TestAuditIntegrity_ShipSendsOnceInOrder(t *testing.T) {
	f := newIntegrityFixture(t, false)
	f.fill(t, 3)
	require.NoError(t, f.svc.Ship(context.Background()))
	require.Len(t, f.sink.got, 6)
	require.NoError(t, f.svc.Ship(context.Background()))
	require.Len(t, f.sink.got, 6, "sent once")

	f.sink.fail = errors.New("collector down")
	f.repo.write("r1", "user.updated", f.now)
	_, err := f.svc.Seal(context.Background())
	require.NoError(t, err)
	require.Error(t, f.svc.Ship(context.Background()))
	f.sink.fail = nil
	require.NoError(t, f.svc.Ship(context.Background()))
	require.Len(t, f.sink.got, 7, "sent when the collector answers again")
	r1 := slices.DeleteFunc(slices.Clone(f.sink.got), func(s int64) bool { return f.repo.bySeq(s).RealmID != "r1" })
	require.True(t, slices.IsSorted(r1))
}

func TestAuditIntegrity_SIEMDownIsAnAlertAfterMinutes(t *testing.T) {
	f := newIntegrityFixture(t, false)
	f.fill(t, 1)
	f.sink.fail = errors.New("collector down")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { f.svc.Run(ctx); close(done) }()
	require.Eventually(t, func() bool { return strings.Contains(f.logs.String(), "not sent to the SIEM") }, 5*time.Second, 10*time.Millisecond)
	require.False(t, f.alerts.has(domain.AlertSIEMFailing), "not at the first failure")
	f.clock.Add(int64(6 * time.Minute)) // still failing six minutes later
	require.Eventually(t, func() bool { return f.alerts.has(domain.AlertSIEMFailing) }, 10*time.Second, 50*time.Millisecond)
	cancel()
	<-done
}
