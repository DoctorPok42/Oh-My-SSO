package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
)

const (
	// AuditSealInterval: how often the new entries are sealed and sent.
	AuditSealInterval = 2 * time.Second
	// auditVerifyEvery: the whole chain of every realm is checked once a
	// day (across the servers, AlertClaims); the attempts come hourly.
	auditVerifyEvery = 24 * time.Hour
	auditVerifyTry   = time.Hour
	auditSealBatch   = 500
	// auditSealRound: the most batches one Seal seals before the SIEM gets
	// its turn (a log sealed for the first time has millions of entries).
	auditSealRound = 20
	auditShipBatch = 500
	// auditShipRound: the most batches one Ship sends before it commits
	// what it sent, so a long backlog is not one long transaction.
	auditShipRound = 20
	// auditVerifyPage / auditVerifyPause: the check reads the chain in
	// pages and rests between them, not to weigh on the database.
	auditVerifyPage  = 1000
	auditVerifyPause = 10 * time.Millisecond
	// auditStartGrace: an entry written this long after the sealer started
	// without entry_hash, or with a plain one while a key is set, was not
	// written by a server of this version (a rolling update is shorter).
	auditStartGrace = 10 * time.Minute
	// auditInsertedLate: an entry dated this much before the one sealed
	// before it in its realm was inserted afterwards.
	auditInsertedLate = time.Hour
	// The SIEM: a send is cut after auditSinkTimeout; failures back off up
	// to auditSinkMaxBackoff, and are an alert after auditSinkFailingAfter.
	auditSinkTimeout      = 30 * time.Second
	auditSinkMaxBackoff   = time.Minute
	auditSinkFailingAfter = 5 * time.Minute
)

// AuditAnomalyKind: what the integrity check found wrong.
type AuditAnomalyKind string

const (
	// AuditModified: entry_hash does not match the entry: changed after it
	// was written (or forged).
	AuditModified AuditAnomalyKind = "modified"
	// AuditChainBroken: the link does not match: entries were deleted just
	// before this one, or a field of it changed.
	AuditChainBroken AuditAnomalyKind = "chain_broken"
	// AuditTailDeleted: the last sealed entries of the realm are gone.
	AuditTailDeleted AuditAnomalyKind = "tail_deleted"
	// AuditBoundChanged: the head or the purge bound of the realm was
	// changed, or entries were sealed after the head.
	AuditBoundChanged AuditAnomalyKind = "bound_changed"
	// AuditUnknownKey: signed with a key that is not set here.
	AuditUnknownKey AuditAnomalyKind = "unknown_key"
	// AuditDowngraded: a plain hash where a key had signed.
	AuditDowngraded AuditAnomalyKind = "downgraded"
	// AuditUnsigned: written without entry_hash, or with a plain one while a
	// key is set: not by a server of this version.
	AuditUnsigned AuditAnomalyKind = "unsigned"
	// AuditInsertedLate: dated long before the entry it follows.
	AuditInsertedLate AuditAnomalyKind = "inserted_late"
)

// AuditAnomaly is one thing wrong in a realm's chain.
type AuditAnomaly struct {
	RealmID string
	Seq     int64
	EntryID string // "" for a bound
	Kind    AuditAnomalyKind
}

// AuditVerification is the check of one realm's chain.
type AuditVerification struct {
	RealmID   string
	Entries   int   // entries read
	LastSeq   int64 // the last one
	Anomalies []AuditAnomaly
}

// AuditIntegrityDeps: Chains is required; the others are optional.
type AuditIntegrityDeps struct {
	Chains repository.AuditChainRepository
	// Realms: names in alerts and SIEM messages; ListRealms: what the daily
	// check walks.
	Realms     repository.RealmRepository
	ListRealms func(context.Context) ([]*domain.Realm, error)
	Alerts     Alerter
	// Claims: the daily check runs on one server (nil: on each).
	Claims AlertClaims
	// Sink: the SIEM (nil: none).
	Sink   core.AuditSink
	Logger *slog.Logger
	Now    func() time.Time
}

// AuditIntegrityService keeps the audit log tamper-evident (audit F-38):
// it seals the new entries into their realm's chain, sends them to the
// SIEM, and checks every chain once a day. Every server runs it; one at a
// time does each job (AuditChainRepository.Locked). A sign-in only
// computes entry_hash, in memory: nothing here is on its path.
type AuditIntegrityService struct {
	d       AuditIntegrityDeps
	started time.Time

	// Ship's state (Run's goroutine only).
	shipRetryAt  time.Time
	shipBackoff  time.Duration
	failingSince time.Time
}

func NewAuditIntegrityService(d AuditIntegrityDeps) *AuditIntegrityService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &AuditIntegrityService{d: d, started: d.Now()}
}

// Run seals and sends every AuditSealInterval, and checks every chain once
// a day, until ctx ends.
func (s *AuditIntegrityService) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.runDailyCheck(ctx) })
	t := time.NewTicker(AuditSealInterval)
	defer t.Stop()
	for {
		sealed, err := s.Seal(ctx)
		if err != nil && ctx.Err() == nil {
			s.d.Logger.WarnContext(ctx, "audit log: sealing failed, tried again", "error", err)
		}
		if s.d.Sink != nil {
			s.ship(ctx)
		}
		if sealed >= auditSealBatch*auditSealRound && ctx.Err() == nil {
			continue // a backlog: no pause
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *AuditIntegrityService) runDailyCheck(ctx context.Context) {
	wait := time.Minute // after the start, then hourly
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = auditVerifyTry
		key := "audit:verify:" + s.d.Now().UTC().Format(time.DateOnly)
		if s.d.Claims != nil {
			if ok, err := s.d.Claims.PutIfAbsent(ctx, key, []byte("1"), auditVerifyEvery+time.Hour); err == nil && !ok {
				continue // done today, here or on another server
			}
		}
		if _, err := s.VerifyAll(ctx); err != nil {
			if ctx.Err() == nil {
				s.d.Logger.WarnContext(ctx, "audit log: integrity check failed", "error", err)
			}
			// Failed or cut short (a restart): the next hour tries again, not tomorrow.
			if d, ok := s.d.Claims.(interface {
				Delete(context.Context, string) error
			}); ok {
				rel, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_ = d.Delete(rel, key)
				cancel()
			}
		}
	}
}

// Seal chains the entries waiting for it, a batch at a time, until none is
// left, and reports what it saw wrong. It returns how many it sealed; 0
// when another server is sealing.
func (s *AuditIntegrityService) Seal(ctx context.Context) (int, error) {
	total, rounds := 0, 0
	for ctx.Err() == nil {
		var n int
		var found []AuditAnomaly
		ran, err := s.d.Chains.Locked(ctx, "seal", func(ctx context.Context) error {
			if err := s.upgradeBounds(ctx); err != nil {
				return err
			}
			var err error
			n, found, err = s.sealBatch(ctx)
			return err
		})
		if err != nil {
			return total, err
		}
		s.report(ctx, found) // once committed
		total += n
		if !ran || n < auditSealBatch {
			return total, nil
		}
		if rounds++; rounds == auditSealRound {
			return total, nil // the rest at the next pass: the SIEM does not wait for a whole backlog
		}
	}
	return total, ctx.Err()
}

// upgradeBounds signs again, under the current key, the head and the purge
// bound that were made without one (the key was set after they were), so
// that checkBounds can refuse a plain one. A bound that does not verify is
// left as it is for the check to report.
func (s *AuditIntegrityService) upgradeBounds(ctx context.Context) error {
	if audit.ChainKeyID() == "" {
		return nil
	}
	chains, err := s.d.Chains.Chains(ctx)
	if err != nil {
		return err
	}
	for _, c := range chains {
		head, purged := c.HeadMAC, c.PurgedMAC
		if ok, _ := audit.CheckBoundMAC(audit.BoundHead, c.RealmID, c.HeadSeq, c.HeadHash, head); ok && !audit.Keyed(head) {
			head = audit.BoundMAC(audit.BoundHead, c.RealmID, c.HeadSeq, c.HeadHash)
		}
		if ok, _ := audit.CheckBoundMAC(audit.BoundPurged, c.RealmID, c.PurgedSeq, c.PurgedHash, purged); ok && !audit.Keyed(purged) {
			purged = audit.BoundMAC(audit.BoundPurged, c.RealmID, c.PurgedSeq, c.PurgedHash)
		}
		if head == c.HeadMAC && purged == c.PurgedMAC {
			continue
		}
		if err := s.d.Chains.SetBounds(ctx, c.RealmID, c.HeadSeq, head, c.PurgedSeq, purged); err != nil {
			return fmt.Errorf("sign the bounds of %s again: %w", c.RealmID, err)
		}
	}
	return nil
}

// sealState: a realm's chain while a batch is sealed.
type sealState struct {
	c    *domain.AuditChain
	last time.Time // the latest timestamp sealed
}

func (s *AuditIntegrityService) sealBatch(ctx context.Context) (int, []AuditAnomaly, error) {
	rows, err := s.d.Chains.Unsealed(ctx, auditSealBatch)
	if err != nil || len(rows) == 0 {
		return 0, nil, err
	}
	seq, err := s.d.Chains.MaxSeq(ctx)
	if err != nil {
		return 0, nil, err
	}
	// The retention may have deleted every sealed entry (a quiet instance):
	// the numbers never go back below a head or a purge bound.
	all, err := s.d.Chains.Chains(ctx)
	if err != nil {
		return 0, nil, err
	}
	for _, c := range all {
		seq = max(seq, c.HeadSeq, c.PurgedSeq)
	}
	var found []AuditAnomaly
	chains := map[string]*sealState{}
	for _, e := range rows {
		st := chains[e.RealmID]
		if st == nil {
			var bad []AuditAnomaly
			if st, bad, err = s.openChain(ctx, e.RealmID); err != nil {
				return 0, nil, err
			}
			found = append(found, bad...)
			chains[e.RealmID] = st
		}
		seq++
		e.Seq = seq
		entryHash := "" // kept as written
		if e.EntryHash == "" {
			e.EntryHash = audit.EntryHash(e) // written before F-38: taken as it is
			entryHash = e.EntryHash
		}
		found = append(found, s.checkWritten(e, entryHash != "")...)
		if !st.last.IsZero() && e.Timestamp.Before(st.last.Add(-auditInsertedLate)) {
			found = append(found, anomaly(e, AuditInsertedLate))
		}
		if e.Timestamp.After(st.last) {
			st.last = e.Timestamp
		}
		link := audit.LinkHash(st.c.HeadHash, seq, e)
		if err := s.d.Chains.Seal(ctx, e.ID, seq, link, entryHash); err != nil {
			// Gone meanwhile (purged): the batch is rolled back and done again.
			return 0, nil, fmt.Errorf("seal %s: %w", e.ID, err)
		}
		st.c.HeadSeq, st.c.HeadHash = seq, link
	}
	for realmID, st := range chains {
		mac := audit.BoundMAC(audit.BoundHead, realmID, st.c.HeadSeq, st.c.HeadHash)
		if err := s.d.Chains.SetHead(ctx, realmID, st.c.HeadSeq, st.c.HeadHash, mac); err != nil {
			return 0, nil, fmt.Errorf("head of %s: %w", realmID, err)
		}
	}
	return len(rows), found, nil
}

// openChain reads a realm's chain (locked until the batch commits) and
// checks that its head entry is still there: the last entries deleted
// show at once, not at the daily check.
func (s *AuditIntegrityService) openChain(ctx context.Context, realmID string) (*sealState, []AuditAnomaly, error) {
	c, err := s.d.Chains.Chain(ctx, realmID)
	if err != nil {
		return nil, nil, err
	}
	st := &sealState{c: c}
	found := checkBounds(c)
	if c.HeadSeq > c.PurgedSeq { // else the retention took it
		e, err := s.d.Chains.EntryAt(ctx, c.HeadSeq)
		switch {
		case errors.Is(err, repository.ErrNotFound):
			found = append(found, AuditAnomaly{RealmID: realmID, Seq: c.HeadSeq, Kind: AuditTailDeleted})
		case err != nil:
			return nil, nil, err
		case e.RealmID != realmID || e.ChainHash != c.HeadHash:
			found = append(found, AuditAnomaly{RealmID: realmID, Seq: c.HeadSeq, EntryID: e.ID, Kind: AuditTailDeleted})
		default:
			st.last = e.Timestamp
		}
	}
	return st, found, nil
}

// checkWritten: the entry_hash an entry came with. legacy: it had none and
// was just given one.
func (s *AuditIntegrityService) checkWritten(e *domain.AuditLog, legacy bool) []AuditAnomaly {
	recent := e.Timestamp.After(s.started.Add(auditStartGrace))
	if legacy {
		if recent {
			return []AuditAnomaly{anomaly(e, AuditUnsigned)}
		}
		return nil
	}
	ok, known := audit.CheckEntryHash(e)
	switch {
	case !known:
		return []AuditAnomaly{anomaly(e, AuditUnknownKey)}
	case !ok:
		return []AuditAnomaly{anomaly(e, AuditModified)}
	case audit.ChainKeyID() != "" && !audit.Keyed(e.EntryHash) && recent:
		return []AuditAnomaly{anomaly(e, AuditUnsigned)}
	}
	return nil
}

func anomaly(e *domain.AuditLog, k AuditAnomalyKind) AuditAnomaly {
	return AuditAnomaly{RealmID: e.RealmID, Seq: e.Seq, EntryID: e.ID, Kind: k}
}

// checkBounds checks the MACs of a realm's head and purge bound.
func checkBounds(c *domain.AuditChain) []AuditAnomaly {
	var found []AuditAnomaly
	strict := audit.ChainKeyID() != ""
	for _, b := range []struct {
		name      string
		seq       int64
		hash, mac string
	}{
		{audit.BoundHead, c.HeadSeq, c.HeadHash, c.HeadMAC},
		{audit.BoundPurged, c.PurgedSeq, c.PurgedHash, c.PurgedMAC},
	} {
		if b.seq == 0 && b.mac == "" {
			continue // not set yet
		}
		ok, known := audit.CheckBoundMAC(b.name, c.RealmID, b.seq, b.hash, b.mac)
		var kind AuditAnomalyKind
		switch {
		case !known:
			kind = AuditUnknownKey
		case !ok:
			kind = AuditBoundChanged
		case strict && !audit.Keyed(b.mac):
			// With a key set the sealer signs every bound again (upgradeBounds):
			// a plain one was made without the key.
			kind = AuditDowngraded
		default:
			continue
		}
		found = append(found, AuditAnomaly{RealmID: c.RealmID, Seq: b.seq, Kind: kind})
	}
	return found
}

// chainWalk checks a realm's entries one after the other, by seq.
type chainWalk struct {
	prev     string // the chain_hash the next entry links to
	purged   int64  // entries up to it are being deleted: no link to check
	strict   bool
	keyed    bool // a keyed link was seen
	last     time.Time
	lastSeq  int64
	lastHash string
}

func (w *chainWalk) next(e *domain.AuditLog) []AuditAnomaly {
	var found []AuditAnomaly
	if ok, known := audit.CheckEntryHash(e); !known {
		found = append(found, anomaly(e, AuditUnknownKey))
	} else if !ok {
		found = append(found, anomaly(e, AuditModified))
	}
	if e.Seq > w.purged {
		if ok, known := audit.CheckLinkHash(w.prev, e); !known {
			found = append(found, anomaly(e, AuditUnknownKey))
		} else if !ok {
			found = append(found, anomaly(e, AuditChainBroken))
		}
		if w.strict {
			if audit.Keyed(e.ChainHash) {
				w.keyed = true
			} else if w.keyed {
				found = append(found, anomaly(e, AuditDowngraded))
			}
		}
		w.prev = e.ChainHash // one deletion, one anomaly: the walk goes on from here
	}
	if !w.last.IsZero() && e.Timestamp.Before(w.last.Add(-auditInsertedLate)) {
		found = append(found, anomaly(e, AuditInsertedLate))
	}
	if e.Timestamp.After(w.last) {
		w.last = e.Timestamp
	}
	w.lastSeq, w.lastHash = e.Seq, e.ChainHash
	return found
}

// VerifyAll checks every realm's chain and reports what it found.
func (s *AuditIntegrityService) VerifyAll(ctx context.Context) ([]AuditVerification, error) {
	realms, err := s.d.ListRealms(ctx)
	if err != nil {
		return nil, fmt.Errorf("list realms: %w", err)
	}
	out := make([]AuditVerification, 0, len(realms))
	for _, r := range realms {
		v, err := s.VerifyRealm(ctx, r.ID)
		if err != nil {
			return out, fmt.Errorf("realm %s: %w", r.Name, err)
		}
		s.report(ctx, v.Anomalies)
		out = append(out, v)
	}
	return out, nil
}

// VerifyRealm checks a realm's whole chain: each entry against its hash,
// each link against the one before, both bounds, and that the chain ends
// at its head. A purge that moved its bound meanwhile makes it start again
// once, so that the retention is not reported as a deletion.
func (s *AuditIntegrityService) VerifyRealm(ctx context.Context, realmID string) (AuditVerification, error) {
	for attempt := 0; ; attempt++ {
		v, purgeMoved, err := s.verifyOnce(ctx, realmID)
		if err != nil || len(v.Anomalies) == 0 || !purgeMoved || attempt == 1 {
			return v, err
		}
	}
}

func (s *AuditIntegrityService) verifyOnce(ctx context.Context, realmID string) (AuditVerification, bool, error) {
	start, err := s.d.Chains.Chain(ctx, realmID)
	if err != nil {
		return AuditVerification{}, false, err
	}
	v := AuditVerification{RealmID: realmID, Anomalies: checkBounds(start)}
	w := chainWalk{purged: start.PurgedSeq, strict: audit.ChainKeyID() != ""}
	if start.PurgedSeq > 0 {
		w.prev = start.PurgedHash
	}
	end := start
	var after int64
	// The sealer goes on meanwhile: the walk follows it, a few rounds at most.
	for rounds := 0; ; {
		rows, err := s.d.Chains.Entries(ctx, realmID, after, auditVerifyPage)
		if err != nil {
			return v, false, err
		}
		for _, e := range rows {
			v.Anomalies = append(v.Anomalies, w.next(e)...)
		}
		v.Entries += len(rows)
		if len(rows) > 0 {
			after = rows[len(rows)-1].Seq
		}
		if len(rows) == auditVerifyPage {
			select {
			case <-ctx.Done():
				return v, false, ctx.Err()
			case <-time.After(auditVerifyPause):
			}
			continue
		}
		if end, err = s.d.Chains.Chain(ctx, realmID); err != nil {
			return v, false, err
		}
		if rounds++; end.HeadSeq <= after || rounds == 3 {
			break
		}
	}
	v.LastSeq = after
	switch {
	case after > end.HeadSeq:
		v.Anomalies = append(v.Anomalies, AuditAnomaly{RealmID: realmID, Seq: after, Kind: AuditBoundChanged})
	case end.HeadSeq > end.PurgedSeq && (w.lastSeq != end.HeadSeq || w.lastHash != end.HeadHash):
		v.Anomalies = append(v.Anomalies, AuditAnomaly{RealmID: realmID, Seq: end.HeadSeq, Kind: AuditTailDeleted})
	}
	return v, end.PurgedSeq != start.PurgedSeq, nil
}

// auditReportLogged: the anomalies of a realm logged one by one; the
// others are counted.
const auditReportLogged = 20

// report logs the anomalies and raises one alert per realm.
func (s *AuditIntegrityService) report(ctx context.Context, found []AuditAnomaly) {
	byRealm := map[string][]AuditAnomaly{}
	var order []string
	for _, a := range found {
		if byRealm[a.RealmID] == nil {
			order = append(order, a.RealmID)
		}
		byRealm[a.RealmID] = append(byRealm[a.RealmID], a)
	}
	for _, realmID := range order {
		list := byRealm[realmID]
		name := s.realmName(ctx, realmID)
		for _, a := range list[:min(len(list), auditReportLogged)] {
			s.d.Logger.WarnContext(ctx, "audit log: integrity anomaly", "realm", name, "seq", a.Seq, "entry_id", a.EntryID, "kind", a.Kind)
		}
		if s.d.Alerts == nil {
			continue
		}
		first := list[0]
		// The newest anomaly names the alert: a new one is told at once, an
		// old one only once a week.
		newest := slices.MaxFunc(list, func(a, b AuditAnomaly) int { return cmp.Compare(a.Seq, b.Seq) })
		s.d.Alerts.Raise(ctx, AdminAlert{
			Kind: domain.AlertAuditTampered, Realm: name, RealmID: realmID, Repeat: 7 * 24 * time.Hour,
			Key: fmt.Sprintf("%s:%d:%s", realmID, newest.Seq, newest.Kind),
			Message: i18n.M("alert.audit_tampered.text",
				"The audit log of realm {realm} shows {count} anomalies: entries deleted, changed or added outside the server. First: entry {seq} ({kind}). The list: idp audit verify --realm {realm}.",
				"realm", name, "count", len(list), "seq", first.Seq, "kind", string(first.Kind)),
			Detail: fmt.Sprintf("first anomaly: seq %d, entry %q, %s", first.Seq, first.EntryID, first.Kind),
		})
	}
}

func (s *AuditIntegrityService) realmName(ctx context.Context, realmID string) string {
	if s.d.Realms == nil {
		return realmID
	}
	r, err := s.d.Realms.GetByID(ctx, realmID)
	if err != nil {
		return realmID
	}
	return r.Name
}

// ship sends what is sealed and not sent yet, backing off while the SIEM
// fails, and raises an alert when it fails for auditSinkFailingAfter.
func (s *AuditIntegrityService) ship(ctx context.Context) {
	now := s.d.Now()
	if now.Before(s.shipRetryAt) {
		return
	}
	err := s.Ship(ctx)
	if err == nil {
		s.shipBackoff, s.shipRetryAt, s.failingSince = 0, time.Time{}, time.Time{}
		return
	}
	if ctx.Err() != nil {
		return
	}
	s.shipBackoff = min(max(2*s.shipBackoff, AuditSealInterval), auditSinkMaxBackoff)
	s.shipRetryAt = now.Add(s.shipBackoff)
	if s.failingSince.IsZero() {
		s.failingSince = now
	}
	s.d.Logger.WarnContext(ctx, "audit log: not sent to the SIEM, tried again", "retry_in", s.shipBackoff, "error", err)
	if now.Sub(s.failingSince) >= auditSinkFailingAfter && s.d.Alerts != nil {
		s.d.Alerts.Raise(ctx, AdminAlert{
			Kind: domain.AlertSIEMFailing,
			Message: i18n.M("alert.siem_failing.text",
				"The audit log has not reached the SIEM for {minutes} minutes: the collector refuses it or does not answer. The entries wait in the database and leave when it answers again.",
				"minutes", int(now.Sub(s.failingSince).Minutes())),
			Detail: err.Error(),
			Repeat: alertRepeatOutage,
		})
	}
}

// Ship sends the sealed entries not sent yet to the SIEM, each realm in seq
// order, up to auditShipRound batches. One server at a time ("ship" lock,
// held while sending); what was sent is recorded even when a later send
// fails. The error is the SIEM's.
func (s *AuditIntegrityService) Ship(ctx context.Context) error {
	var sendErr error
	_, err := s.d.Chains.Locked(ctx, "ship", func(ctx context.Context) error {
		chains, err := s.d.Chains.Chains(ctx)
		if err != nil {
			return err
		}
		// The cursors are written once, after the last send: writing one per
		// batch would hold its row (and so the sealer and the purge) while
		// the next batches are on the wire.
		batches := 0
		walk := func() error {
			for _, c := range chains {
				for c.ShippedSeq < c.HeadSeq && batches < auditShipRound {
					rows, err := s.d.Chains.Entries(ctx, c.RealmID, c.ShippedSeq, auditShipBatch)
					if err != nil {
						return err
					}
					last := c.HeadSeq // none left (the retention took them): caught up
					if len(rows) > 0 {
						batches++
						sendCtx, cancel := context.WithTimeout(ctx, auditSinkTimeout)
						sendErr = s.d.Sink.SendAudit(sendCtx, s.realmName(ctx, c.RealmID), rows)
						cancel()
						if sendErr != nil {
							return nil // keep what was sent
						}
						last = rows[len(rows)-1].Seq
					}
					c.ShippedSeq = last
				}
			}
			return nil
		}
		walkErr := walk()
		for _, c := range chains {
			if err := s.d.Chains.SetShipped(ctx, c.RealmID, c.ShippedSeq); err != nil {
				return err
			}
		}
		return walkErr
	})
	if err != nil {
		return err
	}
	return sendErr
}
