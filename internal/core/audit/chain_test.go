package audit_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
)

func useKeys(t *testing.T, keys ...[]byte) {
	t.Helper()
	require.NoError(t, audit.SetChainKeys(keys))
	t.Cleanup(func() { _ = audit.SetChainKeys(nil) })
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func sampleEntry() *domain.AuditLog {
	return &domain.AuditLog{
		ID: "e1", RealmID: "r1", UserID: "admin", ActorType: domain.AuditActorAdmin, TargetUserID: "alice",
		Action: "user.updated", ResourceType: "User", ResourceID: "alice",
		Timestamp: time.Date(2026, 12, 8, 10, 0, 0, 123456789, time.FixedZone("x", 3600)),
		IPAddress: "203.0.113.7", UserAgent: "curl", Level: domain.AuditLogInfo, Status: domain.AuditLogSuccess,
		Details: map[string]interface{}{"count": 3, "big": int64(1) << 60, "names": []string{"b", "a"}, "nested": map[string]any{"z": 1.5, "a": nil}},
	}
}

// fromDatabase is e as read back: details through JSON (numbers become
// float64), the time in microseconds and another zone.
func fromDatabase(t *testing.T, e *domain.AuditLog) *domain.AuditLog {
	t.Helper()
	c := *e
	b, err := json.Marshal(e.Details)
	require.NoError(t, err)
	c.Details = nil
	require.NoError(t, json.Unmarshal(b, &c.Details))
	c.Timestamp = e.Timestamp.Truncate(time.Microsecond).In(time.Local)
	return &c
}

func TestEntryHash_SameOnceReadBack(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		if keyed {
			useKeys(t, key(1))
		}
		e := sampleEntry()
		e.EntryHash = audit.EntryHash(e)
		require.Equal(t, keyed, audit.Keyed(e.EntryHash))
		ok, known := audit.CheckEntryHash(fromDatabase(t, e))
		require.True(t, known)
		require.True(t, ok, "keyed=%v", keyed)
	}
}

func TestEntryHash_ShowsAnyChange(t *testing.T) {
	useKeys(t, key(1))
	changes := map[string]func(e *domain.AuditLog){
		"action":    func(e *domain.AuditLog) { e.Action = "user.deleted" },
		"actor":     func(e *domain.AuditLog) { e.UserID = "someone" },
		"ip":        func(e *domain.AuditLog) { e.IPAddress = "" },
		"details":   func(e *domain.AuditLog) { e.Details["count"] = 4 },
		"time":      func(e *domain.AuditLog) { e.Timestamp = e.Timestamp.Add(time.Second) },
		"no detail": func(e *domain.AuditLog) { e.Details = nil },
	}
	for name, change := range changes {
		e := sampleEntry()
		e.EntryHash = audit.EntryHash(e)
		change(e)
		ok, known := audit.CheckEntryHash(e)
		require.True(t, known, name)
		require.False(t, ok, name)
	}
}

func TestEntryHash_KeyOutOfTheDatabase(t *testing.T) {
	useKeys(t, key(1))
	e := sampleEntry()
	e.EntryHash = audit.EntryHash(e)

	// Another key (a forger's) gives another hash, which is not known here.
	useKeys(t, key(2))
	forged := sampleEntry()
	forged.EntryHash = audit.EntryHash(forged)
	useKeys(t, key(1))
	ok, known := audit.CheckEntryHash(forged)
	require.False(t, ok)
	require.False(t, known)

	// A plain hash in its place verifies alone, but the link sees the swap.
	plain := *e
	plain.EntryHash = "sha256:" + strings.Repeat("0", 64)
	require.NotEqual(t, audit.LinkHash("", 1, e), audit.LinkHash("", 1, &plain))
}

func TestChainKeys_RotationKeepsOldEntriesValid(t *testing.T) {
	useKeys(t, key(1))
	e := sampleEntry()
	e.EntryHash = audit.EntryHash(e)
	old := audit.ChainKeyID()

	useKeys(t, key(2), key(1)) // the new key signs, the old one verifies
	require.NotEqual(t, old, audit.ChainKeyID())
	ok, known := audit.CheckEntryHash(e)
	require.True(t, known)
	require.True(t, ok)

	useKeys(t, key(2)) // the old key dropped: its entries cannot be checked
	_, known = audit.CheckEntryHash(e)
	require.False(t, known)
}

func TestSetChainKeys_RefusesShortKey(t *testing.T) {
	require.Error(t, audit.SetChainKeys([][]byte{[]byte("too short")}))
}

func TestResignEntry_AfterErasureKeepsKeyAndLink(t *testing.T) {
	useKeys(t, key(1))
	e := sampleEntry()
	e.EntryHash = audit.EntryHash(e)
	e.Seq = 7
	e.ChainHash = audit.LinkHash("prev", 7, e)

	useKeys(t, key(2), key(1))
	erased := *e
	erased.IPAddress, erased.UserAgent, erased.Details = "", "", map[string]interface{}{"count": 3}
	erased.EntryHash = audit.ResignEntry(&erased, e.EntryHash)
	require.True(t, strings.HasPrefix(erased.EntryHash, e.EntryHash[:len("hmac-")+8]), "same key as before")
	ok, _ := audit.CheckEntryHash(&erased)
	require.True(t, ok)
	ok, _ = audit.CheckLinkHash("prev", &erased)
	require.True(t, ok, "an erasure leaves the chain whole")
}

func TestLinkHash_ShowsDeletionAndCoreChange(t *testing.T) {
	useKeys(t, key(1))
	a, b := sampleEntry(), sampleEntry()
	b.ID = "e2"
	a.EntryHash, b.EntryHash = audit.EntryHash(a), audit.EntryHash(b)
	a.Seq, b.Seq = 1, 2
	a.ChainHash = audit.LinkHash("", 1, a)
	b.ChainHash = audit.LinkHash(a.ChainHash, 2, b)

	ok, _ := audit.CheckLinkHash(a.ChainHash, b)
	require.True(t, ok)
	ok, _ = audit.CheckLinkHash("", b) // a deleted: b no longer follows
	require.False(t, ok)
	b.Action = "user.deleted"
	ok, _ = audit.CheckLinkHash(a.ChainHash, b)
	require.False(t, ok)
}

func TestBoundMAC(t *testing.T) {
	useKeys(t, key(1))
	mac := audit.BoundMAC(audit.BoundHead, "r1", 9, "h9")
	ok, known := audit.CheckBoundMAC(audit.BoundHead, "r1", 9, "h9", mac)
	require.True(t, ok && known)
	ok, _ = audit.CheckBoundMAC(audit.BoundHead, "r1", 8, "h8", mac) // rewound
	require.False(t, ok)
	ok, _ = audit.CheckBoundMAC(audit.BoundPurged, "r1", 9, "h9", mac)
	require.False(t, ok)
}
