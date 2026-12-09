package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// Integrity of the audit log (audit F-38).
//
// Each entry carries two hashes:
//   - entry_hash covers the whole entry. It is computed when the entry is
//     written, in memory (no query), and again by a GDPR erasure, which
//     clears personal data on purpose.
//   - chain_hash links the entry to the previous one of its realm: it covers
//     the previous chain_hash, the entry's seq, the fields an erasure never
//     changes, and whether entry_hash is keyed. The sealer sets it in the
//     background (service.AuditIntegrityService), so a sign-in never waits.
//
// The last link of each realm (the head) and the bound of the retention
// purge are kept in audit_chains with a MAC: deleting the last entries, or
// passing a deletion off as the retention, shows.
//
// With AUDIT_CHAIN_KEY set, every hash is an HMAC-SHA256 under a key kept
// out of the database: whoever can only write to the database cannot make
// one. Without it they are plain SHA-256, which shows an accidental or naive
// change, not one made by someone who computes the hashes again: the copy
// sent to the SIEM is then the proof.
//
// A hash names its key: "sha256:<hex>" or "hmac-<key id>:<hex>".

// MinChainKeyBytes: the shortest key accepted (HMAC-SHA256: 256 bits).
const MinChainKeyBytes = 32

const (
	plainPrefix = "sha256:"
	keyedPrefix = "hmac-"
)

type chainKey struct {
	id     string
	secret []byte
}

type keyring struct {
	current *chainKey // nil: no key, plain SHA-256
	byID    map[string][]byte
}

var ring atomic.Pointer[keyring]

func init() { ring.Store(&keyring{}) }

// SetChainKeys sets the keys of AUDIT_CHAIN_KEY: the first one signs, the
// others (older ones, during a rotation) only verify. None: plain SHA-256.
func SetChainKeys(keys [][]byte) error {
	r := &keyring{byID: map[string][]byte{}}
	for i, k := range keys {
		if len(k) < MinChainKeyBytes {
			return fmt.Errorf("key %d is %d bytes long, at least %d are needed", i+1, len(k), MinChainKeyBytes)
		}
		id := chainKeyID(k)
		r.byID[id] = k
		if i == 0 {
			r.current = &chainKey{id: id, secret: k}
		}
	}
	ring.Store(r)
	return nil
}

// ChainKeyID is the id of the key that signs ("" without one).
func ChainKeyID() string {
	if c := ring.Load().current; c != nil {
		return c.id
	}
	return ""
}

// chainKeyID names a key without telling anything about it.
func chainKeyID(k []byte) string {
	s := sha256.Sum256(append([]byte("omsso audit chain key\x00"), k...))
	return hex.EncodeToString(s[:4])
}

// Keyed reports whether h was made with a key.
func Keyed(h string) bool { return strings.HasPrefix(h, keyedPrefix) }

func sum(k *chainKey, data []byte) string {
	if k == nil {
		s := sha256.Sum256(data)
		return plainPrefix + hex.EncodeToString(s[:])
	}
	m := hmac.New(sha256.New, k.secret)
	m.Write(data)
	return keyedPrefix + k.id + ":" + hex.EncodeToString(m.Sum(nil))
}

// keyOf is the key h names. known=false: a key that is not set here.
func keyOf(h string) (k *chainKey, known bool) {
	if strings.HasPrefix(h, plainPrefix) {
		return nil, true
	}
	rest, ok := strings.CutPrefix(h, keyedPrefix)
	if !ok {
		return nil, false
	}
	id, _, _ := strings.Cut(rest, ":")
	secret, ok := ring.Load().byID[id]
	if !ok {
		return nil, false
	}
	return &chainKey{id: id, secret: secret}, true
}

// check reports whether h is the hash of data under the key h names.
// known=false: h names a key that is not set here (or is not a hash).
func check(h string, data []byte) (ok, known bool) {
	k, known := keyOf(h)
	if !known {
		return false, false
	}
	return hmac.Equal([]byte(h), []byte(sum(k, data))), true
}

// EntryHash is the entry_hash of e, under the current key.
func EntryHash(e *domain.AuditLog) string { return sum(ring.Load().current, entryData(e)) }

// CheckEntryHash reports whether e.EntryHash is the hash of e as it is.
func CheckEntryHash(e *domain.AuditLog) (ok, known bool) { return check(e.EntryHash, entryData(e)) }

// ResignEntry is the entry_hash of e after a legitimate change (a GDPR
// erasure), under the key of the hash it had (was). Only for a was that
// CheckEntryHash found valid: an entry already tampered with must stay so.
func ResignEntry(e *domain.AuditLog, was string) string {
	k, _ := keyOf(was)
	return sum(k, entryData(e))
}

// LinkHash is the chain_hash of e at seq after prev, the chain_hash of the
// previous entry of its realm ("" for the first), under the current key.
func LinkHash(prev string, seq int64, e *domain.AuditLog) string {
	return sum(ring.Load().current, linkData(prev, seq, e))
}

// CheckLinkHash reports whether e.ChainHash is LinkHash(prev, e.Seq, e).
func CheckLinkHash(prev string, e *domain.AuditLog) (ok, known bool) {
	return check(e.ChainHash, linkData(prev, e.Seq, e))
}

// The bounds kept in audit_chains.
const (
	BoundHead   = "head"
	BoundPurged = "purged"
)

// BoundMAC is the MAC of a realm's bound (BoundHead, BoundPurged): the
// entry at seq whose chain_hash is hash.
func BoundMAC(bound, realmID string, seq int64, hash string) string {
	return sum(ring.Load().current, boundData(bound, realmID, seq, hash))
}

// CheckBoundMAC reports whether mac is BoundMAC(bound, realmID, seq, hash).
func CheckBoundMAC(bound, realmID string, seq int64, hash, mac string) (ok, known bool) {
	return check(mac, boundData(bound, realmID, seq, hash))
}

func boundData(bound, realmID string, seq int64, hash string) []byte {
	return marshal("bound", bound, realmID, seq, hash)
}

// entryData: every field, as read back from the database.
func entryData(e *domain.AuditLog) []byte {
	return marshal("entry", e.ID, e.RealmID, stamp(e.Timestamp), e.UserID, string(e.ActorType), e.TargetUserID,
		e.Action, e.ResourceType, e.ResourceID, e.IPAddress, e.UserAgent, string(e.Level), string(e.Status),
		CanonicalDetails(e.Details))
}

// linkData: the fields an erasure never changes (it clears the address,
// the user agent and names in details), and whether entry_hash is keyed:
// replacing a keyed entry_hash with a plain one breaks the link.
func linkData(prev string, seq int64, e *domain.AuditLog) []byte {
	return marshal("link", prev, seq, e.ID, e.RealmID, stamp(e.Timestamp), e.UserID, string(e.ActorType),
		e.TargetUserID, e.Action, e.ResourceType, e.ResourceID, string(e.Level), string(e.Status), Keyed(e.EntryHash))
}

// marshal: a JSON array, so that no field can run into the next one.
func marshal(parts ...any) []byte {
	b, err := json.Marshal(parts)
	if err != nil {
		panic(err) // strings, numbers and RawMessage only
	}
	return b
}

// stamp: the database keeps microseconds (Postgres timestamptz).
func stamp(t time.Time) string { return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) }

// CanonicalDetails is details as JSON once read back from the database:
// numbers become float64 and the keys are sorted, as encoding/json gives
// them. nil stays null.
func CanonicalDetails(details map[string]interface{}) json.RawMessage {
	if details == nil {
		return json.RawMessage("null")
	}
	b, err := json.Marshal(details)
	if err != nil {
		return json.RawMessage("null") // the insert fails on it too
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return json.RawMessage("null")
	}
	if b, err = json.Marshal(v); err != nil {
		return json.RawMessage("null")
	}
	return b
}
