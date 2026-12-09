package app

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/logging"
	"sso.internal/sso/internal/siem"
)

// AuditChainKeys reads the keys that sign the integrity of the audit log
// (audit F-38):
//
//	AUDIT_CHAIN_KEY=<base64>[,<base64>...]   32 bytes or more each: openssl rand -base64 32
//
// The first signs, the others only verify: to rotate, put the new key in
// front on every server first as the second one, then as the first one,
// and drop the old one once the retention deleted what it signed. Unset:
// plain SHA-256, which shows a change only to whoever does not compute the
// hashes again (the SIEM copy is then the proof).
func AuditChainKeys() ([][]byte, error) {
	v := strings.TrimSpace(os.Getenv("AUDIT_CHAIN_KEY"))
	if v == "" {
		return nil, nil
	}
	var keys [][]byte
	for i, raw := range strings.Split(v, ",") {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("AUDIT_CHAIN_KEY: key %d is not base64", i+1)
		}
		keys = append(keys, k)
	}
	if err := audit.SetChainKeys(keys); err != nil { // checks the length
		return nil, fmt.Errorf("AUDIT_CHAIN_KEY: %w", err)
	}
	return keys, nil
}

var configureAuditChain sync.Once

// ConfigureAuditChain sets AUDIT_CHAIN_KEY for the entries this process
// writes and checks. entClientOn calls it: every binary that writes the
// audit log opens the database there.
func ConfigureAuditChain() {
	configureAuditChain.Do(func() {
		keys, err := AuditChainKeys()
		if err != nil {
			logging.Fatal("audit log: invalid key", "error", err)
		}
		if len(keys) == 0 {
			if os.Getenv("APP_ENV") == "production" {
				slog.Warn("audit log: AUDIT_CHAIN_KEY is not set: the integrity chain uses plain SHA-256, which someone who can write to the database can compute again")
			}
			return
		}
		slog.Info("audit log: integrity chain signed", "key_id", audit.ChainKeyID(), "keys", len(keys))
	})
}

// NewAuditSink reads the SIEM the audit log is sent to (nil: none):
//
//	AUDIT_SIEM_URL=syslog+tls://siem.internal:6514     or syslog+tcp://, syslog+udp://,
//	                                                   https://collector:4318/v1/logs (OTLP/HTTP)
//	AUDIT_SIEM_CA_FILE=/etc/omsso/siem-ca.pem          TLS: the collector's CA (default: the system's)
//	AUDIT_SIEM_CERT_FILE / AUDIT_SIEM_KEY_FILE         TLS: a client certificate and its key
//	AUDIT_SIEM_HEADERS=Authorization=Bearer%20xyz      OTLP only, comma separated, values URL-encoded
func NewAuditSink() (core.AuditSink, error) {
	u := os.Getenv("AUDIT_SIEM_URL")
	if u == "" {
		for _, name := range []string{"AUDIT_SIEM_CA_FILE", "AUDIT_SIEM_CERT_FILE", "AUDIT_SIEM_KEY_FILE", "AUDIT_SIEM_HEADERS"} {
			if os.Getenv(name) != "" {
				return nil, errors.New(name + " is set without AUDIT_SIEM_URL")
			}
		}
		return nil, nil
	}
	sink, err := siem.Open(u, siem.Options{
		CAFile: os.Getenv("AUDIT_SIEM_CA_FILE"), CertFile: os.Getenv("AUDIT_SIEM_CERT_FILE"),
		KeyFile: os.Getenv("AUDIT_SIEM_KEY_FILE"), Headers: os.Getenv("AUDIT_SIEM_HEADERS"),
	})
	if err != nil {
		return nil, fmt.Errorf("AUDIT_SIEM_URL: %w", err)
	}
	return sink, nil
}

// AuditSink is NewAuditSink, stopping the server when it is wrong.
func AuditSink() core.AuditSink {
	sink, err := NewAuditSink()
	if err != nil {
		logging.Fatal("audit log: invalid SIEM settings", "error", err)
	}
	if sink != nil {
		slog.Info("audit log: sent to the SIEM", "scheme", strings.SplitN(os.Getenv("AUDIT_SIEM_URL"), ":", 2)[0])
	}
	return sink
}
