package app

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/audit"
)

func TestAuditChainKeys(t *testing.T) {
	t.Cleanup(func() { _ = audit.SetChainKeys(nil) })
	k1 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	k2 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 48)))

	t.Setenv("AUDIT_CHAIN_KEY", "")
	keys, err := AuditChainKeys()
	require.NoError(t, err)
	require.Empty(t, keys)

	t.Setenv("AUDIT_CHAIN_KEY", k1+", "+k2)
	keys, err = AuditChainKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.NotEmpty(t, audit.ChainKeyID())

	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("short")), k1 + ",,"} {
		t.Setenv("AUDIT_CHAIN_KEY", bad)
		_, err := AuditChainKeys()
		require.Error(t, err, bad)
	}
}

func TestNewAuditSink(t *testing.T) {
	t.Setenv("AUDIT_SIEM_URL", "")
	sink, err := NewAuditSink()
	require.NoError(t, err)
	require.Nil(t, sink)

	t.Setenv("AUDIT_SIEM_HEADERS", "Authorization=x")
	_, err = NewAuditSink()
	require.ErrorContains(t, err, "without AUDIT_SIEM_URL")

	t.Setenv("AUDIT_SIEM_URL", "https://collector.example:4318/v1/logs")
	sink, err = NewAuditSink()
	require.NoError(t, err)
	require.NotNil(t, sink)

	t.Setenv("AUDIT_SIEM_URL", "syslog+tcp://collector.example:601")
	_, err = NewAuditSink()
	require.Error(t, err, "headers are for OTLP only")
}
