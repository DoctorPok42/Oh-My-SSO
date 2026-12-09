package siem_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/siem"
)

func entries() []*domain.AuditLog {
	at := time.Date(2026, 12, 8, 10, 0, 0, 123456000, time.UTC)
	return []*domain.AuditLog{
		{ID: "a1", RealmID: "r1", Seq: 7, Timestamp: at, Action: "auth.login_failed", ActorType: domain.AuditActorAnonymous,
			Level: domain.AuditLogSuspicious, Status: domain.AuditLogFailure, IPAddress: "203.0.113.7",
			Details: map[string]interface{}{"username": "alice"}, EntryHash: "hmac-1:aa", ChainHash: "hmac-1:bb"},
		{ID: "a2", RealmID: "r1", Seq: 8, Timestamp: at, Action: "user.updated", ActorType: domain.AuditActorAdmin,
			Level: domain.AuditLogInfo, Status: domain.AuditLogSuccess},
	}
}

// splitMessage: the JSON after "<PRI>1 TS HOST APP - MSGID - ".
func splitMessage(t *testing.T, msg string) (head []string, body map[string]any) {
	t.Helper()
	parts := strings.SplitN(msg, " ", 8)
	require.Len(t, parts, 8, msg)
	require.NoError(t, json.Unmarshal([]byte(parts[7]), &body))
	return parts[:7], body
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	sink, err := siem.Open("syslog+udp://"+pc.LocalAddr().String(), siem.Options{})
	require.NoError(t, err)
	require.NoError(t, sink.SendAudit(context.Background(), "acme", entries()))

	buf := make([]byte, 65536)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	head, body := splitMessage(t, string(buf[:n]))
	require.Equal(t, "<84>1", head[0], "authpriv (10) × 8 + warning (4)")
	require.Equal(t, "2026-12-08T10:00:00.123456Z", head[1])
	require.Equal(t, "omsso", head[3])
	require.Equal(t, "auth.login_failed", head[5])
	require.Equal(t, "acme", body["realm"])
	require.EqualValues(t, 7, body["seq"])
	require.Equal(t, "hmac-1:bb", body["chain_hash"])
}

// readFrames reads n octet-counted frames (RFC 6587). It returns the error
// instead of failing: it runs in the collectors' goroutines, where
// require (t.FailNow) must not be called.
func readFrames(conn net.Conn, n int) ([]string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	var out []string
	for range n {
		size, err := r.ReadString(' ')
		if err != nil {
			return out, err
		}
		l, err := strconv.Atoi(strings.TrimSpace(size))
		if err != nil {
			return out, err
		}
		msg := make([]byte, l)
		if _, err = io.ReadFull(r, msg); err != nil {
			return out, err
		}
		out = append(out, string(msg))
	}
	return out, nil
}

// received: what a collector goroutine hands to the test.
type received struct {
	frames []string
	peer   string // the client certificate's name (TLS)
	err    error
}

func TestSyslogTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	sink, err := siem.Open("syslog+tcp://"+ln.Addr().String(), siem.Options{})
	require.NoError(t, err)
	got := make(chan received, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- received{err: err}
			return
		}
		defer conn.Close()
		var r received
		r.frames, r.err = readFrames(conn, 2)
		got <- r
	}()
	require.NoError(t, sink.SendAudit(context.Background(), "acme", entries()))
	r := <-got
	require.NoError(t, r.err)
	_, body := splitMessage(t, r.frames[1])
	require.Equal(t, "a2", body["id"])
}

// pki: a CA, a server certificate for 127.0.0.1 and a client certificate,
// written as PEM files.
type pki struct {
	dir                       string
	caFile, certFile, keyFile string
	server                    tls.Certificate
	pool                      *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir(), pool: x509.NewCertPool()}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, _ := x509.ParseCertificate(caDER)
	p.pool.AddCert(ca)
	issue := func(serial int64, ext x509.ExtKeyUsage, ip bool) ([]byte, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			ExtKeyUsage: []x509.ExtKeyUsage{ext}, KeyUsage: x509.KeyUsageDigitalSignature,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		if ip {
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		require.NoError(t, err)
		return der, key
	}
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(p.dir, name)
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
		return path
	}
	p.caFile = write("ca.pem", "CERTIFICATE", caDER)
	srvDER, srvKey := issue(2, x509.ExtKeyUsageServerAuth, true)
	p.server = tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
	cliDER, cliKey := issue(3, x509.ExtKeyUsageClientAuth, false)
	p.certFile = write("client.pem", "CERTIFICATE", cliDER)
	keyDER, _ := x509.MarshalECPrivateKey(cliKey)
	p.keyFile = write("client.key", "EC PRIVATE KEY", keyDER)
	return p
}

func TestSyslogTLS_ClientCertificate(t *testing.T) {
	p := newPKI(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{p.server}, ClientCAs: p.pool, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer ln.Close()
	got := make(chan received, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tc := conn.(*tls.Conn)
			if tc.Handshake() != nil {
				conn.Close()
				got <- received{}
				continue
			}
			r := received{peer: tc.ConnectionState().PeerCertificates[0].Subject.CommonName}
			r.frames, r.err = readFrames(conn, 2)
			conn.Close()
			got <- r
		}
	}()

	sink, err := siem.Open("syslog+tls://"+ln.Addr().String(), siem.Options{CAFile: p.caFile, CertFile: p.certFile, KeyFile: p.keyFile})
	require.NoError(t, err)
	require.NoError(t, sink.SendAudit(context.Background(), "acme", entries()))
	r := <-got
	require.NoError(t, r.err)
	require.Equal(t, "leaf", r.peer, "the client certificate was presented")
	require.Len(t, r.frames, 2)

	// Without the client certificate, the collector refuses it.
	bare, err := siem.Open("syslog+tls://"+ln.Addr().String(), siem.Options{CAFile: p.caFile})
	require.NoError(t, err)
	err = bare.SendAudit(context.Background(), "acme", entries())
	if err == nil { // TLS 1.3: the refusal comes after the client's first write
		require.Empty(t, (<-got).frames)
	}

	// A collector the CA did not sign is not trusted.
	untrusted, err := siem.Open("syslog+tls://"+ln.Addr().String(), siem.Options{})
	require.NoError(t, err)
	require.Error(t, untrusted.SendAudit(context.Background(), "acme", entries()))
}

func TestOTLP(t *testing.T) {
	var req struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []struct {
					Key   string
					Value map[string]any
				}
			}
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano   string
					SeverityNumber int
					Body           struct{ StringValue string }
				}
			}
		}
	}
	status := http.StatusOK
	var auth, contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, contentType = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		w.WriteHeader(status)
	}))
	defer srv.Close()

	sink, err := siem.Open(srv.URL+"/v1/logs", siem.Options{Headers: "Authorization=Bearer%20s3cret, X-Scope=audit"})
	require.NoError(t, err)
	require.NoError(t, sink.SendAudit(context.Background(), "acme", entries()))
	require.Equal(t, "Bearer s3cret", auth)
	require.Equal(t, "application/json", contentType)
	recs := req.ResourceLogs[0].ScopeLogs[0].LogRecords
	require.Len(t, recs, 2)
	require.Equal(t, 13, recs[0].SeverityNumber, "suspicious is WARN")
	require.Equal(t, strconv.FormatInt(entries()[0].Timestamp.UnixNano(), 10), recs[0].TimeUnixNano)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(recs[0].Body.StringValue), &body))
	require.Equal(t, "hmac-1:aa", body["entry_hash"])

	status = http.StatusServiceUnavailable
	err = sink.SendAudit(context.Background(), "acme", entries())
	require.ErrorContains(t, err, "HTTP 503")
	require.NotContains(t, err.Error(), srv.URL)
}

func TestOpen_Refuses(t *testing.T) {
	p := newPKI(t)
	for name, c := range map[string]struct {
		url string
		o   siem.Options
	}{
		"scheme":             {"ftp://h:1", siem.Options{}},
		"no port":            {"syslog+tcp://h", siem.Options{}},
		"credentials in url": {"https://user:pw@h/v1/logs", siem.Options{}},
		"headers on syslog":  {"syslog+tcp://h:1", siem.Options{Headers: "a=b"}},
		"certs without tls":  {"syslog+tcp://h:1", siem.Options{CAFile: p.caFile}},
		"cert without key":   {"syslog+tls://h:1", siem.Options{CertFile: p.certFile}},
		"missing ca":         {"https://h/v1/logs", siem.Options{CAFile: filepath.Join(p.dir, "none.pem")}},
		"bad header":         {"https://h/v1/logs", siem.Options{Headers: "novalue"}},
	} {
		_, err := siem.Open(c.url, c.o)
		require.Error(t, err, name)
	}
}
