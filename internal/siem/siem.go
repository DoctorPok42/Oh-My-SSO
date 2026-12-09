// Package siem sends the sealed audit entries to a SIEM (core.AuditSink,
// audit F-38): syslog (RFC 5424, over UDP, TCP or TLS with an optional
// client certificate) or OTLP/HTTP (JSON logs). service.AuditIntegrityService
// decides what and when; the operator sets where (AUDIT_SIEM_*).
package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

// appName: the syslog APP-NAME and the OTLP service.name.
const appName = "omsso"

// Options of Open, as the operator gives them (files are PEM).
type Options struct {
	CAFile   string // the CA of the collector; "": the system's
	CertFile string // a client certificate (mutual TLS), with KeyFile
	KeyFile  string
	// Headers: OTLP only, "key=value,key2=value2" (values URL-encoded, as
	// OTEL_EXPORTER_OTLP_HEADERS), e.g. "Authorization=Bearer%20xyz".
	Headers string
}

// Open returns the sink of rawURL:
//
//	syslog+udp://host:514   syslog+tcp://host:601   syslog+tls://host:6514
//	https://collector:4318/v1/logs (OTLP/HTTP, JSON; http:// for a local one)
func Open(rawURL string, o Options) (core.AuditSink, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("not a URL") // the error would repeat it
	}
	if u.Host == "" {
		return nil, errors.New("no host")
	}
	if u.User != nil {
		return nil, errors.New("credentials go in the headers, not in the URL")
	}
	secure := u.Scheme == "syslog+tls" || u.Scheme == "https"
	tlsConf, err := tlsConfig(o, secure)
	if err != nil {
		return nil, err
	}
	if o.Headers != "" && !strings.HasPrefix(u.Scheme, "http") {
		return nil, errors.New("headers are for OTLP (http:// or https://) only")
	}
	switch u.Scheme {
	case "syslog+udp", "syslog+tcp", "syslog+tls":
		if u.Port() == "" {
			return nil, errors.New("syslog needs a port")
		}
		host, _ := os.Hostname()
		return &syslogSink{network: strings.TrimPrefix(u.Scheme, "syslog+"), addr: u.Host, tls: tlsConf, hostname: printable(host, 255)}, nil
	case "http", "https":
		headers, err := parseHeaders(o.Headers)
		if err != nil {
			return nil, err
		}
		return newOTLPSink(u.String(), headers, tlsConf), nil
	default:
		return nil, fmt.Errorf("scheme %q: syslog+udp, syslog+tcp, syslog+tls, http or https", u.Scheme)
	}
}

func tlsConfig(o Options, secure bool) (*tls.Config, error) {
	if !secure {
		if o.CAFile != "" || o.CertFile != "" || o.KeyFile != "" {
			return nil, errors.New("certificates need syslog+tls:// or https://")
		}
		return nil, nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file: no PEM certificate in it")
		}
	}
	if (o.CertFile == "") != (o.KeyFile == "") {
		return nil, errors.New("a client certificate needs both its certificate and its key")
	}
	if o.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

func parseHeaders(s string) (map[string]string, error) {
	h := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, errors.New("headers: key=value pairs separated by commas")
		}
		v, err := url.QueryUnescape(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("headers: the value of %s is badly encoded", k)
		}
		h[k] = v
	}
	return h, nil
}

// record: an entry as the SIEM gets it. seq and the hashes let the copy
// there prove the chain kept in the database, and the other way round.
type record struct {
	ID           string                 `json:"id"`
	Realm        string                 `json:"realm"`
	RealmID      string                 `json:"realm_id"`
	Seq          int64                  `json:"seq"`
	Timestamp    time.Time              `json:"timestamp"`
	Action       string                 `json:"action"`
	ActorType    string                 `json:"actor_type"`
	UserID       string                 `json:"user_id,omitempty"`
	TargetUserID string                 `json:"target_user_id,omitempty"`
	ResourceType string                 `json:"resource_type,omitempty"`
	ResourceID   string                 `json:"resource_id,omitempty"`
	IPAddress    string                 `json:"ip_address,omitempty"`
	UserAgent    string                 `json:"user_agent,omitempty"`
	Level        string                 `json:"level"`
	Status       string                 `json:"status"`
	Details      map[string]interface{} `json:"details,omitempty"`
	EntryHash    string                 `json:"entry_hash"`
	ChainHash    string                 `json:"chain_hash"`
}

func toRecord(realm string, e *domain.AuditLog) ([]byte, error) {
	return json.Marshal(record{
		ID: e.ID, Realm: realm, RealmID: e.RealmID, Seq: e.Seq, Timestamp: e.Timestamp.UTC(), Action: e.Action,
		ActorType: string(e.ActorType), UserID: e.UserID, TargetUserID: e.TargetUserID, ResourceType: e.ResourceType,
		ResourceID: e.ResourceID, IPAddress: e.IPAddress, UserAgent: e.UserAgent, Level: string(e.Level),
		Status: string(e.Status), Details: e.Details, EntryHash: e.EntryHash, ChainHash: e.ChainHash,
	})
}

// syslogSink: RFC 5424, octet counting over TCP and TLS (RFC 6587, 5425),
// one datagram per entry over UDP (RFC 5426).
type syslogSink struct {
	network  string // udp, tcp, tls
	addr     string
	tls      *tls.Config
	hostname string
}

// facilityAuthpriv: where authentication and security messages go.
const facilityAuthpriv = 10

// maxDatagram: the largest UDP payload (IPv4).
const maxDatagram = 65507

// SendAudit opens a connection for each batch (one every few seconds at
// most): no connection the collector closed long ago is written to.
// shortcut: plain syslog has no acknowledgement, so a collector that dies
// after TCP took the bytes loses them; use OTLP when every entry matters.
func (s *syslogSink) SendAudit(ctx context.Context, realm string, entries []*domain.AuditLog) error {
	var (
		conn net.Conn
		err  error
	)
	switch s.network {
	case "tls":
		d := &tls.Dialer{Config: s.tls}
		conn, err = d.DialContext(ctx, "tcp", s.addr)
	default:
		var d net.Dialer
		conn, err = d.DialContext(ctx, s.network, s.addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	var buf bytes.Buffer
	for _, e := range entries {
		msg, err := s.format(realm, e)
		if err != nil {
			return err
		}
		if s.network == "udp" {
			// shortcut: a larger entry is cut (most collectors take 8 KiB
			// anyway); send it over TCP or OTLP to keep it whole.
			if _, err := conn.Write(msg[:min(len(msg), maxDatagram)]); err != nil {
				return err
			}
			continue
		}
		buf.WriteString(strconv.Itoa(len(msg)))
		buf.WriteByte(' ')
		buf.Write(msg)
	}
	if s.network == "udp" {
		return nil
	}
	_, err = conn.Write(buf.Bytes())
	return err
}

// format: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG, the
// entry as JSON in MSG (no structured data: its ids need an IANA number).
func (s *syslogSink) format(realm string, e *domain.AuditLog) ([]byte, error) {
	body, err := toRecord(realm, e)
	if err != nil {
		return nil, err
	}
	host := s.hostname
	if host == "" {
		host = "-"
	}
	head := fmt.Sprintf("<%d>1 %s %s %s - %s - ", facilityAuthpriv*8+syslogSeverity(e.Level),
		e.Timestamp.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), host, appName, printable(e.Action, 32))
	return append([]byte(head), body...), nil
}

func syslogSeverity(l domain.AuditLogLevel) int {
	switch l {
	case domain.AuditLogCritical:
		return 2
	case domain.AuditLogError:
		return 3
	case domain.AuditLogWarning, domain.AuditLogSuspicious:
		return 4
	case domain.AuditLogDebug:
		return 7
	default:
		return 6 // informational
	}
}

// printable: RFC 5424 header fields are printable US-ASCII, no space.
func printable(s string, limit int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < limit; i++ {
		if c := s[i]; c > 32 && c < 127 {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// otlpSink: OTLP/HTTP with JSON (ExportLogsServiceRequest), one request
// per batch. A 2xx is the collector's acknowledgement.
type otlpSink struct {
	url     string
	headers map[string]string
	client  *http.Client
	host    string
}

func newOTLPSink(target string, headers map[string]string, tlsConf *tls.Config) *otlpSink {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = tlsConf
	host, _ := os.Hostname()
	return &otlpSink{url: target, headers: headers, host: host, client: &http.Client{
		Transport: t,
		// Never a redirect: the entries and the headers stay with the
		// collector the operator named.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type otlpValue struct {
	StringValue string `json:"stringValue,omitempty"`
	IntValue    string `json:"intValue,omitempty"` // int64 as a string, as OTLP/JSON wants
}

type otlpAttr struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpRecord struct {
	TimeUnixNano         string     `json:"timeUnixNano"`
	ObservedTimeUnixNano string     `json:"observedTimeUnixNano"`
	SeverityNumber       int        `json:"severityNumber"`
	SeverityText         string     `json:"severityText"`
	Body                 otlpValue  `json:"body"`
	Attributes           []otlpAttr `json:"attributes"`
}

func (s *otlpSink) SendAudit(ctx context.Context, realm string, entries []*domain.AuditLog) error {
	now := strconv.FormatInt(time.Now().UnixNano(), 10)
	records := make([]otlpRecord, 0, len(entries))
	for _, e := range entries {
		body, err := toRecord(realm, e)
		if err != nil {
			return err
		}
		num, text := otlpSeverity(e.Level)
		records = append(records, otlpRecord{
			TimeUnixNano: strconv.FormatInt(e.Timestamp.UnixNano(), 10), ObservedTimeUnixNano: now,
			SeverityNumber: num, SeverityText: text, Body: otlpValue{StringValue: string(body)},
			Attributes: []otlpAttr{
				{Key: "omsso.realm", Value: otlpValue{StringValue: realm}},
				{Key: "omsso.audit.action", Value: otlpValue{StringValue: e.Action}},
				{Key: "omsso.audit.status", Value: otlpValue{StringValue: string(e.Status)}},
				{Key: "omsso.audit.id", Value: otlpValue{StringValue: e.ID}},
				{Key: "omsso.audit.seq", Value: otlpValue{IntValue: strconv.FormatInt(e.Seq, 10)}},
			},
		})
	}
	resource := []otlpAttr{{Key: "service.name", Value: otlpValue{StringValue: appName}}}
	if s.host != "" {
		resource = append(resource, otlpAttr{Key: "host.name", Value: otlpValue{StringValue: s.host}})
	}
	payload, err := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": resource},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": appName + ".audit"}, "logRecords": records}},
	}}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = ue.Err // without the URL
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // reuse the connection
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the collector answered HTTP %d", resp.StatusCode)
	}
	return nil
}

func otlpSeverity(l domain.AuditLogLevel) (int, string) {
	switch l {
	case domain.AuditLogCritical:
		return 21, "FATAL"
	case domain.AuditLogError:
		return 17, "ERROR"
	case domain.AuditLogWarning, domain.AuditLogSuspicious:
		return 13, "WARN"
	case domain.AuditLogDebug:
		return 5, "DEBUG"
	default:
		return 9, "INFO"
	}
}
