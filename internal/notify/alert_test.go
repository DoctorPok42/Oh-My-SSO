package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"sso.internal/sso/internal/core/domain"
)

func testAlert() domain.AdminAlertMessage {
	return domain.AdminAlertMessage{
		Kind: domain.AlertPurgeFailed, Title: "Purge failed", Text: "The hourly purge failed.",
		Detail: "realm acme: audit log: timeout", OccurredAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), Lang: "en",
	}
}

func TestPostAlertSignsTheBody(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 5, 0, time.UTC)
	var got struct {
		body []byte
		sig  string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.body, _ = io.ReadAll(r.Body)
		got.sig = r.Header.Get(SignatureHeader)
	}))
	defer srv.Close()

	a := &AlertSender{HTTP: srv.Client(), Now: func() time.Time { return at }}
	if err := a.PostAlert(context.Background(), srv.URL, domain.WebhookFormatJSON, []byte("s3cret"), testAlert()); err != nil {
		t.Fatal(err)
	}
	if want := Signature([]byte("s3cret"), at, got.body); got.sig != want || !strings.HasPrefix(got.sig, "t=1796724005,v1=") {
		t.Fatalf("signature %q, want %q", got.sig, want)
	}
	var m map[string]any
	if err := json.Unmarshal(got.body, &m); err != nil {
		t.Fatal(err)
	}
	if m["type"] != "purge_failed" || m["text"] != "The hourly purge failed." || m["lang"] != nil {
		t.Fatalf("body %s", got.body)
	}
}

func TestPostAlertRetries(t *testing.T) {
	for _, tc := range []struct {
		status   int
		attempts int
	}{{http.StatusServiceUnavailable, webhookAttempts}, {http.StatusNotFound, 1}, {http.StatusTooManyRequests, webhookAttempts}} {
		var mu sync.Mutex
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls++
			mu.Unlock()
			w.WriteHeader(tc.status)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := (&AlertSender{HTTP: srv.Client()}).PostAlert(ctx, srv.URL, domain.WebhookFormatJSON, nil, testAlert())
		cancel()
		srv.Close()
		if err == nil || calls != tc.attempts {
			t.Errorf("status %d: %d calls (want %d), error %v", tc.status, calls, tc.attempts, err)
		}
	}
}

func TestPostAlertToDiscord(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	m := testAlert()
	m.Lang = "fr"
	if err := (&AlertSender{HTTP: srv.Client()}).PostAlert(context.Background(), srv.URL, domain.WebhookFormatDiscord, nil, m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"embeds":[{"title":"Purge failed","description":"The hourly purge failed."`, "Ce que le serveur a constaté", "realm acme: audit log: timeout"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q: %s", want, body)
		}
	}

	// No answer: the error, which is logged, does not tell the token.
	srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := (&AlertSender{HTTP: srv.Client()}).PostAlert(ctx, srv.URL+"/s3cr3tT0ken", domain.WebhookFormatDiscord, nil, m)
	if err == nil || strings.Contains(err.Error(), "s3cr3tT0ken") {
		t.Errorf("error %v", err)
	}
}

// The colour of an alert follows its type, and the realm's image comes with it.
func TestPostAlertColourAndImage(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}))
	defer srv.Close()
	post := func(kind domain.AdminAlertKind, image string) string {
		m := testAlert()
		m.Kind, m.ImageURL = kind, image
		if err := (&AlertSender{HTTP: srv.Client()}).PostAlert(context.Background(), srv.URL, domain.WebhookFormatDiscord, nil, m); err != nil {
			t.Fatal(err)
		}
		return body
	}
	if b := post(domain.AlertSAMLCertificateExpiring, ""); !strings.Contains(b, `"color":15774258`) || strings.Contains(b, "avatar_url") { // orange, no image
		t.Errorf("a certificate about to expire: %s", b)
	}
	if b := post(domain.AlertKMSUnreachable, "https://acme.example/logo.png"); !strings.Contains(b, `"color":14300988`) || !strings.Contains(b, `"avatar_url":"https://acme.example/logo.png"`) { // red
		t.Errorf("a key manager down: %s", b)
	}
}

type flakySender struct{ err error }

func (f *flakySender) Send(context.Context, string, Template, Data) error { return f.err }

func TestWatchFailures(t *testing.T) {
	inner := &flakySender{}
	var raised []int
	s := WatchFailures(inner, 3, func(_ context.Context, n int, _ error) { raised = append(raised, n) })
	ctx := context.Background()
	send := func(err error) { inner.err = err; _ = s.Send(ctx, "a@example.test", TemplateTest, Data{}) }

	down := errors.New("dial tcp: connection refused")
	send(down)
	send(down)
	send(errors.Join(ErrPermanent, ErrRecipient, errors.New("550 no such user"))) // does not count
	send(nil)                                                                     // starts again
	send(down)
	send(down)
	send(down)
	send(errors.Join(ErrPermanent, errors.New("535 authentication failed"))) // the server's fault
	if len(raised) != 2 || raised[0] != 3 || raised[1] != 4 {
		t.Fatalf("raised at %v, want [3 4]", raised)
	}
}

func TestEmailAlert(t *testing.T) {
	templates, err := LoadTemplates(nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingAlertMail{templates: templates}
	m := testAlert()
	m.ConsoleURL = "https://admin.example.test"
	if err := (&AlertSender{Mail: rec}).EmailAlert(context.Background(), []string{"a@example.test", "b@example.test"}, m); err != nil {
		t.Fatal(err)
	}
	if len(rec.msgs) != 2 || rec.to[1] != "b@example.test" {
		t.Fatalf("sent to %v", rec.to)
	}
	msg := rec.msgs[0]
	if msg.Subject != "Alert: Purge failed" {
		t.Errorf("subject %q", msg.Subject)
	}
	for _, want := range []string{"The hourly purge failed.", "realm acme: audit log: timeout", "https://admin.example.test"} {
		if !strings.Contains(msg.Text, want) || !strings.Contains(msg.HTML, want) {
			t.Errorf("e-mail lacks %q:\n%s", want, msg.Text)
		}
	}
	if err := (&AlertSender{}).EmailAlert(context.Background(), []string{"a@example.test"}, m); err == nil {
		t.Error("no mail sender: want an error")
	}
}

type recordingAlertMail struct {
	templates *Templates
	to        []string
	msgs      []Message
}

func (r *recordingAlertMail) Send(_ context.Context, to string, tmpl Template, data Data) error {
	msg, err := r.templates.Render(tmpl, data)
	r.to, r.msgs = append(r.to, to), append(r.msgs, msg)
	return err
}
