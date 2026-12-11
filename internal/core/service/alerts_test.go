package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/i18n"
)

type alertRealms struct {
	repository.RealmRepository
	master *domain.Realm
}

func (r *alertRealms) GetByName(_ context.Context, name string) (*domain.Realm, error) {
	if r.master == nil || name != service.MasterRealmName {
		return nil, repository.ErrNotFound
	}
	return r.master, nil
}

// alertClaims: AlertClaims in memory (TTLs ignored).
type alertClaims struct {
	mu   sync.Mutex
	keys map[string]bool
}

func (c *alertClaims) PutIfAbsent(_ context.Context, key string, _ []byte, _ time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys[key] {
		return false, nil
	}
	c.keys[key] = true
	return true, nil
}

// alertClients: the applications of every realm, listed per realm.
type alertClients struct {
	repository.ClientRepository
	apps map[string]*domain.ClientApp
}

func (c *alertClients) ListByRealm(_ context.Context, realmID string) ([]*domain.ClientApp, error) {
	var out []*domain.ClientApp
	for _, a := range c.apps {
		if a.RealmID == realmID {
			out = append(out, a)
		}
	}
	return out, nil
}

type sentAlert struct {
	channel string // "email" or "webhook"
	to      []string
	url     string
	format  domain.WebhookFormat
	secret  string
	msg     domain.AdminAlertMessage
}

type alertDelivery struct {
	mu   sync.Mutex
	sent []sentAlert
}

func (d *alertDelivery) EmailAlert(_ context.Context, to []string, m domain.AdminAlertMessage) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sent = append(d.sent, sentAlert{channel: "email", to: to, msg: m})
	return nil
}

func (d *alertDelivery) PostAlert(_ context.Context, url string, format domain.WebhookFormat, secret []byte, m domain.AdminAlertMessage) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sent = append(d.sent, sentAlert{channel: "webhook", url: url, format: format, secret: string(secret), msg: m})
	return nil
}

func (d *alertDelivery) all() []sentAlert {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]sentAlert(nil), d.sent...)
}

// alertSecrets "decrypts" by dropping the "sealed:" prefix.
type alertSecrets struct{ fail bool }

func (s alertSecrets) Open(_ context.Context, sealed string, _ []byte) ([]byte, error) {
	if s.fail {
		return nil, errors.New("kms down")
	}
	return []byte(sealed[len("sealed:"):]), nil
}

type alertFixture struct {
	svc      *service.AlertService
	delivery *alertDelivery
	settings *memSettings
	clients  *alertClients
	now      time.Time
}

func newAlertFixture(t *testing.T, secrets alertSecrets) *alertFixture {
	t.Helper()
	f := &alertFixture{
		delivery: &alertDelivery{},
		settings: &memSettings{s: &domain.InstanceSettings{
			AlertEmails: []string{"ops@example.test"}, AlertWebhookURL: "https://hooks.example.test/omsso",
			AlertWebhookSecretSealed: "sealed:s3cret", DefaultLocale: "en",
		}},
		clients: &alertClients{apps: map[string]*domain.ClientApp{}},
		now:     time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
	}
	master := &domain.Realm{ID: "realm-master", Name: service.MasterRealmName, IsSystemRealm: true}
	f.svc = service.NewAlertService(service.AlertDeps{
		Realms: &alertRealms{master: master}, Settings: f.settings, Secrets: secrets,
		Claims: &alertClaims{keys: map[string]bool{}}, Delivery: f.delivery, Languages: i18n.MustDefault(),
		ConsoleURL: "https://admin.example.test/",
		Clients:    f.clients,
		ListRealms: func(context.Context) ([]*domain.Realm, error) {
			return []*domain.Realm{master, {ID: "realm-acme", Name: "acme"}}, nil
		},
		Now: func() time.Time { return f.now },
	})
	return f
}

// wait lets the alerts raised in the background be sent.
func (f *alertFixture) wait(t *testing.T) []sentAlert {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f.svc.Close(ctx)
	require.NoError(t, ctx.Err())
	return f.delivery.all()
}

func TestAlertSentOncePerKey(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{})
	ctx := context.Background()
	purge := service.AdminAlert{Kind: domain.AlertPurgeFailed, Message: i18n.M("x", "The purge failed."), Detail: "boom"}
	f.svc.Raise(ctx, purge)
	sent := f.wait(t)
	require.Len(t, sent, 2)
	require.Equal(t, "email", sent[0].channel)
	require.Equal(t, []string{"ops@example.test"}, sent[0].to)
	require.Equal(t, "webhook", sent[1].channel)
	require.Equal(t, "s3cret", sent[1].secret)
	m := sent[0].msg
	require.Equal(t, domain.AlertPurgeFailed, m.Kind)
	require.Equal(t, "Purge failed", m.Title)
	require.Equal(t, "The purge failed.", m.Text)
	require.Equal(t, "boom", m.Detail)
	require.Equal(t, "https://admin.example.test", m.ConsoleURL)

	f.svc.Raise(ctx, purge) // same kind and key: already told
	require.Len(t, f.wait(t), 2)

	f.svc.Raise(ctx, service.AdminAlert{Kind: domain.AlertKeyRotationFailed, Key: "realm-acme", Message: i18n.M("x", "The purge failed.")})
	require.Len(t, f.wait(t), 4)
}

func TestAlertAdminLockedOnlyForMaster(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{})
	ctx := context.Background()
	f.svc.Raise(ctx, service.AdminAlert{Kind: domain.AlertAdminLocked, Key: "u1", RealmID: "realm-acme", Message: i18n.M("x", "locked")})
	require.Empty(t, f.wait(t))
	f.svc.Raise(ctx, service.AdminAlert{Kind: domain.AlertAdminLocked, Key: "u2", RealmID: "realm-master", Message: i18n.M("x", "locked")})
	require.Len(t, f.wait(t), 2)
}

func TestAlertWithoutRecipientsOnlyLogs(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{})
	f.settings.s = &domain.InstanceSettings{}
	f.svc.Raise(context.Background(), service.AdminAlert{Kind: domain.AlertPurgeFailed, Message: i18n.M("x", "failed")})
	require.Empty(t, f.wait(t))
}

// The key manager is down: the secret cannot be opened. The e-mail still
// goes; an unsigned post would be refused, so the webhook waits.
func TestAlertSecretUnreadableStillEmails(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{fail: true})
	f.svc.Raise(context.Background(), service.AdminAlert{Kind: domain.AlertKMSUnreachable, Message: i18n.M("x", "down")})
	sent := f.wait(t)
	require.Len(t, sent, 1)
	require.Equal(t, "email", sent[0].channel)
}

// certificateEnding returns a self-signed certificate that ends at end.
func certificateEnding(t *testing.T, end time.Time) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "sp.example.test"},
		NotBefore: end.Add(-365 * 24 * time.Hour), NotAfter: end,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func samlApp(id, name string, certs ...string) *domain.ClientApp {
	app := &domain.ClientApp{ID: id, RealmID: "realm-acme", Name: name, Protocol: domain.ClientAppProtocolSAML2, Status: domain.ClientAppActive}
	for _, c := range certs {
		app.ClientCertificates = append(app.ClientCertificates, domain.ClientCertificate{PEM: c}.ToMap())
	}
	return app
}

func TestCheckSAMLCertificates(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{})
	day := 24 * time.Hour
	soon := certificateEnding(t, f.now.Add(10*day))
	f.clients.apps["a"] = samlApp("a", "Payroll", soon)
	// A newer certificate next to the old one: a rollover in progress.
	f.clients.apps["b"] = samlApp("b", "Wiki", certificateEnding(t, f.now.Add(5*day)), certificateEnding(t, f.now.Add(400*day)))
	f.clients.apps["c"] = samlApp("c", "Old CRM", certificateEnding(t, f.now.Add(-2*day)))
	far := samlApp("d", "Mail", certificateEnding(t, f.now.Add(90*day)))
	far.EncryptionCertificate = certificateEnding(t, f.now.Add(3*day))
	f.clients.apps["d"] = far
	inactive := samlApp("e", "Gone", certificateEnding(t, f.now.Add(2*day)))
	inactive.Status = domain.ClientAppInactive
	f.clients.apps["e"] = inactive

	ctx := context.Background()
	f.svc.CheckSAMLCertificates(ctx)
	var texts []string
	for _, s := range f.wait(t) {
		if s.channel == "email" {
			texts = append(texts, s.msg.Text)
		}
	}
	require.ElementsMatch(t, []string{
		"The signing certificate of the SAML application Payroll (realm acme) expires on 2026-12-18. Add its new certificate to the application.",
		"The signing certificate of the SAML application Old CRM (realm acme) ended on 2026-12-06. Add its new certificate to the application.",
		"The encryption certificate of the SAML application Mail (realm acme) expires on 2026-12-11. Add its new certificate to the application.",
	}, texts)

	f.svc.CheckSAMLCertificates(ctx) // nothing new
	require.Len(t, f.wait(t), 6)

	// Payroll: 6 days left, the 7-day warning; Mail's encryption certificate
	// has ended.
	f.now = f.now.Add(4 * day)
	f.svc.CheckSAMLCertificates(ctx)
	require.Len(t, f.wait(t), 10)
}

// A chat checks no signature: the secret of a former JSON webhook, that the
// key manager cannot open, does not hold the alert back.
func TestAlertToDiscordNeedsNoSecret(t *testing.T) {
	f := newAlertFixture(t, alertSecrets{fail: true})
	f.settings.s.AlertWebhookFormat = domain.WebhookFormatDiscord
	f.svc.Raise(context.Background(), service.AdminAlert{Kind: domain.AlertKMSUnreachable, Message: i18n.M("x", "down")})
	sent := f.wait(t)
	require.Len(t, sent, 2)
	require.Equal(t, "webhook", sent[1].channel)
	require.Equal(t, domain.WebhookFormatDiscord, sent[1].format)
	require.Empty(t, sent[1].secret)
}
