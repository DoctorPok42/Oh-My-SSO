package service

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

const (
	// AlertWatchInterval: how often RunWatcher probes the key manager.
	AlertWatchInterval = 5 * time.Minute
	// alertRepeat: the same alert (kind and key) is sent once per period.
	alertRepeat = 24 * time.Hour
	// alertRepeatOutage: an outage (key manager, e-mail) is told again sooner.
	alertRepeatOutage = time.Hour
	// alertTargetsTTL: how long the recipients read from the master realm are
	// used before they are read again (as the settings cache).
	alertTargetsTTL = time.Minute
	// samlCertificateCheckEvery: how often the certificates of the SAML
	// applications are looked at.
	samlCertificateCheckEvery = time.Hour
	// kmsFailuresBeforeAlert: failed probes in a row before the key manager
	// is reported unreachable (one may be a hiccup).
	kmsFailuresBeforeAlert = 2
	// alertSendTimeout bounds the delivery of one alert (e-mails and webhook).
	alertSendTimeout = time.Minute
)

// EmailFailuresBeforeAlert: e-mails in a row that the mail server did not
// take before EmailFailingAlert is raised (notify.WatchFailures).
const EmailFailuresBeforeAlert = 5

// EmailFailingAlert is the alert of e-mails that keep failing to leave.
// The e-mail copy of it will most likely fail too: the webhook is the way out.
func EmailFailingAlert(failures int, err error) AdminAlert {
	return AdminAlert{
		Kind:    domain.AlertEmailFailing,
		Message: i18n.M("alert.email_failing.text", "{count} e-mails in a row could not be sent: the mail server refuses them or does not answer. They wait in the outbox and are tried again for 24 hours.", "count", failures),
		Detail:  err.Error(),
		Repeat:  alertRepeatOutage,
	}
}

// samlCertificateWarnings: the days before the end of a SAML certificate at
// which an alert goes (each once), largest first.
var samlCertificateWarnings = []int{30, 7, 1}

// Alerter raises administrator alerts. The services hold it as an option
// (nil: no alert).
type Alerter interface {
	Raise(ctx context.Context, a AdminAlert)
}

// AdminAlert is a problem a service reports to the administrators.
type AdminAlert struct {
	Kind domain.AdminAlertKind
	// Key: what it is about (a realm, an account, a certificate). The same
	// kind and key are sent once per Repeat, whichever instance raises them.
	Key string
	// RealmID / Realm: the realm concerned (its id, its name); "" for the
	// whole instance.
	RealmID string
	Realm   string
	Message i18n.Text // what happened, translated when sent
	Detail  string    // the error, as is
	Repeat  time.Duration
}

// AlertClaims remembers, across the instances, which alerts were sent
// (Valkey, or this server's memory while Valkey is unavailable).
type AlertClaims interface {
	// PutIfAbsent stores key for ttl and reports whether it was absent.
	PutIfAbsent(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
}

// AlertDelivery sends an alert out (package notify).
type AlertDelivery interface {
	EmailAlert(ctx context.Context, to []string, m domain.AdminAlertMessage) error
	PostAlert(ctx context.Context, url string, format domain.WebhookFormat, secret []byte, m domain.AdminAlertMessage) error
}

// SecretSealer encrypts a small secret for storage (EnvelopeService).
type SecretSealer interface {
	Seal(ctx context.Context, realmID string, plaintext, aad []byte) (string, error)
}

// SecretOpener decrypts what EnvelopeService.Seal encrypted.
type SecretOpener interface {
	Open(ctx context.Context, sealed string, aad []byte) ([]byte, error)
}

// AlertDeps: what AlertService reads. Clients, ListRealms and KMSProbe are
// for RunWatcher only.
type AlertDeps struct {
	Realms    repository.RealmRepository
	Settings  repository.InstanceSettingsRepository
	Secrets   SecretOpener
	Claims    AlertClaims
	Delivery  AlertDelivery
	Languages *i18n.Bundle
	// ConsoleURL: the admin console (ADMIN_PANEL_URL), linked from alerts.
	ConsoleURL string

	Clients    repository.ClientRepository
	ListRealms func(context.Context) ([]*domain.Realm, error)
	// KMSProbe signs with the key manager; nil: not probed.
	KMSProbe func(context.Context) error

	Logger *slog.Logger
	Now    func() time.Time
}

// AlertService tells the administrators of the instance what is about to
// break (audit F-34): by e-mail to the addresses and by a POST to the URL set
// in the master realm's settings. Alerts are always logged; with neither
// set, that is all.
//
// The recipients are read from the database at most once a minute, and the
// last ones read are kept: a database that does not answer for a moment
// does not silence an alert. A database that stays down is for the external
// monitoring to see (/metrics, omsso_dependency_up).
type AlertService struct {
	d AlertDeps

	mu      sync.Mutex
	targets alertTargets
	wg      sync.WaitGroup
}

// alertTargets: where alerts go, as last read from the master realm.
type alertTargets struct {
	masterID string
	emails   []string
	url      string
	format   domain.WebhookFormat
	sealed   string // the webhook secret as stored, to know when it changed
	secret   []byte
	lang     string
	image    string
	readAt   time.Time
}

func NewAlertService(d AlertDeps) *AlertService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Languages == nil {
		d.Languages = i18n.MustDefault()
	}
	d.ConsoleURL = strings.TrimRight(d.ConsoleURL, "/")
	return &AlertService{d: d}
}

// alertSecretAAD binds the sealed webhook secret to its realm.
func alertSecretAAD(realmID string) []byte {
	return []byte("instance_settings.alert_webhook_secret:" + realmID)
}

// Raise sends an alert in the background: the caller (a sign-in, a purge)
// does not wait for the mail server or the webhook.
func (s *AlertService) Raise(ctx context.Context, a AdminAlert) {
	if s == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	s.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, alertSendTimeout)
		defer cancel()
		s.raise(ctx, a)
	})
}

// Close waits for the alerts being sent, until ctx ends.
func (s *AlertService) Close(ctx context.Context) {
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (s *AlertService) raise(ctx context.Context, a AdminAlert) {
	t := s.currentTargets(ctx)
	if a.Kind == domain.AlertAdminLocked && (t.masterID == "" || a.RealmID != t.masterID) {
		return // only the accounts of the master realm are administrators
	}
	repeat := a.Repeat
	if repeat <= 0 {
		repeat = alertRepeat
	}
	ok, err := s.d.Claims.PutIfAbsent(ctx, "alert:"+string(a.Kind)+":"+a.Key, []byte("1"), repeat)
	if err != nil {
		// Better twice than never.
		s.d.Logger.WarnContext(ctx, "alert: cannot check whether it was already sent", "type", a.Kind, "error", err)
	} else if !ok {
		return
	}
	m := s.message(t, a)
	s.d.Logger.WarnContext(ctx, "administrator alert", "type", a.Kind, "realm", a.Realm, "text", m.Text, "detail", a.Detail)
	// shortcut: a delivery that fails is logged, not retried by a later
	// tick (the claim stays); add a release if alerts get lost in practice.
	if len(t.emails) > 0 {
		if err := s.d.Delivery.EmailAlert(ctx, t.emails, m); err != nil {
			s.d.Logger.ErrorContext(ctx, "alert: e-mail not sent", "type", a.Kind, "error", err)
		}
	}
	switch {
	case t.url == "":
	case t.sealed != "" && t.secret == nil:
		s.d.Logger.ErrorContext(ctx, "alert: webhook not called, its secret cannot be decrypted", "type", a.Kind)
	default:
		if err := s.d.Delivery.PostAlert(ctx, t.url, t.format, t.secret, m); err != nil {
			s.d.Logger.ErrorContext(ctx, "alert: webhook failed", "type", a.Kind, "error", err)
		}
	}
}

var alertTitles = map[domain.AdminAlertKind]i18n.Text{
	domain.AlertSAMLCertificateExpiring: i18n.M("alert.saml_certificate.title", "SAML certificate expiring"),
	domain.AlertKeyRotationFailed:       i18n.M("alert.key_rotation_failed.title", "Signing key rotation failed"),
	domain.AlertKeyRotationOverdue:      i18n.M("alert.key_rotation_overdue.title", "Signing key rotation overdue"),
	domain.AlertEmailFailing:            i18n.M("alert.email_failing.title", "E-mails are not leaving"),
	domain.AlertAdminLocked:             i18n.M("alert.admin_locked.title", "Administrator account locked"),
	domain.AlertPurgeFailed:             i18n.M("alert.purge_failed.title", "Purge failed"),
	domain.AlertKMSUnreachable:          i18n.M("alert.kms_unreachable.title", "Key manager unreachable"),
	domain.AlertAuditTampered:           i18n.M("alert.audit_tampered.title", "Audit log tampered with"),
	domain.AlertSIEMFailing:             i18n.M("alert.siem_failing.title", "Audit log not reaching the SIEM"),
}

func (s *AlertService) message(t alertTargets, a AdminAlert) domain.AdminAlertMessage {
	loc := s.d.Languages.Get(t.lang)
	return domain.AdminAlertMessage{
		Kind: a.Kind, Realm: a.Realm, Title: loc.Text(alertTitles[a.Kind]), Text: loc.Text(a.Message),
		Detail: a.Detail, OccurredAt: s.d.Now().UTC(), ConsoleURL: s.d.ConsoleURL, Lang: loc.Lang(), ImageURL: t.image,
	}
}

// currentTargets returns the recipients, read again when a minute old. When
// they cannot be read, the last ones read stay.
func (s *AlertService) currentTargets(ctx context.Context) alertTargets {
	s.mu.Lock()
	t := s.targets
	s.mu.Unlock()
	now := s.d.Now()
	if !t.readAt.IsZero() && now.Sub(t.readAt) < alertTargetsTTL {
		return t
	}
	fresh, err := s.readTargets(ctx, t)
	if err != nil {
		s.d.Logger.WarnContext(ctx, "alert: cannot read the recipients, using the last ones read", "error", err)
		return t
	}
	fresh.readAt = now
	s.mu.Lock()
	s.targets = fresh
	s.mu.Unlock()
	return fresh
}

func (s *AlertService) readTargets(ctx context.Context, prev alertTargets) (alertTargets, error) {
	t := alertTargets{masterID: prev.masterID}
	if t.masterID == "" {
		master, err := s.d.Realms.GetByName(ctx, MasterRealmName)
		if errors.Is(err, repository.ErrNotFound) {
			return t, nil // not bootstrapped yet: nobody to tell
		}
		if err != nil {
			return prev, err
		}
		t.masterID = master.ID
	}
	st, err := s.d.Settings.GetByRealmID(ctx, t.masterID)
	if errors.Is(err, repository.ErrNotFound) {
		return t, nil
	}
	if err != nil {
		return prev, err
	}
	t.emails, t.url, t.format, t.lang, t.image = st.AlertEmails, st.AlertWebhookURL, st.AlertWebhookFormat, st.DefaultLocale, st.WebhookImageURL
	// A chat checks no signature: a secret kept from before must not hold its
	// alerts back when the key manager cannot open it.
	if !webhookformat.IsChat(t.format) {
		t.sealed = st.AlertWebhookSecretSealed
	}
	if t.sealed != "" {
		if t.sealed == prev.sealed && prev.secret != nil {
			t.secret = prev.secret
		} else if t.secret, err = s.d.Secrets.Open(ctx, t.sealed, alertSecretAAD(t.masterID)); err != nil {
			// The key manager may be the very thing that is down: the
			// e-mails still go, the webhook waits (tried again next read).
			s.d.Logger.WarnContext(ctx, "alert: cannot decrypt the webhook secret", "error", err)
			t.secret = nil
		}
	}
	return t, nil
}

// RunWatcher looks, every interval and until ctx ends, for what breaks
// without anyone calling: the key manager not answering, and (hourly) the
// certificates of SAML applications coming to their end. Several instances
// may run it: each alert is sent once (AlertClaims).
func (s *AlertService) RunWatcher(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var kmsFailures int
	var certsCheckedAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		kmsFailures = s.checkKMS(ctx, kmsFailures)
		if now := s.d.Now(); now.Sub(certsCheckedAt) >= samlCertificateCheckEvery {
			certsCheckedAt = now
			s.CheckSAMLCertificates(ctx)
		}
	}
}

// checkKMS probes the key manager and returns the failures in a row.
func (s *AlertService) checkKMS(ctx context.Context, failures int) int {
	if s.d.KMSProbe == nil {
		return 0
	}
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err := s.d.KMSProbe(probeCtx)
	cancel()
	if err == nil || ctx.Err() != nil {
		return 0
	}
	failures++
	if failures >= kmsFailuresBeforeAlert {
		s.Raise(ctx, AdminAlert{
			Kind:    domain.AlertKMSUnreachable,
			Message: i18n.M("alert.kms_unreachable.text", "The key manager does not answer: tokens and SAML assertions cannot be signed, and sign-ins fail."),
			Detail:  err.Error(),
			Repeat:  alertRepeatOutage,
		})
	}
	return failures
}

// CheckSAMLCertificates raises an alert for each certificate of an active
// SAML application that ends within 30 days (then 7, then 1) or has ended.
// For the signing certificates, only the one that lasts longest counts: a
// newer certificate next to an old one is a rollover in progress.
func (s *AlertService) CheckSAMLCertificates(ctx context.Context) {
	realms, err := s.d.ListRealms(ctx)
	if err != nil {
		s.d.Logger.WarnContext(ctx, "alert: cannot list the realms", "error", err)
		return
	}
	now := s.d.Now()
	for _, r := range realms {
		clients, err := s.d.Clients.ListByRealm(ctx, r.ID)
		if err != nil {
			s.d.Logger.WarnContext(ctx, "alert: cannot list the applications", "realm_id", r.ID, "error", err)
			continue
		}
		for _, c := range clients {
			if c.Protocol == domain.ClientAppProtocolSAML2 && c.Status == domain.ClientAppActive {
				s.checkClientCertificates(ctx, r, c, now)
			}
		}
	}
}

// checkClientCertificates: the signing certificate that lasts longest, and
// the encryption certificate, of one SAML application.
func (s *AlertService) checkClientCertificates(ctx context.Context, r *domain.Realm, c *domain.ClientApp, now time.Time) {
	certs, _ := c.Certificates() // unreadable entries: the console shows them
	var last time.Time
	var lastFP string
	for _, cc := range certs {
		if end, fp, ok := certificateEnd(cc.PEM, cc.NotAfter); ok && end.After(last) {
			last, lastFP = end, fp
		}
	}
	if lastFP != "" {
		s.certificateAlert(ctx, r, c, "signing", last, lastFP, now)
	}
	if end, fp, ok := certificateEnd(c.EncryptionCertificate, time.Time{}); ok {
		s.certificateAlert(ctx, r, c, "encryption", end, fp, now)
	}
}

// certificateEnd: when a certificate stops being usable (its X.509 end, or
// the end the administrator set if sooner), and its fingerprint.
func certificateEnd(pemText string, notAfter time.Time) (time.Time, string, bool) {
	if pemText == "" {
		return time.Time{}, "", false
	}
	x, err := ParseCertificate(pemText)
	if err != nil {
		return time.Time{}, "", false
	}
	fp, _ := CertificateFingerprint(pemText)
	end := x.NotAfter
	if !notAfter.IsZero() && notAfter.Before(end) {
		end = notAfter
	}
	return end, fp, true
}

func (s *AlertService) certificateAlert(ctx context.Context, r *domain.Realm, c *domain.ClientApp, use string, end time.Time, fp string, now time.Time) {
	days := int(math.Ceil(end.Sub(now).Hours() / 24))
	if days > samlCertificateWarnings[0] {
		return
	}
	// The step reached: 30, 7, 1, or 0 once ended. Each is sent once.
	step := 0
	for _, w := range samlCertificateWarnings {
		if days > 0 && days <= w {
			step = w
		}
	}
	useText := i18n.M("alert.saml_certificate.signing", "signing")
	if use == "encryption" {
		useText = i18n.M("alert.saml_certificate.encryption", "encryption")
	}
	loc := s.d.Languages.Get(s.currentTargets(ctx).lang)
	date := end.UTC().Format("2006-01-02")
	msg := i18n.M("alert.saml_certificate.expiring", "The {use} certificate of the SAML application {client} (realm {realm}) expires on {date}. Add its new certificate to the application.",
		"use", loc.Text(useText), "client", c.Name, "realm", r.Name, "date", date)
	if step == 0 {
		msg = i18n.M("alert.saml_certificate.expired", "The {use} certificate of the SAML application {client} (realm {realm}) ended on {date}. Add its new certificate to the application.",
			"use", loc.Text(useText), "client", c.Name, "realm", r.Name, "date", date)
	}
	s.Raise(ctx, AdminAlert{
		Kind: domain.AlertSAMLCertificateExpiring, Key: strings.Join([]string{c.ID, use, fp, strconv.Itoa(step)}, ":"),
		RealmID: r.ID, Realm: r.Name, Message: msg,
		Repeat: time.Duration(slices.Max(samlCertificateWarnings)+1) * 24 * time.Hour,
	})
}
