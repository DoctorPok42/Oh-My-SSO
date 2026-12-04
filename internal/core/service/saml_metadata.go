package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

const (
	// DefaultSAMLMetadataRefreshHours is how often the metadata of a SAML
	// client with a metadata_url is fetched again (saml_metadata_refresh_hours;
	// 0 turns the refresh off).
	DefaultSAMLMetadataRefreshHours = 24
	MaxSAMLMetadataRefreshHours     = 8760
	// SAMLMetadataTick is how often the refresher looks for clients that are due.
	SAMLMetadataTick = 10 * time.Minute

	maxMetadataErrorLength = 500
)

// metadataExpiryWarnings: a SAML client is warned about when its last
// certificate ends within these delays (smallest first).
var metadataExpiryWarnings = []time.Duration{7 * 24 * time.Hour, 30 * 24 * time.Hour}

// ErrNoPendingMetadata: there is no fetched metadata waiting for review.
var ErrNoPendingMetadata = errors.New("no metadata waiting for review")

// SPMetadataSource fetches and reads the metadata of a service provider. The
// core does no HTTP: the SAML adapter implements it.
type SPMetadataSource interface {
	Fetch(ctx context.Context, rawURL string) ([]byte, error)
	Parse(data []byte) (*domain.SPMetadata, error)
}

// MetadataRefreshResult tells what a refresh did.
type MetadataRefreshResult struct {
	// Changed names what differs from the stored client: acs_url,
	// acs_endpoints, slo_url, certificates, encryption_certificate.
	Changed []string
	Applied bool // the changes are in the client
	Pending bool // the changes wait for an administrator (manual review)
}

// SAMLMetadataService keeps the SAML clients that have a metadata_url up to
// date with what their provider publishes.
type SAMLMetadataService struct {
	clients  repository.ClientRepository
	settings repository.InstanceSettingsRepository
	audit    repository.AuditLogRepository // nil: no audit
	src      SPMetadataSource
	now      func() time.Time
	logger   *slog.Logger
}

type SAMLMetadataOption func(*SAMLMetadataService)

func WithSAMLMetadataClock(now func() time.Time) SAMLMetadataOption {
	return func(s *SAMLMetadataService) { s.now = now }
}

func WithSAMLMetadataLogger(l *slog.Logger) SAMLMetadataOption {
	return func(s *SAMLMetadataService) { s.logger = l }
}

func WithSAMLMetadataAudit(a repository.AuditLogRepository) SAMLMetadataOption {
	return func(s *SAMLMetadataService) { s.audit = a }
}

func NewSAMLMetadataService(clients repository.ClientRepository, settings repository.InstanceSettingsRepository,
	src SPMetadataSource, opts ...SAMLMetadataOption) *SAMLMetadataService {
	s := &SAMLMetadataService{clients: clients, settings: settings, src: src, now: time.Now, logger: slog.Default()}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Run, every interval and until ctx ends, refreshes the clients that are due
// in every realm (RefreshDue).
func (s *SAMLMetadataService) Run(ctx context.Context, realms func(context.Context) ([]*domain.Realm, error), every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list, err := realms(ctx)
		if err != nil {
			s.logger.WarnContext(ctx, "saml metadata refresh: could not list realms", "error", err)
			continue
		}
		for _, r := range list {
			if err := s.RefreshDue(ctx, r.ID); err != nil {
				s.logger.WarnContext(ctx, "saml metadata refresh", "realm_id", r.ID, "error", err)
			}
		}
	}
}

// RefreshDue refreshes the SAML clients of a realm whose last attempt is older
// than saml_metadata_refresh_hours. Safe with several instances: only the one
// that wins ClaimMetadataCheck fetches a given client. A failure of one client
// is recorded on it and does not stop the others.
func (s *SAMLMetadataService) RefreshDue(ctx context.Context, realmID string) error {
	hours := DefaultSAMLMetadataRefreshHours
	st, err := s.settings.GetByRealmID(ctx, realmID)
	switch {
	case errors.Is(err, repository.ErrNotFound): // no row: the defaults the console shows
	case err != nil:
		return fmt.Errorf("read instance settings: %w", err)
	default:
		hours = st.SAMLMetadataRefreshHours
	}
	if hours <= 0 {
		return nil
	}
	apps, err := s.clients.ListByRealm(ctx, realmID)
	if err != nil {
		return err
	}
	now := s.now()
	for _, app := range apps {
		if !refreshable(app) || ctx.Err() != nil {
			continue
		}
		if app.MetadataCheckedAt != nil && now.Before(app.MetadataCheckedAt.Add(time.Duration(hours)*time.Hour)) {
			continue
		}
		if ok, err := s.clients.ClaimMetadataCheck(ctx, app.ID, app.MetadataCheckedAt, now); err != nil {
			s.logger.WarnContext(ctx, "saml metadata refresh: claim", "client", app.EntityID, "error", err)
			continue
		} else if !ok {
			continue // another instance has it
		}
		if _, err := s.refresh(ctx, app, "system:metadata"); err != nil {
			s.logger.WarnContext(ctx, "saml metadata refresh failed", "realm_id", realmID, "entity_id", app.EntityID, "error", err)
		}
	}
	return nil
}

// refreshable: a SAML client with a metadata URL that the console may change
// (one managed by configuration is not touched behind its back).
func refreshable(app *domain.ClientApp) bool {
	return app.Protocol == domain.ClientAppProtocolSAML2 && !app.IsDeleted() && app.MetadataURL != "" &&
		app.ManagedBy != domain.ClientAppManagedByConfig
}

// Refresh fetches the metadata of a client now (an administrator asked, or
// the CLI). With manual review on, the changes are kept for ApplyPending.
func (s *SAMLMetadataService) Refresh(ctx context.Context, app *domain.ClientApp, by string) (MetadataRefreshResult, error) {
	if !refreshable(app) {
		return MetadataRefreshResult{}, errors.New("this client has no metadata URL to refresh")
	}
	ok, err := s.clients.ClaimMetadataCheck(ctx, app.ID, app.MetadataCheckedAt, s.now())
	if err != nil {
		return MetadataRefreshResult{}, err
	}
	if !ok {
		return MetadataRefreshResult{}, errors.New("the metadata is being refreshed, try again in a moment")
	}
	return s.refresh(ctx, app, by)
}

// ApplyPending applies the metadata fetched under manual review.
func (s *SAMLMetadataService) ApplyPending(ctx context.Context, app *domain.ClientApp, by string) (*domain.ClientApp, error) {
	if app.MetadataPending == "" {
		return nil, ErrNoPendingMetadata
	}
	md, err := s.src.Parse([]byte(app.MetadataPending))
	if err != nil {
		return nil, err
	}
	changed, upd, err := s.plan(app, md)
	if err != nil {
		return nil, err
	}
	empty := ""
	upd.MetadataPending, upd.MetadataError = &empty, &empty
	updated, err := s.clients.Update(ctx, app.ID, upd)
	if err != nil {
		return nil, err
	}
	s.record(ctx, app, by, "ClientApp", audit.ClientMetadataRefreshed, domain.AuditLogWarning,
		map[string]interface{}{"changed": changed, "review": "applied"})
	return updated, nil
}

// PendingChanges names what the metadata waiting for review would change.
func (s *SAMLMetadataService) PendingChanges(app *domain.ClientApp) ([]string, error) {
	md, err := s.src.Parse([]byte(app.MetadataPending))
	if err != nil {
		return nil, err
	}
	changed, _, err := s.plan(app, md)
	return changed, err
}

// DiscardPending drops the metadata fetched under manual review.
func (s *SAMLMetadataService) DiscardPending(ctx context.Context, app *domain.ClientApp, by string) (*domain.ClientApp, error) {
	if app.MetadataPending == "" {
		return nil, ErrNoPendingMetadata
	}
	empty := ""
	return s.clients.Update(ctx, app.ID, repository.UpdateClientAppParams{MetadataPending: &empty})
}

// refresh does one fetch of a client that was claimed. app is the client as it
// was read before the claim: its MetadataCheckedAt is the previous attempt.
func (s *SAMLMetadataService) refresh(ctx context.Context, app *domain.ClientApp, by string) (MetadataRefreshResult, error) {
	var res MetadataRefreshResult
	raw, err := s.src.Fetch(ctx, app.MetadataURL)
	var md *domain.SPMetadata
	if err == nil {
		md, err = s.src.Parse(raw)
	}
	var upd repository.UpdateClientAppParams
	if err == nil {
		res.Changed, upd, err = s.plan(app, md)
	}
	if err != nil {
		s.fail(ctx, app, by, err)
		return res, err
	}

	now := s.now()
	empty := ""
	upd.MetadataRefreshedAt, upd.MetadataError = &now, &empty
	switch {
	case len(res.Changed) == 0:
		upd = repository.UpdateClientAppParams{MetadataRefreshedAt: &now, MetadataError: &empty, MetadataPending: &empty}
	case app.MetadataAutoApply:
		upd.MetadataPending = &empty
		res.Applied = true
	default:
		text := string(raw)
		upd = repository.UpdateClientAppParams{MetadataRefreshedAt: &now, MetadataError: &empty, MetadataPending: &text}
		res.Pending = true
	}
	if _, err := s.clients.Update(ctx, app.ID, upd); err != nil {
		return res, fmt.Errorf("save refreshed metadata: %w", err)
	}
	switch {
	case res.Applied:
		s.record(ctx, app, by, "ClientApp", audit.ClientMetadataRefreshed, domain.AuditLogWarning,
			map[string]interface{}{"changed": res.Changed})
	case res.Pending && app.MetadataPending != string(raw): // not again for a document already waiting
		s.record(ctx, app, by, "ClientApp", audit.ClientMetadataPending, domain.AuditLogWarning,
			map[string]interface{}{"changed": res.Changed})
	}
	s.warnExpiry(ctx, app, by, md.Certificates)
	return res, nil
}

// plan compares the metadata with the client and returns what differs and the
// update that applies it. The certificates mirror the metadata (one that is no
// longer published is removed, a known one keeps its dates). The encryption
// certificate is only replaced when encryption is already on: turning it on is
// the administrator's choice. The entity ID and the NameID format never change.
func (s *SAMLMetadataService) plan(app *domain.ClientApp, md *domain.SPMetadata) ([]string, repository.UpdateClientAppParams, error) {
	var upd repository.UpdateClientAppParams
	if md.EntityID != app.EntityID {
		return nil, upd, fmt.Errorf("the metadata is for entity %q, not %q", md.EntityID, app.EntityID)
	}
	current, err := app.Certificates()
	if err != nil {
		return nil, upd, fmt.Errorf("stored certificates cannot be read: %w", err)
	}
	if len(md.Certificates) == 0 && len(current) > 0 {
		return nil, upd, errors.New("the metadata has no signing certificate")
	}
	certs, err := mirrorCertificates(md.Certificates, current)
	if err != nil {
		return nil, upd, err
	}
	enc := app.EncryptionCertificate
	if enc != "" && md.EncryptionCertificate != "" {
		enc = md.EncryptionCertificate
	}
	norm, err := NormalizeSAMLClient(SAMLClientInput{
		Name: app.Name, EntityID: app.EntityID, ACSURL: md.ACSURL, ACSEndpoints: md.ACSEndpoints, SLOURL: md.SLOURL,
		NameIDFormat: app.NameIDFormat, Certificates: certs, EncryptionCertificate: enc,
		WantResponseSigned: app.WantResponseSigned, Pairwise: app.SubjectType == domain.ClientAppSubjectPairwise,
	})
	if err != nil {
		return nil, upd, err
	}

	changed := changedMetadataFields(app, norm, current)
	upd = repository.UpdateClientAppParams{
		ACSURL: &norm.ACSURL, ACSEndpoints: norm.ACSEndpoints, SLOURL: &norm.SLOURL,
		ClientCertificates: certificateMaps(norm.Certificates), EncryptionCertificate: &norm.EncryptionCertificate,
	}
	return changed, upd, nil
}

// mirrorCertificates returns the published certificates; one already stored
// keeps its dates.
func mirrorCertificates(published []string, current []domain.ClientCertificate) ([]domain.ClientCertificate, error) {
	known := map[string]domain.ClientCertificate{}
	for _, c := range current {
		if fp, err := CertificateFingerprint(c.PEM); err == nil {
			known[fp] = c
		}
	}
	certs := make([]domain.ClientCertificate, 0, len(published))
	for _, text := range published {
		fp, err := CertificateFingerprint(text)
		if err != nil {
			return nil, fmt.Errorf("certificate in the metadata: %w", err)
		}
		if c, ok := known[fp]; ok {
			certs = append(certs, c)
		} else {
			certs = append(certs, domain.ClientCertificate{PEM: text})
		}
	}
	return certs, nil
}

// changedMetadataFields names the fields where the normalized metadata differs
// from the client.
func changedMetadataFields(app *domain.ClientApp, norm *NormalizedSAMLClient, current []domain.ClientCertificate) []string {
	var changed []string
	for _, f := range []struct {
		name string
		diff bool
	}{
		{"acs_url", norm.ACSURL != app.ACSURL},
		{"acs_endpoints", !slices.Equal(norm.ACSEndpoints, app.ACSEndpoints) && (len(norm.ACSEndpoints) > 0 || len(app.ACSEndpoints) > 0)},
		{"slo_url", norm.SLOURL != app.SLOURL},
		{"certificates", !sameFingerprints(norm.Certificates, current)},
		{"encryption_certificate", norm.EncryptionCertificate != app.EncryptionCertificate},
	} {
		if f.diff {
			changed = append(changed, f.name)
		}
	}
	return changed
}

func sameFingerprints(a, b []domain.ClientCertificate) bool {
	fps := func(list []domain.ClientCertificate) []string {
		out := make([]string, 0, len(list))
		for _, c := range list {
			fp, _ := CertificateFingerprint(c.PEM)
			out = append(out, fp)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(fps(a), fps(b))
}

// fail records why a fetch failed on the client. The audit entry is written
// when a failure starts, not at every retry.
func (s *SAMLMetadataService) fail(ctx context.Context, app *domain.ClientApp, by string, cause error) {
	msg := cause.Error()
	if len(msg) > maxMetadataErrorLength {
		msg = msg[:maxMetadataErrorLength]
	}
	if _, err := s.clients.Update(ctx, app.ID, repository.UpdateClientAppParams{MetadataError: &msg}); err != nil {
		s.logger.WarnContext(ctx, "saml metadata refresh: could not save the error", "entity_id", app.EntityID, "error", err)
	}
	if app.MetadataError == "" {
		s.record(ctx, app, by, "ClientApp", audit.ClientMetadataRefreshFailed, domain.AuditLogError,
			map[string]interface{}{"error": msg})
	}
}

// warnExpiry alerts (log and audit entry) once when the latest certificate of
// the provider crosses 30 days, then 7 days, before its end. Crossing means: it
// was further away at the previous attempt. E-mail comes with the alerts of
// lot 14.
func (s *SAMLMetadataService) warnExpiry(ctx context.Context, app *domain.ClientApp, by string, certs []string) {
	var last time.Time
	for _, text := range certs {
		if c, err := ParseCertificate(text); err == nil && c.NotAfter.After(last) {
			last = c.NotAfter
		}
	}
	if last.IsZero() {
		return
	}
	now := s.now()
	for _, w := range metadataExpiryWarnings {
		if last.Sub(now) > w || (app.MetadataCheckedAt != nil && last.Sub(*app.MetadataCheckedAt) <= w) {
			continue
		}
		s.logger.WarnContext(ctx, "saml client: the last certificate of the provider is about to expire",
			"realm_id", app.RealmID, "entity_id", app.EntityID, "expires_at", last)
		s.record(ctx, app, by, "ClientApp", audit.ClientCertificateExpiring, domain.AuditLogWarning,
			map[string]interface{}{"expires_at": last.UTC().Format(time.RFC3339), "entity_id": app.EntityID})
		return
	}
}

func (s *SAMLMetadataService) record(ctx context.Context, app *domain.ClientApp, by, resourceType, action string,
	level domain.AuditLogLevel, details map[string]interface{}) {
	if s.audit == nil {
		return
	}
	actorType, actorID := domain.AuditActorFromTrigger(by, "")
	details["triggered_by"], details["entity_id"] = by, app.EntityID
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID: app.RealmID, UserID: actorID, ActorType: actorType, Action: action,
		ResourceType: resourceType, ResourceID: app.ID, Level: level, Status: domain.AuditLogSuccess, Details: details,
	}); err != nil {
		s.logger.WarnContext(ctx, "saml metadata refresh: audit write failed", "entity_id", app.EntityID, "action", action, "error", err)
	}
}
