package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
)

// metaClients keeps the clients in memory: only what the refresh uses.
type metaClients struct {
	repository.ClientRepository
	apps map[string]*domain.ClientApp
}

func (m *metaClients) ListByRealm(_ context.Context, _ string) ([]*domain.ClientApp, error) {
	out := []*domain.ClientApp{}
	for _, a := range m.apps {
		c := *a
		out = append(out, &c) // a copy: the service reads the client as it was before the claim
	}
	return out, nil
}

func (m *metaClients) ClaimMetadataCheck(_ context.Context, id string, prev *time.Time, now time.Time) (bool, error) {
	a := m.apps[id]
	if (prev == nil) != (a.MetadataCheckedAt == nil) || (prev != nil && !prev.Equal(*a.MetadataCheckedAt)) {
		return false, nil
	}
	a.MetadataCheckedAt = &now
	return true, nil
}

func (m *metaClients) Update(_ context.Context, id string, p repository.UpdateClientAppParams) (*domain.ClientApp, error) {
	a := m.apps[id]
	if p.ACSURL != nil {
		a.ACSURL = *p.ACSURL
	}
	if p.ACSEndpoints != nil {
		a.ACSEndpoints = p.ACSEndpoints
	}
	if p.SLOURL != nil {
		a.SLOURL = *p.SLOURL
	}
	if p.ClientCertificates != nil {
		a.ClientCertificates = p.ClientCertificates
	}
	if p.EncryptionCertificate != nil {
		a.EncryptionCertificate = *p.EncryptionCertificate
	}
	if p.MetadataRefreshedAt != nil {
		a.MetadataRefreshedAt = p.MetadataRefreshedAt
	}
	if p.MetadataError != nil {
		a.MetadataError = *p.MetadataError
	}
	if p.MetadataPending != nil {
		a.MetadataPending = *p.MetadataPending
	}
	c := *a
	return &c, nil
}

type metaSettings struct {
	repository.InstanceSettingsRepository
	hours int
}

func (m metaSettings) GetByRealmID(context.Context, string) (*domain.InstanceSettings, error) {
	return &domain.InstanceSettings{SAMLMetadataRefreshHours: m.hours}, nil
}

// metaSource serves one document; Parse returns md whatever the bytes.
type metaSource struct {
	md       *domain.SPMetadata
	fetchErr error
	fetched  int
}

func (s *metaSource) Fetch(context.Context, string) ([]byte, error) {
	s.fetched++
	return []byte("<xml " + s.md.ACSURL + "/>"), s.fetchErr
}
func (s *metaSource) Parse(data []byte) (*domain.SPMetadata, error) { return s.md, nil }

func newMetaFixture(t *testing.T, hours int) (*service.SAMLMetadataService, *metaClients, *metaSource, *domain.ClientApp) {
	t.Helper()
	certPEM, _ := ecCertificate(t)
	app := &domain.ClientApp{
		ID: "c1", RealmID: "r1", Protocol: domain.ClientAppProtocolSAML2, EntityID: "https://sp.test/md",
		ACSURL: "https://sp.test/acs", MetadataURL: "https://sp.test/md.xml", MetadataAutoApply: true,
	}
	app.ClientCertificates = []map[string]interface{}{{"certificate": certPEM}}
	repo := &metaClients{apps: map[string]*domain.ClientApp{"c1": app}}
	src := &metaSource{md: &domain.SPMetadata{EntityID: app.EntityID, ACSURL: "https://sp.test/acs2", Certificates: []string{certPEM}}}
	svc := service.NewSAMLMetadataService(repo, metaSettings{hours: hours}, src)
	return svc, repo, src, app
}

func TestSAMLMetadataRefreshAutoApply(t *testing.T) {
	svc, repo, _, app := newMetaFixture(t, 24)
	res, err := svc.Refresh(context.Background(), app, "user:admin1")
	require.NoError(t, err)
	require.True(t, res.Applied)
	require.Equal(t, []string{"acs_url"}, res.Changed)
	require.Equal(t, "https://sp.test/acs2", repo.apps["c1"].ACSURL)
	require.Empty(t, repo.apps["c1"].MetadataError)
	require.NotNil(t, repo.apps["c1"].MetadataRefreshedAt)
}

func TestSAMLMetadataRefreshManualReview(t *testing.T) {
	svc, repo, _, app := newMetaFixture(t, 24)
	app.MetadataAutoApply = false
	res, err := svc.Refresh(context.Background(), app, "user:admin1")
	require.NoError(t, err)
	require.True(t, res.Pending)
	require.False(t, res.Applied)
	require.Equal(t, "https://sp.test/acs", repo.apps["c1"].ACSURL, "nothing applied before review")
	require.NotEmpty(t, repo.apps["c1"].MetadataPending)

	changed, err := svc.PendingChanges(repo.apps["c1"])
	require.NoError(t, err)
	require.Equal(t, []string{"acs_url"}, changed)

	got, err := svc.ApplyPending(context.Background(), repo.apps["c1"], "user:admin1")
	require.NoError(t, err)
	require.Equal(t, "https://sp.test/acs2", got.ACSURL)
	require.Empty(t, got.MetadataPending)

	_, err = svc.ApplyPending(context.Background(), got, "user:admin1")
	require.ErrorIs(t, err, service.ErrNoPendingMetadata)
}

func TestSAMLMetadataRefreshRefusesAnotherEntity(t *testing.T) {
	svc, repo, src, app := newMetaFixture(t, 24)
	src.md.EntityID = "https://evil.test/md"
	_, err := svc.Refresh(context.Background(), app, "system:metadata")
	require.Error(t, err)
	require.Equal(t, "https://sp.test/acs", repo.apps["c1"].ACSURL)
	require.Contains(t, repo.apps["c1"].MetadataError, "evil.test")
}

func TestSAMLMetadataRefreshKeepsCertificatesWhenMetadataHasNone(t *testing.T) {
	svc, repo, src, app := newMetaFixture(t, 24)
	src.md.Certificates = nil
	_, err := svc.Refresh(context.Background(), app, "system:metadata")
	require.Error(t, err)
	require.NotEmpty(t, repo.apps["c1"].ClientCertificates)
}

func TestSAMLMetadataRefreshFetchError(t *testing.T) {
	svc, repo, src, app := newMetaFixture(t, 24)
	src.fetchErr = errors.New("boom")
	_, err := svc.Refresh(context.Background(), app, "system:metadata")
	require.Error(t, err)
	require.Equal(t, "boom", repo.apps["c1"].MetadataError)
}

func TestSAMLMetadataRefreshDue(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	t.Run("never fetched: fetched, then not again before the interval", func(t *testing.T) {
		svc, repo, src, _ := newMetaFixture(t, 24)
		svc = service.NewSAMLMetadataService(repo, metaSettings{hours: 24}, src, service.WithSAMLMetadataClock(func() time.Time { return now }))
		require.NoError(t, svc.RefreshDue(context.Background(), "r1"))
		require.Equal(t, 1, src.fetched)
		require.Equal(t, "https://sp.test/acs2", repo.apps["c1"].ACSURL)
		require.NoError(t, svc.RefreshDue(context.Background(), "r1"))
		require.Equal(t, 1, src.fetched, "checked less than 24 h ago")
	})
	t.Run("interval 0: off", func(t *testing.T) {
		svc, _, src, _ := newMetaFixture(t, 0)
		require.NoError(t, svc.RefreshDue(context.Background(), "r1"))
		require.Zero(t, src.fetched)
	})
	t.Run("lost claim: another instance has it", func(t *testing.T) {
		svc, repo, src, _ := newMetaFixture(t, 24)
		stale := now.Add(-48 * time.Hour)
		repo.apps["c1"].MetadataCheckedAt = &stale
		// the listing is read, then another instance claims before us
		svc = service.NewSAMLMetadataService(&claimedElsewhere{repo}, metaSettings{hours: 24}, src, service.WithSAMLMetadataClock(func() time.Time { return now }))
		require.NoError(t, svc.RefreshDue(context.Background(), "r1"))
		require.Zero(t, src.fetched)
	})
}

type claimedElsewhere struct{ *metaClients }

func (claimedElsewhere) ClaimMetadataCheck(context.Context, string, *time.Time, time.Time) (bool, error) {
	return false, nil
}

type metaAudit struct {
	repository.AuditLogRepository
	actions []string
}

func (a *metaAudit) Create(_ context.Context, p repository.CreateAuditLogParams) (*domain.AuditLog, error) {
	a.actions = append(a.actions, p.Action)
	return &domain.AuditLog{}, nil
}

// The test certificate ends in 24 h: inside the 7-day window already.
func TestSAMLMetadataExpiryAlertOncePerCrossing(t *testing.T) {
	_, repo, src, app := newMetaFixture(t, 24)
	log := &metaAudit{}
	svc := service.NewSAMLMetadataService(repo, metaSettings{hours: 24}, src, service.WithSAMLMetadataAudit(log))

	// A copy, as the service reads the client before the claim.
	before := *app
	_, err := svc.Refresh(context.Background(), &before, "system:metadata")
	require.NoError(t, err)
	require.Contains(t, log.actions, "client.certificate_expiring", "first check: nothing known before, so it crossed")

	log.actions = nil
	again := *repo.apps["c1"]
	_, err = svc.Refresh(context.Background(), &again, "system:metadata")
	require.NoError(t, err)
	require.NotContains(t, log.actions, "client.certificate_expiring", "the previous check already was inside the window")
}
