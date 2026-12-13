package service_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/i18n"
	localdev "sso.internal/sso/internal/keymanager/local_dev"
	"sso.internal/sso/internal/storage/memstore"
)

// alertSettingsRepo keeps one row and applies the alert fields of an update.
type alertSettingsRepo struct {
	repository.InstanceSettingsRepository
	row *domain.InstanceSettings
}

func (r *alertSettingsRepo) GetByRealmID(_ context.Context, realmID string) (*domain.InstanceSettings, error) {
	if r.row == nil {
		return nil, repository.ErrNotFound
	}
	cp := *r.row
	return &cp, nil
}

func (r *alertSettingsRepo) Create(_ context.Context, p repository.CreateInstanceSettingsParams) (*domain.InstanceSettings, error) {
	r.row = service.DefaultInstanceSettings(p.RealmID)
	r.row.ID = "settings-1"
	return r.GetByRealmID(context.Background(), p.RealmID)
}

func (r *alertSettingsRepo) Update(_ context.Context, _ string, p repository.UpdateInstanceSettingsParams) (*domain.InstanceSettings, error) {
	if p.AlertEmails != nil {
		r.row.AlertEmails = *p.AlertEmails
	}
	if p.AlertWebhookURL != nil {
		r.row.AlertWebhookURL = *p.AlertWebhookURL
	}
	if p.AlertWebhookFormat != nil {
		r.row.AlertWebhookFormat = domain.WebhookFormat(*p.AlertWebhookFormat)
	}
	if p.AlertWebhookSecretSealed != nil {
		r.row.AlertWebhookSecretSealed = *p.AlertWebhookSecretSealed
	}
	return r.GetByRealmID(context.Background(), r.row.RealmID)
}

// The secret saved from the console (sealed by AdminService) is the one the
// webhook is signed with (opened by AlertService): both sides must bind it
// to the same realm. Neither the secret nor the URL reaches the audit log.
func TestAlertWebhookSecretRoundTrip(t *testing.T) {
	ctx := context.Background()
	master := &domain.Realm{ID: "realm-master", Name: service.MasterRealmName, IsSystemRealm: true}
	envelope := service.NewEnvelopeService(memstore.NewSigningKeys(nil), localdev.New("test"), "local_dev")
	settings := &alertSettingsRepo{}
	audit := &fakeAuditRepo{}
	admin := service.NewAdminService(service.AdminDeps{
		Tx: repository.NoTransaction{}, Settings: settings, Audit: audit, Secrets: envelope,
	})

	const url = "https://hooks.example.test/services/T000/B000/token"
	const secret = "0123456789abcdef0123456789abcdef"
	view, err := admin.UpdateSettings(ctx, service.AdminActor{}, master, service.SettingsPatch{
		AlertWebhookURL: strp(url), AlertWebhookSecret: strp(secret),
	})
	require.NoError(t, err)
	require.True(t, view.AlertWebhookSecretSet)
	require.NotContains(t, settings.row.AlertWebhookSecretSealed, secret)

	require.Len(t, audit.entries, 1)
	details := fmt.Sprint(audit.entries[0].Details)
	require.NotContains(t, details, secret)
	require.NotContains(t, details, "hooks.example.test")
	require.Equal(t, "changed", audit.entries[0].Details["alert_webhook_url"])

	delivery := &alertDelivery{}
	alerts := service.NewAlertService(service.AlertDeps{
		Realms: &alertRealms{master: master}, Settings: settings, Secrets: envelope,
		Claims: &alertClaims{keys: map[string]bool{}}, Delivery: delivery, Languages: i18n.MustDefault(),
	})
	alerts.Raise(ctx, service.AdminAlert{Kind: domain.AlertPurgeFailed, Message: i18n.M("x", "failed")})
	alerts.Close(ctx)
	sent := delivery.all()
	require.Len(t, sent, 1)
	require.Equal(t, url, sent[0].url)
	require.Equal(t, secret, sent[0].secret)
}

func strp(s string) *string { return &s }
