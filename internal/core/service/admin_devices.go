package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
)

// DeviceAuthorizationView: a device authorization request (RFC 8628) that
// waits for its user, on the sessions screen.
type DeviceAuthorizationView struct {
	ID        string    `json:"id"`
	Client    NameRef   `json:"client"`
	Scopes    []string  `json:"scopes"`
	IPAddress string    `json:"ip_address"`
	UserAgent string    `json:"user_agent"`
	Device    string    `json:"device"` // "curl", "Firefox on Windows"..., filled by the HTTP layer
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ListDeviceAuthorizations: the pending requests of the realm, oldest first.
func (s *AdminService) ListDeviceAuthorizations(ctx context.Context, realm *domain.Realm, p repository.Page) ([]DeviceAuthorizationView, int, error) {
	rows, total, err := s.d.DeviceAuthorizations.ListPending(ctx, realm.ID, s.d.Now(), p)
	if err != nil {
		return nil, 0, fmt.Errorf("list device authorizations: %w", err)
	}
	names := map[string]string{}
	out := make([]DeviceAuthorizationView, 0, len(rows))
	for _, d := range rows {
		out = append(out, DeviceAuthorizationView{
			ID: d.ID, Client: s.namedClients(ctx, []string{d.ClientRefID}, names)[0], Scopes: nonNilScopes(d.Scopes),
			IPAddress: d.IPAddress, UserAgent: d.UserAgent, CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt,
		})
	}
	return out, total, nil
}

// CancelDeviceAuthorization denies a pending request: the device gets
// access_denied at its next poll, the user code works no more.
func (s *AdminService) CancelDeviceAuthorization(ctx context.Context, actor AdminActor, realm *domain.Realm, id string) error {
	notFound := adminNotFound(i18n.M("admin.error.not_found.device_authorization", "pending device sign-in not found"))
	d, err := s.d.DeviceAuthorizations.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && d.RealmID != realm.ID) {
		return notFound
	}
	if err != nil {
		return err
	}
	err = s.d.DeviceAuthorizations.Decide(ctx, d.ID, repository.DeviceAuthorizationDecision{Status: domain.DeviceAuthorizationDenied}, s.d.Now())
	if errors.Is(err, repository.ErrNotFound) {
		return notFound // decided or expired meanwhile
	}
	if err != nil {
		return fmt.Errorf("cancel device authorization: %w", err)
	}
	client := s.namedClients(ctx, []string{d.ClientRefID}, map[string]string{})[0]
	s.auditAdmin(ctx, actor, realm.ID, audit.DeviceCancelled, "DeviceAuthorization", d.ID, domain.AuditLogWarning, map[string]interface{}{
		"client_ref": d.ClientRefID, "client": client.Name, "scopes": d.Scopes,
	})
	return nil
}
