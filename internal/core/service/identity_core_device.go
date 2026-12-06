package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

// Device authorization grant (RFC 8628). The OIDC adapter draws the codes
// and runs the sign-in; the core keeps the requests (hashed codes), decides
// them once, and writes the AuditLog.

const (
	DefaultDeviceCodeLifetimeSeconds = 600
	MinDeviceCodeLifetimeSeconds     = 60
	MaxDeviceCodeLifetimeSeconds     = 3600
	DefaultDevicePollIntervalSeconds = 5
	MaxDevicePollIntervalSeconds     = 60
)

func hashDeviceCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func (s *IdentityCoreService) DeviceFlowPolicy(ctx context.Context, realmID string) (lifetime, interval time.Duration) {
	st := s.settings.get(ctx, realmID)
	return seconds(st.DeviceCodeLifetimeSeconds, DefaultDeviceCodeLifetimeSeconds*time.Second),
		seconds(st.DevicePollIntervalSeconds, DefaultDevicePollIntervalSeconds*time.Second)
}

func (s *IdentityCoreService) StartDeviceAuthorization(ctx context.Context, r core.DeviceRequest) (*domain.DeviceAuthorization, error) {
	lifetime, _ := s.DeviceFlowPolicy(ctx, r.RealmID)
	d, err := s.devices.Create(ctx, &domain.DeviceAuthorization{
		RealmID:        r.RealmID,
		ClientRefID:    r.ClientRef,
		DeviceCodeHash: hashDeviceCode(r.DeviceCode),
		UserCodeHash:   hashDeviceCode(r.UserCode),
		Scopes:         nonNilScopes(r.Scopes),
		IPAddress:      r.IPAddress,
		UserAgent:      r.UserAgent,
		ExpiresAt:      s.now().Add(lifetime),
	})
	if errors.Is(err, repository.ErrConflict) {
		return nil, core.ErrDeviceUserCodeTaken
	}
	if err != nil {
		return nil, fmt.Errorf("start device authorization: %w", err)
	}
	return d, nil
}

func (s *IdentityCoreService) PendingDeviceAuthorization(ctx context.Context, realmID, userCode string) (*domain.DeviceAuthorization, error) {
	d, err := s.devices.GetByUserCode(ctx, realmID, hashDeviceCode(userCode))
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("device authorization: %w", err)
	}
	if d.Status != domain.DeviceAuthorizationPending || d.Expired(s.now()) {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	return d, nil
}

func (s *IdentityCoreService) ApproveDeviceAuthorization(ctx context.Context, a core.DeviceApproval) error {
	d, err := s.pendingDevice(ctx, a.ID)
	if err != nil {
		return err
	}
	sess, err := s.sessions.GetActive(ctx, a.SessionID)
	if err != nil {
		return err
	}
	if sess.RealmID != d.RealmID {
		return core.ErrDeviceAuthorizationNotFound
	}
	err = s.devices.Decide(ctx, d.ID, repository.DeviceAuthorizationDecision{
		Status: domain.DeviceAuthorizationApproved, UserID: sess.UserID, SessionID: sess.ID,
		Subject: a.Subject, AuthTime: a.AuthTime, AMR: a.AMR,
	}, s.now())
	if errors.Is(err, repository.ErrNotFound) {
		return core.ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return fmt.Errorf("approve device authorization: %w", err)
	}
	s.auditDevice(ctx, d, repository.CreateAuditLogParams{
		Action: audit.DeviceApproved, UserID: sess.UserID, IPAddress: a.IPAddress, UserAgent: a.UserAgent, Status: domain.AuditLogSuccess,
	})
	return nil
}

func (s *IdentityCoreService) DenyDeviceAuthorization(ctx context.Context, dn core.DeviceDenial) error {
	d, err := s.pendingDevice(ctx, dn.ID)
	if err != nil {
		return err
	}
	userID := ""
	if dn.SessionID != "" {
		if sess, err := s.sessions.GetActive(ctx, dn.SessionID); err == nil && sess.RealmID == d.RealmID {
			userID = sess.UserID
		}
	}
	err = s.devices.Decide(ctx, d.ID, repository.DeviceAuthorizationDecision{Status: domain.DeviceAuthorizationDenied, UserID: userID}, s.now())
	if errors.Is(err, repository.ErrNotFound) {
		return core.ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return fmt.Errorf("deny device authorization: %w", err)
	}
	s.auditDevice(ctx, d, repository.CreateAuditLogParams{
		Action: audit.DeviceDenied, UserID: userID, IPAddress: dn.IPAddress, UserAgent: dn.UserAgent, Status: domain.AuditLogFailure,
		Details: map[string]interface{}{"reason": dn.Reason},
	})
	return nil
}

func (s *IdentityCoreService) PollDeviceAuthorization(ctx context.Context, realmID, clientRef, deviceCode string) (*domain.DeviceAuthorization, error) {
	d, err := s.devices.GetByDeviceCode(ctx, hashDeviceCode(deviceCode))
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("device authorization: %w", err)
	}
	if d.RealmID != realmID || d.ClientRefID != clientRef {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	if d.Status == domain.DeviceAuthorizationApproved && !d.Expired(s.now()) {
		// One set of tokens per approval: of two polls racing, one consumes it.
		taken, err := s.devices.Consume(ctx, d.ID)
		if err != nil {
			return nil, fmt.Errorf("consume device authorization: %w", err)
		}
		if !taken {
			return nil, core.ErrDeviceAuthorizationNotFound
		}
	}
	return d, nil
}

// pendingDevice: the request, while it can still be decided (Decide checks
// again, atomically).
func (s *IdentityCoreService) pendingDevice(ctx context.Context, id string) (*domain.DeviceAuthorization, error) {
	d, err := s.devices.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("device authorization: %w", err)
	}
	if d.Status != domain.DeviceAuthorizationPending || d.Expired(s.now()) {
		return nil, core.ErrDeviceAuthorizationNotFound
	}
	return d, nil
}

// auditDevice writes the entry of a decision: entry holds what the caller
// knows (action, user, address, status, extra details); the request's own
// fields are added. UserID empty: nobody signed in (a request denied before
// the sign-in). The decision stands if the write fails.
func (s *IdentityCoreService) auditDevice(ctx context.Context, d *domain.DeviceAuthorization, entry repository.CreateAuditLogParams) {
	if s.audit == nil {
		return
	}
	details := map[string]interface{}{"client_ref": d.ClientRefID, "scopes": d.Scopes}
	if c, err := s.clients.GetByID(ctx, d.ClientRefID); err == nil {
		details["client"] = clientDisplayName(c)
	}
	for k, v := range entry.Details {
		details[k] = v
	}
	entry.RealmID, entry.ResourceType, entry.ResourceID = d.RealmID, "DeviceAuthorization", d.ID
	entry.Level, entry.Details = domain.AuditLogInfo, details
	if entry.UserID == "" {
		entry.ActorType = domain.AuditActorAnonymous
	}
	if _, err := s.audit.Create(ctx, entry); err != nil {
		s.logger.ErrorContext(ctx, "device authorization: could not write the audit log", "action", entry.Action, "error", err)
	}
}
