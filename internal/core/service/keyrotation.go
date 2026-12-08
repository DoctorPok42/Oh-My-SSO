package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
	"sso.internal/sso/internal/keymanager"
)


const (
	// DefaultKeyRotationGrace is used when the realm has no InstanceSettings
	// (or a non-positive value). 24h covers any token lifetime we plan to
	// use (id_token / access_token: minutes to one hour) with a wide margin.
	DefaultKeyRotationGrace = 24 * time.Hour

	// MinKeyRotationGrace is the shortest grace period accepted for a normal
	// rotation. It must stay above "longest token lifetime + JWKS cache
	// max-age" (1h + 5min today), otherwise a perfectly valid token could
	// fail verification after a routine rotation.
	MinKeyRotationGrace = time.Hour

	// DefaultKeyRotationIntervalDays is the age at which a realm's jwt_signing
	// key is rotated automatically (key_rotation_interval_days; 0 turns it off).
	DefaultKeyRotationIntervalDays = 90
	MaxKeyRotationIntervalDays     = 3650

	// keyRotationClaimTTL is how long an instance holds the right to rotate a
	// realm's key. It must outlast a rotation (a KMS call, a few seconds); if
	// the instance dies, another one retries after it.
	keyRotationClaimTTL = 15 * time.Minute

	keyRotationReasonGraceEnded = "grace period ended"
)

var (
	ErrGraceTooShort               = errors.New("service: key rotation grace period is too short")
	ErrUnsupportedRotationPurpose  = errors.New("service: rotation is not supported for this key purpose")
	ErrRotationTriggeredByRequired = errors.New("service: key rotation needs a triggered_by value")
	ErrCompromisedReasonRequired   = errors.New("service: a compromised-key rotation needs a reason")
	// ErrPendingKeyExists: a staged rotation already waits for Activate.
	ErrPendingKeyExists = errors.New("service: a pending key already exists: activate it first (or rotate with compromised)")
	// ErrNoPendingKey: Activate found no "pending" key to activate.
	ErrNoPendingKey = errors.New("service: no pending key to activate")
	// ErrActivationNotSupported: this purpose rotates in one step, it never
	// has pending keys.
	ErrActivationNotSupported = errors.New("service: this key purpose rotates in one step, there is nothing to activate")
)

var rotatablePurposes = map[domain.SigningKeyPurpose]bool{
	domain.SigningKeyPurposeJWT:         true,
	domain.SigningKeyPurposeSAMLSigning: true,
}

// stagedPurposes rotate in two steps (Rotate creates a "pending" key,
// Activate makes it sign).
var stagedPurposes = map[domain.SigningKeyPurpose]bool{
	domain.SigningKeyPurposeSAMLSigning: true,
}

// KeyRotationService creates, rotates and retires signing keys.
type KeyRotationService struct {
	keys       repository.SigningKeyRepository
	logs       repository.KeyRotationLogRepository
	audit      repository.AuditLogRepository // nil: KeyRotationLog only
	alerts     Alerter                       // nil: no alert
	settings   repository.InstanceSettingsRepository
	km         keymanager.KeyManager
	kmsBackend string // "vault", "local_dev", "ovhkms": stored on each key
	now        func() time.Time
	logger     *slog.Logger
}

type KeyRotationOption func(*KeyRotationService)

// WithKeyRotationClock injects a fake clock (tests).
func WithKeyRotationClock(now func() time.Time) KeyRotationOption {
	return func(s *KeyRotationService) { s.now = now }
}

func WithKeyRotationLogger(l *slog.Logger) KeyRotationOption {
	return func(s *KeyRotationService) { s.logger = l }
}

// WithKeyRotationAudit also writes each step to the realm's audit log
// (signing_key.created, .rotated, .activated, .retired, .compromised).
func WithKeyRotationAudit(a repository.AuditLogRepository) KeyRotationOption {
	return func(s *KeyRotationService) { s.audit = a }
}

// WithKeyRotationAlerts tells the administrators when the automatic rotation
// fails or is overdue (RunRetirer).
func WithKeyRotationAlerts(a Alerter) KeyRotationOption {
	return func(s *KeyRotationService) { s.alerts = a }
}

func NewKeyRotationService(
	keys repository.SigningKeyRepository,
	logs repository.KeyRotationLogRepository,
	settings repository.InstanceSettingsRepository,
	km keymanager.KeyManager,
	kmsBackend string,
	opts ...KeyRotationOption,
) *KeyRotationService {
	s := &KeyRotationService{
		keys:       keys,
		logs:       logs,
		settings:   settings,
		km:         km,
		kmsBackend: kmsBackend,
		now:        time.Now,
		logger:     slog.Default(),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// RotateInput describes one rotation.
type RotateInput struct {
	RealmID string
	// Purpose defaults to jwt_signing.
	Purpose domain.SigningKeyPurpose
	// KeyType of the new key. Empty means "same type as the current active
	// key", or RSA if there is none (RS256 is the one algorithm every OIDC
	// client must support, OIDC Core §15.1).
	KeyType domain.SigningKeyType
	// RSABits is the size of a new RSA key: 2048, 3072 or 4096. 0 keeps the
	// size of the current key (2048 when there is none or it is not RSA).
	RSABits int
	// Grace overrides the realm's key_rotation_grace_hours when > 0.
	Grace time.Duration
	// Compromised retires every previous key of that purpose immediately,
	// with no grace period: tokens they signed stop verifying right away
	// (users have to log in again). Use it when a private key may have leaked.
	Compromised bool
	// TriggeredBy is written to KeyRotationLog: "user:<id>", "cli:<os user>"...
	TriggeredBy string
	Reason      string
}

// RotateResult tells what happened, for the HTTP response / CLI output.
type RotateResult struct {
	// NewKey is the key created (Rotate) or activated (Activate). After a
	// staged rotation its status is "pending".
	NewKey *domain.SigningKey
	// Rotating are the previous active keys, now in their grace period.
	Rotating []*domain.SigningKey
	// Retired are the keys retired by this call: expired ones found on the
	// way, plus every previous key on a compromised rotation.
	Retired []*domain.SigningKey
	// Grace is the grace period applied to Rotating (0 when compromised).
	Grace time.Duration
}

// Rotate creates a new key, which becomes the one that signs, then moves the
// previous active keys of the same purpose to "rotating" (or straight to
// "retired" when Compromised).
//
// Order matters: the new key is created FIRST. If something fails afterwards,
// the realm has two active keys for a while, which is harmless (Signer picks
// the newest, both are published). The opposite order could leave a realm
// with no active key at all, i.e. unable to issue any token.
//
// Concurrency: only keys created before the new one are demoted. If two
// rotations run at the same time, the most recent key stays active and the
// other one is demoted by the most recent rotation - never both.
func (s *KeyRotationService) Rotate(ctx context.Context, in RotateInput) (*RotateResult, error) {
	if in.Purpose == "" {
		in.Purpose = domain.SigningKeyPurposeJWT
	}
	if err := s.validate(in); err != nil {
		return nil, err
	}

	grace, err := s.gracePeriod(ctx, in)
	if err != nil {
		return nil, err
	}

	res := &RotateResult{Grace: grace}

	// Tidy up first: rotating keys whose grace already ended. Best effort,
	// a failure here must not block an (maybe urgent) rotation.
	expired, err := s.RetireExpired(ctx, in.RealmID, in.TriggeredBy)
	if err != nil {
		s.logger.WarnContext(ctx, "key rotation: could not retire expired keys",
			"realm_id", in.RealmID, "error", err)
	}
	res.Retired = append(res.Retired, expired...)

	current, err := s.keys.ListActiveByRealm(ctx, in.RealmID)
	if err != nil {
		return nil, fmt.Errorf("key rotation: list keys: %w", err)
	}
	current = filterPurpose(current, in.Purpose)

	keyType := in.KeyType
	if keyType == "" {
		keyType = domain.SigningKeyRSA
		if newest := newestWithStatus(current, domain.SigningKeyActive); newest != nil {
			keyType = newest.KeyType
		}
	}
	bits := in.RSABits
	if bits == 0 && keyType == domain.SigningKeyRSA {
		// Keep the size the realm chose: an automatic rotation must not
		// bring a 4096-bit realm back to 2048.
		if newest := newestWithStatus(current, domain.SigningKeyActive); newest != nil {
			bits = rsaBitsOf(newest.PublicKey)
		}
	}

	// Two-step purposes (SAML): the new key only signs after Activate, unless
	// there is no key to replace yet or the old one is compromised.
	staged := stagedPurposes[in.Purpose] && !in.Compromised &&
		newestWithStatus(current, domain.SigningKeyActive) != nil
	status := domain.SigningKeyActive
	if staged {
		if newestWithStatus(current, domain.SigningKeyPending) != nil {
			return nil, ErrPendingKeyExists
		}
		status = domain.SigningKeyPending
	}

	newKey, err := GenerateSigningKey(ctx, s.km, s.keys, s.kmsBackend, GenerateSigningKeyParams{
		RealmID: in.RealmID,
		KeyType: keyType,
		RSABits: bits,
		Purpose: in.Purpose,
		Status:  status,
		Now:     s.now,
	})
	if err != nil {
		return nil, fmt.Errorf("key rotation: %w", err)
	}
	res.NewKey = newKey

	// From here on, keep going on errors: every step left undone is safe and
	// is redone by the next rotation; errors are returned together.
	var errs []error
	reason := in.Reason
	if staged {
		reason = joinReason(in.Reason, "staged: published, signs after activation")
	}
	if err := s.log(ctx, newKey, domain.KeyRotationCreated, in.TriggeredBy, reason); err != nil {
		errs = append(errs, err)
	}
	if staged {
		// Nothing else changes now: the current key keeps signing. Activate
		// demotes it later, with the grace period known at that moment.
		res.Grace = 0
		if len(errs) > 0 {
			return res, fmt.Errorf("key rotation: new key %s is pending, but: %w", newKey.Kid, errors.Join(errs...))
		}
		return res, nil
	}

	retireAfter := s.now().Add(grace)
	for _, old := range current {
		if old.ID == newKey.ID || old.CreatedAt.After(newKey.CreatedAt) {
			continue // a concurrent, more recent rotation: leave it alone
		}

		if in.Compromised {
			// Every previous key goes, rotating ones included: in an
			// emergency we do not know how far the leak goes.
			err := s.keys.Retire(ctx, old.ID)
			if errors.Is(err, repository.ErrNotFound) {
				continue // already retired by someone else
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("retire key %s: %w", old.Kid, err))
				continue
			}
			old.Status, old.RetiredAt = domain.SigningKeyRetired, s.now()
			res.Retired = append(res.Retired, old)
			if err := s.log(ctx, old, domain.KeyRotationCompromised, in.TriggeredBy, in.Reason); err != nil {
				errs = append(errs, err)
			}
			continue
		}

		if old.Status != domain.SigningKeyActive {
			continue // already rotating: keep its original deadline
		}
		rotated, err := s.demote(ctx, old, newKey, retireAfter, in.TriggeredBy, in.Reason)
		if err != nil {
			errs = append(errs, err)
		}
		if rotated {
			res.Rotating = append(res.Rotating, old)
		}
	}

	if in.Compromised {
		res.Grace = 0
	}
	if len(errs) > 0 {
		return res, fmt.Errorf("key rotation: new key %s is active, but: %w", newKey.Kid, errors.Join(errs...))
	}
	return res, nil
}

// demote moves one active key to "rotating" because newKey replaces it. It
// reports whether it did (false, nil: a concurrent rotation already did).
func (s *KeyRotationService) demote(ctx context.Context, old, newKey *domain.SigningKey, retireAfter time.Time, by, reason string) (bool, error) {
	err := s.keys.MarkRotating(ctx, old.ID, retireAfter)
	if errors.Is(err, repository.ErrNotFound) {
		return false, nil // demoted by a concurrent rotation
	}
	if err != nil {
		return false, fmt.Errorf("mark key %s rotating: %w", old.Kid, err)
	}
	old.Status, old.RetireAfter = domain.SigningKeyRotating, retireAfter
	if err := s.log(ctx, old, domain.KeyRotationRotated, by, joinReason(reason, "superseded by kid "+newKey.Kid)); err != nil {
		return true, err
	}
	return true, nil
}

func joinReason(reason, detail string) string {
	if reason == "" {
		return detail
	}
	return reason + " (" + detail + ")"
}

// ActivateInput describes the second step of a two-step rotation.
type ActivateInput struct {
	RealmID string
	// Purpose defaults to saml_signing, the only two-step purpose.
	Purpose domain.SigningKeyPurpose
	// Grace of the previous key, which stops signing now. 0: the realm's
	// key_rotation_grace_hours. Assertions it signed only live minutes, but
	// the usual minimum still applies.
	Grace       time.Duration
	TriggeredBy string
	Reason      string
}

func (s *KeyRotationService) Activate(ctx context.Context, in ActivateInput) (*RotateResult, error) {
	if in.Purpose == "" {
		in.Purpose = domain.SigningKeyPurposeSAMLSigning
	}
	if in.RealmID == "" {
		return nil, errors.New("service: key activation needs a realm")
	}
	if in.TriggeredBy == "" {
		return nil, ErrRotationTriggeredByRequired
	}
	if !stagedPurposes[in.Purpose] {
		return nil, fmt.Errorf("%w: %q", ErrActivationNotSupported, in.Purpose)
	}
	grace, err := s.gracePeriod(ctx, RotateInput{RealmID: in.RealmID, Grace: in.Grace})
	if err != nil {
		return nil, err
	}

	keys, err := s.keys.ListActiveByRealm(ctx, in.RealmID)
	if err != nil {
		return nil, fmt.Errorf("key activation: list keys: %w", err)
	}
	keys = filterPurpose(keys, in.Purpose)
	pending := newestWithStatus(keys, domain.SigningKeyPending)
	if pending == nil {
		return nil, ErrNoPendingKey
	}
	if err := s.keys.Activate(ctx, pending.ID); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrNoPendingKey // activated or retired concurrently
		}
		return nil, fmt.Errorf("key activation: %w", err)
	}
	pending.Status = domain.SigningKeyActive
	res := &RotateResult{NewKey: pending, Grace: grace}

	var errs []error
	if err := s.log(ctx, pending, domain.KeyRotationActivated, in.TriggeredBy, in.Reason); err != nil {
		errs = append(errs, err)
	}
	retireAfter := s.now().Add(grace)
	for _, old := range keys {
		if old.ID == pending.ID || old.Status != domain.SigningKeyActive || !old.CreatedAt.Before(pending.CreatedAt) {
			continue
		}
		rotated, err := s.demote(ctx, old, pending, retireAfter, in.TriggeredBy, in.Reason)
		if err != nil {
			errs = append(errs, err)
		}
		if rotated {
			res.Rotating = append(res.Rotating, old)
		}
	}
	if len(errs) > 0 {
		return res, fmt.Errorf("key activation: key %s signs now, but: %w", pending.Kid, errors.Join(errs...))
	}
	return res, nil
}

// RetireExpired retires the "rotating" keys of a realm whose grace deadline
// has passed. It is idempotent: running it twice does nothing the second
// time. This is the function a cron will call later.
func (s *KeyRotationService) RetireExpired(ctx context.Context, realmID, triggeredBy string) ([]*domain.SigningKey, error) {
	if triggeredBy == "" {
		return nil, ErrRotationTriggeredByRequired
	}
	keys, err := s.keys.ListActiveByRealm(ctx, realmID)
	if err != nil {
		return nil, fmt.Errorf("retire expired keys: list keys: %w", err)
	}

	now := s.now()
	var retired []*domain.SigningKey
	var errs []error
	for _, k := range keys {
		if k.Status != domain.SigningKeyRotating {
			continue
		}
		if k.RetireAfter.IsZero() {
			s.logger.WarnContext(ctx, "retire expired keys: rotating key without deadline, skipped",
				"realm_id", realmID, "kid", k.Kid)
			continue
		}
		if now.Before(k.RetireAfter) {
			continue // still in its grace period
		}
		err := s.keys.Retire(ctx, k.ID)
		if errors.Is(err, repository.ErrNotFound) {
			continue // retired concurrently
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("retire key %s: %w", k.Kid, err))
			continue
		}
		k.Status, k.RetiredAt = domain.SigningKeyRetired, now
		retired = append(retired, k)
		// An expired key must not stay visible in the wallet, as if valid.
		if rm, ok := s.km.(keymanager.KeyRemover); ok && k.KMSKeyReference != "" {
			if err := rm.DeleteKey(ctx, k.KMSKeyReference); err != nil {
				s.logger.WarnContext(ctx, "retire expired keys: could not remove key from the wallet",
					"realm_id", realmID, "kid", k.Kid, "error", err)
			}
		}
		if err := s.log(ctx, k, domain.KeyRotationRetired, triggeredBy, keyRotationReasonGraceEnded); err != nil {
			errs = append(errs, err)
		}
	}
	return retired, errors.Join(errs...)
}

// RotateDue rotates the realm's jwt_signing key when the one that signs is
// older than key_rotation_interval_days (0: never). It reports whether it
// rotated. Safe with several instances: only the one that wins
// ClaimKeyRotation rotates. The claim is kept after a rotation, failed or not,
// so a failure is retried after keyRotationClaimTTL, not at every tick.
//
// Only jwt_signing: a SAML rotation is two-step (the administrator activates
// the new key once the service providers have it), so it stays manual. Never
// with the local_dev key manager either.
func (s *KeyRotationService) RotateDue(ctx context.Context, realmID string) (bool, error) {
	if s.kmsBackend == "local_dev" {
		// Its private keys live in the memory of one process: a key made here
		// could never sign in the other server (same rule as the Admin API).
		return false, nil
	}
	st, err := s.settings.GetByRealmID(ctx, realmID)
	if errors.Is(err, repository.ErrNotFound) {
		// A realm made without its settings (idp dev seed) shows the defaults
		// in the console, so give it the row: the claim needs one.
		_, createErr := s.settings.Create(ctx, repository.CreateInstanceSettingsParams{RealmID: realmID})
		if st, err = s.settings.GetByRealmID(ctx, realmID); err != nil { // another instance may have created it first
			return false, fmt.Errorf("key auto-rotation: instance settings: %w", errors.Join(err, createErr))
		}
	} else if err != nil {
		return false, fmt.Errorf("key auto-rotation: read instance settings: %w", err)
	}
	if st.KeyRotationIntervalDays <= 0 {
		return false, nil
	}
	keys, err := s.keys.ListActiveByRealm(ctx, realmID)
	if err != nil {
		return false, fmt.Errorf("key auto-rotation: list keys: %w", err)
	}
	current := newestWithStatus(filterPurpose(keys, domain.SigningKeyPurposeJWT), domain.SigningKeyActive)
	now := s.now()
	if current == nil || now.Sub(current.CreatedAt) < time.Duration(st.KeyRotationIntervalDays)*24*time.Hour {
		return false, nil // no key to replace, or not old enough
	}
	if ok, err := s.settings.ClaimKeyRotation(ctx, realmID, now, now.Add(keyRotationClaimTTL)); err != nil || !ok {
		return false, err
	}
	_, err = s.Rotate(ctx, RotateInput{
		RealmID:     realmID,
		Purpose:     domain.SigningKeyPurposeJWT,
		TriggeredBy: "system",
		Reason:      fmt.Sprintf("scheduled rotation: the key is older than %d days", st.KeyRotationIntervalDays),
	})
	return true, err
}

// RunRetirer, every interval and until ctx ends, for every realm: retires the
// expired keys (and removes them from the wallet), then rotates the key if it
// is due (RotateDue). A failed rotation is logged as an error.
func (s *KeyRotationService) RunRetirer(ctx context.Context, realms func(context.Context) ([]*domain.Realm, error), interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list, err := realms(ctx)
		if err != nil {
			s.logger.WarnContext(ctx, "key retirer: could not list realms", "error", err)
			continue
		}
		for _, r := range list {
			if _, err := s.RetireExpired(ctx, r.ID, "system"); err != nil {
				s.logger.WarnContext(ctx, "key retirer: retire expired keys", "realm_id", r.ID, "error", err)
			}
			rotated, err := s.RotateDue(ctx, r.ID)
			switch {
			case err != nil:
				s.logger.ErrorContext(ctx, "key auto-rotation failed", "realm_id", r.ID, "error", err)
				s.alert(ctx, AdminAlert{
					Kind: domain.AlertKeyRotationFailed, Key: r.ID, RealmID: r.ID, Realm: r.Name, Detail: err.Error(),
					Message: i18n.M("alert.key_rotation_failed.text", "The automatic rotation of the signing key of the realm {realm} failed. It is tried again later.", "realm", r.Name),
				})
			case rotated:
				s.logger.InfoContext(ctx, "key auto-rotation: signing key rotated", "realm_id", r.ID)
			default:
				if age, days, late := s.rotationOverdue(ctx, r.ID); late {
					s.alert(ctx, AdminAlert{
						Kind: domain.AlertKeyRotationOverdue, Key: r.ID, RealmID: r.ID, Realm: r.Name,
						Message: i18n.M("alert.key_rotation_overdue.text", "The signing key of the realm {realm} is {age} days old, past its rotation interval of {days} days: the automatic rotation does not happen.",
							"realm", r.Name, "age", int(age/(24*time.Hour)), "days", days),
					})
				}
			}
		}
	}
}

func (s *KeyRotationService) alert(ctx context.Context, a AdminAlert) {
	if s.alerts != nil {
		s.alerts.Raise(ctx, a)
	}
}

// keyRotationOverdueAfter: how long past its interval a key may go before
// its rotation is reported overdue.
const keyRotationOverdueAfter = 24 * time.Hour

// rotationOverdue: the realm's jwt_signing key is keyRotationOverdueAfter
// past its rotation interval. A read that fails reports nothing: the next
// tick looks again.
func (s *KeyRotationService) rotationOverdue(ctx context.Context, realmID string) (age time.Duration, intervalDays int, overdue bool) {
	if s.kmsBackend == "local_dev" {
		return 0, 0, false // never rotated automatically (RotateDue)
	}
	st, err := s.settings.GetByRealmID(ctx, realmID)
	if err != nil || st.KeyRotationIntervalDays <= 0 {
		return 0, 0, false
	}
	keys, err := s.keys.ListActiveByRealm(ctx, realmID)
	if err != nil {
		return 0, 0, false
	}
	current := newestWithStatus(filterPurpose(keys, domain.SigningKeyPurposeJWT), domain.SigningKeyActive)
	if current == nil {
		return 0, 0, false
	}
	age = s.now().Sub(current.CreatedAt)
	return age, st.KeyRotationIntervalDays, age > time.Duration(st.KeyRotationIntervalDays)*24*time.Hour+keyRotationOverdueAfter
}

// List returns every key of a realm (retired included), newest first.
func (s *KeyRotationService) List(ctx context.Context, realmID string) ([]*domain.SigningKey, error) {
	return s.keys.ListByRealm(ctx, realmID)
}

// GracePeriod returns the grace period configured for a realm.
func (s *KeyRotationService) GracePeriod(ctx context.Context, realmID string) (time.Duration, error) {
	settings, err := s.settings.GetByRealmID(ctx, realmID)
	if errors.Is(err, repository.ErrNotFound) {
		return DefaultKeyRotationGrace, nil
	}
	if err != nil {
		// Unlike the session policy, do not silently fall back: a rotation
		// is rare and deliberate, the operator should see the problem.
		return 0, fmt.Errorf("key rotation: read instance settings: %w", err)
	}
	if settings.KeyRotationGraceHours <= 0 {
		return DefaultKeyRotationGrace, nil
	}
	return time.Duration(settings.KeyRotationGraceHours) * time.Hour, nil
}

func (s *KeyRotationService) gracePeriod(ctx context.Context, in RotateInput) (time.Duration, error) {
	if in.Compromised {
		return 0, nil
	}
	grace := in.Grace
	if grace <= 0 {
		var err error
		if grace, err = s.GracePeriod(ctx, in.RealmID); err != nil {
			return 0, err
		}
	}
	if grace < MinKeyRotationGrace {
		return 0, fmt.Errorf("%w: %s (minimum %s)", ErrGraceTooShort, grace, MinKeyRotationGrace)
	}
	return grace, nil
}

func (s *KeyRotationService) validate(in RotateInput) error {
	if in.RealmID == "" {
		return errors.New("service: key rotation needs a realm")
	}
	if in.TriggeredBy == "" {
		return ErrRotationTriggeredByRequired
	}
	if !rotatablePurposes[in.Purpose] {
		return fmt.Errorf("%w: %q", ErrUnsupportedRotationPurpose, in.Purpose)
	}
	if in.Compromised && in.Reason == "" {
		return ErrCompromisedReasonRequired
	}
	if in.KeyType != "" {
		if _, err := toKeyManagerType(in.KeyType); err != nil {
			return err
		}
		if in.Purpose == domain.SigningKeyPurposeSAMLSigning && in.KeyType != domain.SigningKeyRSA {
			return ErrSAMLKeyMustBeRSA
		}
	}
	return nil
}

func (s *KeyRotationService) log(ctx context.Context, key *domain.SigningKey, action domain.KeyRotationAction, by, reason string) error {
	s.auditStep(ctx, key, action, by, reason)
	_, err := s.logs.Create(ctx, repository.CreateKeyRotationLogParams{
		SigningKeyID: key.ID,
		Action:       action,
		TriggeredBy:  by,
		Reason:       reason,
	})
	if err != nil {
		return fmt.Errorf("write key rotation log (%s): %w", action, err)
	}
	return nil
}

// auditStep writes one key rotation step to the audit log. A failure is
// logged only: KeyRotationLog stays the reference for keys.
func (s *KeyRotationService) auditStep(ctx context.Context, key *domain.SigningKey, step domain.KeyRotationAction, by, reason string) {
	if s.audit == nil || key.RealmID == "" {
		return
	}
	action, level := "", domain.AuditLogInfo
	switch step {
	case domain.KeyRotationCreated:
		action = audit.SigningKeyCreated
	case domain.KeyRotationRotated:
		action = audit.SigningKeyRotated
	case domain.KeyRotationActivated:
		action, level = audit.SigningKeyActivated, domain.AuditLogWarning
	case domain.KeyRotationRetired, domain.KeyRotationDeleted:
		action = audit.SigningKeyRetired
	case domain.KeyRotationCompromised:
		action, level = audit.SigningKeyCompromised, domain.AuditLogCritical
	default:
		return
	}
	actorType, actorID := domain.AuditActorFromTrigger(by, "")
	details := map[string]interface{}{
		"kid": key.Kid, "purpose": string(key.Purpose), "key_type": string(key.KeyType), "triggered_by": by,
	}
	if reason != "" {
		details["reason"] = reason
	}
	if !key.RetireAfter.IsZero() && step == domain.KeyRotationRotated {
		details["retire_after"] = key.RetireAfter.UTC().Format(time.RFC3339)
	}
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID: key.RealmID, UserID: actorID, ActorType: actorType, Action: action,
		ResourceType: "SigningKey", ResourceID: key.ID, Level: level, Status: domain.AuditLogSuccess, Details: details,
	}); err != nil {
		s.logger.WarnContext(ctx, "key rotation: audit write failed", "kid", key.Kid, "action", action, "error", err)
	}
}

func filterPurpose(keys []*domain.SigningKey, purpose domain.SigningKeyPurpose) []*domain.SigningKey {
	out := keys[:0:0]
	for _, k := range keys {
		if k.Purpose == purpose {
			out = append(out, k)
		}
	}
	return out
}

func newestWithStatus(keys []*domain.SigningKey, status domain.SigningKeyStatus) *domain.SigningKey {
	var best *domain.SigningKey
	for _, k := range keys {
		if k.Status == status && (best == nil || k.CreatedAt.After(best.CreatedAt)) {
			best = k
		}
	}
	return best
}
