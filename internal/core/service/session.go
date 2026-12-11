package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/sessioncache"
)

var ErrSessionInvalid = core.ErrSessionInvalid // alias: same variable as core
var ErrReauthRequired = errors.New("service: reauthentication required for this app")
var ErrClientSessionLimitTooLong = errors.New("service: app session limit exceeds realm limit")

const (
	// Aligned https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#introduction
	defaultSessionMaxLifetime = 8 * time.Hour
	defaultSessionIdleTimeout = 10 * time.Minute

	// "Keep me signed in". 30 days is the NIST SP 800-63B-4 ceiling for
	// reauthentication at AAL1; the idle timeout ends a session forgotten
	// on a device. https://pages.nist.gov/800-63-4/sp800-63b/aal
	defaultRememberMeMaxDays  = 30
	defaultRememberMeIdleDays = 7
	// maxRememberMeDays: browsers cap a cookie's lifetime at 400 days.
	maxRememberMeDays = 365

	// Offline sessions (scope offline_access): what keeps a mobile or desktop
	// application signed in. The idle timeout counts from the last refresh.
	defaultOfflineIdleDays = 30
	defaultOfflineMaxDays  = 365
	MaxOfflineDays         = 3650

	touchInterval  = time.Minute
	policyCacheTTL = time.Minute
)

type SessionService struct {
	sessions repository.SessionRepository
	settings repository.InstanceSettingsRepository
	tokens   repository.TokenRepository // revoked in cascade with their session
	cache    sessioncache.Cache
	now      func() time.Time
	logger   *slog.Logger

	policyMu    sync.Mutex
	policyCache map[string]cachedPolicy

	observers []LoginObserver
	audit     repository.AuditLogRepository // nil: sign-outs are not audited
	revokers  []RevocationObserver

	// logouts: the back-channel logouts to send when a session ends (nil:
	// none). logoutQueued is called after rows were added (wakes the
	// sender of this process, if any).
	logouts      repository.LogoutOutboxRepository
	logoutQueued func()

	// tx makes a revocation (sessions, tokens, outbox rows) one transaction:
	// a session is never revoked without its logouts queued.
	tx repository.Transactor
}

// WithTransactor sets the transactions of the revocations (default: none,
// for stores without transactions).
func WithTransactor(t repository.Transactor) SessionOption {
	return func(s *SessionService) { s.tx = t }
}

// WithLogoutOutbox queues a back-channel logout for every OIDC client of a
// session that ends (OIDC Back-Channel Logout 1.0), in the transaction of
// the revocation when there is one. queued (may be nil) is called once rows
// were added.
func WithLogoutOutbox(o repository.LogoutOutboxRepository, queued func()) SessionOption {
	return func(s *SessionService) { s.logouts, s.logoutQueued = o, queued }
}

// backChannelLogoutWindow: a client that cannot be reached is tried again
// for that long after the session ended.
const backChannelLogoutWindow = 24 * time.Hour

// RevocationObserver is told when every session of a user is revoked
// (password reset, MFA reset, an admin, a suspension): the trusted devices
type RevocationObserver interface {
	AllSessionsRevoked(ctx context.Context, userID string, reason domain.SessionRevokedReason)
}

// WithRevocationObserver adds o to the observers of RevokeAllForUser.
func WithRevocationObserver(o RevocationObserver) SessionOption {
	return func(s *SessionService) { s.revokers = append(s.revokers, o) }
}

type LoginObserver interface {
	SessionCreated(ctx context.Context, sess *domain.Session)
}

// WithLoginObserver plugs a LoginObserver into Create. Several can be
// plugged: they are called in order.
func WithLoginObserver(o LoginObserver) SessionOption {
	return func(s *SessionService) { s.observers = append(s.observers, o) }
}

// WithAuditLog records the sign-outs the users ask for (EndSession, Logout)
// in the audit log.
func WithAuditLog(a repository.AuditLogRepository) SessionOption {
	return func(s *SessionService) { s.audit = a }
}

type cachedPolicy struct {
	policy    sessionPolicy
	fetchedAt time.Time
}

type SessionOption func(*SessionService)

func WithClock(now func() time.Time) SessionOption {
	return func(s *SessionService) { s.now = now }
}

func WithLogger(l *slog.Logger) SessionOption {
	return func(s *SessionService) { s.logger = l }
}

func NewSessionService(
	sessions repository.SessionRepository,
	settings repository.InstanceSettingsRepository,
	tokens repository.TokenRepository,
	cache sessioncache.Cache,
	opts ...SessionOption,
) *SessionService {
	s := &SessionService{
		sessions:    sessions,
		settings:    settings,
		tokens:      tokens,
		cache:       cache,
		now:         time.Now,
		logger:      slog.Default(),
		policyCache: make(map[string]cachedPolicy),
		tx:          repository.NoTransaction{},
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

type CreateSessionInput struct {
	RealmID       string
	UserID        string
	IPAddress     string
	UserAgent     string
	AuthMethod    string
	MFAVerified   bool
	MFAMethodType string
	// MFAVerifiedAt defaults to "now" when MFAVerified is true.
	MFAVerifiedAt     time.Time
	DeviceFingerprint string
	// RememberMe asks for a remembered session ("Keep me signed in"). It is
	// ignored when the realm does not allow it: check the RememberMe field
	// of the session that Create returns.
	RememberMe bool
	// TrustedDevice: the second factor was skipped on a trusted device.
	TrustedDevice bool
	// Unproven: see domain.Session.
	Unproven bool
}

// DeviceFingerprint turns the random id of the sso_device cookie into what
// sessions store: its SHA-256, like every other token we keep. "" stays "".
func DeviceFingerprint(deviceID string) string {
	if deviceID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("device:" + deviceID))
	return hex.EncodeToString(sum[:])
}

func (s *SessionService) Create(ctx context.Context, in CreateSessionInput) (rawToken string, sess *domain.Session, err error) {
	policy := s.policy(ctx, in.RealmID)

	rawToken = rand.Text()
	authMethod := in.AuthMethod
	if authMethod == "" {
		authMethod = domain.AuthMethodPassword
	}
	mfaAt := in.MFAVerifiedAt
	if in.MFAVerified && mfaAt.IsZero() {
		mfaAt = s.now()
	}

	remember := in.RememberMe && policy.rememberMe
	lifetime := policy.MaxLifetime
	if remember {
		lifetime = policy.RememberMeMaxLifetime
	}

	now := s.now()
	sess, err = s.sessions.Create(ctx, repository.CreateSessionParams{
		CreatedAt:         now,
		TokenHash:         HashSessionToken(rawToken),
		RealmID:           in.RealmID,
		UserID:            in.UserID,
		ExpiresAt:         now.Add(lifetime),
		RememberMe:        remember,
		IPAddress:         in.IPAddress,
		UserAgent:         in.UserAgent,
		MFAVerified:       in.MFAVerified,
		MFAMethodType:     in.MFAMethodType,
		MFAVerifiedAt:     mfaAt,
		AuthMethod:        authMethod,
		DeviceFingerprint: in.DeviceFingerprint,
		TrustedDevice:     in.TrustedDevice && !in.MFAVerified,
		Unproven:          in.Unproven,
	})
	if err != nil {
		return "", nil, fmt.Errorf("create session: %w", err)
	}

	for _, o := range s.observers {
		o.SessionCreated(ctx, sess)
	}
	return rawToken, sess, nil
}

// CreateOffline opens the offline session of a client for the user of
// parent, the browser session the authorization went through: it keeps the
// user's authentication (method, second factor) and nothing else. No cookie
// points to it (its token is thrown away), so it is reached through its id
// only, from a refresh token. No sign-in observer is told: this is not a
// sign-in.
// shortcut: auth_time and sid of the ID tokens of a refresh are this session's
// (created at the code exchange), not the browser's; store the parent's
// creation time and id if an application enforces max_age or sid.
func (s *SessionService) CreateOffline(ctx context.Context, parent *domain.Session, clientRef string) (*domain.Session, error) {
	policy := s.policy(ctx, parent.RealmID)
	now := s.now()
	sess, err := s.sessions.Create(ctx, repository.CreateSessionParams{
		CreatedAt:     now,
		TokenHash:     HashSessionToken(rand.Text()),
		RealmID:       parent.RealmID,
		UserID:        parent.UserID,
		ExpiresAt:     now.Add(policy.OfflineMaxLifetime),
		IPAddress:     parent.IPAddress,
		UserAgent:     parent.UserAgent,
		MFAVerified:   parent.MFAVerified,
		MFAMethodType: parent.MFAMethodType,
		MFAVerifiedAt: parent.MFAVerifiedAt,
		AuthMethod:    parent.AuthMethod,
		Unproven:      parent.Unproven,
		// No device fingerprint: ending a browser (or this session) must not
		// end the other one through "same device".
		Offline:     true,
		ClientRefID: clientRef,
	})
	if err != nil {
		return nil, fmt.Errorf("create offline session: %w", err)
	}
	s.auditOffline(ctx, sess)
	return sess, nil
}

func (s *SessionService) auditOffline(ctx context.Context, sess *domain.Session) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID:      sess.RealmID,
		UserID:       sess.UserID,
		Action:       audit.SessionOfflineStarted,
		ResourceType: "Session",
		ResourceID:   sess.ID,
		IPAddress:    sess.IPAddress,
		UserAgent:    sess.UserAgent,
		Level:        domain.AuditLogInfo,
		Status:       domain.AuditLogSuccess,
		Details:      map[string]interface{}{"client_ref": sess.ClientRefID},
	}); err != nil {
		s.logger.WarnContext(ctx, "audit: record offline session", "session_id", sess.ID, "error", err)
	}
}

type ClientSessionLimits struct {
	IdleTimeout time.Duration
	MaxLifetime time.Duration
}

func ClientSessionLimitsFromMinutes(idleMinutes, maxMinutes *int) ClientSessionLimits {
	var l ClientSessionLimits
	if idleMinutes != nil && *idleMinutes > 0 {
		l.IdleTimeout = time.Duration(*idleMinutes) * time.Minute
	}
	if maxMinutes != nil && *maxMinutes > 0 {
		l.MaxLifetime = time.Duration(*maxMinutes) * time.Minute
	}
	return l
}

func (s *SessionService) CheckClientSessionLimits(ctx context.Context, realmID string, limits ClientSessionLimits) error {
	policy := s.policy(ctx, realmID)
	if limits.IdleTimeout > policy.IdleTimeout {
		return fmt.Errorf("%w: idle %s > realm %s", ErrClientSessionLimitTooLong, limits.IdleTimeout, policy.IdleTimeout)
	}
	if limits.MaxLifetime > policy.MaxLifetime {
		return fmt.Errorf("%w: max %s > realm %s", ErrClientSessionLimitTooLong, limits.MaxLifetime, policy.MaxLifetime)
	}
	return nil
}

func (s *SessionService) Validate(ctx context.Context, realmID, rawToken string) (*domain.Session, error) {
	return s.validate(ctx, realmID, rawToken, ClientSessionLimits{})
}

func (s *SessionService) ValidateForClient(ctx context.Context, realmID, rawToken string, limits ClientSessionLimits) (*domain.Session, error) {
	return s.validate(ctx, realmID, rawToken, limits)
}

func (s *SessionService) validate(ctx context.Context, realmID, rawToken string, limits ClientSessionLimits) (*domain.Session, error) {
	if rawToken == "" {
		return nil, ErrSessionInvalid
	}
	tokenHash := HashSessionToken(rawToken)

	sess, fromCache, err := s.lookup(ctx, tokenHash)
	if err != nil {
		return nil, err
	}

	if sess.Status != domain.SessionActive {
		return nil, ErrSessionInvalid
	}

	if sess.RealmID != realmID {
		return nil, ErrSessionInvalid
	}

	now := s.now()
	policy := s.policy(ctx, realmID)

	if policy.Expired(sess, now) {
		s.expire(ctx, sess)
		return nil, ErrSessionInvalid
	}

	if limits.MaxLifetime > 0 && !now.Before(sess.CreatedAt.Add(limits.MaxLifetime)) {
		return nil, ErrReauthRequired
	}
	if limits.IdleTimeout > 0 && !now.Before(sess.LastActivityAt.Add(limits.IdleTimeout)) {
		return nil, ErrReauthRequired
	}

	if now.Sub(sess.LastActivityAt) >= touchInterval && !s.touch(ctx, sess, now) {
		return nil, ErrSessionInvalid
	}

	if !fromCache {
		s.fillCache(ctx, sess)
	}
	return sess, nil
}

// GetActive loads a session by its id, for back-channel calls (no cookie,
// e.g. the OIDC /token endpoint). Same validity rules as Validate, but it
// does not refresh last_activity_at: a server-to-server call is not a proof
// that the user is still active.
func (s *SessionService) GetActive(ctx context.Context, sessionID string) (*domain.Session, error) {
	if sessionID == "" {
		return nil, ErrSessionInvalid
	}
	sess, err := s.sessions.GetByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrSessionInvalid
		}
		return nil, fmt.Errorf("get active session: %w", err)
	}
	if sess.Status != domain.SessionActive {
		return nil, ErrSessionInvalid
	}

	now := s.now()
	policy := s.policy(ctx, sess.RealmID)
	if policy.Expired(sess, now) {
		s.expire(ctx, sess)
		return nil, ErrSessionInvalid
	}
	return sess, nil
}

// Peek returns the active session of a token without using it: no
// activity recorded, nothing expired. For what only reads the session (the
// language of a page), never to let a request in: that is Validate.
func (s *SessionService) Peek(ctx context.Context, realmID, rawToken string) (*domain.Session, error) {
	if rawToken == "" {
		return nil, ErrSessionInvalid
	}
	sess, _, err := s.lookup(ctx, HashSessionToken(rawToken))
	if err != nil {
		return nil, err
	}
	if sess.Status != domain.SessionActive || sess.RealmID != realmID || s.policy(ctx, realmID).Expired(sess, s.now()) {
		return nil, ErrSessionInvalid
	}
	return sess, nil
}

// RealmLocale is the realm's default language (Settings, default_locale),
// from the settings cache: "en" when it has none.
func (s *SessionService) RealmLocale(ctx context.Context, realmID string) string {
	return s.policy(ctx, realmID).locale
}

// RememberMeOption tells the sign-in page whether to offer "Keep me signed
// in" in this realm, and for how long a remembered session lasts at most.
func (s *SessionService) RememberMeOption(ctx context.Context, realmID string) (allowed bool, maxLifetime time.Duration) {
	p := s.policy(ctx, realmID)
	return p.rememberMe, p.RememberMeMaxLifetime
}

func (s *SessionService) TouchActive(ctx context.Context, sessionID string) (*domain.Session, error) {
	sess, err := s.GetActive(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	s.Touch(ctx, sess)
	return sess, nil
}

// Touch records activity on a session the caller has just validated with
// GetActive (the Admin API reads the session in parallel with its other
// checks, and records the activity once they all passed). Same rule as
// TouchActive: at most once per touchInterval.
func (s *SessionService) Touch(ctx context.Context, sess *domain.Session) {
	if now := s.now(); now.Sub(sess.LastActivityAt) >= touchInterval {
		s.touch(ctx, sess, now)
	}
}

// MarkMFAVerified upgrades an active session after a successful second
// factor (step-up, or first enrollment). The session keeps its id and its
// tokens; only mfa_verified, mfa_method_type and mfa_verified_at change.
//
// The cache is rewritten with the fresh values (update if present, create
// otherwise). If a concurrent request writes a stale copy afterwards, the
// worst case is "MFA not verified" until the next step-up: it fails closed,
// never open.
func (s *SessionService) MarkMFAVerified(ctx context.Context, sess *domain.Session, method string) (*domain.Session, error) {
	at := s.now()
	if err := s.sessions.MarkMFAVerified(ctx, sess.ID, method, at); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrSessionInvalid
		}
		return nil, fmt.Errorf("mark mfa verified: %w", err)
	}
	upd := *sess
	upd.MFAVerified = true
	upd.MFAMethodType = method
	upd.MFAVerifiedAt = at

	if upd.TokenHash != "" {
		entry := sessioncache.EntryFromSession(&upd)
		if err := s.cache.Refresh(ctx, upd.TokenHash, entry, s.ttl(&upd)); err != nil {
			s.logger.WarnContext(ctx, "session cache refresh failed", "session_id", upd.ID, "error", err)
		}
		if err := s.cache.Fill(ctx, upd.TokenHash, entry, s.ttl(&upd)); err != nil {
			s.logger.WarnContext(ctx, "session cache fill failed", "session_id", upd.ID, "error", err)
		}
	}
	return &upd, nil
}

func (s *SessionService) Revoke(ctx context.Context, sessionID string, reason domain.SessionRevokedReason) error {
	sess, err := s.sessions.GetByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrSessionInvalid
		}
		return fmt.Errorf("revoke session: %w", err)
	}

	if err := s.revokeOne(ctx, sess, reason); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return s.markRevoked(ctx, sess)
}

// revokeOne revokes a session and its tokens, and queues its back-channel
// logouts, in one transaction. The cache entry is the caller's job, after
// the commit: a rolled back revocation must not leave a tombstone.
func (s *SessionService) revokeOne(ctx context.Context, sess *domain.Session, reason domain.SessionRevokedReason) error {
	err := s.tx.InTx(ctx, func(ctx context.Context) error {
		if err := s.sessions.Revoke(ctx, sess.ID, reason); err != nil && !errors.Is(err, repository.ErrNotFound) {
			return err
		}
		return s.revokeSessionTokens(ctx, sess.ID)
	})
	if err == nil {
		s.wakeLogouts()
	}
	return err
}

// LogoutEvent says how a user signed out, for the audit log.
type LogoutEvent struct {
	Via       domain.LogoutVia
	ClientID  string // client_id or entity ID that asked, if any
	IPAddress string
	UserAgent string
	Confirmed bool // answered "Sign out" on the confirmation page
}

// Logout ends the session of a browser (its raw cookie token). An unknown
// token is not an error: the browser is signed out either way.
func (s *SessionService) Logout(ctx context.Context, rawToken string, ev LogoutEvent) error {
	if rawToken == "" {
		return nil
	}
	sess, err := s.sessions.GetByTokenHash(ctx, HashSessionToken(rawToken))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("logout: %w", err)
	}
	return s.EndSession(ctx, sess, domain.SessionRevokedUserLogout, ev)
}

// EndSession revokes a session the user asked to leave (sign-out, another
// account signing in...) with its tokens, and records it in the audit log
// when the session was still active.
func (s *SessionService) EndSession(ctx context.Context, sess *domain.Session, reason domain.SessionRevokedReason, ev LogoutEvent) error {
	wasActive := sess.Status == domain.SessionActive
	if err := s.revokeOne(ctx, sess, reason); err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	if err := s.markRevoked(ctx, sess); err != nil {
		return err
	}
	if wasActive {
		s.auditLogout(ctx, sess, ev)
	}
	return nil
}

func (s *SessionService) auditLogout(ctx context.Context, sess *domain.Session, ev LogoutEvent) {
	if s.audit == nil {
		return
	}
	details := map[string]interface{}{"via": string(ev.Via), "remember_me": sess.RememberMe}
	if ev.ClientID != "" {
		details["client_id"] = ev.ClientID
	}
	if ev.Confirmed {
		details["confirmed"] = true
	}
	if _, err := s.audit.Create(ctx, repository.CreateAuditLogParams{
		RealmID:      sess.RealmID,
		UserID:       sess.UserID,
		Action:       audit.AuthLogout,
		ResourceType: "Session",
		ResourceID:   sess.ID,
		IPAddress:    ev.IPAddress,
		UserAgent:    ev.UserAgent,
		Level:        domain.AuditLogInfo,
		Status:       domain.AuditLogSuccess,
		Details:      details,
	}); err != nil {
		s.logger.WarnContext(ctx, "audit: record sign-out", "session_id", sess.ID, "error", err)
	}
}

func (s *SessionService) RevokeAllForUser(ctx context.Context, userID string, reason domain.SessionRevokedReason) error {
	_, err := s.RevokeUserSessions(ctx, userID, reason)
	return err
}

// RevokeUserSessions is RevokeAllForUser, and tells how many active
// sessions it ended.
func (s *SessionService) RevokeUserSessions(ctx context.Context, userID string, reason domain.SessionRevokedReason) (int, error) {
	var st *StoredRevocation
	err := s.tx.InTx(ctx, func(ctx context.Context) (err error) {
		st, err = s.RevokeUserSessionsInStore(ctx, userID, reason)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(st.sessions), st.Finish(ctx)
}

// StoredRevocation is a revocation of every session of a user written to
// the database, inside a transaction, whose cache entries and observers
// are told by Finish once the transaction is committed.
type StoredRevocation struct {
	s        *SessionService
	userID   string
	reason   domain.SessionRevokedReason
	sessions []*domain.Session
}

// RevokeUserSessionsInStore is the database half of RevokeUserSessions: the
// active sessions of the user and their tokens. It is meant to run in a
// transaction (repository.Transactor) with other writes, so it stops at the
// first error: the transaction is rolled back anyway. Call Finish after the
// commit, never after a rollback (the sessions would be refused by the
// cache while still active in the database).
func (s *SessionService) RevokeUserSessionsInStore(ctx context.Context, userID string, reason domain.SessionRevokedReason) (*StoredRevocation, error) {
	revoked, err := s.sessions.RevokeAllByUser(ctx, userID, reason)
	if err != nil {
		return nil, fmt.Errorf("revoke all sessions: %w", err)
	}
	for _, sess := range revoked {
		if err := s.revokeSessionTokens(ctx, sess.ID); err != nil {
			return nil, err
		}
	}
	return &StoredRevocation{s: s, userID: userID, reason: reason, sessions: revoked}, nil
}

// Finish tells the session cache and the observers (trusted devices) about
// a committed revocation. Every session is tried whatever the others do; an
// error leaves a cache entry that the next activity check refuses.
func (r *StoredRevocation) Finish(ctx context.Context) error {
	var errs []error
	for _, sess := range r.sessions {
		errs = append(errs, r.s.markRevoked(ctx, sess))
	}
	for _, o := range r.s.revokers {
		o.AllSessionsRevoked(ctx, r.userID, r.reason)
	}
	// The logouts queued in the transaction are visible now.
	if len(r.sessions) > 0 {
		r.s.wakeLogouts()
	}
	return errors.Join(errs...)
}

// RevokeOthers ends every active session of a user except keepID (the one
// the user is using), with their tokens, and tells how many it ended. The
// trusted devices stay: this is not "every session revoked".
func (s *SessionService) RevokeOthers(ctx context.Context, userID, keepID string, reason domain.SessionRevokedReason) (int, error) {
	active, err := s.sessions.ListActiveByUser(ctx, userID)
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	var others []*domain.Session
	for _, sess := range active {
		if sess.ID != keepID {
			others = append(others, sess)
		}
	}
	err = s.tx.InTx(ctx, func(ctx context.Context) error {
		for _, sess := range others {
			if err := s.sessions.Revoke(ctx, sess.ID, reason); err != nil && !errors.Is(err, repository.ErrNotFound) {
				return err
			}
			if err := s.revokeSessionTokens(ctx, sess.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	s.wakeLogouts()
	// Every session is tried whatever the others do; an error leaves a cache
	// entry that the next activity check refuses.
	var errs []error
	for _, sess := range others {
		errs = append(errs, s.markRevoked(ctx, sess))
	}
	return len(others), errors.Join(errs...)
}

// wakeLogouts tells the sender of this process (if any) that rows may have
// been queued. Call it after the commit, never inside the transaction.
func (s *SessionService) wakeLogouts() {
	if s.logouts != nil && s.logoutQueued != nil {
		s.logoutQueued()
	}
}

// revokeSessionTokens revokes every token issued for a session. A token must
// never outlive an explicit revocation of the session it was issued for.
// Idempotent: calling Revoke again after a partial failure finishes the job.
func (s *SessionService) revokeSessionTokens(ctx context.Context, sessionID string) error {
	toks, err := s.tokens.ListBySession(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("revoke session tokens: %w", err)
	}
	// The OIDC clients to sign out are queued BEFORE their records are
	// revoked (they are read from those records). Both are in the caller's
	// transaction, so a failure leaves neither.
	if err := s.queueBackChannelLogouts(ctx, toks); err != nil {
		return err
	}
	for _, t := range toks {
		if t.Revoked {
			continue
		}
		if err := s.tokens.Revoke(ctx, t.ID); err != nil && !errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("revoke session tokens: token %s: %w", t.ID, err)
		}
	}
	return nil
}

// queueBackChannelLogouts queues a logout token for the OIDC clients that
// received an id_token of the session (their participant records still
// live). The outbox keeps only the clients with a backchannel_logout_uri.
func (s *SessionService) queueBackChannelLogouts(ctx context.Context, toks []*domain.Token) error {
	if s.logouts == nil {
		return nil
	}
	var parts []*domain.Token
	for _, t := range toks {
		if t.Type == domain.TokenOIDCSession && !t.Revoked {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	now := s.now()
	if _, err := s.logouts.Enqueue(ctx, parts, now, now.Add(backChannelLogoutWindow)); err != nil {
		return fmt.Errorf("queue back-channel logouts: %w", err)
	}
	return nil
}

func HashSessionToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// SessionDurations are the session lifetimes of one realm.
type SessionDurations struct {
	MaxLifetime time.Duration
	IdleTimeout time.Duration
	// RememberMe: the realm offers "Keep me signed in". A remembered session
	// lasts RememberMeMaxLifetime at most and ends after
	// RememberMeIdleTimeout without use.
	RememberMe            bool
	RememberMeMaxLifetime time.Duration
	RememberMeIdleTimeout time.Duration
	// Offline sessions: the realm's limits for the sessions of the
	// offline_access scope. They do not depend on the browser session.
	OfflineIdleTimeout time.Duration
	OfflineMaxLifetime time.Duration
}

// SessionDurationsOf reads the durations of a realm from its settings. nil
// (no settings row yet) gives the defaults, which are also what the admin
// console shows for such a realm. A zero or negative value falls back to its
// default.
func SessionDurationsOf(st *domain.InstanceSettings) SessionDurations {
	d := SessionDurations{
		MaxLifetime:           defaultSessionMaxLifetime,
		IdleTimeout:           defaultSessionIdleTimeout,
		RememberMe:            true,
		RememberMeMaxLifetime: defaultRememberMeMaxDays * 24 * time.Hour,
		RememberMeIdleTimeout: defaultRememberMeIdleDays * 24 * time.Hour,
		OfflineIdleTimeout:    defaultOfflineIdleDays * 24 * time.Hour,
		OfflineMaxLifetime:    defaultOfflineMaxDays * 24 * time.Hour,
	}
	if st == nil {
		return d
	}
	if st.SessionMaxHours > 0 {
		d.MaxLifetime = time.Duration(st.SessionMaxHours) * time.Hour
	}
	if st.SessionIdleMinutes > 0 {
		d.IdleTimeout = time.Duration(st.SessionIdleMinutes) * time.Minute
	}
	d.RememberMe = st.RememberMeEnabled
	if st.RememberMeMaxDays > 0 {
		d.RememberMeMaxLifetime = time.Duration(st.RememberMeMaxDays) * 24 * time.Hour
	}
	if st.RememberMeIdleDays > 0 {
		d.RememberMeIdleTimeout = time.Duration(st.RememberMeIdleDays) * 24 * time.Hour
	}
	if st.OfflineSessionIdleDays > 0 {
		d.OfflineIdleTimeout = time.Duration(st.OfflineSessionIdleDays) * 24 * time.Hour
	}
	if st.OfflineSessionMaxDays > 0 {
		d.OfflineMaxLifetime = time.Duration(st.OfflineSessionMaxDays) * 24 * time.Hour
	}
	return d
}

// Limits returns the idle timeout and the absolute end that apply to sess.
//
// A remembered session keeps its long durations only while the realm
// offers "Keep me signed in". Once an administrator turns the option off,
// it is held to the normal durations, counted from its creation: it fails
// closed, it never lasts longer than the realm now allows.
func (d SessionDurations) Limits(sess *domain.Session) (idle time.Duration, end time.Time) {
	if sess.Offline {
		// An administrator who shortens the maximum shortens the sessions
		// already open too.
		end = sess.ExpiresAt
		if m := sess.CreatedAt.Add(d.OfflineMaxLifetime); m.Before(end) {
			end = m
		}
		return d.OfflineIdleTimeout, end
	}
	if sess.RememberMe && d.RememberMe {
		return d.RememberMeIdleTimeout, sess.ExpiresAt
	}
	end = sess.ExpiresAt
	if normal := sess.CreatedAt.Add(d.MaxLifetime); sess.RememberMe && normal.Before(end) {
		end = normal
	}
	return d.IdleTimeout, end
}

// Expired: sess is past its absolute end, or was idle for too long.
func (d SessionDurations) Expired(sess *domain.Session, now time.Time) bool {
	idle, end := d.Limits(sess)
	return !now.Before(end) || !now.Before(sess.LastActivityAt.Add(idle))
}

type sessionPolicy struct {
	SessionDurations
	// rememberMe: new sessions may be remembered. Same as RememberMe, except
	// when the settings could not be read: a database hiccup must neither
	// end the remembered sessions (RememberMe stays on for them) nor start
	// new ones.
	rememberMe bool
	// locale: the realm's default language (default_locale), "en" when unset.
	locale string
}

func (s *SessionService) policy(ctx context.Context, realmID string) sessionPolicy {
	now := time.Now()
	s.policyMu.Lock()
	c, ok := s.policyCache[realmID]
	s.policyMu.Unlock()
	if ok && now.Sub(c.fetchedAt) < policyCacheTTL {
		return c.policy
	}

	p := s.loadPolicy(ctx, realmID)

	s.policyMu.Lock()
	s.policyCache[realmID] = cachedPolicy{policy: p, fetchedAt: now}
	s.policyMu.Unlock()
	return p
}

func (s *SessionService) loadPolicy(ctx context.Context, realmID string) sessionPolicy {
	settings, err := s.settings.GetByRealmID(ctx, realmID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			d := SessionDurationsOf(nil)
			return sessionPolicy{SessionDurations: d, rememberMe: d.RememberMe, locale: "en"}
		}
		s.logger.WarnContext(ctx, "session policy: cannot read instance settings, using defaults",
			"realm_id", realmID, "error", err)
		return sessionPolicy{SessionDurations: SessionDurationsOf(nil), rememberMe: false, locale: "en"}
	}
	locale := settings.DefaultLocale
	if locale == "" {
		locale = "en"
	}
	d := SessionDurationsOf(settings)
	return sessionPolicy{SessionDurations: d, rememberMe: d.RememberMe, locale: locale}
}

func (s *SessionService) lookup(ctx context.Context, tokenHash string) (*domain.Session, bool, error) {
	res, err := s.cache.Get(ctx, tokenHash)
	if err != nil {
		s.logger.WarnContext(ctx, "session cache unavailable, falling back to postgres", "error", err)
	} else {
		if res.Revoked {
			return nil, false, ErrSessionInvalid
		}
		if res.Entry != nil {
			return res.Entry.ToSession(tokenHash), true, nil
		}
	}

	sess, err := s.sessions.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, false, ErrSessionInvalid
		}
		return nil, false, fmt.Errorf("validate session: %w", err)
	}
	return sess, false, nil
}

// touch records activity on sess. It returns false when the session is not
// active in the database anymore: its cache entry outlived a revocation (the
// tombstone could not be written, or Valkey came back with older data). The
// database decides, so such an entry lives one touchInterval at most.
func (s *SessionService) touch(ctx context.Context, sess *domain.Session, now time.Time) bool {
	err := s.sessions.Touch(ctx, sess.ID, now)
	if errors.Is(err, repository.ErrNotFound) {
		if err := s.markRevoked(ctx, sess); err != nil {
			s.logger.WarnContext(ctx, "session cache tombstone failed", "session_id", sess.ID, "error", err)
		}
		return false
	}
	if err != nil {
		s.logger.WarnContext(ctx, "session touch failed", "session_id", sess.ID, "error", err)
		return true
	}
	sess.LastActivityAt = now
	if err := s.cache.Refresh(ctx, sess.TokenHash, sessioncache.EntryFromSession(sess), s.ttl(sess)); err != nil {
		s.logger.WarnContext(ctx, "session cache refresh failed", "session_id", sess.ID, "error", err)
	}
	return true
}

func (s *SessionService) fillCache(ctx context.Context, sess *domain.Session) {
	if err := s.cache.Fill(ctx, sess.TokenHash, sessioncache.EntryFromSession(sess), s.ttl(sess)); err != nil {
		s.logger.WarnContext(ctx, "session cache fill failed", "session_id", sess.ID, "error", err)
	}
}

func (s *SessionService) expire(ctx context.Context, sess *domain.Session) {
	if err := s.sessions.MarkExpired(ctx, sess.ID); err != nil && !errors.Is(err, repository.ErrNotFound) {
		s.logger.WarnContext(ctx, "session mark expired failed", "session_id", sess.ID, "error", err)
	}
	if err := s.markRevoked(ctx, sess); err != nil {
		s.logger.WarnContext(ctx, "session cache tombstone failed", "session_id", sess.ID, "error", err)
	}
}

func (s *SessionService) markRevoked(ctx context.Context, sess *domain.Session) error {
	if err := s.cache.MarkRevoked(ctx, sess.TokenHash, s.ttl(sess)); err != nil {
		return fmt.Errorf("session cache tombstone: %w", err)
	}
	return nil
}

func (s *SessionService) ttl(sess *domain.Session) time.Duration {
	return sess.ExpiresAt.Sub(s.now())
}
