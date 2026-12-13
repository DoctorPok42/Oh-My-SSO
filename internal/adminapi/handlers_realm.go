package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/i18n"
)

type meResponse struct {
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Email    string `json:"email"`
		Name     string `json:"name"`
	} `json:"user"`
	// Permissions: "client:write", ... The console hides what is not allowed;
	// the API checks again anyway.
	Permissions []string `json:"permissions"`
	// StepUpFreshUntil: until when changes need no new second factor.
	StepUpFreshUntil *time.Time `json:"step_up_fresh_until"`
	// SessionID: bulk revocations leave this session out, the console greys it.
	SessionID string `json:"session_id"`
}

// meLanguageResponse: the console's language, asked on every page (cheap: no
// RBAC, no step-up check), so that a change shows on the next page. The ID
// token's "locale" claim is only renewed with the token.
type meLanguageResponse struct {
	// Locale: the language the admin chose in their account console.
	Locale string `json:"locale"`
	// RealmLocale: the default language of the admin's realm (Settings).
	RealmLocale string `json:"realm_locale"`
	// Both are "" when unset, or not an available language.
}

func (s *Server) handleMeLanguage(w http.ResponseWriter, r *http.Request) {
	a := adminFrom(r)
	var out meLanguageResponse
	if l, ok := a.user.Profile["locale"].(string); ok {
		out.Locale = s.cfg.Languages.Match(l)
	}
	// The settings themselves, not SessionService's one-minute cache: a new
	// default shows on the next page.
	if st, err := s.d.Admin.GetSettings(r.Context(), &domain.Realm{ID: a.user.RealmID}); err == nil {
		out.RealmLocale = s.cfg.Languages.Match(st.DefaultLocale)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	a := adminFrom(r)
	var out meResponse
	out.User.ID, out.User.Username, out.User.Email = a.user.ID, a.user.Username, a.user.Email
	out.User.Name = a.user.Username
	if n, ok := a.user.Profile["name"].(string); ok && n != "" {
		out.User.Name = n
	} else if g, ok := a.user.Profile["given_name"].(string); ok && g != "" {
		f, _ := a.user.Profile["family_name"].(string)
		out.User.Name = strings.TrimSpace(g + " " + f)
	}
	// From the token when it may be trusted; otherwise one RBAC resolution
	// for the whole catalogue (not one Authorize per permission: twenty
	// resolutions, two hundred SQL queries, and an audit entry
	// "authorization denied" for every write permission an auditor lacks).
	held, err := s.effectivePermissionNames(r.Context(), a)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	perms := []string{}
	for _, p := range service.AdminPermissions {
		if held[p.Name()] {
			perms = append(perms, p.Name())
		}
	}
	out.Permissions = perms
	out.SessionID = a.session.ID
	// One step-up check, which also tells the window (the user, the realm's
	// settings and the factors are read once).
	window, err := s.d.MFA.CheckStepUpFor(r.Context(), a.session, a.user, service.StepUpSensitiveAction)
	if err == nil && !a.session.MFAVerifiedAt.IsZero() {
		t := a.session.MFAVerifiedAt.Add(window)
		out.StepUpFreshUntil = &t
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListRealms(w http.ResponseWriter, r *http.Request) {
	realms, err := s.d.Admin.ListRealms(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.RealmView]{Items: items(realms), Total: len(realms), Limit: len(realms)})
}

func (s *Server) handleCreateRealm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
	}
	if !decode(w, r, &in) {
		return
	}
	res, err := s.d.Admin.CreateRealm(r.Context(), adminFrom(r).actor, service.CreateRealmInput{Name: in.Name, DisplayName: in.DisplayName})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

type realmDetail struct {
	service.RealmView
	Issuer       string `json:"issuer"`
	JWKSURL      string `json:"jwks_url"`
	SAMLMetadata string `json:"saml_metadata_url"`
}

func (s *Server) realmDetail(v service.RealmView) realmDetail {
	base := trimSlash(s.cfg.PublicURL) + "/r/" + v.Name
	return realmDetail{RealmView: v, Issuer: base, JWKSURL: base + "/.well-known/jwks.json", SAMLMetadata: base + "/saml/metadata"}
}

func (s *Server) handleGetRealm(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetRealm(r.Context(), realmFrom(r).Name)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.realmDetail(v))
}

func (s *Server) handleUpdateRealm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DisplayName *string `json:"display_name"`
		Status      *string `json:"status"`
	}
	if !decode(w, r, &in) {
		return
	}
	upd := service.UpdateRealmInput{DisplayName: in.DisplayName}
	if in.Status != nil {
		st := domain.RealmStatus(*in.Status)
		upd.Status = &st
	}
	v, err := s.d.Admin.UpdateRealm(r.Context(), adminFrom(r).actor, realmFrom(r).Name, upd)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.realmDetail(v))
}

type healthLine struct {
	Name      string `json:"name"`
	Status    string `json:"status"` // healthy | down | disabled
	Detail    string `json:"detail,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

type dashboardResponse struct {
	*service.Dashboard
	Infrastructure []healthLine `json:"infrastructure"`
	Realm          realmDetail  `json:"realm"`
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	realm := realmFrom(r)
	// The infrastructure checks run while the numbers load, not after them.
	infra := make(chan []healthLine, 1)
	go func() { infra <- s.cachedHealth(r.Context()) }()
	d, err := s.d.Admin.Dashboard(r.Context(), realm)
	health := <-infra
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, dashboardResponse{Dashboard: d, Infrastructure: health,
		Realm: s.realmDetail(mustRealmView(realm))})
}

// handleInfrastructure: the status lines alone (Settings > General), without
// the dashboard's numbers. Not a realm's: every realm runs on the same servers.
func (s *Server) handleInfrastructure(w http.ResponseWriter, r *http.Request) {
	lines := s.cachedHealth(r.Context())
	writeJSON(w, http.StatusOK, list[healthLine]{Items: lines, Total: len(lines), Limit: len(lines)})
}

// cachedHealth: the last results if younger than healthCacheTTL, otherwise
// the checks run, once however many callers ask. A caller waits healthWait
// for them and then takes the previous results: every admin lands on the
// dashboard after signing in, a slow KMS or SMTP server must not hold it for
// the 3 seconds a check may last. Only the very first call, with nothing to
// show yet, waits for the end. The checks do not stop when the request that
// started them is cancelled: their result is shared with the next callers.
func (s *Server) cachedHealth(ctx context.Context) []healthLine {
	c := &s.healthCache
	c.mu.Lock()
	if c.lines != nil && s.now().Sub(c.at) < healthCacheTTL {
		defer c.mu.Unlock()
		return c.lines
	}
	if c.running == nil {
		done := make(chan struct{})
		c.running = done
		go func() {
			lines := s.health(context.WithoutCancel(ctx))
			c.mu.Lock()
			c.lines, c.at, c.running = lines, s.now(), nil
			c.mu.Unlock()
			close(done)
		}()
	}
	done, previous := c.running, c.lines
	c.mu.Unlock()

	if previous != nil {
		select {
		case <-done:
		case <-time.After(healthWait):
			return previous
		}
	} else {
		<-done
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lines
}

func mustRealmView(r *domain.Realm) service.RealmView {
	d := r.DisplayName
	if d == "" {
		d = r.Name
	}
	return service.RealmView{ID: r.ID, Name: r.Name, DisplayName: d, Status: r.Status, System: r.IsSystemRealm, CreatedAt: r.CreatedAt}
}

// health runs every check at once, 3 seconds at most each.
func (s *Server) health(ctx context.Context) []healthLine {
	out := make([]healthLine, len(s.d.Health))
	var wg sync.WaitGroup
	for i, h := range s.d.Health {
		wg.Go(func() {
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			start := time.Now()
			err := h.Check(cctx)
			line := healthLine{Name: h.Name, Status: "healthy", LatencyMS: time.Since(start).Milliseconds()}
			switch {
			case errors.Is(err, ErrDisabled):
				line.Status, line.LatencyMS = "disabled", 0
			case err != nil:
				line.Status, line.Detail = "down", err.Error()
			}
			out[i] = line
		})
	}
	wg.Wait()
	return out
}

type keyView struct {
	Kid         string     `json:"kid"`
	KeyType     string     `json:"key_type"`
	Algorithm   string     `json:"algorithm"`
	Purpose     string     `json:"purpose"`
	Status      string     `json:"status"`
	KMSBackend  string     `json:"kms_backend"`
	CreatedAt   time.Time  `json:"created_at"`
	RetireAfter *time.Time `json:"retire_after,omitempty"`
	RetiredAt   *time.Time `json:"retired_at,omitempty"`
}

// toKeyView: never kms_key_reference (internal pointer into the KMS).
func toKeyView(k *domain.SigningKey) keyView {
	v := keyView{Kid: k.Kid, KeyType: string(k.KeyType), Purpose: string(k.Purpose), Status: string(k.Status),
		KMSBackend: k.KMSBackend, CreatedAt: k.CreatedAt, Algorithm: keyAlgorithm(k.KeyType)}
	if !k.RetireAfter.IsZero() {
		t := k.RetireAfter
		v.RetireAfter = &t
	}
	if !k.RetiredAt.IsZero() {
		t := k.RetiredAt
		v.RetiredAt = &t
	}
	return v
}

// keyAlgorithm: the JOSE name of what the key does. AES keys are not signing
// keys: they encrypt data at rest (envelope encryption of MFA secrets).
func keyAlgorithm(t domain.SigningKeyType) string {
	switch t {
	case domain.SigningKeyEC:
		return "ES256"
	case domain.SigningKeyAES:
		return "A256GCM"
	default:
		return "RS256"
	}
}

func toKeyViews(keys []*domain.SigningKey) []keyView {
	out := make([]keyView, 0, len(keys))
	for _, k := range keys {
		out = append(out, toKeyView(k))
	}
	return out
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	realm := realmFrom(r)
	keys, err := s.d.Admin.SigningKeys(r.Context(), realm)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	d := s.realmDetail(mustRealmView(realm))
	writeJSON(w, http.StatusOK, map[string]any{"keys": toKeyViews(keys), "jwks_url": d.JWKSURL, "saml_metadata_url": d.SAMLMetadata})
}

type rotateKeyResponse struct {
	NewKey     keyView   `json:"new_key"`
	Rotating   []keyView `json:"rotating"`
	Retired    []keyView `json:"retired"`
	GraceHours float64   `json:"grace_hours"`
	Warning    string    `json:"warning,omitempty"`
}

func rotationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, service.ErrGraceTooShort):
		writeErrorT(w, r, http.StatusBadRequest, "grace_too_short", i18n.M("admin.error.grace_too_short", "the key rotation grace period is too short (minimum {min})", "min", service.MinKeyRotationGrace))
	case errors.Is(err, service.ErrCompromisedReasonRequired):
		writeErrorT(w, r, http.StatusBadRequest, "reason_required", i18n.M("admin.error.key_reason", "a reason is required when the key is compromised"))
	case errors.Is(err, service.ErrUnsupportedRotationPurpose), errors.Is(err, service.ErrActivationNotSupported):
		writeErrorT(w, r, http.StatusBadRequest, "unsupported_purpose", i18n.M("admin.error.unsupported_purpose", "rotation is not supported for this key purpose"))
	case errors.Is(err, service.ErrSAMLKeyMustBeRSA):
		writeErrorT(w, r, http.StatusBadRequest, "unsupported_key_type", i18n.M("admin.error.saml_rsa", "SAML keys must be RSA"))
	case errors.Is(err, service.ErrInvalidRSABits):
		writeErrorT(w, r, http.StatusBadRequest, "invalid_rsa_bits", i18n.M("admin.error.rsa_bits", "rsa_bits must be 2048, 3072 or 4096"))
	case errors.Is(err, service.ErrRSABitsNeedsRSA):
		writeErrorT(w, r, http.StatusBadRequest, "invalid_rsa_bits", i18n.M("admin.error.rsa_bits_type", "rsa_bits only applies to RSA keys"))
	case errors.Is(err, service.ErrPendingKeyExists):
		writeErrorT(w, r, http.StatusConflict, "pending_key_exists", i18n.M("admin.error.pending_key", "a new SAML key is already waiting: activate it first"))
	case errors.Is(err, service.ErrNoPendingKey):
		writeErrorT(w, r, http.StatusConflict, "no_pending_key", i18n.M("admin.error.no_pending_key", "there is no pending key to activate"))
	default:
		writeServiceError(w, r, err)
	}
}

// refuseLocalDevKeys: see Config.KMSBackend.
func (s *Server) refuseLocalDevKeys(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.KMSBackend != "local_dev" {
		return false
	}
	writeErrorT(w, r, http.StatusConflict, "local_dev_keys", i18n.M("admin.error.local_dev_keys", "KEYMANAGER_BACKEND=local_dev keeps private keys in the memory of one process: a key created by the Admin API could never sign on the public server. Use Vault (`make dev`)."))
	return true
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	if s.refuseLocalDevKeys(w, r) {
		return
	}
	var in struct {
		Purpose     string `json:"purpose"`  // jwt_signing (default) | saml_signing
		KeyType     string `json:"key_type"` // RSA | EC | "" (same as now)
		RSABits     int    `json:"rsa_bits"` // 2048 | 3072 | 4096 | 0 (same size as now)
		GraceHours  int    `json:"grace_hours"`
		Compromised bool   `json:"compromised"`
		Reason      string `json:"reason"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.GraceHours < 0 {
		writeErrorT(w, r, http.StatusBadRequest, "invalid_request", i18n.M("admin.error.grace_negative", "grace_hours cannot be negative"))
		return
	}
	switch domain.SigningKeyType(in.KeyType) {
	case "", domain.SigningKeyRSA, domain.SigningKeyEC:
	default:
		writeErrorT(w, r, http.StatusBadRequest, "unsupported_key_type", i18n.M("admin.error.key_type", "key_type must be RSA or EC"))
		return
	}
	purpose := domain.SigningKeyPurposeJWT
	if in.Purpose != "" {
		purpose = domain.SigningKeyPurpose(in.Purpose)
	}
	a, realm := adminFrom(r), realmFrom(r)
	res, err := s.d.KeyRotation.Rotate(r.Context(), service.RotateInput{RealmID: realm.ID, Purpose: purpose,
		KeyType: domain.SigningKeyType(in.KeyType), RSABits: in.RSABits, Grace: time.Duration(in.GraceHours) * time.Hour,
		Compromised: in.Compromised, TriggeredBy: a.actor.By(), Reason: in.Reason})
	s.writeRotation(w, r, res, err)
}

func (s *Server) handleActivateKey(w http.ResponseWriter, r *http.Request) {
	if s.refuseLocalDevKeys(w, r) {
		return
	}
	var in struct {
		Purpose    string `json:"purpose"` // default saml_signing
		GraceHours int    `json:"grace_hours"`
		Reason     string `json:"reason"`
	}
	if !decode(w, r, &in) {
		return
	}
	purpose := domain.SigningKeyPurposeSAMLSigning
	if in.Purpose != "" {
		purpose = domain.SigningKeyPurpose(in.Purpose)
	}
	a, realm := adminFrom(r), realmFrom(r)
	res, err := s.d.KeyRotation.Activate(r.Context(), service.ActivateInput{RealmID: realm.ID, Purpose: purpose,
		Grace: time.Duration(in.GraceHours) * time.Hour, TriggeredBy: a.actor.By(), Reason: in.Reason})
	s.writeRotation(w, r, res, err)
}

func (s *Server) writeRotation(w http.ResponseWriter, r *http.Request, res *service.RotateResult, err error) {
	if res == nil || res.NewKey == nil {
		rotationError(w, r, err)
		return
	}
	out := rotateKeyResponse{NewKey: toKeyView(res.NewKey), Rotating: toKeyViews(res.Rotating),
		Retired: toKeyViews(res.Retired), GraceHours: res.Grace.Hours()}
	if err != nil {
		// The new key works; a follow-up step failed (e.g. a log write).
		out.Warning = "the new key is in place, but some follow-up steps failed: check the server logs"
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRetireKeys(w http.ResponseWriter, r *http.Request) {
	a, realm := adminFrom(r), realmFrom(r)
	retired, err := s.d.KeyRotation.RetireExpired(r.Context(), realm.ID, a.actor.By())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": toKeyViews(retired)})
}

func (s *Server) handleMFAPolicies(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.MFAPolicies(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleSetRealmMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Required            *bool `json:"required_globally"`
		StepUpMaxAgeMinutes *int  `json:"step_up_max_age_minutes"`
		TrustedDevices      *bool `json:"trusted_devices_enabled"`
		TrustedDeviceDays   *int  `json:"trusted_device_days"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.SetRealmMFA(r.Context(), adminFrom(r).actor, realmFrom(r), service.RealmMFAInput{
		Required: in.Required, StepUpMinutes: in.StepUpMaxAgeMinutes,
		TrustedDevices: in.TrustedDevices, TrustedDeviceDays: in.TrustedDeviceDays,
	})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleSetRoleMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Required                  bool     `json:"required"`
		AllowedMethods            []string `json:"allowed_methods"`
		EnrollmentGraceDays       int      `json:"enrollment_grace_days"`
		StepUpForSensitiveActions bool     `json:"step_up_for_sensitive_actions"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.SetRoleMFA(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), service.RolePolicyInput{
		Required: in.Required, AllowedMethods: in.AllowedMethods, EnrollmentGraceDays: in.EnrollmentGraceDays,
		StepUpForSensitiveActions: in.StepUpForSensitiveActions})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteRoleMFA(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.DeleteRoleMFA(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetSettings(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	if v.AlertWebhookURL != "" {
		// A Slack or Teams webhook URL holds its own token: only who may
		// change it sees it whole. Read without RBAC.Authorize, which would
		// audit every refusal.
		held, err := s.effectivePermissionNames(r.Context(), adminFrom(r))
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		if !held["settings:write"] {
			v.AlertWebhookURL = maskWebhookURL(v.AlertWebhookURL)
		}
	}
	writeJSON(w, http.StatusOK, settingsResponse{SettingsView: v, EmailEnabled: s.d.TestEmail != nil, Languages: s.d.Admin.Languages()})
}

// maskWebhookURL keeps the scheme and host of a webhook URL: where alerts go,
// without the path or query that may hold a token.
func maskWebhookURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "…"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

type settingsResponse struct {
	*service.SettingsView
	// EmailEnabled: e-mails can leave the server (SMTP configured).
	EmailEnabled bool `json:"email_enabled"`
	// Languages: the choices of default_locale (English first).
	Languages []i18n.Language `json:"languages"`
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MinPasswordLength           *int      `json:"min_password_length"`
		PasswordExpiryDays          *int      `json:"password_expiry_days"`
		PasswordHistoryCount        *int      `json:"password_history_count"`
		PasswordBreachCheckEnabled  *bool     `json:"password_breach_check_enabled"`
		PasswordResetTTLMinutes     *int      `json:"password_reset_ttl_minutes"`
		InviteTTLHours              *int      `json:"invite_ttl_hours"`
		SessionIdleMinutes          *int      `json:"session_idle_minutes"`
		SessionMaxHours             *int      `json:"session_max_hours"`
		RememberMeEnabled           *bool     `json:"remember_me_enabled"`
		RememberMeIdleDays          *int      `json:"remember_me_idle_days"`
		RememberMeMaxDays           *int      `json:"remember_me_max_days"`
		OfflineSessionIdleDays      *int      `json:"offline_session_idle_days"`
		OfflineSessionMaxDays       *int      `json:"offline_session_max_days"`
		LockoutThreshold            *int      `json:"lockout_threshold"`
		LockoutDurationMinutes      *int      `json:"lockout_duration_minutes"`
		IPAllowlist                 *[]string `json:"ip_allowlist"`
		MFARequiredGlobally         *bool     `json:"mfa_required_globally"`
		MFAStepUpMaxAgeMinutes      *int      `json:"mfa_step_up_max_age_minutes"`
		KeyRotationGraceHours       *int      `json:"key_rotation_grace_hours"`
		KeyRotationIntervalDays     *int      `json:"key_rotation_interval_days"`
		SAMLMetadataRefreshHours    *int      `json:"saml_metadata_refresh_hours"`
		NotificationEmailEnabled    *bool     `json:"notification_email_enabled"`
		SuspiciousLoginEmailEnabled *bool     `json:"suspicious_login_email_enabled"`
		DefaultLocale               *string   `json:"default_locale"`
		MailFromName                *string   `json:"mail_from_name"`
		MailFromAddress             *string   `json:"mail_from_address"`
		MailReplyTo                 *string   `json:"mail_reply_to"`
		MailLogoURL                 *string   `json:"mail_logo_url"`
		WebhookImageURL             *string   `json:"webhook_image_url"`
		BulkLimit                   *int      `json:"bulk_limit"`
		ExpiredDataRetentionDays    *int      `json:"expired_data_retention_days"`
		AuditLogRetentionDays       *int      `json:"audit_log_retention_days"`
		AccountDeletionEnabled      *bool     `json:"account_deletion_enabled"`
		EmailChangeAllowed          *bool     `json:"email_change_allowed"`
		RequireVerifiedEmail        *bool     `json:"require_verified_email"`
		RequiredProfileFields       *[]string `json:"required_profile_fields"`
		RequirePAR                  *bool     `json:"require_par"`
		DeviceCodeLifetimeSeconds   *int      `json:"device_code_lifetime_seconds"`
		DevicePollIntervalSeconds   *int      `json:"device_poll_interval_seconds"`
		AlertEmails                 *[]string `json:"alert_emails"`
		AlertWebhookURL             *string   `json:"alert_webhook_url"`
		AlertWebhookFormat          *string   `json:"alert_webhook_format"`
		AlertWebhookSecret          *string   `json:"alert_webhook_secret"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateSettings(r.Context(), adminFrom(r).actor, realmFrom(r), service.SettingsPatch(in))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, settingsResponse{SettingsView: v, EmailEnabled: s.d.TestEmail != nil, Languages: s.d.Admin.Languages()})
}

func (s *Server) handleTestEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		To string `json:"to"`
	}
	if !decode(w, r, &in) {
		return
	}
	if s.d.TestEmail == nil {
		writeErrorT(w, r, http.StatusConflict, "email_disabled", i18n.M("admin.error.email_disabled", "e-mail is not configured on the server (SMTP_HOST)"))
		return
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(in.To))
	if err != nil || addr.Name != "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid_request", Message: "a plain e-mail address is required", Field: "to"})
		return
	}
	if err := s.d.TestEmail(r.Context(), realmFrom(r).ID, addr.Address); err != nil {
		writeErrorT(w, r, http.StatusBadGateway, "email_failed", i18n.M("admin.error.email_failed", "the mail server refused or did not answer: {error}", "error", err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent", "to": addr.Address})
}

// GET /timeouts?status=current|past|all (default current), paginated.
func (s *Server) handleTimeouts(w http.ResponseWriter, r *http.Request) {
	status := service.TimeoutListStatus(r.URL.Query().Get("status"))
	switch status {
	case "":
		status = service.TimeoutListCurrent
	case "all":
		status = service.TimeoutListAll
	}
	p := page(r)
	v, total, err := s.d.Admin.ListTimeouts(r.Context(), realmFrom(r), status, p)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.TimeoutView]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleGetTimeout(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetTimeout(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /timeouts. starts_at: empty or absent starts now; ends_at: empty or
// absent means no end (until lifted). Both RFC 3339.
func (s *Server) handleCreateTimeout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
		StartsAt   string `json:"starts_at"`
		EndsAt     string `json:"ends_at"`
		Reason     string `json:"reason"`
	}
	if !decode(w, r, &in) {
		return
	}
	starts, ok := optionalTime(w, "starts_at", in.StartsAt)
	if !ok {
		return
	}
	ends, ok := optionalTime(w, "ends_at", in.EndsAt)
	if !ok {
		return
	}
	v, err := s.d.Admin.CreateTimeout(r.Context(), adminFrom(r).actor, realmFrom(r), service.TimeoutInput{
		TargetType: in.TargetType, TargetID: in.TargetID, StartsAt: starts, EndsAt: ends, Reason: in.Reason,
	})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

// PATCH /timeouts/{id}: reason and/or ends_at. ends_at "" removes the end;
// a field left out stays as it is.
func (s *Server) handleUpdateTimeout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason *string `json:"reason"`
		EndsAt *string `json:"ends_at"`
	}
	if !decode(w, r, &in) {
		return
	}
	var ends *time.Time
	if in.EndsAt != nil {
		t, ok := optionalTime(w, "ends_at", *in.EndsAt)
		if !ok {
			return
		}
		ends = &t
	}
	v, err := s.d.Admin.UpdateTimeout(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.Reason, ends)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// POST /timeouts/{id}/lift: ends it now (or cancels a scheduled one).
func (s *Server) handleLiftTimeout(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.LiftTimeout(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// optionalTime parses an RFC 3339 time; "" is the zero time. On a bad value
// it answers 400 and returns false.
func optionalTime(w http.ResponseWriter, field, v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid_request", Field: field,
			Message: field + " must be an RFC 3339 date and time, e.g. 2026-11-02T09:00:00Z"})
		return time.Time{}, false
	}
	return t, true
}
