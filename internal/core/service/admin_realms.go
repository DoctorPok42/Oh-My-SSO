package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/i18n"
)

var realmNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// RealmView is a realm in the realm switcher and on the realms page.
type RealmView struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	DisplayName string             `json:"display_name"`
	Status      domain.RealmStatus `json:"status"`
	System      bool               `json:"system"`
	CreatedAt   time.Time          `json:"created_at"`
}

func realmView(r *domain.Realm) RealmView {
	d := r.DisplayName
	if d == "" {
		d = r.Name
	}
	return RealmView{ID: r.ID, Name: r.Name, DisplayName: d, Status: r.Status, System: r.IsSystemRealm, CreatedAt: r.CreatedAt}
}

func (s *AdminService) ListRealms(ctx context.Context) ([]RealmView, error) {
	realms, err := s.d.Admin.ListRealms(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RealmView, 0, len(realms))
	for _, r := range realms {
		out = append(out, realmView(r))
	}
	return out, nil
}

func (s *AdminService) GetRealm(ctx context.Context, name string) (RealmView, error) {
	r, err := s.RealmByName(ctx, name)
	if err != nil {
		return RealmView{}, err
	}
	return realmView(r), nil
}

// CreateRealmInput: the "+ New realm" form.
type CreateRealmInput struct {
	Name        string
	DisplayName string
}

// CreateRealmResult: the realm, and a warning when it cannot sign tokens yet.
type CreateRealmResult struct {
	Realm   RealmView `json:"realm"`
	Warning string    `json:"warning,omitempty"`
}

// CreateRealm creates a realm with its settings and its signing keys (JWT
// for OIDC, RSA for SAML), ready to receive users and clients.
func (s *AdminService) CreateRealm(ctx context.Context, actor AdminActor, in CreateRealmInput) (*CreateRealmResult, error) {
	name := strings.TrimSpace(in.Name)
	if !realmNamePattern.MatchString(name) {
		return nil, adminInvalid("name", i18n.M("admin.error.realm_name_bad", "realm name: 2-63 characters among a-z 0-9 and -, starting with a letter or digit"))
	}
	display := strings.TrimSpace(in.DisplayName)
	if len(display) > 128 {
		return nil, adminInvalid("display_name", i18n.M("admin.error.display_name_long", "display name: at most 128 characters"))
	}
	if _, err := s.d.Realms.GetByName(ctx, name); err == nil {
		return nil, adminConflict("name_taken", i18n.M("admin.error.realm_name_taken", "a realm named \"{name}\" already exists", "name", name))
	} else if !errors.Is(err, repository.ErrNotFound) {
		return nil, err
	}
	realm, err := s.d.Realms.Create(ctx, repository.CreateRealmParams{Name: name, DisplayName: display})
	if errors.Is(err, repository.ErrReservedRealmName) {
		return nil, adminInvalid("name", i18n.M("admin.error.realm_name_reserved", "\"{name}\" is reserved (it collides with a route of the server)", "name", name))
	}
	if err != nil {
		return nil, fmt.Errorf("create realm: %w", err)
	}
	if _, err := s.d.Settings.Create(ctx, repository.CreateInstanceSettingsParams{RealmID: realm.ID}); err != nil {
		return nil, fmt.Errorf("create realm settings: %w", err)
	}
	res := &CreateRealmResult{Realm: realmView(realm)}
	warning, _, err := s.ensureSigningKey(ctx, realm.ID, actor.By())
	if err != nil {
		return nil, err
	}
	if warning == "" {
		_, err := s.d.KeyRotation.Rotate(ctx, RotateInput{RealmID: realm.ID, Purpose: domain.SigningKeyPurposeSAMLSigning,
			TriggeredBy: actor.By(), Reason: "realm setup"})
		if err != nil {
			return nil, fmt.Errorf("create SAML signing key: %w", err)
		}
	}
	res.Warning = warning

	details := map[string]interface{}{"name": name, "display_name": display}
	s.auditAdmin(ctx, actor, realm.ID, audit.RealmCreated, "Realm", realm.ID, domain.AuditLogWarning, details)
	// Instance-level action: the master realm keeps a trace too.
	s.auditAdmin(ctx, actor, actor.RealmID, audit.RealmCreated, "Realm", realm.ID, domain.AuditLogWarning, details)
	return res, nil
}

// UpdateRealmInput: nil fields are unchanged.
type UpdateRealmInput struct {
	DisplayName *string
	Status      *domain.RealmStatus
}

// UpdateRealm renames (display name) or enables/disables a realm. A
// disabled realm answers 404 everywhere on the public server; its users
// cannot sign in. The master realm cannot be disabled.
func (s *AdminService) UpdateRealm(ctx context.Context, actor AdminActor, name string, in UpdateRealmInput) (RealmView, error) {
	realm, err := s.RealmByName(ctx, name)
	if err != nil {
		return RealmView{}, err
	}
	params := repository.UpdateRealmParams{}
	details := map[string]interface{}{}
	if in.DisplayName != nil {
		d := strings.TrimSpace(*in.DisplayName)
		if len(d) > 128 {
			return RealmView{}, adminInvalid("display_name", i18n.M("admin.error.display_name_long", "display name: at most 128 characters"))
		}
		params.DisplayName = &d
		details["display_name"] = d
	}
	if in.Status != nil && *in.Status != realm.Status {
		switch *in.Status {
		case domain.RealmActive, domain.RealmInactive:
		default:
			return RealmView{}, adminInvalid("status", i18n.M("admin.error.realm_status", "status must be active or inactive"))
		}
		if realm.IsSystemRealm {
			return RealmView{}, adminRefused("system_realm", i18n.M("admin.error.master_disable", "the master realm cannot be disabled: the admin console signs in through it"))
		}
		params.Status = in.Status
		details["status"] = string(*in.Status)
	}
	if len(details) == 0 {
		return realmView(realm), nil
	}
	updated, err := s.d.Realms.Update(ctx, realm.ID, params)
	if err != nil {
		return RealmView{}, fmt.Errorf("update realm: %w", err)
	}
	level := domain.AuditLogInfo
	if params.Status != nil {
		level = domain.AuditLogWarning
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.RealmUpdated, "Realm", realm.ID, level, details)
	if realm.ID != actor.RealmID {
		s.auditAdmin(ctx, actor, actor.RealmID, audit.RealmUpdated, "Realm", realm.ID, level, details)
	}
	return realmView(updated), nil
}

// SettingsView: the Settings screen. Every value, defaults included.
type SettingsView struct {
	ManagedBy                   string    `json:"managed_by"`
	MinPasswordLength           int       `json:"min_password_length"`
	PasswordExpiryDays          int       `json:"password_expiry_days"`   // 0: never
	PasswordHistoryCount        int       `json:"password_history_count"` // 0: off
	PasswordBreachCheckEnabled  bool      `json:"password_breach_check_enabled"`
	PasswordResetTTLMinutes     int       `json:"password_reset_ttl_minutes"`
	InviteTTLHours              int       `json:"invite_ttl_hours"`
	SessionIdleMinutes          int       `json:"session_idle_minutes"`
	SessionMaxHours             int       `json:"session_max_hours"`
	RememberMeEnabled           bool      `json:"remember_me_enabled"`
	RememberMeIdleDays          int       `json:"remember_me_idle_days"`
	RememberMeMaxDays           int       `json:"remember_me_max_days"`
	OfflineSessionIdleDays      int       `json:"offline_session_idle_days"`
	OfflineSessionMaxDays       int       `json:"offline_session_max_days"`
	LockoutThreshold            int       `json:"lockout_threshold"`
	LockoutDurationMinutes      int       `json:"lockout_duration_minutes"`
	IPAllowlist                 []string  `json:"ip_allowlist"`
	MFARequiredGlobally         bool      `json:"mfa_required_globally"`
	MFAStepUpMaxAgeMinutes      int       `json:"mfa_step_up_max_age_minutes"`
	KeyRotationGraceHours       int       `json:"key_rotation_grace_hours"`
	KeyRotationIntervalDays     int       `json:"key_rotation_interval_days"`  // 0: no automatic rotation
	SAMLMetadataRefreshHours    int       `json:"saml_metadata_refresh_hours"` // 0: metadata URLs are not refreshed
	NotificationEmailEnabled    bool      `json:"notification_email_enabled"`
	SuspiciousLoginEmailEnabled bool      `json:"suspicious_login_email_enabled"`
	DefaultLocale               string    `json:"default_locale"`
	MailFromName                string    `json:"mail_from_name"`
	MailFromAddress             string    `json:"mail_from_address"`
	MailReplyTo                 string    `json:"mail_reply_to"`
	MailLogoURL                 string    `json:"mail_logo_url"`
	WebhookImageURL             string    `json:"webhook_image_url"`
	BulkLimit                   int       `json:"bulk_limit"`
	ExpiredDataRetentionDays    int       `json:"expired_data_retention_days"`
	AuditLogRetentionDays       int       `json:"audit_log_retention_days"` // 0: kept forever
	AccountDeletionEnabled      bool      `json:"account_deletion_enabled"`
	EmailChangeAllowed          bool      `json:"email_change_allowed"`
	RequireVerifiedEmail        bool      `json:"require_verified_email"`  // required action verify_email
	RequiredProfileFields       []string  `json:"required_profile_fields"` // required action complete_profile
	RequirePAR                  bool      `json:"require_par"`             // every OIDC client must use PAR (RFC 9126)
	DeviceCodeLifetimeSeconds   int       `json:"device_code_lifetime_seconds"`
	DevicePollIntervalSeconds   int       `json:"device_poll_interval_seconds"`
	AlertEmails                 []string  `json:"alert_emails"` // administrator alerts: master realm only
	AlertWebhookURL             string    `json:"alert_webhook_url"`
	AlertWebhookFormat          string    `json:"alert_webhook_format"`
	AlertWebhookSecretSet       bool      `json:"alert_webhook_secret_set"` // the secret itself is never shown
	UpdatedAt                   time.Time `json:"updated_at"`
	UpdatedBy                   string    `json:"updated_by"`
}

func (s *AdminService) settingsOf(ctx context.Context, realmID string) (*domain.InstanceSettings, error) {
	st, err := s.d.Settings.GetByRealmID(ctx, realmID)
	if errors.Is(err, repository.ErrNotFound) {
		st = DefaultInstanceSettings(realmID)
		st.ManagedBy = domain.InstanceSettingsManagedByUI
		st.KeyRotationGraceHours = 24
		st.KeyRotationIntervalDays = DefaultKeyRotationIntervalDays
		st.SAMLMetadataRefreshHours = DefaultSAMLMetadataRefreshHours
		st.MFAStepUpMaxAgeMinutes = 10
		st.InviteTTLHours = defaultInviteTTLHours
		return st, nil
	}
	return st, err
}

func (s *AdminService) GetSettings(ctx context.Context, realm *domain.Realm) (*SettingsView, error) {
	st, err := s.settingsOf(ctx, realm.ID)
	if err != nil {
		return nil, err
	}
	allow := st.IPAllowlist
	if allow == nil {
		allow = []string{}
	}
	alertEmails := st.AlertEmails
	if alertEmails == nil {
		alertEmails = []string{}
	}
	profileFields := st.RequiredProfileFields
	if profileFields == nil {
		profileFields = []string{}
	}
	return &SettingsView{
		ManagedBy: string(st.ManagedBy), MinPasswordLength: st.MinPasswordLength, PasswordExpiryDays: st.PasswordExpiryDays,
		PasswordHistoryCount: st.PasswordHistoryCount, PasswordBreachCheckEnabled: st.PasswordBreachCheckEnabled,
		InviteTTLHours: st.InviteTTLHours, PasswordResetTTLMinutes: st.PasswordResetTTLMinutes, SessionIdleMinutes: st.SessionIdleMinutes,
		SessionMaxHours: st.SessionMaxHours, RememberMeEnabled: st.RememberMeEnabled, RememberMeIdleDays: st.RememberMeIdleDays,
		RememberMeMaxDays: st.RememberMeMaxDays, OfflineSessionIdleDays: st.OfflineSessionIdleDays, OfflineSessionMaxDays: st.OfflineSessionMaxDays, LockoutThreshold: st.LockoutThreshold, LockoutDurationMinutes: st.LockoutDurationMinutes,
		IPAllowlist: allow, MFARequiredGlobally: st.MFARequiredGlobally, MFAStepUpMaxAgeMinutes: st.MFAStepUpMaxAgeMinutes,
		KeyRotationGraceHours: st.KeyRotationGraceHours, KeyRotationIntervalDays: st.KeyRotationIntervalDays, SAMLMetadataRefreshHours: st.SAMLMetadataRefreshHours, NotificationEmailEnabled: st.NotificationEmailEnabled,
		SuspiciousLoginEmailEnabled: st.SuspiciousLoginEmailEnabled, DefaultLocale: localeOrEnglish(st.DefaultLocale),
		MailFromName: st.MailFromName, MailFromAddress: st.MailFromAddress, MailReplyTo: st.MailReplyTo, MailLogoURL: st.MailLogoURL, WebhookImageURL: st.WebhookImageURL, BulkLimit: effectiveBulkLimit(st),
		ExpiredDataRetentionDays: EffectiveRetentionDays(st), AuditLogRetentionDays: EffectiveAuditLogRetentionDays(st),
		AccountDeletionEnabled: st.AccountDeletionEnabled, EmailChangeAllowed: st.EmailChangeAllowed,
		RequireVerifiedEmail: st.RequireVerifiedEmail, RequiredProfileFields: profileFields, RequirePAR: st.RequirePAR,
		DeviceCodeLifetimeSeconds: st.DeviceCodeLifetimeSeconds, DevicePollIntervalSeconds: st.DevicePollIntervalSeconds,
		AlertEmails: alertEmails, AlertWebhookURL: st.AlertWebhookURL, AlertWebhookFormat: string(st.AlertWebhookFormat), AlertWebhookSecretSet: st.AlertWebhookSecretSealed != "",
		UpdatedAt: st.UpdatedAt, UpdatedBy: st.UpdatedBy,
	}, nil
}

// SettingsPatch: nil fields are unchanged.
type SettingsPatch struct {
	MinPasswordLength           *int
	PasswordExpiryDays          *int
	PasswordHistoryCount        *int
	PasswordBreachCheckEnabled  *bool
	PasswordResetTTLMinutes     *int
	InviteTTLHours              *int
	SessionIdleMinutes          *int
	SessionMaxHours             *int
	RememberMeEnabled           *bool
	RememberMeIdleDays          *int
	RememberMeMaxDays           *int
	OfflineSessionIdleDays      *int
	OfflineSessionMaxDays       *int
	LockoutThreshold            *int
	LockoutDurationMinutes      *int
	IPAllowlist                 *[]string
	MFARequiredGlobally         *bool
	MFAStepUpMaxAgeMinutes      *int
	KeyRotationGraceHours       *int
	KeyRotationIntervalDays     *int
	SAMLMetadataRefreshHours    *int
	NotificationEmailEnabled    *bool
	SuspiciousLoginEmailEnabled *bool
	DefaultLocale               *string
	MailFromName                *string
	MailFromAddress             *string
	MailReplyTo                 *string
	MailLogoURL                 *string
	WebhookImageURL             *string
	BulkLimit                   *int
	ExpiredDataRetentionDays    *int
	AuditLogRetentionDays       *int
	AccountDeletionEnabled      *bool
	// EmailChangeAllowed: users may change their address (account console).
	EmailChangeAllowed *bool
	// RequireVerifiedEmail, RequiredProfileFields: the required actions of
	// every user of the realm (RequiredActionService).
	RequireVerifiedEmail  *bool
	RequiredProfileFields *[]string
	// RequirePAR: every OIDC client must push its authorization requests.
	RequirePAR *bool
	// Device authorization grant (RFC 8628).
	DeviceCodeLifetimeSeconds *int
	DevicePollIntervalSeconds *int
	// Administrator alerts (master realm only). AlertWebhookSecret: ""
	// removes it; it is stored sealed and never read back.
	AlertEmails        *[]string
	AlertWebhookURL    *string
	AlertWebhookFormat *string
	AlertWebhookSecret *string
}

// UpdateSettings validates and applies a patch. Changes apply within a
// minute on the public server (its settings cache).
func (s *AdminService) UpdateSettings(ctx context.Context, actor AdminActor, realm *domain.Realm, p SettingsPatch) (*SettingsView, error) {
	rangeCheck := func(field string, v *int, lo, hi int) error {
		if v != nil && (*v < lo || *v > hi) {
			return adminInvalid(field, i18n.M("admin.error.range", "{field} must be between {lo} and {hi}", "field", field, "lo", lo, "hi", hi))
		}
		return nil
	}
	for _, c := range []struct {
		field  string
		v      *int
		lo, hi int
	}{
		{"min_password_length", p.MinPasswordLength, 8, MaxPasswordLength},
		{"password_expiry_days", p.PasswordExpiryDays, 0, MaxPasswordExpiryDays},
		{"password_history_count", p.PasswordHistoryCount, 0, MaxPasswordHistoryCount},
		{"password_reset_ttl_minutes", p.PasswordResetTTLMinutes, 5, 24 * 60},
		{"invite_ttl_hours", p.InviteTTLHours, 1, 30 * 24},
		{"session_idle_minutes", p.SessionIdleMinutes, 1, 7 * 24 * 60},
		{"session_max_hours", p.SessionMaxHours, 1, 90 * 24},
		{"remember_me_idle_days", p.RememberMeIdleDays, 1, maxRememberMeDays},
		{"remember_me_max_days", p.RememberMeMaxDays, 1, maxRememberMeDays},
		{"offline_session_idle_days", p.OfflineSessionIdleDays, 1, MaxOfflineDays},
		{"offline_session_max_days", p.OfflineSessionMaxDays, 1, MaxOfflineDays},
		{"lockout_threshold", p.LockoutThreshold, 0, 100},
		{"lockout_duration_minutes", p.LockoutDurationMinutes, 1, 7 * 24 * 60},
		{"mfa_step_up_max_age_minutes", p.MFAStepUpMaxAgeMinutes, int(minMFAStepUpMaxAge / time.Minute), int(maxMFAStepUpMaxAge / time.Minute)},
		{"key_rotation_grace_hours", p.KeyRotationGraceHours, int(MinKeyRotationGrace / time.Hour), 365 * 24},
		{"key_rotation_interval_days", p.KeyRotationIntervalDays, 0, MaxKeyRotationIntervalDays},
		{"saml_metadata_refresh_hours", p.SAMLMetadataRefreshHours, 0, MaxSAMLMetadataRefreshHours},
		{"device_code_lifetime_seconds", p.DeviceCodeLifetimeSeconds, MinDeviceCodeLifetimeSeconds, MaxDeviceCodeLifetimeSeconds},
		{"device_poll_interval_seconds", p.DevicePollIntervalSeconds, 1, MaxDevicePollIntervalSeconds},
		{"bulk_limit", p.BulkLimit, 1, MaxBulkLimit},
		{"expired_data_retention_days", p.ExpiredDataRetentionDays, MinRetentionDays, MaxRetentionDays},
	} {
		if err := rangeCheck(c.field, c.v, c.lo, c.hi); err != nil {
			return nil, err
		}
	}
	// Without a second factor, an expired password is replaced through a link
	// sent by e-mail: without e-mail, those accounts could not get out of it.
	if v := p.PasswordExpiryDays; v != nil && *v != 0 && !s.d.EmailEnabled {
		return nil, adminInvalid("password_expiry_days", i18n.M("admin.error.password_expiry_needs_email", "password expiry needs e-mail: an expired password is replaced through a link sent by e-mail, which is not configured on this server"))
	}
	// The new address is confirmed through a link sent to it. Turning it
	// off stays possible: e-mail may have been removed since.
	if v := p.EmailChangeAllowed; v != nil && *v && !s.d.EmailEnabled {
		return nil, adminInvalid("email_change_allowed", i18n.M("admin.error.email_change_needs_email", "changing one's e-mail address needs e-mail: the new address is confirmed through a link sent to it, and e-mail is not configured on this server"))
	}
	if v := p.RequireVerifiedEmail; v != nil && *v && !s.d.EmailEnabled {
		return nil, adminInvalid("require_verified_email", i18n.M("admin.error.verified_email_needs_email", "requiring a confirmed address needs e-mail: the address is confirmed through a link sent to it, and e-mail is not configured on this server"))
	}
	if v := p.RequiredProfileFields; v != nil {
		for _, f := range *v {
			if !slices.Contains(domain.RequirableProfileFields, f) {
				return nil, adminInvalid("required_profile_fields", i18n.M("admin.error.profile_field_unknown", "\"{field}\" cannot be required: {known} can", "field", f, "known", strings.Join(domain.RequirableProfileFields, ", ")))
			}
		}
	}
	if v := p.AuditLogRetentionDays; v != nil && !validAuditLogRetention(*v) {
		return nil, adminInvalid("audit_log_retention_days", i18n.M("admin.error.audit_retention", "audit_log_retention_days must be 0 (keep forever) or between {lo} and {hi}", "lo", MinAuditLogRetentionDays, "hi", MaxAuditLogRetentionDays))
	}
	var allow []string
	if p.IPAllowlist != nil {
		allow = []string{}
		for _, entry := range *p.IPAllowlist {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if _, _, err := net.ParseCIDR(entry); err != nil && net.ParseIP(entry) == nil {
				return nil, adminInvalid("ip_allowlist", i18n.M("admin.error.ip_entry", "\"{entry}\" is neither an IP address nor a CIDR range", "entry", entry))
			}
			allow = append(allow, entry)
		}
	}
	if p.DefaultLocale != nil {
		lang := s.d.Languages.Match(*p.DefaultLocale)
		if lang == "" {
			return nil, adminInvalid("default_locale", i18n.M("admin.error.locale_unknown", "\"{locale}\" is not an available language", "locale", *p.DefaultLocale))
		}
		p.DefaultLocale = &lang
	}
	if err := normalizeMailSender(&p); err != nil {
		return nil, err
	}
	if err := normalizeWebhookImage(&p); err != nil {
		return nil, err
	}
	if err := s.normalizeAlerts(realm, &p); err != nil {
		return nil, err
	}
	if isMaster(realm) && p.AccountDeletionEnabled != nil && *p.AccountDeletionEnabled {
		return nil, adminRefused("system_realm", i18n.M("admin.error.deletion_master", "accounts of the master realm cannot delete themselves: administrators are removed by other administrators"))
	}
	if isMaster(realm) && p.MFARequiredGlobally != nil && !*p.MFARequiredGlobally {
		return nil, adminRefused("system_realm", i18n.M("admin.error.mfa_master_full", "MFA stays required in the master realm: its accounts administer the whole instance"))
	}

	st, err := s.d.Settings.GetByRealmID(ctx, realm.ID)
	if errors.Is(err, repository.ErrNotFound) {
		st, err = s.d.Settings.Create(ctx, repository.CreateInstanceSettingsParams{RealmID: realm.ID})
	}
	if err != nil {
		return nil, err
	}
	if st.ManagedBy == domain.InstanceSettingsManagedByConfig {
		return nil, errManagedByConfig
	}
	if p.AlertWebhookURL != nil || p.AlertWebhookFormat != nil {
		addr, format := st.AlertWebhookURL, st.AlertWebhookFormat
		if p.AlertWebhookURL != nil {
			addr = *p.AlertWebhookURL
		}
		if p.AlertWebhookFormat != nil {
			format = domain.WebhookFormat(*p.AlertWebhookFormat)
		}
		if addr != "" {
			if err := checkWebhookAddress("alert_webhook_url", format, addr); err != nil {
				return nil, err
			}
		}
	}
	merged := *st
	setIfNotNil(&merged.SessionIdleMinutes, p.SessionIdleMinutes)
	setIfNotNil(&merged.SessionMaxHours, p.SessionMaxHours)
	setIfNotNil(&merged.RememberMeEnabled, p.RememberMeEnabled)
	setIfNotNil(&merged.RememberMeIdleDays, p.RememberMeIdleDays)
	setIfNotNil(&merged.RememberMeMaxDays, p.RememberMeMaxDays)
	setIfNotNil(&merged.OfflineSessionIdleDays, p.OfflineSessionIdleDays)
	setIfNotNil(&merged.OfflineSessionMaxDays, p.OfflineSessionMaxDays)
	if err := ValidateSessionDurations(&merged); err != nil {
		return nil, err
	}
	if p.SessionIdleMinutes != nil && merged.MFAStepUpMaxAgeMinutes > merged.SessionIdleMinutes {
		return nil, adminInvalid("session_idle_minutes", i18n.M("admin.error.idle_vs_stepup", "the idle timeout ({idle} minutes) cannot be shorter than the MFA step-up window ({stepup} minutes): the session would end first and ask to sign in again", "idle", merged.SessionIdleMinutes, "stepup", merged.MFAStepUpMaxAgeMinutes))
	}
	var sealedSecret *string
	if v := p.AlertWebhookSecret; v != nil {
		sealed := ""
		if *v != "" {
			if s.d.Secrets == nil {
				return nil, errors.New("update settings: no sealer for the alert webhook secret")
			}
			if sealed, err = s.d.Secrets.Seal(ctx, realm.ID, []byte(*v), alertSecretAAD(realm.ID)); err != nil {
				return nil, fmt.Errorf("update settings: seal the alert webhook secret: %w", err)
			}
		}
		sealedSecret = &sealed
	}
	by := actor.By()
	upd := repository.UpdateInstanceSettingsParams{
		MinPasswordLength: p.MinPasswordLength, PasswordExpiryDays: p.PasswordExpiryDays, PasswordBreachCheckEnabled: p.PasswordBreachCheckEnabled,
		PasswordHistoryCount: p.PasswordHistoryCount,
		InviteTTLHours:       p.InviteTTLHours, PasswordResetTTLMinutes: p.PasswordResetTTLMinutes, SessionIdleMinutes: p.SessionIdleMinutes,
		SessionMaxHours: p.SessionMaxHours, RememberMeEnabled: p.RememberMeEnabled,
		RememberMeIdleDays: p.RememberMeIdleDays, RememberMeMaxDays: p.RememberMeMaxDays, OfflineSessionIdleDays: p.OfflineSessionIdleDays, OfflineSessionMaxDays: p.OfflineSessionMaxDays, LockoutThreshold: p.LockoutThreshold,
		LockoutDurationMinutes: p.LockoutDurationMinutes, IPAllowlist: allow,
		MFARequiredGlobally: p.MFARequiredGlobally, MFAStepUpMaxAgeMinutes: p.MFAStepUpMaxAgeMinutes,
		KeyRotationGraceHours: p.KeyRotationGraceHours, KeyRotationIntervalDays: p.KeyRotationIntervalDays, SAMLMetadataRefreshHours: p.SAMLMetadataRefreshHours, NotificationEmailEnabled: p.NotificationEmailEnabled,
		SuspiciousLoginEmailEnabled: p.SuspiciousLoginEmailEnabled, DefaultLocale: p.DefaultLocale, UpdatedBy: &by,
		MailFromName: p.MailFromName, MailFromAddress: p.MailFromAddress, MailReplyTo: p.MailReplyTo, MailLogoURL: p.MailLogoURL, WebhookImageURL: p.WebhookImageURL, BulkLimit: p.BulkLimit,
		ExpiredDataRetentionDays: p.ExpiredDataRetentionDays, AuditLogRetentionDays: p.AuditLogRetentionDays,
		AccountDeletionEnabled: p.AccountDeletionEnabled, EmailChangeAllowed: p.EmailChangeAllowed,
		RequireVerifiedEmail: p.RequireVerifiedEmail, RequiredProfileFields: p.RequiredProfileFields, RequirePAR: p.RequirePAR,
		DeviceCodeLifetimeSeconds: p.DeviceCodeLifetimeSeconds, DevicePollIntervalSeconds: p.DevicePollIntervalSeconds,
		AlertEmails: p.AlertEmails, AlertWebhookURL: p.AlertWebhookURL, AlertWebhookFormat: p.AlertWebhookFormat, AlertWebhookSecretSealed: sealedSecret,
	}
	if _, err := s.d.Settings.Update(ctx, st.ID, upd); err != nil {
		return nil, fmt.Errorf("update settings: %w", err)
	}
	view, err := s.GetSettings(ctx, realm)
	if err != nil {
		return nil, err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.SettingsUpdated, "InstanceSettings", st.ID, domain.AuditLogWarning, settingsChanges(p))
	return view, nil
}

// putSet copies the values that are set (not nil) into out.
func putSet[T any](out map[string]interface{}, in map[string]*T) {
	for k, v := range in {
		if v != nil {
			out[k] = *v
		}
	}
}

func settingsChanges(p SettingsPatch) map[string]interface{} {
	out := map[string]interface{}{}
	ints := map[string]*int{
		"min_password_length": p.MinPasswordLength, "password_expiry_days": p.PasswordExpiryDays, "password_history_count": p.PasswordHistoryCount,
		"invite_ttl_hours": p.InviteTTLHours, "password_reset_ttl_minutes": p.PasswordResetTTLMinutes, "session_idle_minutes": p.SessionIdleMinutes,
		"session_max_hours": p.SessionMaxHours, "remember_me_idle_days": p.RememberMeIdleDays,
		"remember_me_max_days": p.RememberMeMaxDays, "lockout_threshold": p.LockoutThreshold,
		"offline_session_idle_days": p.OfflineSessionIdleDays, "offline_session_max_days": p.OfflineSessionMaxDays,
		"lockout_duration_minutes": p.LockoutDurationMinutes, "mfa_step_up_max_age_minutes": p.MFAStepUpMaxAgeMinutes,
		"key_rotation_grace_hours": p.KeyRotationGraceHours, "key_rotation_interval_days": p.KeyRotationIntervalDays, "saml_metadata_refresh_hours": p.SAMLMetadataRefreshHours, "bulk_limit": p.BulkLimit,
		"device_code_lifetime_seconds": p.DeviceCodeLifetimeSeconds, "device_poll_interval_seconds": p.DevicePollIntervalSeconds,
		"expired_data_retention_days": p.ExpiredDataRetentionDays, "audit_log_retention_days": p.AuditLogRetentionDays,
	}
	putSet(out, ints)
	bools := map[string]*bool{
		"mfa_required_globally": p.MFARequiredGlobally, "notification_email_enabled": p.NotificationEmailEnabled,
		"suspicious_login_email_enabled": p.SuspiciousLoginEmailEnabled, "remember_me_enabled": p.RememberMeEnabled,
		"password_breach_check_enabled": p.PasswordBreachCheckEnabled, "account_deletion_enabled": p.AccountDeletionEnabled,
		"email_change_allowed": p.EmailChangeAllowed, "require_par": p.RequirePAR,
		"require_verified_email": p.RequireVerifiedEmail,
	}
	putSet(out, bools)
	if p.IPAllowlist != nil {
		out["ip_allowlist"] = *p.IPAllowlist
	}
	if p.DefaultLocale != nil {
		out["default_locale"] = *p.DefaultLocale
	}
	putSet(out, map[string]*string{"mail_from_name": p.MailFromName, "mail_from_address": p.MailFromAddress, "mail_reply_to": p.MailReplyTo, "mail_logo_url": p.MailLogoURL, "webhook_image_url": p.WebhookImageURL,
		"alert_webhook_format": p.AlertWebhookFormat})
	if p.RequiredProfileFields != nil {
		out["required_profile_fields"] = *p.RequiredProfileFields
	}
	if p.AlertEmails != nil {
		out["alert_emails"] = *p.AlertEmails
	}
	// Never the values: the secret, nor the URL (a Slack or Teams webhook URL
	// holds its own token).
	for k, v := range map[string]*string{"alert_webhook_url": p.AlertWebhookURL, "alert_webhook_secret": p.AlertWebhookSecret} {
		if v != nil {
			out[k] = map[bool]string{true: "removed", false: "changed"}[*v == ""]
		}
	}
	return out
}

// maxMailFromName / maxMailLogoURL bound what a realm can put in the headers
// and the layout of its e-mails.
const (
	maxMailFromName = 100
	maxMailLogoURL  = 2048
)

// normalizeMailSender trims and checks the sender settings of a patch. All
// four are optional ("" = the server's SMTP_FROM / no image).
//
//	mail_from_name     display name; no control character (a line break in a
//	                   header would let a value add headers)
//	mail_from_address  a plain address (no "Name <...>": the name has its own field)
//	mail_reply_to      same
//	mail_logo_url      https only: mail clients block http images, and an
//	                   http image leaks the opening of the e-mail
func normalizeMailSender(p *SettingsPatch) error {
	plainAddress := func(field string, v *string) error {
		if v == nil {
			return nil
		}
		*v = strings.TrimSpace(*v)
		if *v == "" {
			return nil
		}
		a, err := mail.ParseAddress(*v)
		if err != nil || a.Name != "" || a.Address != *v || strings.ContainsAny(*v, "\r\n") {
			return adminInvalid(field, i18n.M("admin.error.mail_address", "{field} must be a plain e-mail address such as noreply@example.com", "field", field))
		}
		return nil
	}
	if err := plainAddress("mail_from_address", p.MailFromAddress); err != nil {
		return err
	}
	if err := plainAddress("mail_reply_to", p.MailReplyTo); err != nil {
		return err
	}
	if v := p.MailFromName; v != nil {
		*v = strings.TrimSpace(*v)
		if len([]rune(*v)) > maxMailFromName || strings.IndexFunc(*v, unicode.IsControl) >= 0 {
			return adminInvalid("mail_from_name", i18n.M("admin.error.mail_from_name", "the sender name must be at most {max} characters, without line breaks", "max", maxMailFromName))
		}
	}
	if v := p.MailLogoURL; v != nil {
		*v = strings.TrimSpace(*v)
		if *v != "" {
			u, err := url.Parse(*v)
			if err != nil || u.Scheme != "https" || u.Host == "" || len(*v) > maxMailLogoURL {
				return adminInvalid("mail_logo_url", i18n.M("admin.error.mail_logo_url", "the image must be an https:// address of at most {max} characters", "max", maxMailLogoURL))
			}
		}
	}
	return nil
}

// maxWebhookImageURL bounds the image of the chat messages.
const maxWebhookImageURL = 2048

// normalizeWebhookImage trims the image of the webhooks' chat messages and
// checks it: "" (none), or an https address (a chat shows no http image). It is
// stored the way url.URL writes it (a space is %20): a chat refuses the whole
// message when an address is not well formed.
func normalizeWebhookImage(p *SettingsPatch) error {
	v := p.WebhookImageURL
	if v == nil {
		return nil
	}
	*v = strings.TrimSpace(*v)
	if *v == "" {
		return nil
	}
	u, err := url.Parse(*v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(u.String()) > maxWebhookImageURL {
		return adminInvalid("webhook_image_url", i18n.M("admin.error.webhook_image_url", "the image must be an https:// address of at most {max} characters, without user name or password", "max", maxWebhookImageURL))
	}
	*v = u.String()
	return nil
}

// Bounds of the alert settings.
const (
	maxAlertEmails        = 20
	maxAlertWebhookURL    = 2048
	minAlertWebhookSecret = 16
	maxAlertWebhookSecret = 256
)

// normalizeAlerts checks the alert settings of a patch: only the master
// realm has them (they are about the whole instance).
//
//	alert_emails          plain addresses, at most 20, and e-mail must be on
//	alert_webhook_url     http(s), no user:password (the secret signs instead)
//	alert_webhook_format  a format of package webhookformat
//	alert_webhook_secret  16 to 256 characters, no control character; "" removes it
func (s *AdminService) normalizeAlerts(realm *domain.Realm, p *SettingsPatch) error {
	if p.AlertEmails == nil && p.AlertWebhookURL == nil && p.AlertWebhookFormat == nil && p.AlertWebhookSecret == nil {
		return nil
	}
	if !isMaster(realm) {
		return adminInvalid("alert_emails", i18n.M("admin.error.alerts_master_only", "alerts are set in the master realm: they are about the whole instance"))
	}
	if p.AlertEmails != nil {
		out, err := normalizeAlertEmails(*p.AlertEmails, s.d.EmailEnabled)
		if err != nil {
			return err
		}
		p.AlertEmails = &out
	}
	if v := p.AlertWebhookURL; v != nil {
		*v = strings.TrimSpace(*v)
		if err := checkAlertWebhookURL(*v); err != nil {
			return err
		}
	}
	if v := p.AlertWebhookFormat; v != nil {
		if err := checkWebhookFormat("alert_webhook_format", *v); err != nil {
			return err
		}
	}
	if v := p.AlertWebhookSecret; v != nil {
		return checkAlertWebhookSecret(*v)
	}
	return nil
}

// normalizeAlertEmails trims the addresses, drops the empty and repeated
// ones, and checks the rest.
func normalizeAlertEmails(in []string, emailEnabled bool) ([]string, error) {
	out := []string{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" || slices.Contains(out, e) {
			continue
		}
		a, err := mail.ParseAddress(e)
		if err != nil || a.Name != "" || a.Address != e {
			return nil, adminInvalid("alert_emails", i18n.M("admin.error.alert_email", "\"{address}\" is not a plain e-mail address such as ops@example.com", "address", e))
		}
		out = append(out, e)
	}
	if len(out) > maxAlertEmails {
		return nil, adminInvalid("alert_emails", i18n.M("admin.error.alert_emails_max", "at most {max} addresses receive the alerts", "max", maxAlertEmails))
	}
	if len(out) > 0 && !emailEnabled {
		return nil, adminInvalid("alert_emails", i18n.M("admin.error.alert_emails_need_email", "e-mail alerts need e-mail, which is not configured on this server: use the webhook"))
	}
	return out, nil
}

// checkAlertWebhookURL: "" (no webhook), or http(s) without user:password.
func checkAlertWebhookURL(v string) error {
	if v == "" {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || len(v) > maxAlertWebhookURL {
		return adminInvalid("alert_webhook_url", i18n.M("admin.error.alert_webhook_url", "the webhook must be an http:// or https:// address of at most {max} characters, without user name or password", "max", maxAlertWebhookURL))
	}
	return nil
}

// checkAlertWebhookSecret: "" (removes it), or 16 to 256 characters without
// a control character.
func checkAlertWebhookSecret(v string) error {
	if v == "" {
		return nil
	}
	if n := len([]rune(v)); n < minAlertWebhookSecret || n > maxAlertWebhookSecret || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return adminInvalid("alert_webhook_secret", i18n.M("admin.error.alert_webhook_secret", "the webhook secret must be {min} to {max} characters, without line breaks", "min", minAlertWebhookSecret, "max", maxAlertWebhookSecret))
	}
	return nil
}

func setIfNotNil[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// ValidateSessionDurations checks the session durations of a realm as they
// will be saved. When "Keep me signed in" is on, a remembered session can
// neither stay idle longer than it lives, nor be shorter or end sooner
// when idle than a normal session (the option would then shorten
// sessions). Used by the Admin API and by `idp settings set`.
func ValidateSessionDurations(st *domain.InstanceSettings) error {
	d := SessionDurationsOf(st)
	const day = 24 * time.Hour
	if d.OfflineIdleTimeout > d.OfflineMaxLifetime {
		return adminInvalid("offline_session_idle_days", i18n.M("admin.error.offline_idle_gt_max", "the idle timeout of an offline session ({idle} days) cannot be longer than its maximum duration ({max} days)", "idle", d.OfflineIdleTimeout/day, "max", d.OfflineMaxLifetime/day))
	}
	if !st.RememberMeEnabled {
		return nil
	}
	switch {
	case d.RememberMeIdleTimeout > d.RememberMeMaxLifetime:
		return adminInvalid("remember_me_idle_days", i18n.M("admin.error.remember_idle_gt_max", "the idle timeout of a remembered session ({idle} days) cannot be longer than its maximum duration ({max} days)", "idle", d.RememberMeIdleTimeout/day, "max", d.RememberMeMaxLifetime/day))
	case d.RememberMeMaxLifetime < d.MaxLifetime:
		return adminInvalid("remember_me_max_days", i18n.M("admin.error.remember_max_lt_normal", "a remembered session ({days} days) cannot be shorter than a normal session ({hours} hours)", "days", d.RememberMeMaxLifetime/day, "hours", d.MaxLifetime/time.Hour))
	case d.RememberMeIdleTimeout < d.IdleTimeout:
		return adminInvalid("remember_me_idle_days", i18n.M("admin.error.remember_idle_lt_normal", "the idle timeout of a remembered session ({days} days) cannot be shorter than the one of a normal session ({minutes} minutes)", "days", d.RememberMeIdleTimeout/day, "minutes", d.IdleTimeout/time.Minute))
	}
	return nil
}

// localeOrEnglish: a settings row older than default_locale reads "".
func localeOrEnglish(tag string) string {
	if tag == "" {
		return i18n.English
	}
	return tag
}

// Languages lists the languages the IdP can show, English first.
func (s *AdminService) Languages() []i18n.Language { return s.d.Languages.Languages() }
