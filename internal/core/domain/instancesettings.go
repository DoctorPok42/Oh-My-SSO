package domain

import "time"

type InstanceSettingsManagedBy string

const (
	InstanceSettingsManagedByUI     InstanceSettingsManagedBy = "ui"
	InstanceSettingsManagedByConfig InstanceSettingsManagedBy = "config"
)

type InstanceSettings struct {
	ID                          string
	RealmID                     string
	ManagedBy                   InstanceSettingsManagedBy
	MinPasswordLength           int
	PasswordExpiryDays          int      // 0: never
	PasswordHistoryCount        int      // a new password must differ from the last N; 0: off
	PasswordBreachCheckEnabled  bool     // check new passwords against Have I Been Pwned
	AccountDeletionEnabled      bool     // users may ask for their account to be deleted (account console)
	EmailChangeAllowed          bool     // users may change their e-mail address (account console)
	RequireVerifiedEmail        bool     // required action verify_email, for every user
	RequiredProfileFields       []string // required action complete_profile: the fields every user must have
	SessionIdleMinutes          int
	SessionMaxHours             int
	RememberMeEnabled           bool
	RememberMeIdleDays          int
	RememberMeMaxDays           int
	OfflineSessionIdleDays      int
	OfflineSessionMaxDays       int
	LockoutThreshold            int
	LockoutDurationMinutes      int
	IPAllowlist                 []string
	MFARequiredGlobally         bool
	RequirePAR                  bool // every OIDC client must push its authorization requests (RFC 9126)
	DeviceCodeLifetimeSeconds   int  // how long a device authorization request waits for the user (RFC 8628)
	DevicePollIntervalSeconds   int  // how often a device may poll /token while it waits
	NotificationEmailEnabled    bool
	KeyRotationGraceHours       int
	KeyRotationIntervalDays     int // 0: no automatic rotation
	SAMLMetadataRefreshHours    int // 0: SAML metadata is never fetched again
	MFAStepUpMaxAgeMinutes      int
	PasswordResetTTLMinutes     int
	InviteTTLHours              int
	SuspiciousLoginEmailEnabled bool
	MFATrustedDeviceEnabled     bool
	MFATrustedDeviceDays        int
	DefaultLocale               string
	MailFromName                string
	MailFromAddress             string
	MailReplyTo                 string
	MailLogoURL                 string
	WebhookImageURL             string // an image for the chat messages of the realm's webhooks; "": none
	BulkLimit                   int
	ExpiredDataRetentionDays    int
	AuditLogRetentionDays       int // 0: the audit log is kept forever
	// Administrator alerts, master realm only (see AdminAlert).
	AlertEmails              []string
	AlertWebhookURL          string
	AlertWebhookFormat       WebhookFormat
	AlertWebhookSecretSealed string // sealed by EnvelopeService; "": unsigned. JSON only
	UpdatedAt                time.Time
	UpdatedBy                string
}
