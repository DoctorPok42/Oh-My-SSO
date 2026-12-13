package audit

// Every action the audit log can hold, named "<domain>.<what happened>"
// (past tense: an entry records a fact). Who did it is not part of the name:
// the entry's actor type tells a user, an administrator, the CLI or the
// server itself apart (session.revoked by the user from their account
// console, or by an admin, is the same action).
//
// Writers use these constants, never a literal: the admin console's filter
// lists Catalog, and a name that is not in it could not be searched for.
const (
	// Sign-in, sign-out, authorization.
	AuthLogin                   = "auth.login"            // a sign-in succeeded (a session was created)
	AuthLoginNewDevice          = "auth.login_new_device" // ... from a device never seen for this user
	AuthLoginSuspicious         = "auth.login_suspicious" // ... with signs of risk (new country, impossible travel...)
	AuthLoginFailed             = "auth.login_failed"     // a wrong password, an unknown account, a locked one...
	AuthMFAFailed               = "auth.mfa_failed"       // a wrong second factor
	AuthLogout                  = "auth.logout"
	AuthTrustedDeviceChallenged = "auth.trusted_device_challenged" // a trusted device had to give the second factor anyway
	AuthAccessDenied            = "auth.access_denied"             // signed in, but no right to the application
	TokenReuseDetected          = "token.reuse_detected"           // a refresh token was replayed: its family is revoked
	TokenIssued                 = "token.issued"                   // a client got a token for its own service account (client_credentials)
	TokenExchanged              = "token.exchanged"                // a client traded a user's access token for one of its own (RFC 8693)

	// Users.
	UserInvited                = "user.invited"
	UserActivationLinkSent     = "user.activation_link_sent"
	UserImportStarted          = "user.import_started"  // a CSV file of users, running in the background
	UserImportFinished         = "user.import_finished" // ... its totals; one user.invited per account created
	BulkCompleted              = "bulk.completed"       // a bulk action of the console: its only entry, listing each item and the changes made
	BulkInterrupted            = "bulk.interrupted"     // the same, for a bulk action stopped half-way (server stopped): also lists the items not processed
	UserUpdated                = "user.updated"         // by an administrator
	UserProfileUpdated         = "user.profile_updated"
	UserDeleted                = "user.deleted"
	UserGroupsChanged          = "user.groups_changed"
	UserRolesChanged           = "user.roles_changed"
	UserLocked                 = "user.locked"
	UserUnlocked               = "user.unlocked"
	UserPasswordChanged        = "user.password_changed"
	UserPasswordResetRequested = "user.password_reset_requested"
	UserPasswordReset          = "user.password_reset"
	UserPasswordResetForced    = "user.password_reset_forced" // by an administrator
	// UserRequiredActionSet: an administrator changed what the account must
	// do at its next sign-in. Doing it is logged as what it is (password
	// changed, factor enrolled, address verified, profile updated).
	UserRequiredActionSet = "user.required_action_set"
	// UserEmailVerificationSent: a "confirm your address" e-mail, asked by
	// the user (account console) or an administrator.
	UserEmailVerificationSent = "user.email_verification_sent"
	// UserEmailVerified: its link was used; the address is verified.
	UserEmailVerified = "user.email_verified"
	// UserEmailChangeRequested: the user asked to switch to a new address
	// (account console), a link went to it; UserEmailChanged: they used it,
	// the account has the new address; UserEmailChangeCancelled: they
	// cancelled before.
	UserEmailChangeRequested = "user.email_change_requested"
	UserEmailChanged         = "user.email_changed"
	UserEmailChangeCancelled = "user.email_change_cancelled"
	// UserDataExportRequested: the user asked for a copy of their data
	// (account console); UserDataExported: they downloaded it.
	UserDataExportRequested = "user.data_export_requested"
	UserDataExported        = "user.data_exported"
	// UserDeletionRequested: the user asked for their account to be deleted
	// (account console); UserDeletionCancelled: they, or an administrator,
	// took it back before it happened. UserDeleted follows otherwise.
	UserDeletionRequested = "user.deletion_requested"
	UserDeletionCancelled = "user.deletion_cancelled"

	// Second factors.
	MFAMethodEnrolled         = "mfa.method_enrolled"
	MFAMethodRemoved          = "mfa.method_removed"
	MFABackupCodesRegenerated = "mfa.backup_codes_regenerated"
	MFAPasskeyCloneDetected   = "mfa.passkey_clone_detected"
	MFAReset                  = "mfa.reset"
	MFAPolicyChanged          = "mfa.policy_changed"

	// Trusted devices ("don't ask again on this device").
	TrustedDeviceAdded      = "trusted_device.added"
	TrustedDeviceRevoked    = "trusted_device.revoked"
	TrustedDeviceRevokedAll = "trusted_device.revoked_all"

	// Sessions.
	SessionRevoked    = "session.revoked"
	SessionRevokedAll = "session.revoked_all"
	// An application obtained an offline session (scope offline_access).
	SessionOfflineStarted = "session.offline_started"

	// Device authorization grant (RFC 8628): a device without a browser (a
	// CLI, a TV) asked for tokens. The user approved or denied it with its
	// user code, or an administrator cancelled the pending request.
	DeviceApproved  = "device.approved"
	DeviceDenied    = "device.denied"
	DeviceCancelled = "device.cancelled"

	// Consents.
	ConsentGranted          = "consent.granted"
	ConsentDenied           = "consent.denied"
	ConsentRevoked          = "consent.revoked"
	ConsentAppAccessRevoked = "consent.app_access_revoked"
	ConsentPolicyChanged    = "consent.policy_changed"

	// Account picker.
	KnownAccountForgotten = "known_account.forgotten"

	// Applications.
	ClientCreated            = "client.created"
	ClientUpdated            = "client.updated"
	ClientDeleted            = "client.deleted"
	ClientSecretRotated      = "client.secret_rotated"
	ClientCertificateAdded   = "client.certificate_added"
	ClientCertificateRemoved = "client.certificate_removed"
	// ClientMetadataRefreshed: the metadata of a SAML client was applied
	// (periodic refresh, "Refresh now", or a reviewed proposal).
	ClientMetadataRefreshed = "client.metadata_refreshed"
	// ClientMetadataPending: a refresh found changes and keeps them for review.
	ClientMetadataPending = "client.metadata_pending"
	// ClientMetadataRefreshFailed: the metadata could not be fetched or was
	// refused (a different entityID, no certificate...). Written when the
	// failure starts, not at every retry.
	ClientMetadataRefreshFailed = "client.metadata_refresh_failed"
	// ClientCertificateExpiring: the last certificate of a SAML client ends
	// within 30 then 7 days, and no replacement is published.
	ClientCertificateExpiring = "client.certificate_expiring"
	// ClientBackChannelLogoutFailed: an application could not be told that
	// a session ended (its back-channel logout URI refused or did not
	// answer for 24 h): the user may still be signed in there.
	ClientBackChannelLogoutFailed = "client.backchannel_logout_failed"
	ClientScopeCreated            = "client_scope.created"
	ClientScopeUpdated            = "client_scope.updated"
	ClientScopeDeleted            = "client_scope.deleted"
	APIResourceCreated            = "api_resource.created"
	APIResourceUpdated            = "api_resource.updated"
	APIResourceDeleted            = "api_resource.deleted"

	// Access control.
	RoleCreated       = "role.created"
	RoleUpdated       = "role.updated"
	RoleDeleted       = "role.deleted"
	GroupCreated      = "group.created"
	GroupUpdated      = "group.updated"
	GroupDeleted      = "group.deleted"
	PermissionCreated = "permission.created"
	PermissionDeleted = "permission.deleted"

	// Timeouts.
	TimeoutCreated  = "timeout.created"
	TimeoutUpdated  = "timeout.updated"
	TimeoutLifted   = "timeout.lifted"
	TimeoutEnforced = "timeout.enforced"

	// Signing keys.
	SigningKeyCreated     = "signing_key.created"
	SigningKeyRotated     = "signing_key.rotated" // superseded, in its grace period
	SigningKeyActivated   = "signing_key.activated"
	SigningKeyRetired     = "signing_key.retired"
	SigningKeyCompromised = "signing_key.compromised"

	// Realms and settings.
	RealmCreated    = "realm.created"
	RealmUpdated    = "realm.updated"
	SettingsUpdated = "settings.updated"

	// Instance setup and recovery (CLI).
	InstanceBootstrapped  = "instance.bootstrapped"
	RecoveryAdmin         = "recovery.admin"
	RecoveryClientSecret  = "recovery.client_secret"
	RecoveryTimeoutLifted = "recovery.timeout_lifted"

	// RecoveryIPAllowlistCleared: `idp-admin recover ip-allowlist`.
	RecoveryIPAllowlistCleared = "recovery.ip_allowlist_cleared"

	// E-mails.
	NotificationSent = "notification.sent"
	// NotificationRequeued: an administrator sent a failed (or waiting)
	// e-mail of the outbox again.
	NotificationRequeued = "notification.requeued"

	// External identity providers.
	IdentityProviderCreated = "identity_provider.created"
	IdentityProviderUpdated = "identity_provider.updated"
	IdentityProviderDeleted = "identity_provider.deleted"
	// FederationLinked: a user's first sign-in at a provider was linked to
	// their existing account (same verified address).
	FederationLinked = "federation.linked"
	// FederationUnlinked: an administrator removed the link of a user.
	FederationUnlinked = "federation.unlinked"
	// UserProvisioned: a first sign-in at a provider created the account (JIT).
	UserProvisioned = "user.provisioned"

	// Webhooks of the audit log.
	WebhookCreated       = "webhook.created"
	WebhookUpdated       = "webhook.updated"
	WebhookDeleted       = "webhook.deleted"
	WebhookSecretRotated = "webhook.secret_rotated"
	// WebhookRequeued: an administrator posted a delivery again.
	WebhookRequeued = "webhook.requeued"

	// The audit log itself.
	AuditLogExported = "audit_log.exported"
	AuditLogPurged   = "audit_log.purged" // entries older than the realm's retention deleted (by the server, at each purge pass)
)

// ActionInfo describes one action for the admin console (filter, labels).
type ActionInfo struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Label    string `json:"label"`
}

// Catalog lists every action, grouped by category, in display order.
var Catalog = []ActionInfo{
	{AuthLogin, "Authentication", "Signed in"},
	{AuthLoginNewDevice, "Authentication", "Signed in from a new device"},
	{AuthLoginSuspicious, "Authentication", "Suspicious sign-in"},
	{AuthLoginFailed, "Authentication", "Sign-in failed"},
	{AuthMFAFailed, "Authentication", "Second factor failed"},
	{AuthLogout, "Authentication", "Signed out"},
	{AuthTrustedDeviceChallenged, "Authentication", "Trusted device asked for the second factor"},
	{AuthAccessDenied, "Authentication", "Access to an application denied"},
	{TokenReuseDetected, "Authentication", "Refresh token reuse detected"},
	{TokenIssued, "Authentication", "Service account token issued"},
	{TokenExchanged, "Authentication", "User token exchanged by a service"},

	{UserInvited, "Users", "User invited"},
	{UserActivationLinkSent, "Users", "Activation link sent"},
	{UserImportStarted, "Users", "User import started"},
	{UserImportFinished, "Users", "User import finished"},
	{BulkCompleted, "Users", "Bulk action"},
	{BulkInterrupted, "Users", "Bulk action interrupted"},
	{UserUpdated, "Users", "User updated"},
	{UserProfileUpdated, "Users", "Profile updated"},
	{UserDeleted, "Users", "User deleted"},
	{UserGroupsChanged, "Users", "Groups changed"},
	{UserRolesChanged, "Users", "Roles changed"},
	{UserLocked, "Users", "Account locked"},
	{UserUnlocked, "Users", "Account unlocked"},
	{UserPasswordChanged, "Users", "Password changed"},
	{UserPasswordResetRequested, "Users", "Password reset requested"},
	{UserPasswordReset, "Users", "Password reset"},
	{UserPasswordResetForced, "Users", "Password reset forced by an administrator"},
	{UserRequiredActionSet, "Users", "Required actions changed"},
	{UserEmailVerificationSent, "Users", "Address verification e-mail sent"},
	{UserEmailVerified, "Users", "E-mail address verified"},
	{UserEmailChangeRequested, "Users", "E-mail address change requested"},
	{UserEmailChanged, "Users", "E-mail address changed"},
	{UserEmailChangeCancelled, "Users", "E-mail address change cancelled"},
	{UserDataExportRequested, "Users", "Copy of personal data requested"},
	{UserDataExported, "Users", "Copy of personal data downloaded"},
	{UserDeletionRequested, "Users", "Account deletion requested"},
	{UserDeletionCancelled, "Users", "Account deletion cancelled"},

	{MFAMethodEnrolled, "Second factors", "Factor enrolled"},
	{MFAMethodRemoved, "Second factors", "Factor removed"},
	{MFABackupCodesRegenerated, "Second factors", "Backup codes regenerated"},
	{MFAPasskeyCloneDetected, "Second factors", "Possible passkey clone"},
	{MFAReset, "Second factors", "Second factors reset"},
	{MFAPolicyChanged, "Second factors", "MFA policy changed"},
	{TrustedDeviceAdded, "Second factors", "Device trusted"},
	{TrustedDeviceRevoked, "Second factors", "Trusted device revoked"},
	{TrustedDeviceRevokedAll, "Second factors", "Every trusted device revoked"},

	{SessionRevoked, "Sessions", "Session revoked"},
	{SessionRevokedAll, "Sessions", "Every session revoked"},
	{SessionOfflineStarted, "Sessions", "Offline session started"},
	{KnownAccountForgotten, "Sessions", "Account forgotten on a device"},
	{DeviceApproved, "Sessions", "Device sign-in approved"},
	{DeviceDenied, "Sessions", "Device sign-in denied"},
	{DeviceCancelled, "Sessions", "Device sign-in request cancelled"},

	{ConsentGranted, "Consents", "Consent granted"},
	{ConsentDenied, "Consents", "Consent denied"},
	{ConsentRevoked, "Consents", "Consent revoked"},
	{ConsentAppAccessRevoked, "Consents", "Application access revoked"},
	{ConsentPolicyChanged, "Consents", "Consent requirement changed"},

	{ClientCreated, "Applications", "Application created"},
	{ClientUpdated, "Applications", "Application updated"},
	{ClientDeleted, "Applications", "Application deleted"},
	{ClientSecretRotated, "Applications", "Client secret rotated"},
	{ClientCertificateAdded, "Applications", "Certificate added"},
	{ClientCertificateRemoved, "Applications", "Certificate removed"},
	{ClientMetadataRefreshed, "Applications", "Metadata refreshed"},
	{ClientMetadataPending, "Applications", "Metadata changes to review"},
	{ClientMetadataRefreshFailed, "Applications", "Metadata refresh failed"},
	{ClientCertificateExpiring, "Applications", "Certificate expiring"},
	{ClientBackChannelLogoutFailed, "Applications", "Application not signed out"},
	{ClientScopeCreated, "Applications", "Client scope created"},
	{ClientScopeUpdated, "Applications", "Client scope updated"},
	{ClientScopeDeleted, "Applications", "Client scope deleted"},
	{APIResourceCreated, "Applications", "API resource created"},
	{APIResourceUpdated, "Applications", "API resource updated"},
	{APIResourceDeleted, "Applications", "API resource deleted"},

	{RoleCreated, "Access control", "Role created"},
	{RoleUpdated, "Access control", "Role updated"},
	{RoleDeleted, "Access control", "Role deleted"},
	{GroupCreated, "Access control", "Group created"},
	{GroupUpdated, "Access control", "Group updated"},
	{GroupDeleted, "Access control", "Group deleted"},
	{PermissionCreated, "Access control", "Permission created"},
	{PermissionDeleted, "Access control", "Permission deleted"},

	{TimeoutCreated, "Timeouts", "Timeout created"},
	{TimeoutUpdated, "Timeouts", "Timeout updated"},
	{TimeoutLifted, "Timeouts", "Timeout lifted"},
	{TimeoutEnforced, "Timeouts", "Timeout enforced (signed out)"},

	{SigningKeyCreated, "Signing keys", "Key created"},
	{SigningKeyRotated, "Signing keys", "Key rotated"},
	{SigningKeyActivated, "Signing keys", "Key activated"},
	{SigningKeyRetired, "Signing keys", "Key retired"},
	{SigningKeyCompromised, "Signing keys", "Key marked compromised"},

	{RealmCreated, "Realm", "Realm created"},
	{RealmUpdated, "Realm", "Realm updated"},
	{SettingsUpdated, "Realm", "Settings updated"},
	{InstanceBootstrapped, "Realm", "Instance bootstrapped"},
	{RecoveryAdmin, "Realm", "Administrator access recovered"},
	{RecoveryClientSecret, "Realm", "Console client secret recovered"},
	{RecoveryTimeoutLifted, "Realm", "Timeout lifted (recovery)"},
	{RecoveryIPAllowlistCleared, "Realm", "IP allowlist emptied (recovery)"},

	{NotificationSent, "E-mails", "E-mail sent"},
	{NotificationRequeued, "E-mails", "E-mail sent again"},

	{IdentityProviderCreated, "Identity providers", "Identity provider created"}, // NOSONAR literals: admin/scripts/i18n-check.mjs reads them
	{IdentityProviderUpdated, "Identity providers", "Identity provider updated"},
	{IdentityProviderDeleted, "Identity providers", "Identity provider deleted"},
	{FederationLinked, "Identity providers", "Account linked to an identity provider"},
	{FederationUnlinked, "Identity providers", "Account unlinked from an identity provider"},
	{UserProvisioned, "Identity providers", "Account created at first sign-in"},
	{WebhookCreated, "Webhooks", "Webhook created"},
	{WebhookUpdated, "Webhooks", "Webhook updated"},
	{WebhookDeleted, "Webhooks", "Webhook deleted"},
	{WebhookSecretRotated, "Webhooks", "Webhook secret regenerated"},
	{WebhookRequeued, "Webhooks", "Webhook delivery sent again"},

	{AuditLogExported, "Audit log", "Audit log exported"},
	{AuditLogPurged, "Audit log", "Old audit log entries deleted"},
}

// Label is what an action is called, in English; its name when it is not in
// Catalog.
func Label(name string) string {
	for _, a := range Catalog {
		if a.Name == name {
			return a.Label
		}
	}
	return name
}

// Known reports whether name is in Catalog.
func Known(name string) bool {
	for _, a := range Catalog {
		if a.Name == name {
			return true
		}
	}
	return false
}
