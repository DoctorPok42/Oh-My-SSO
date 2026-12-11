package domain

import "time"

// AdminAlertKind is what an administrator alert is about (service.AlertService).
type AdminAlertKind string

const (
	// AlertSAMLCertificateExpiring: the certificate of a SAML application
	// (signing or encryption) ends within 30 days, or has ended, with no
	// newer one next to it.
	AlertSAMLCertificateExpiring AdminAlertKind = "saml_certificate_expiring"
	// AlertKeyRotationFailed: the automatic rotation of a signing key failed.
	AlertKeyRotationFailed AdminAlertKind = "key_rotation_failed"
	// AlertKeyRotationOverdue: the jwt_signing key is a day past its rotation
	// interval.
	AlertKeyRotationOverdue AdminAlertKind = "key_rotation_overdue"
	// AlertEmailFailing: e-mails keep failing to leave (mail server down,
	// refused sign-in...).
	AlertEmailFailing AdminAlertKind = "email_failing"
	// AlertAdminLocked: an account of the master realm was locked after
	// wrong passwords.
	AlertAdminLocked AdminAlertKind = "admin_locked"
	// AlertPurgeFailed: the hourly purge of ended data failed.
	AlertPurgeFailed AdminAlertKind = "purge_failed"
	// AlertKMSUnreachable: the key manager did not sign twice in a row.
	AlertKMSUnreachable AdminAlertKind = "kms_unreachable"
	// AlertAuditTampered: the chain of a realm's audit log shows entries
	// deleted, modified or added outside the server (audit F-38).
	AlertAuditTampered AdminAlertKind = "audit_tampered"
	// AlertSIEMFailing: the audit log has not reached the SIEM for minutes.
	AlertSIEMFailing AdminAlertKind = "siem_failing"
)

// Level is how serious an alert is: what chats colour it by. Something about to
// break is a warning; something already broken, or someone at the door, is more.
func (k AdminAlertKind) Level() AuditLogLevel {
	switch k {
	case AlertSAMLCertificateExpiring, AlertKeyRotationOverdue, AlertPurgeFailed, AlertSIEMFailing:
		return AuditLogWarning
	case AlertKMSUnreachable, AlertAuditTampered, AlertAdminLocked:
		return AuditLogCritical
	default: // key rotation failed, e-mails not leaving
		return AuditLogError
	}
}

// AdminAlertMessage is an alert as it leaves the server, written in the
// master realm's language: the e-mail shows it, the webhook posts it as JSON.
type AdminAlertMessage struct {
	Kind       AdminAlertKind `json:"type"`
	Realm      string         `json:"realm,omitempty"` // realm name; "": the whole instance
	Title      string         `json:"title"`
	Text       string         `json:"text"`             // what happened, for a person
	Detail     string         `json:"detail,omitempty"` // the cause as the server saw it (English)
	OccurredAt time.Time      `json:"occurred_at"`
	ConsoleURL string         `json:"console_url,omitempty"`
	Lang       string         `json:"-"`
	ImageURL   string         `json:"-"` // the image of the master realm's chat messages
}
