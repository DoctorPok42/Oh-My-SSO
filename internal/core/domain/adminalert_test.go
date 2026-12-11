package domain

import "testing"

// Every kind has a level on purpose: a new kind must be given one here, not fall into "error" by chance.
func TestAdminAlertKindLevel(t *testing.T) {
	want := map[AdminAlertKind]AuditLogLevel{
		AlertSAMLCertificateExpiring: AuditLogWarning, AlertKeyRotationOverdue: AuditLogWarning, AlertPurgeFailed: AuditLogWarning,
		AlertSIEMFailing: AuditLogWarning, AlertKeyRotationFailed: AuditLogError, AlertEmailFailing: AuditLogError,
		AlertKMSUnreachable: AuditLogCritical, AlertAuditTampered: AuditLogCritical, AlertAdminLocked: AuditLogCritical,
	}
	for k, level := range want {
		if got := k.Level(); got != level {
			t.Errorf("%s: %s, want %s", k, got, level)
		}
	}
}
