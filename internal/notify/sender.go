package notify

import (
	"context"
	"errors"
	"log/slog"

	"sso.internal/sso/internal/core/domain"
)

// Template names an e-mail. The notification kinds of the core
// (domain.NotificationKind) use the same strings.
type Template string

const (
	TemplatePasswordReset          Template = "password_reset"
	TemplatePasswordResetRequired  Template = "password_reset_required"
	TemplatePasswordChanged        Template = "password_changed"
	TemplateNewDeviceLogin         Template = "new_device_login"
	TemplateSuspiciousLogin        Template = "suspicious_login"
	TemplateMfaMethodAdded         Template = "mfa_method_added"
	TemplateMfaMethodRemoved       Template = "mfa_method_removed"
	TemplateMfaReset               Template = "mfa_reset"
	TemplateBackupCodesRegenerated Template = "backup_codes_regenerated"
	TemplateAccountLocked          Template = "account_locked"
	TemplateAppConnected           Template = "app_connected"
	// TemplateTest is sent by `idp mail test` to check the SMTP settings.
	TemplateTest               Template = "test"
	TemplateAccountInvite      Template = "account_invite"
	TemplateAdminRecovery      Template = "admin_recovery"
	TemplateUserImportFinished Template = "user_import_finished"
	TemplateEmailVerification  Template = "email_verification"
	TemplateDataExportReady    Template = "data_export_ready"
	TemplateAccountDeletion    Template = "account_deletion_scheduled"
	TemplateEmailChanged       Template = "email_changed"
	// TemplateAdminAlert: an administrator alert (AlertSender), sent to the
	// alert recipients of the master realm, not to an account.
	TemplateAdminAlert Template = "admin_alert"
)

// AllTemplates lists every template: LoadTemplates parses each one at
// start-up.
var AllTemplates = []Template{
	TemplatePasswordReset, TemplatePasswordResetRequired, TemplatePasswordChanged, TemplateNewDeviceLogin,
	TemplateSuspiciousLogin, TemplateMfaMethodAdded, TemplateMfaMethodRemoved,
	TemplateMfaReset, TemplateBackupCodesRegenerated, TemplateAccountLocked,
	TemplateAppConnected, TemplateTest, TemplateAccountInvite, TemplateAdminRecovery,
	TemplateUserImportFinished, TemplateEmailVerification, TemplateDataExportReady, TemplateAccountDeletion,
	TemplateEmailChanged, TemplateAdminAlert,
}

// Sender is what a realm changes in the identity of its e-mails (Settings >
// E-mail). An empty field keeps the server default (SMTP_FROM).
type Sender struct {
	Name    string // display name of the From header
	Address string // From address (the SMTP server must accept it)
	ReplyTo string // Reply-To header
}

// ApplyRealmSettings puts the sender identity and the image a realm chose
// (Settings > E-mail) in the data of an e-mail. A nil st changes nothing.
func (d *Data) ApplyRealmSettings(st *domain.InstanceSettings) {
	if st == nil {
		return
	}
	d.Sender = Sender{Name: st.MailFromName, Address: st.MailFromAddress, ReplyTo: st.MailReplyTo}
	d.LogoURL = st.MailLogoURL
}

// EmailSender sends one e-mail made from a template and its data.
type EmailSender interface {
	Send(ctx context.Context, to string, tmpl Template, data Data) error
}

// ErrPermanent marks a failure that retrying will not fix (bad address,
// template error, rejected credentials...). The dispatcher does not retry it.
var ErrPermanent = errors.New("notify: permanent failure")

// ErrRecipient marks a failure due to the recipient (an address the mail
// server refused, or that is not one), not to the mail server: it does not
// count towards the "e-mails are not leaving" alert (WatchFailures).
var ErrRecipient = errors.New("notify: recipient refused")

// Message is a rendered e-mail, before MIME encoding.
type Message struct {
	Subject string
	Text    string // text/plain part
	HTML    string // text/html part
}

// LogEmailSender writes e-mails to the log instead of sending them. It is
// what the server uses in development when SMTP_HOST is not set, so the
// reset links can still be followed (never in production: the log would
// then hold valid reset links).
type LogEmailSender struct {
	Templates *Templates
	Logger    *slog.Logger
}

func (s *LogEmailSender) Send(ctx context.Context, to string, tmpl Template, data Data) error {
	msg, err := s.Templates.Render(tmpl, data)
	if err != nil {
		return errors.Join(ErrPermanent, err)
	}
	logger := s.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.InfoContext(ctx, "e-mail (not sent: SMTP_HOST is not set)",
		"to", to, "template", string(tmpl), "subject", msg.Subject, "body", msg.Text)
	return nil
}
