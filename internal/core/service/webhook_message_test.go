package service

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

func messageOf(lang string, v AuditView) (fields, details map[string]string) {
	m := auditMessage(i18n.MustDefault().Get(lang), &domain.Realm{ID: "r-acme", Name: "acme"}, v)
	fields, details = map[string]string{}, map[string]string{}
	for _, f := range m.Fields {
		if f.Value != "" {
			fields[f.Name] = f.Value
		}
	}
	for _, f := range m.Details {
		details[f.Name] = f.Value
	}
	return fields, details
}

func TestAuditMessage_Bulk(t *testing.T) {
	items := []map[string]any{{"id": "1", "label": "alice", "status": "done", "changes": []any{map[string]any{"action": "user.updated"}}},
		{"id": "2", "label": "bob", "status": "skipped", "code": "last_admin"}}
	v := AuditView{Action: audit.BulkCompleted, Status: "success", ResourceType: "BulkJob", ResourceID: "job", Actor: &AuditActor{Username: "root"},
		Details: map[string]interface{}{"operation_id": "op_1", "admin_username": "root", "admin_realm": "master", "request_id": "x", "bulk_action": "suspend",
			"total": 2, "processed": 2, "done": 1, "skipped": 1, "failed": 0, "items": items}}
	fields, details := messageOf("fr", v)
	require.Equal(t, map[string]string{"Realm": "acme", "Auteur": "root", "Statut": "Succès"}, fields)
	require.Equal(t, map[string]string{"Action en masse": "suspension", "Éléments": "alice, bob (ignoré)", "Total": "2", "Traités": "1", "Ignorés": "1"}, details)

	_, details = messageOf("en", v)
	require.Equal(t, "alice, bob (skipped)", details["Items"])

	many := make([]any, 13)
	for i := range many {
		many[i] = map[string]any{"label": "u"}
	}
	_, details = messageOf("en", AuditView{Action: audit.BulkCompleted, Details: map[string]interface{}{"items": many}})
	require.Equal(t, strings.Repeat("u, ", 10)+"+3", details["Items"])
}

// An empty value is told when something changed to it, not otherwise.
func TestAuditMessage_EmptyValues(t *testing.T) {
	_, details := messageOf("fr", AuditView{Action: audit.SettingsUpdated, Details: map[string]interface{}{
		"ip_allowlist": []string{}, "password_expiry_days": 0, "remember_me_enabled": false, "mail_from_name": ""}})
	require.Equal(t, map[string]string{"Liste d'IP autorisées": "aucun", "Expiration du mot de passe (jours)": "0", "Rester connecté": "non", "Nom de l'expéditeur": "aucun"}, details)
	_, details = messageOf("fr", AuditView{Action: audit.AuthLogin, Details: map[string]interface{}{"new_device": false, "new_network": false}})
	require.Empty(t, details)
}

// What people typed is shown as it is, even when it looks like a code of ours.
func TestAuditMessage_NamesAreNotTranslated(t *testing.T) {
	_, details := messageOf("fr", AuditView{Action: audit.GroupCreated, Details: map[string]interface{}{"name": "user", "description": "failed"}})
	require.Equal(t, map[string]string{"Nom": "user", "Description": "failed"}, details)
	_, details = messageOf("fr", AuditView{Action: audit.ClientUpdated, Details: map[string]interface{}{"changed": []string{"redirect_uris", "brand_new"}, "brand_new_key": "x"}})
	require.Equal(t, map[string]string{"Modifié": "URI de redirection, brand_new", "Brand new key": "x"}, details)
}

func TestAuditMessage_WhoAndWhat(t *testing.T) {
	// Nothing names the application: its id.
	fields, details := messageOf("en", AuditView{Action: audit.ClientSecretRotated, ResourceType: "ClientApp", ResourceID: "c-1", Actor: &AuditActor{Username: "root"}})
	require.Equal(t, map[string]string{"Realm": "acme", "Actor": "root", "Resource": "Application c-1"}, fields)
	require.Empty(t, details)
	fields, _ = messageOf("en", AuditView{Action: audit.ClientDeleted, ResourceType: "ClientApp", ResourceID: "c-1", Details: map[string]interface{}{"name": "Payroll"}})
	require.NotContains(t, fields, "Resource")

	_, details = messageOf("fr", AuditView{Action: audit.TimeoutCreated, Details: map[string]interface{}{"ends_at": "none", "reason": "grace period ended"}})
	require.Equal(t, map[string]string{"Jusqu'au": "sans fin", "Motif": "fin du délai de grâce"}, details)

	// The operator of the command line; a date; the account itself once.
	fields, details = messageOf("fr", AuditView{Action: audit.SigningKeyRotated, ActorType: domain.AuditActorCLI,
		Details: map[string]interface{}{"triggered_by": "cli:root@sso-1", "retire_after": "2026-12-12T16:00:00Z"}})
	require.Equal(t, "ligne de commande (root@sso-1)", fields["Auteur"])
	require.Equal(t, map[string]string{"Retirée après le": "12 déc. 2026, 16:00 UTC"}, details)
	fields, _ = messageOf("en", AuditView{Action: audit.AuthLogin, Actor: &AuditActor{ID: "u", Username: "alice"}, Target: &AuditUserRef{ID: "u", Username: "alice"}})
	require.NotContains(t, fields, "Target")
}

// Every setting has a name in the messages: a new one needs its line in
// auditDetails.
func TestAuditDetails_EverySetting(t *testing.T) {
	var p SettingsPatch
	v := reflect.ValueOf(&p).Elem()
	for i := range v.NumField() {
		v.Field(i).Set(reflect.New(v.Field(i).Type().Elem()))
	}
	for k := range settingsChanges(p) {
		require.NotEqual(t, k, codeText(i18n.MustDefault().Get("en"), k), "no text for the setting %q", k)
	}
}

// A chat's webhook URL lets anyone post in its channel: audit log readers see
// it without its key.
func TestMaskedWebhookURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://discord.com/api/webhooks/123/s3cr3t":                                                                               "https://discord.com/api/webhooks/123/…",
		"https://hooks.slack.com/services/T000/B000/s3cr3t":                                                                         "https://hooks.slack.com/services/…",
		"https://acme.webhook.office.com/webhookb2/a@b/IncomingWebhook/s3cr3t/c":                                                    "https://acme.webhook.office.com/webhookb2/…",
		"https://prod-01.westeurope.logic.azure.com:443/workflows/1/triggers/manual/paths/invoke?api-version=2016-06-01&sig=s3cr3t": "https://prod-01.westeurope.logic.azure.com:443/workflows/1/triggers/manual/paths/invoke?…",
		"https://siem.example.com/hook":                                                                                             "https://siem.example.com/hook",
	} {
		require.Equal(t, want, maskedWebhookURL(raw))
	}
}

// A reason an administrator typed is shown as typed, even when it is a word of ours.
func TestAuditMessage_ReasonTypedByAPerson(t *testing.T) {
	for reason, want := range map[string]string{
		"delete": "delete", "user": "user", "lost phone": "lost phone", // typed
		"user_request": "demande de l'utilisateur", "grace period ended": "fin du délai de grâce", // ours
	} {
		_, details := messageOf("fr", AuditView{Action: audit.MFAReset, Details: map[string]interface{}{"reason": reason}})
		require.Equal(t, want, details["Motif"], reason)
	}
}

func TestWebhookAddressMustMatchItsFormat(t *testing.T) {
	require.Empty(t, webhookformat.URLProblem(domain.WebhookFormatJSON, "https://anything.example/x"))
	require.Empty(t, webhookformat.URLProblem(domain.WebhookFormatTeams, "https://prod.logic.azure.com/workflows/1"))
	require.Empty(t, webhookformat.URLProblem(domain.WebhookFormatDiscord, "https://discord.com/api/webhooks/123/tok-en"))
	require.Empty(t, webhookformat.URLProblem(domain.WebhookFormatSlack, "https://hooks.slack.com/services/T0/B0/x"))
	require.Equal(t, "Discord", webhookformat.URLProblem(domain.WebhookFormatDiscord, "https://sso.example.com/r/applications/webhooks?edit=1"))
	require.Equal(t, "Discord", webhookformat.URLProblem(domain.WebhookFormatDiscord, "https://discord.com/api/webhooks/123"), "no token")
	require.Equal(t, "Slack", webhookformat.URLProblem(domain.WebhookFormatSlack, "https://discord.com/api/webhooks/123/tok"))
}

// Every reason a session is ended for has a text: the entries of the trusted
// devices carry it.
func TestReasonCodes_EverySessionReason(t *testing.T) {
	for _, r := range []domain.SessionRevokedReason{
		domain.SessionRevokedUserLogout, domain.SessionRevokedAdminRevoked, domain.SessionRevokedSecurityPolicy, domain.SessionRevokedExpired,
		domain.SessionRevokedPasswordReset, domain.SessionRevokedMFAReset, domain.SessionRevokedAccountSwitch, domain.SessionRevokedTimeout,
		domain.SessionRevokedByUser, domain.SessionRevokedPasswordChanged, domain.SessionRevokedAccountDeletion,
	} {
		_, details := messageOf("fr", AuditView{Action: audit.TrustedDeviceRevokedAll, Details: map[string]interface{}{"reason": string(r)}})
		require.NotEqual(t, string(r), details["Motif"], "no text for the reason %q", r)
	}
}

func TestNormalizeWebhookImage(t *testing.T) {
	ok := func(in, want string) {
		p := SettingsPatch{WebhookImageURL: &in}
		require.NoError(t, normalizeWebhookImage(&p), in)
		require.Equal(t, want, *p.WebhookImageURL)
	}
	ok(" https://acme.example/logo.png ", "https://acme.example/logo.png")
	ok("", "")
	// A chat refuses the message when the address is not well formed: it is written escaped.
	ok("https://acme.example/my logo.png", "https://acme.example/my%20logo.png")
	ok(`https://acme.example/a"b<c>.png?v=3`, "https://acme.example/a%22b%3Cc%3E.png?v=3")
	for _, bad := range []string{"http://acme.example/logo.png", "ftp://acme.example/x", "https://u:p@acme.example/x", "https:///nohost", "not a url", "https://acme.example/" + strings.Repeat("a", 2050), "https://acme.example/" + strings.Repeat(" ", 1000) + "x"} {
		p := SettingsPatch{WebhookImageURL: &bad}
		var ae *AdminError
		require.ErrorAs(t, normalizeWebhookImage(&p), &ae, bad)
		require.Equal(t, "webhook_image_url", ae.Field)
	}
	require.NoError(t, normalizeWebhookImage(&SettingsPatch{}))
}
