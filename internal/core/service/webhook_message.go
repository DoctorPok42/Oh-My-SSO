package service

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/webhookformat"
	"sso.internal/sso/internal/i18n"
)

// An audit entry as a chat shows it: in the language of its realm, without
// what only a program reads. The JSON format keeps the whole entry.

// chatMessage writes entry in the default language of its realm, with its image.
func (s *WebhookService) chatMessage(ctx context.Context, entry *domain.AuditLog, v AuditView) (webhookformat.Message, error) {
	// The entry that announces a change of the realm or of its settings is
	// written with the new values, not with those read a moment ago.
	info, err := s.realmInfo(ctx, entry.RealmID, entry.Action == audit.SettingsUpdated || entry.Action == audit.RealmUpdated)
	if err != nil {
		return webhookformat.Message{}, err
	}
	m := auditMessage(s.d.Languages.Get(info.lang), &domain.Realm{ID: entry.RealmID, Name: info.name}, v)
	m.Image = info.image
	return m, nil
}

// realmInfo reads the realm and its settings, or reuses them while they are
// less than a minute old (unless fresh): a burst of entries is not a burst of reads.
func (s *WebhookService) realmInfo(ctx context.Context, realmID string, fresh bool) (realmInfo, error) {
	s.mu.Lock()
	c, ok := s.realms[realmID]
	s.mu.Unlock()
	now := s.d.Now()
	if ok && !fresh && now.Sub(c.readAt) < webhookRealmTTL {
		return c, nil
	}
	realm, err := s.d.Realms.GetByID(ctx, realmID)
	if err != nil {
		return realmInfo{}, fmt.Errorf("load the realm: %w", err)
	}
	c = realmInfo{name: realm.Name, readAt: now}
	st, err := s.d.Settings.GetByRealmID(ctx, realmID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return realmInfo{}, fmt.Errorf("load the realm's settings: %w", err)
	}
	if err == nil {
		c.lang, c.image = st.DefaultLocale, st.WebhookImageURL
	}
	s.mu.Lock()
	s.realms[realmID] = c
	s.mu.Unlock()
	return c, nil
}

// hiddenDetails: ids of other records, and what the message says elsewhere.
// Those ending in _ref or _jti are ids too.
var hiddenDetails = []string{
	"request_id", "operation_id", "session_id", "delivery_id", "email_id", "user_id", "target_id", "admin_user_id",
	"admin_username", "admin_realm", "triggered_by", "template", "processed", "not_processed_ids",
}

// namingDetails: one of them tells which object the entry is about.
var namingDetails = []string{"name", "client", "client_id", "entity_id", "identifier", "target_name", "host", "display_name"}

// codedDetails hold codes of ours, to translate. The others are names and
// texts people typed: a group may be called "user".
var codedDetails = []string{
	"action", "alert_webhook_secret", "alert_webhook_url", "allowed_methods", "bulk_action", "changed", "ends_at", "events", "fields",
	"kind", "mfa_allowed_methods", "mfa_method", "mfa_policy", "previous_status", "profile_keys", "protocol", "purpose", "reason",
	"reasons", "requested", "required_actions", "required_profile_fields", "resource", "review", "sign_in_method", "status",
	"target_type", "type", "via",
}

// reasonCodes: the reasons our code writes, which a person reads translated.
// The reason of a timeout, of a reset... is typed by an administrator: it is
// shown as typed, unless it is exactly one of these.
var reasonCodes = []string{
	"user_request", "user_logout", "admin_revoked", "security_policy", "expired", "account_console", "account_switch", "forget",
	"invalid_credentials", "account_locked", "mfa_failed", "unknown_account", "timeout_active", "access_denied",
	"password_change_required", "password_expired", "passkey_rejected", "wrong_current_password", "no_access_to_client",
	"client_not_active", "client_not_found", "missing_permission", "realm_mismatch", "user_not_active", "user_not_found",
	"administrator", "timeout", "user_revoked", "account_deletion", "realm_setup", "grace_period_ended",
	"the_user_denied_access", "the_user_cancelled", "password_reset", "mfa_reset", "password_changed",
}

// maxListed: the items of a list that are written out.
const maxListed = 10

func auditMessage(loc *i18n.Localizer, realm *domain.Realm, v AuditView) webhookformat.Message {
	m := webhookformat.Message{Title: auditActionText(loc, v.Action), Footer: v.Action, Level: domain.AuditLogLevel(v.Level), Time: v.Timestamp,
		DetailsTitle: loc.T("audit.message.details", "Details")}
	if v.Status == string(domain.AuditLogFailure) && m.Level == domain.AuditLogInfo {
		m.Level = domain.AuditLogWarning
	}
	details := plainDetails(v.Details)
	actor, target := auditActorText(loc, v, details), ""
	if v.Target != nil {
		target = cmp.Or(v.Target.Username, v.Target.ID)
	}
	named := func(k string) bool { return details[k] != nil && details[k] != "" }
	object := ""
	if o, ok := auditObjects[v.ResourceType]; ok && v.ResourceID != "" && v.ResourceID != realm.ID && target == "" && !slices.ContainsFunc(namingDetails, named) {
		object = loc.Text(o) + " " + v.ResourceID
	}

	// What someone does to their own account, or what repeats a name above,
	// is said once.
	for _, k := range []string{"identifier", "username", "target_name"} {
		if details[k] == actor || details[k] == target {
			delete(details, k)
		}
	}
	if target != "" {
		delete(details, "target_type")
	}
	if target == actor {
		target = ""
	}
	m.Fields = []webhookformat.Field{
		{Name: loc.T("audit.message.realm", "Realm"), Value: realm.Name},
		{Name: loc.T("audit.message.actor", "Actor"), Value: actor},
		{Name: loc.T("audit.message.target", "Target"), Value: target},
		{Name: loc.T("audit.message.status", "Status"), Value: codeText(loc, v.Status)},
		{Name: loc.T("audit.message.ip", "IP address"), Value: v.IPAddress},
		{Name: loc.T("audit.message.resource", "Resource"), Value: object},
	}
	m.Details = auditDetailLines(loc, v.Action, details)
	return m
}

// plainDetails copies details as JSON reads them back: the types a reader
// knows, whoever wrote them.
func plainDetails(in map[string]interface{}) map[string]any {
	out := map[string]any{}
	if b, err := json.Marshal(in); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func auditActionText(loc *i18n.Localizer, name string) string {
	return loc.T("audit.action."+name, audit.Label(name))
}

// auditActorText: the account, or what acted without one ("command line
// (root@host)", "server").
func auditActorText(loc *i18n.Localizer, v AuditView, details map[string]any) string {
	if v.Actor != nil {
		admin, _ := details["admin_username"].(string)
		return cmp.Or(v.Actor.Username, admin, v.Actor.ID)
	}
	t, ok := auditActors[string(v.ActorType)]
	if !ok {
		return string(v.ActorType)
	}
	actor := loc.Text(t)
	by, _ := details["triggered_by"].(string)
	if who, ok := strings.CutPrefix(by, "cli:"); ok && v.ActorType == domain.AuditActorCLI {
		actor += " (" + who + ")"
	}
	return actor
}

// auditDetailLines: the details worth reading, each under its name.
func auditDetailLines(loc *i18n.Localizer, action string, details map[string]any) []webhookformat.Field {
	// "0", "no" or nothing is news when something changed to it, noise
	// otherwise.
	change := strings.HasSuffix(action, "updated") || strings.HasSuffix(action, "changed") || action == audit.UserRequiredActionSet
	var out []webhookformat.Field
	add := func(k, label string) {
		v, ok := details[k]
		delete(details, k)
		if !ok || v == nil || slices.Contains(hiddenDetails, k) || strings.HasSuffix(k, "_ref") || strings.HasSuffix(k, "_jti") {
			return
		}
		text, empty := detailText(loc, k, v)
		if empty && !change {
			return
		}
		out = append(out, webhookformat.Field{Name: label, Value: text})
	}
	for _, t := range auditDetails {
		add(detailKey(t), loc.Text(t))
	}
	rest := make([]string, 0, len(details))
	for k := range details {
		rest = append(rest, k)
	}
	slices.Sort(rest)
	for _, k := range rest {
		add(k, plainName(k))
	}
	return out
}

func detailKey(t i18n.Text) string { return strings.TrimPrefix(t.Key, "audit.detail.") }

// plainName: "some_key" as "Some key".
func plainName(k string) string {
	k = strings.ReplaceAll(k, "_", " ")
	return strings.ToUpper(k[:1]) + k[1:]
}

// codeText translates a code of the audit log, or a fixed reason of the
// server ("grace period ended"); itself when it has no text.
func codeText(loc *i18n.Localizer, code string) string {
	if t, ok := auditValues[strings.ReplaceAll(code, " ", "_")]; ok {
		return loc.Text(t)
	}
	if audit.Known(code) {
		return auditActionText(loc, code)
	}
	// The name of a setting or of a field ("changed": ["redirect_uris"]).
	if i := slices.IndexFunc(auditDetails, func(t i18n.Text) bool { return detailKey(t) == code }); i >= 0 {
		return loc.Text(auditDetails[i])
	}
	return code
}

// detailText is the value of the detail k for a person, and whether it is
// empty (nothing, no, 0).
func detailText(loc *i18n.Localizer, k string, v any) (text string, empty bool) {
	none := loc.T("audit.message.none", "none")
	switch v := v.(type) {
	case bool:
		return codeText(loc, strconv.FormatBool(v)), !v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), v == 0
	case string:
		if v == "" {
			return none, true
		}
		return stringText(loc, k, v), false
	case []any:
		if len(v) == 0 {
			return none, true
		}
		return listText(loc, k, v), false
	case map[string]any:
		return itemText(loc, v), len(v) == 0
	}
	return fmt.Sprint(v), false
}

// stringText: a date in the reader's format, a known code in their language,
// any other text as it is.
func stringText(loc *i18n.Localizer, k, v string) string {
	if at, err := time.Parse(time.RFC3339, v); err == nil {
		return loc.DateTime(at)
	}
	if k == "reason" && !slices.Contains(reasonCodes, strings.ReplaceAll(v, " ", "_")) {
		return v
	}
	if slices.Contains(codedDetails, k) {
		return codeText(loc, v)
	}
	return v
}

// listText: the first maxListed items, then "+n"; ids by their count only.
func listText(loc *i18n.Localizer, k string, v []any) string {
	if strings.HasSuffix(k, "_ids") { // their names are not in the entry
		return strconv.Itoa(len(v))
	}
	var parts []string
	for _, item := range v[:min(len(v), maxListed)] {
		t, _ := detailText(loc, k, item)
		parts = append(parts, t)
	}
	if n := len(v) - maxListed; n > 0 {
		parts = append(parts, "+"+strconv.Itoa(n))
	}
	return strings.Join(parts, ", ")
}

// itemText: an item of a bulk action or of an import by its name, with what
// became of it when it was not done; any other object as "key: value".
func itemText(loc *i18n.Localizer, item map[string]any) string {
	for _, k := range []string{"label", "username", "name", "email", "id"} {
		name, _ := item[k].(string)
		if name == "" {
			continue
		}
		if status, _ := item["status"].(string); status != "" && status != "done" {
			name += " (" + codeText(loc, status) + ")"
		}
		return name
	}
	var parts []string
	for k, v := range item {
		t, _ := detailText(loc, k, v)
		label := codeText(loc, k)
		if label == k {
			label = plainName(k)
		}
		parts = append(parts, label+": "+t)
	}
	slices.Sort(parts)
	return strings.Join(parts, ", ")
}
