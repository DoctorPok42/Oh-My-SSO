package service

import (
	"strings"
	"testing"

	"sso.internal/sso/internal/core/domain"
)

func TestNormalizeAlerts(t *testing.T) {
	master := &domain.Realm{Name: MasterRealmName, IsSystemRealm: true}
	acme := &domain.Realm{Name: "acme"}
	s := &AdminService{d: AdminDeps{EmailEnabled: true}}

	emails := []string{" ops@example.test ", "", "ops@example.test", "oncall@example.test"}
	p := SettingsPatch{AlertEmails: &emails, AlertWebhookURL: strp(" https://hooks.example.test/x "), AlertWebhookSecret: strp(strings.Repeat("k", 32))}
	if err := s.normalizeAlerts(master, &p); err != nil {
		t.Fatalf("valid alerts refused: %v", err)
	}
	if got := *p.AlertEmails; len(got) != 2 || got[0] != "ops@example.test" || got[1] != "oncall@example.test" {
		t.Errorf("addresses not trimmed and deduplicated: %q", got)
	}
	if *p.AlertWebhookURL != "https://hooks.example.test/x" {
		t.Errorf("URL not trimmed: %q", *p.AlertWebhookURL)
	}
	// Clearing everything, and a patch without alerts (in any realm), are fine.
	none := []string{}
	if err := s.normalizeAlerts(master, &SettingsPatch{AlertEmails: &none, AlertWebhookURL: strp(""), AlertWebhookSecret: strp("")}); err != nil {
		t.Errorf("clearing refused: %v", err)
	}
	if err := s.normalizeAlerts(acme, &SettingsPatch{MailFromName: strp("x")}); err != nil {
		t.Errorf("patch without alerts refused in a realm: %v", err)
	}

	many := make([]string, maxAlertEmails+1)
	for i := range many {
		many[i] = strings.Repeat("a", i+1) + "@example.test"
	}
	named := []string{"Ops <ops@example.test>"}
	for name, tc := range map[string]struct {
		realm *domain.Realm
		p     SettingsPatch
		mail  bool
	}{
		"not the master realm":   {acme, SettingsPatch{AlertWebhookURL: strp("https://hooks.example.test")}, true},
		"address with a name":    {master, SettingsPatch{AlertEmails: &named}, true},
		"too many addresses":     {master, SettingsPatch{AlertEmails: &many}, true},
		"e-mail not configured":  {master, SettingsPatch{AlertEmails: &emails}, false},
		"URL not http":           {master, SettingsPatch{AlertWebhookURL: strp("ftp://hooks.example.test")}, true},
		"unknown format":         {master, SettingsPatch{AlertWebhookFormat: strp("fax")}, true},
		"format outside master":  {acme, SettingsPatch{AlertWebhookFormat: strp("discord")}, true},
		"URL with a password":    {master, SettingsPatch{AlertWebhookURL: strp("https://u:p@hooks.example.test")}, true},
		"secret too short":       {master, SettingsPatch{AlertWebhookSecret: strp("short")}, true},
		"secret with line break": {master, SettingsPatch{AlertWebhookSecret: strp(strings.Repeat("k", 20) + "\n")}, true},
	} {
		s := &AdminService{d: AdminDeps{EmailEnabled: tc.mail}}
		if err := s.normalizeAlerts(tc.realm, &tc.p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
