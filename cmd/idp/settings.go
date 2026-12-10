package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/storage/entstore"
)

const settingsUsage = `usage:
  idp settings show --realm <name>
  idp settings set  --realm <name> [--notification-email=true|false] [--suspicious-login-email=true|false]
                    [--min-password-length <n>] [--password-breach-check=true|false] [--password-history <n>]
                    [--lockout-threshold <n>] [--lockout-duration <duration>]
                    [--password-reset-ttl <duration>]
                    [--remember-me=true|false] [--remember-me-idle-days <n>] [--remember-me-max-days <n>]
                    [--account-deletion=true|false] [--email-change=true|false] [--require-par=true|false]
                    [--require-verified-email=true|false]

--lockout-threshold 0 turns the account lockout off. Durations: 15m, 1h...
--remember-me offers "Keep me signed in" on the sign-in page (days: 1 to 365).
--password-breach-check sends the first 5 characters of the password's SHA-1 to
api.pwnedpasswords.com (k-anonymity); leave it off on a server without Internet.
--password-history <n>: a new password must differ from the last n (0 = off, 10 at most).
The password expiry is set in the admin console: it needs e-mail.
--account-deletion lets users delete their account from the account console (GDPR
article 17): it is deleted 14 days later. Never in the master realm.
--email-change lets users change their e-mail address from the account console, once
the new one is confirmed. An application that matches accounts by address (SAML NameID
emailAddress, or the email claim instead of sub) then sees a new user.
--require-par: every OIDC client must push its authorization requests to /par first
(RFC 9126), whatever its own setting.
--require-verified-email: no application until the user confirmed their address. Set it to
false here if the link cannot reach anyone (administrators of the master realm included).
`

func runSettingsCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, settingsUsage)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	var err error
	switch args[0] {
	case "show":
		err = settingsShow(ctx, args[1:], os.Stdout)
	case "set":
		err = settingsSet(ctx, args[1:], os.Stdout)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, settingsUsage)
		return 0
	default:
		err = usageError{fmt.Sprintf("unknown settings command %q", args[0])}
	}

	var usageErr usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &usageErr):
		fmt.Fprintf(os.Stderr, "error: %v\n\n%s", err, settingsUsage)
		return 2
	default:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
}

func settingsShow(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("settings show", flag.ContinueOnError)
	realmName := fs.String("realm", "", "realm name (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	env, err := openMFAEnv(ctx, *realmName)
	if err != nil {
		return err
	}
	defer env.close()

	s, err := entstore.NewInstanceSettingsRepository(env.client).GetByRealmID(ctx, env.realm.ID)
	if errors.Is(err, repository.ErrNotFound) {
		fmt.Fprintln(out, "(no settings row yet, these are the defaults; `idp settings set` creates the row)")
		s = service.DefaultInstanceSettings(env.realm.ID)
		s.ManagedBy = domain.InstanceSettingsManagedByUI
	} else if err != nil {
		return err
	}
	printSettings(out, s)
	return nil
}

func printSettings(out io.Writer, s *domain.InstanceSettings) {
	fmt.Fprintf(out, "notification e-mails:        %t\n", s.NotificationEmailEnabled)
	fmt.Fprintf(out, "suspicious sign-in e-mails:  %t\n", s.SuspiciousLoginEmailEnabled)
	fmt.Fprintf(out, "min password length:         %d\n", s.MinPasswordLength)
	fmt.Fprintf(out, "breached password check:     %t (Have I Been Pwned)\n", s.PasswordBreachCheckEnabled)
	fmt.Fprintf(out, "password history:            %d (0 = off)\n", s.PasswordHistoryCount)
	fmt.Fprintf(out, "password expiry:             %d days (0 = never)\n", s.PasswordExpiryDays)
	fmt.Fprintf(out, "account deletion by users:   %t\n", s.AccountDeletionEnabled)
	fmt.Fprintf(out, "e-mail change by users:      %t\n", s.EmailChangeAllowed)
	fmt.Fprintf(out, "verified address required:   %t\n", s.RequireVerifiedEmail)
	fields := "(none)"
	if len(s.RequiredProfileFields) > 0 {
		fields = strings.Join(s.RequiredProfileFields, ", ")
	}
	fmt.Fprintf(out, "required profile fields:     %s\n", fields)
	fmt.Fprintf(out, "PAR required, every client:  %t (pushed authorization requests)\n", s.RequirePAR)
	fmt.Fprintf(out, "lockout threshold:           %d (0 = off)\n", s.LockoutThreshold)
	fmt.Fprintf(out, "lockout duration:            %d min (doubles on repeat, max 24 h)\n", s.LockoutDurationMinutes)
	allow := "(none: sign-in from any address)"
	if len(s.IPAllowlist) > 0 {
		allow = strings.Join(s.IPAllowlist, ", ")
	}
	fmt.Fprintf(out, "sign-in IP allowlist:        %s\n", allow)
	fmt.Fprintf(out, "password reset link valid:   %d min\n", s.PasswordResetTTLMinutes)
	fmt.Fprintf(out, "session:                     %d min idle, %d h max\n", s.SessionIdleMinutes, s.SessionMaxHours)
	fmt.Fprintf(out, "keep me signed in:           %t (%d days idle, %d days max)\n",
		s.RememberMeEnabled, s.RememberMeIdleDays, s.RememberMeMaxDays)
	fmt.Fprintf(out, "offline sessions:            %d days idle, %d days max\n", s.OfflineSessionIdleDays, s.OfflineSessionMaxDays)
	fmt.Fprintf(out, "managed by:                  %s\n", s.ManagedBy)
}

// setPasswordLimits copies the length and history flags (-1: not given).
func setPasswordLimits(p *repository.UpdateInstanceSettingsParams, minLen, history int) error {
	if minLen >= 0 {
		if minLen < 8 {
			return usageError{"--min-password-length must be at least 8 (NIST SP 800-63B)"}
		}
		p.MinPasswordLength = &minLen
	}
	if history >= 0 {
		if history > service.MaxPasswordHistoryCount {
			return usageError{fmt.Sprintf("--password-history must be at most %d", service.MaxPasswordHistoryCount)}
		}
		p.PasswordHistoryCount = &history
	}
	return nil
}

func settingsSet(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("settings set", flag.ContinueOnError)
	realmName := fs.String("realm", "", "realm name (required)")
	notif := fs.String("notification-email", "", "true|false: security alert e-mails")
	susp := fs.String("suspicious-login-email", "", "true|false: e-mail on unusual sign-ins")
	minLen := fs.Int("min-password-length", -1, "minimum length of new passwords (8 at least)")
	breach := fs.String("password-breach-check", "", "true|false: refuse passwords found by Have I Been Pwned")
	history := fs.Int("password-history", -1, "a new password must differ from the last n (0 = off)")
	threshold := fs.Int("lockout-threshold", -1, "wrong passwords before a lock (0 = off)")
	duration := fs.Duration("lockout-duration", 0, "first lock duration, e.g. 15m")
	resetTTL := fs.Duration("password-reset-ttl", 0, "validity of reset links, e.g. 30m")
	remember := fs.String("remember-me", "", `true|false: offer "Keep me signed in"`)
	rememberIdle := fs.Int("remember-me-idle-days", -1, "a remembered session ends after this many days unused")
	rememberMax := fs.Int("remember-me-max-days", -1, "a remembered session lasts this many days at most")
	offlineIdle := fs.Int("offline-session-idle-days", -1, "an offline session (offline_access) ends after this many days without a refresh")
	offlineMax := fs.Int("offline-session-max-days", -1, "an offline session lasts this many days at most")
	deletion := fs.String("account-deletion", "", "true|false: users may delete their account (account console)")
	emailChange := fs.String("email-change", "", "true|false: users may change their e-mail address (account console)")
	requirePAR := fs.String("require-par", "", "true|false: every OIDC client must use pushed authorization requests (RFC 9126)")
	verifiedEmail := fs.String("require-verified-email", "", "true|false: users confirm their address before any application accepts them")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var p repository.UpdateInstanceSettingsParams
	var err error
	if p.NotificationEmailEnabled, err = optionalBool("notification-email", *notif); err != nil {
		return err
	}
	if p.SuspiciousLoginEmailEnabled, err = optionalBool("suspicious-login-email", *susp); err != nil {
		return err
	}
	if p.PasswordBreachCheckEnabled, err = optionalBool("password-breach-check", *breach); err != nil {
		return err
	}
	if err := setPasswordLimits(&p, *minLen, *history); err != nil {
		return err
	}
	if *threshold >= 0 {
		p.LockoutThreshold = threshold
	}
	if *duration != 0 {
		m, err := wholeMinutes("lockout-duration", *duration)
		if err != nil {
			return err
		}
		p.LockoutDurationMinutes = &m
	}
	if *resetTTL != 0 {
		m, err := wholeMinutes("password-reset-ttl", *resetTTL)
		if err != nil {
			return err
		}
		p.PasswordResetTTLMinutes = &m
	}
	if p.RememberMeEnabled, err = optionalBool("remember-me", *remember); err != nil {
		return err
	}
	if p.RememberMeIdleDays, err = optionalDays("remember-me-idle-days", *rememberIdle); err != nil {
		return err
	}
	if p.RememberMeMaxDays, err = optionalDays("remember-me-max-days", *rememberMax); err != nil {
		return err
	}
	if p.OfflineSessionIdleDays, err = optionalOfflineDays("offline-session-idle-days", *offlineIdle); err != nil {
		return err
	}
	if p.OfflineSessionMaxDays, err = optionalOfflineDays("offline-session-max-days", *offlineMax); err != nil {
		return err
	}
	if p.AccountDeletionEnabled, err = optionalBool("account-deletion", *deletion); err != nil {
		return err
	}
	if p.AccountDeletionEnabled != nil && *p.AccountDeletionEnabled && *realmName == service.MasterRealmName {
		return errors.New("--account-deletion: accounts of the master realm cannot delete themselves")
	}
	if p.EmailChangeAllowed, err = optionalBool("email-change", *emailChange); err != nil {
		return err
	}
	if p.RequirePAR, err = optionalBool("require-par", *requirePAR); err != nil {
		return err
	}
	if p.RequireVerifiedEmail, err = optionalBool("require-verified-email", *verifiedEmail); err != nil {
		return err
	}
	noEmail := os.Getenv("SMTP_HOST") == "" && os.Getenv("APP_ENV") != "development"
	if p.RequireVerifiedEmail != nil && *p.RequireVerifiedEmail && noEmail {
		return errors.New("--require-verified-email: the address is confirmed by e-mail, and SMTP_HOST is not set")
	}
	// Like UpdateSettings: the new address is confirmed by e-mail. Turning
	// it off stays possible.
	if p.EmailChangeAllowed != nil && *p.EmailChangeAllowed && noEmail {
		return errors.New("--email-change: changing one's e-mail address needs e-mail, and SMTP_HOST is not set")
	}
	actor := cliActor()
	p.UpdatedBy = &actor

	env, err := openMFAEnv(ctx, *realmName)
	if err != nil {
		return err
	}
	defer env.close()

	repo := entstore.NewInstanceSettingsRepository(env.client)
	s, err := repo.GetByRealmID(ctx, env.realm.ID)
	if errors.Is(err, repository.ErrNotFound) {
		s, err = repo.Create(ctx, repository.CreateInstanceSettingsParams{RealmID: env.realm.ID})
	}
	if err != nil {
		return err
	}
	if s.ManagedBy == domain.InstanceSettingsManagedByConfig {
		return errors.New("these settings are managed by the configuration file (managed_by=config): change the file instead")
	}
	if err := service.ValidateSessionDurations(withDurations(*s, p)); err != nil {
		var ae *service.AdminError
		if errors.As(err, &ae) {
			return usageError{ae.Message}
		}
		return err
	}
	s, err = repo.Update(ctx, s.ID, p)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "realm %s (applies within a minute on a running server):\n", env.realm.Name)
	printSettings(out, s)
	return nil
}

func optionalBool(name, v string) (*bool, error) {
	switch v {
	case "":
		return nil, nil
	case "true":
		b := true
		return &b, nil
	case "false":
		b := false
		return &b, nil
	default:
		return nil, usageError{fmt.Sprintf("--%s: true or false", name)}
	}
}

// optionalDays: -1 (flag not given) is nil, else 1 to 365 days.
func optionalDays(name string, v int) (*int, error) {
	if v < 0 {
		return nil, nil
	}
	if v < 1 || v > 365 {
		return nil, usageError{fmt.Sprintf("--%s: between 1 and 365 days", name)}
	}
	return &v, nil
}

// withDurations is s with the session durations of p, as they will be
// saved: ValidateSessionDurations checks them before anything is written.
func withDurations(s domain.InstanceSettings, p repository.UpdateInstanceSettingsParams) *domain.InstanceSettings {
	set := func(dst, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	if p.RememberMeEnabled != nil {
		s.RememberMeEnabled = *p.RememberMeEnabled
	}
	set(&s.RememberMeIdleDays, p.RememberMeIdleDays)
	set(&s.RememberMeMaxDays, p.RememberMeMaxDays)
	set(&s.OfflineSessionIdleDays, p.OfflineSessionIdleDays)
	set(&s.OfflineSessionMaxDays, p.OfflineSessionMaxDays)
	return &s
}

func optionalOfflineDays(name string, v int) (*int, error) {
	if v < 0 {
		return nil, nil
	}
	if v < 1 || v > service.MaxOfflineDays {
		return nil, usageError{fmt.Sprintf("--%s: between 1 and %d days", name, service.MaxOfflineDays)}
	}
	return &v, nil
}

func wholeMinutes(name string, d time.Duration) (int, error) {
	if d < time.Minute || d%time.Minute != 0 {
		return 0, usageError{fmt.Sprintf("--%s: whole minutes, at least 1m (got %s)", name, d)}
	}
	return int(d / time.Minute), nil
}
