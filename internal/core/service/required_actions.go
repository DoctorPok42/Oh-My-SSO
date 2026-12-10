package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

// Required actions (F-13): what a user must do at sign-in before any
// application accepts them. Each is computed from the account, the realm's
// settings and what an administrator asked of the account, so nothing marks
// one as done: it stops being pending once it is satisfied.
//
// IssueIdentityAssertion asks Check before every assertion, so no
// authorization code, token (refreshes and /userinfo included) or SAML
// response leaves while one is pending. The session itself only gives
// access to the pages that do the actions (httpserver).

// RequiredActionDeps groups the dependencies of NewRequiredActionService.
type RequiredActionDeps struct {
	MFA      *MFAService // nil: no second factor can be checked or added
	Settings repository.InstanceSettingsRepository
	// Email confirms the addresses. Nobody is asked to confirm theirs while
	// e-mails cannot leave (nil, or no SMTP): nobody could.
	Email  *EmailVerificationService
	Now    func() time.Time
	Logger *slog.Logger
}

type RequiredActionService struct {
	d        RequiredActionDeps
	settings *settingsCache
}

func NewRequiredActionService(d RequiredActionDeps) *RequiredActionService {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	s := &RequiredActionService{d: d, settings: newSettingsCache(d.Settings, d.Logger)}
	if d.Now != nil {
		s.settings.now = d.Now // an injected clock (tests) ages the cache too
	}
	return s
}

// actionInput is what the checks look at.
type actionInput struct {
	sess       *domain.Session
	user       *domain.User
	client     *domain.ClientApp // nil: the account console
	requireMFA bool              // the application asked for a second factor
	settings   *domain.InstanceSettings
}

// requiredActionChecks: one per action, in the order the user does them (a
// new rule is a new line here). The password comes first: whoever holds a
// stolen one must not be able to add a second factor of their own.
var requiredActionChecks = []func(*RequiredActionService, context.Context, actionInput) error{
	(*RequiredActionService).updatePassword,
	(*RequiredActionService).secondFactor,
	(*RequiredActionService).verifyEmail,
	(*RequiredActionService).completeProfile,
}

// Check returns nil when an application may accept the user of this session.
// Otherwise: a *core.RequiredActionError (the first action to do),
// core.ErrMFARequired (a second factor to verify), or another error when
// it cannot tell. client nil: the account console, no application.
func (s *RequiredActionService) Check(ctx context.Context, sess *domain.Session, user *domain.User, client *domain.ClientApp, requireMFA bool) error {
	// Strict: the defaults require nothing, a database error must not let
	// the user through.
	st, err := s.settings.getStrict(ctx, user.RealmID)
	if err != nil {
		return fmt.Errorf("required actions: load settings: %w", err)
	}
	in := actionInput{sess: sess, user: user, client: client, requireMFA: requireMFA, settings: st}
	for _, check := range requiredActionChecks {
		if err := check(s, ctx, in); err != nil {
			return err
		}
	}
	return nil
}

// updatePassword: an administrator forced a new password, or this session
// was opened with one that had expired. A password that expires later, or a
// sign-in with a passkey, does not count: the session did not use an expired
// password. An offline session is not a sign-in: its browser session was
// checked.
func (s *RequiredActionService) updatePassword(ctx context.Context, in actionInput) error {
	if in.user.PasswordHash == "" {
		return nil
	}
	forced := in.user.Requires(domain.RequiredActionUpdatePassword)
	expired := in.sess.AuthMethod == domain.AuthMethodPassword && !in.sess.Offline &&
		passwordExpiredAt(in.settings, in.user, in.sess.CreatedAt)
	if !forced && !expired {
		return nil
	}
	// Forced: always by e-mail, the link is already in the mailbox. A second
	// factor proves nothing then, the thief may have added it.
	byEmail := forced || s.d.MFA == nil || !in.sess.MFAVerified
	if !byEmail {
		err := s.d.MFA.CheckStepUp(ctx, in.sess, StepUpAccountSecurity)
		var stale *StepUpRequiredError
		if err != nil && !errors.As(err, &stale) {
			return fmt.Errorf("required actions: step-up: %w", err)
		}
		byEmail = err != nil
	}
	return &core.RequiredActionError{
		Action: domain.RequiredActionUpdatePassword, ByEmail: byEmail,
		Username: in.user.Username, MinPasswordLength: in.settings.MinPasswordLength,
	}
}

// secondFactor: the MFA policies (realm, client, roles, account). A factor to
// verify, or one to add first (configure_mfa).
func (s *RequiredActionService) secondFactor(ctx context.Context, in actionInput) error {
	if s.d.MFA != nil {
		return s.d.MFA.CheckClientAccess(ctx, in.sess, in.user, in.client, in.requireMFA)
	}
	if in.requireMFA || in.user.Requires(domain.RequiredActionConfigureMFA) {
		// Fail closed: a second factor was asked for and none can be checked.
		return core.ErrMFANotImplemented
	}
	return nil
}

func (s *RequiredActionService) verifyEmail(_ context.Context, in actionInput) error {
	if in.user.EmailVerifiedAt != nil || !s.d.Email.Enabled() ||
		(!in.settings.RequireVerifiedEmail && !in.user.Requires(domain.RequiredActionVerifyEmail)) {
		return nil
	}
	return &core.RequiredActionError{Action: domain.RequiredActionVerifyEmail, Email: in.user.Email}
}

// completeProfile: the fields the realm requires, or all of them when an
// administrator asked it of the account.
func (s *RequiredActionService) completeProfile(_ context.Context, in actionInput) error {
	fields := in.settings.RequiredProfileFields
	if in.user.Requires(domain.RequiredActionCompleteProfile) {
		fields = domain.RequirableProfileFields
	}
	for _, f := range fields {
		if in.user.ProfileText(f) == "" {
			return &core.RequiredActionError{
				Action: domain.RequiredActionCompleteProfile, ProfileFields: fields,
				GivenName: in.user.ProfileText("given_name"), FamilyName: in.user.ProfileText("family_name"),
			}
		}
	}
	return nil
}
