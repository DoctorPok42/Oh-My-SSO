package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
)

type actionFixture struct {
	*mfaFixture
	st      *domain.InstanceSettings
	actions *service.RequiredActionService
}

// newActionFixture: alice signs in with her password, e-mails can leave.
func newActionFixture(t *testing.T) *actionFixture {
	f := &actionFixture{mfaFixture: newMFAFixture(t)}
	f.st = service.DefaultInstanceSettings(realmA)
	f.settings.byRelm[realmA] = f.st
	f.users.byID[aliceID].PasswordChangedAt = f.now.Add(-100 * 24 * time.Hour)
	f.actions = service.NewRequiredActionService(service.RequiredActionDeps{
		MFA: f.mfa, Settings: f.settings, Now: f.clock,
		Email: service.NewEmailVerificationService(service.EmailVerificationDeps{Tx: repository.NoTransaction{}, Notifier: f.notifier}),
	})
	return f
}

// pending returns the action the session must do, nil when an application
// would accept the user.
func (f *actionFixture) pending(t *testing.T, sess *domain.Session) *core.RequiredActionError {
	t.Helper()
	f.advance(2 * time.Minute) // past the settings cache
	err := f.actions.Check(context.Background(), sess, f.user(sess.UserID), nil, false)
	var action *core.RequiredActionError
	if errors.As(err, &action) {
		require.ErrorIs(t, err, core.ErrRequiredAction)
		return action
	}
	require.NoError(t, err)
	return nil
}

func TestRequiredActions_OneAfterTheOther(t *testing.T) {
	f := newActionFixture(t)
	alice := f.users.byID[aliceID]
	sess := f.passwordSession(t, aliceID)
	require.Nil(t, f.pending(t, sess), "nothing required, nothing asked")

	alice.MustChangePassword = true
	alice.RequiredActions = []domain.RequiredAction{
		domain.RequiredActionCompleteProfile, domain.RequiredActionVerifyEmail, domain.RequiredActionConfigureMFA,
	}
	require.Equal(t, domain.RequiredActionUpdatePassword, f.pending(t, sess).Action, "before a second factor can be added")
	alice.MustChangePassword = false
	require.Equal(t, domain.RequiredActionConfigureMFA, f.pending(t, sess).Action)

	f.enrollTOTP(t, aliceID)
	sess = f.passwordSession(t, aliceID)
	err := f.actions.Check(context.Background(), sess, alice, nil, false)
	require.ErrorIs(t, err, core.ErrMFARequired, "the factor exists: this session verifies it")
	sess.MFAVerified, sess.MFAMethodType, sess.MFAVerifiedAt = true, "totp", f.now

	action := f.pending(t, sess)
	require.Equal(t, domain.RequiredActionVerifyEmail, action.Action)
	require.Equal(t, "alice@example.com", action.Email)
	alice.EmailVerifiedAt = &f.now

	alice.Profile = map[string]interface{}{"given_name": "Alice", "family_name": "  "}
	action = f.pending(t, sess)
	require.Equal(t, domain.RequiredActionCompleteProfile, action.Action)
	require.Equal(t, "Alice", action.GivenName)
	require.Equal(t, []string{"given_name", "family_name"}, action.ProfileFields)
	alice.Profile["family_name"] = "Moreau"
	require.Nil(t, f.pending(t, sess))
}

func TestRequiredActions_RealmRules(t *testing.T) {
	f := newActionFixture(t)
	sess := f.passwordSession(t, aliceID)

	f.st.RequireVerifiedEmail = true
	require.Equal(t, domain.RequiredActionVerifyEmail, f.pending(t, sess).Action)
	noMail := service.NewRequiredActionService(service.RequiredActionDeps{MFA: f.mfa, Settings: f.settings, Now: f.clock})
	require.NoError(t, noMail.Check(context.Background(), sess, f.user(aliceID), nil, false), "no link can be sent: nobody is locked out")

	f.st.RequireVerifiedEmail = false
	f.st.RequiredProfileFields = []string{"family_name"}
	require.Equal(t, []string{"family_name"}, f.pending(t, sess).ProfileFields)
}

// Whoever holds a stolen password must not be able to replace it. A forced
// one only changes by e-mail: the second factor may be the thief's.
func TestRequiredActions_WhoMayReplaceThePassword(t *testing.T) {
	f := newActionFixture(t)
	alice := f.users.byID[aliceID]
	f.enrollTOTP(t, aliceID)
	verified := func() *domain.Session {
		sess := f.passwordSession(t, aliceID)
		sess.MFAVerified, sess.MFAMethodType, sess.MFAVerifiedAt = true, "totp", f.now
		return sess
	}

	alice.MustChangePassword = true
	require.True(t, f.pending(t, verified()).ByEmail, "forced")
	alice.MustChangePassword = false

	f.st.PasswordExpiryDays = 30
	require.True(t, f.pending(t, f.passwordSession(t, aliceID)).ByEmail, "expired, nothing but the password")
	sess := verified()
	action := f.pending(t, sess)
	require.False(t, action.ByEmail, "expired, a second factor verified a moment ago")
	require.Equal(t, "alice", action.Username)
	require.Equal(t, f.st.MinPasswordLength, action.MinPasswordLength)
	f.advance(time.Hour)
	require.True(t, f.pending(t, sess).ByEmail, "verified too long ago")

	alice.PasswordHash = ""
	require.Nil(t, f.pending(t, sess), "no password to change")
}

func TestRequiredActions_ExpiredPassword(t *testing.T) {
	f := newActionFixture(t)
	before := f.passwordSession(t, aliceID)
	f.st.PasswordExpiryDays = 101 // in a day
	require.Nil(t, f.pending(t, before))
	f.advance(48 * time.Hour)
	require.Nil(t, f.pending(t, before), "the password expires during the session: its applications go on")

	sess := f.passwordSession(t, aliceID)
	require.Equal(t, domain.RequiredActionUpdatePassword, f.pending(t, sess).Action)

	passkey := *sess
	passkey.AuthMethod = domain.AuthMethodHardwareKey
	require.Nil(t, f.pending(t, &passkey), "the password was not used")
	offline := *sess
	offline.Offline = true
	require.Nil(t, f.pending(t, &offline), "its browser session was checked")

	f.users.byID[aliceID].PasswordChangedAt = f.now
	require.Nil(t, f.pending(t, sess))
}

type brokenSettings struct {
	repository.InstanceSettingsRepository
}

func (brokenSettings) GetByRealmID(context.Context, string) (*domain.InstanceSettings, error) {
	return nil, errors.New("database down")
}

// The gate fails closed, and stands before every assertion.
func TestRequiredActions_GateOfTheIdentityCore(t *testing.T) {
	ctx := context.Background()
	f := newActionFixture(t)
	sess := f.passwordSession(t, aliceID)
	broken := service.NewRequiredActionService(service.RequiredActionDeps{Settings: brokenSettings{}})
	require.Error(t, broken.Check(ctx, sess, f.user(aliceID), nil, false))

	_, err := f.core.IssueIdentityAssertion(ctx, sess.ID, mfaClientPlain, nil)
	require.NoError(t, err)
	f.users.byID[aliceID].MustChangePassword = true
	_, err = f.core.IssueIdentityAssertion(ctx, sess.ID, mfaClientPlain, nil)
	require.ErrorIs(t, err, core.ErrRequiredAction, "also a session opened before: refreshes and /userinfo go through here")
}

// The caller that handles the actions gets the user; another one still gets
// the refusals of 1.1.
func TestAuthenticateLocal_RequiredActions(t *testing.T) {
	ctx := context.Background()
	f := newActionFixture(t)
	f.users.byID[aliceID].MustChangePassword = true
	auth := service.NewAuthService(f.users, f.attempts)
	in := service.AuthenticateLocalParams{RealmID: realmA, Identifier: "alice", Password: alicePassword}

	_, err := auth.AuthenticateLocal(ctx, in)
	require.ErrorIs(t, err, service.ErrPasswordChangeRequired)
	in.RequiredActions = true
	u, err := auth.AuthenticateLocal(ctx, in)
	require.NoError(t, err)
	require.Equal(t, aliceID, u.ID)
}
