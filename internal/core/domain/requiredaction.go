package domain

import (
	"slices"
	"strings"
)

// RequiredAction is something a user must do at sign-in before any
// application accepts them (service.RequiredActionService). The values are
// stored (users.required_actions), and named by the sign-in page and the
// Admin API.
type RequiredAction string

const (
	RequiredActionUpdatePassword  RequiredAction = "update_password"
	RequiredActionConfigureMFA    RequiredAction = "configure_mfa"
	RequiredActionVerifyEmail     RequiredAction = "verify_email"
	RequiredActionCompleteProfile RequiredAction = "complete_profile"
)

// RequiredActions: every action, in the order a user does them.
var RequiredActions = []RequiredAction{
	RequiredActionUpdatePassword, RequiredActionConfigureMFA, RequiredActionVerifyEmail, RequiredActionCompleteProfile,
}

// RequirableProfileFields: the profile keys complete_profile may ask for,
// those a user can fill themselves.
var RequirableProfileFields = []string{"given_name", "family_name"}

// Requires tells whether an administrator asked this action of the account
// (the realm's own rules are not looked at).
func (u *User) Requires(a RequiredAction) bool {
	if a == RequiredActionUpdatePassword {
		return u.MustChangePassword
	}
	return slices.Contains(u.RequiredActions, a)
}

// ProfileText returns a profile value as trimmed text, "" when it is not set.
func (u *User) ProfileText(key string) string {
	v, _ := u.Profile[key].(string)
	return strings.TrimSpace(v)
}
