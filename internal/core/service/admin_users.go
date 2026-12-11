package service

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"regexp"
	"slices"
	"sso.internal/sso/internal/i18n"
	"strings"
	"time"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)

func checkUsername(u string) error {
	if !usernamePattern.MatchString(u) {
		return adminText(AdminInvalid, "invalid_request", "username", i18n.M("admin.error.username_format", "username: 1-128 characters among letters, digits and . _ @ + - (starting with a letter or digit)"))
	}
	return nil
}

func checkEmail(e string) (string, error) {
	addr, err := mail.ParseAddress(strings.TrimSpace(e))
	if err != nil || addr.Name != "" || len(addr.Address) > 320 {
		return "", adminText(AdminInvalid, "invalid_request", "email", i18n.M("admin.error.email_plain", "a plain e-mail address is required"))
	}
	return domain.NormalizeIdentifier(addr.Address), nil
}

// UserSummary is a row of the user list.
type UserSummary struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	// EmailVerified: the user proved they read the address, or an
	// administrator said so (B-13); since EmailVerifiedAt.
	EmailVerified   bool              `json:"email_verified"`
	EmailVerifiedAt *time.Time        `json:"email_verified_at"`
	Name            string            `json:"name"`
	Status          domain.UserStatus `json:"status"`
	// HasPassword: false while the invitation is not accepted, unless the
	// account is Linked: its user signs in at an identity provider.
	HasPassword bool `json:"has_password"`
	Linked      bool `json:"linked"`
	MFAEnrolled bool `json:"mfa_enrolled"`
	Locked      bool `json:"locked"`
	// MustChangePassword: a forced password reset is waiting.
	MustChangePassword bool `json:"must_change_password"`
	// RequiredActions: what an administrator requires of the account
	// (ChangeRequiredActions), update_password included; done or not.
	RequiredActions []domain.RequiredAction `json:"required_actions"`
	// DeletionScheduledAt: the user asked for the account to be deleted
	// (account console); it is, at this time. nil: not asked.
	DeletionScheduledAt *time.Time `json:"deletion_scheduled_at"`
	FailedLogins        int        `json:"failed_logins"`
	// LockedUntil: nil when the account is not locked.
	LockedUntil *time.Time `json:"locked_until"`
	LastLoginAt *time.Time `json:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at"`
	Groups      []NameRef  `json:"groups"`
	Roles       []NameRef  `json:"roles"`
}

// UserDetail is the user drawer: summary, profile, factors, rights.
type UserDetail struct {
	UserSummary
	Profile         map[string]interface{} `json:"profile"`
	Factors         []FactorView           `json:"factors"`
	BackupCodesLeft int                    `json:"backup_codes_left"`
	Effective       EffectiveAccess        `json:"effective"`
	TrustedDevices  []TrustedDeviceView    `json:"trusted_devices"`
	LinkedAccounts  []LinkedAccountView    `json:"linked_accounts"`
	// Emails: the account's latest e-mails and what became of them (B-12).
	Emails []OutboxEmailView `json:"emails"`
}

// TrustedDeviceView: a device where the user ticked "Don't ask again on
type TrustedDeviceView struct {
	ID         string     `json:"id"`
	IPAddress  string     `json:"ip_address"` // of the last sign-in that used it
	UserAgent  string     `json:"user_agent"`
	Device     string     `json:"device"` // "Firefox on Windows", filled by the HTTP layer
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// FactorView: a second factor, as an admin may see it (never its secret).
type FactorView struct {
	ID         string               `json:"id"`
	Type       domain.MfaMethodType `json:"type"`
	Name       string               `json:"name"`
	CreatedAt  time.Time            `json:"created_at"`
	LastUsedAt *time.Time           `json:"last_used_at"`
}

// EffectiveAccess: union of what the user's active groups and roles grant.
type EffectiveAccess struct {
	Permissions  []EffectiveGrant `json:"permissions"`
	ClientScopes []EffectiveGrant `json:"client_scopes"`
}

// EffectiveGrant: one permission or scope, and where it comes from
// ("group:engineering", "role:support").
type EffectiveGrant struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
}

func displayName(u *domain.User) string {
	if n, ok := u.Profile["name"].(string); ok && strings.TrimSpace(n) != "" {
		return n
	}
	given, _ := u.Profile["given_name"].(string)
	family, _ := u.Profile["family_name"].(string)
	if n := strings.TrimSpace(given + " " + family); n != "" {
		return n
	}
	return u.Username
}

// AttributeKey: a profile key used in a realm, and how many users have it.
type AttributeKey struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// drawerNamedKeys: the profile keys the console's user drawer edits in fields of
// their own (admin/src/lib/user-form.ts NAMED_KEYS), never as other attributes.
var drawerNamedKeys = []string{"name", "given_name", "family_name"}

// UserAttributeKeys lists the profile keys of the realm, most used first, so
// that the user drawer offers them and keys do not drift ("phone", "Phone",
// "tel"). The names have fields of their own (drawerNamedKeys).
func (s *AdminService) UserAttributeKeys(ctx context.Context, realm *domain.Realm) ([]AttributeKey, error) {
	counts, err := s.d.Admin.ProfileKeyCounts(ctx, realm.ID)
	if err != nil {
		return nil, err
	}
	out := make([]AttributeKey, 0, len(counts))
	for k, n := range counts {
		if !slices.Contains(drawerNamedKeys, k) {
			out = append(out, AttributeKey{Key: k, Count: n})
		}
	}
	slices.SortFunc(out, func(a, b AttributeKey) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
	})
	return out, nil
}

// ListUsers returns one page of the realm's users.
func (s *AdminService) ListUsers(ctx context.Context, realm *domain.Realm, f repository.UserSearch) ([]UserSummary, int, error) {
	f.RealmID = realm.ID
	users, total, err := s.d.Admin.SearchUsers(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	out, err := s.summaries(ctx, users)
	return out, total, err
}

func (s *AdminService) summaries(ctx context.Context, users []*domain.User) ([]UserSummary, error) {
	ids := make([]string, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	members, err := s.d.Admin.Memberships(ctx, ids)
	if err != nil {
		return nil, err
	}
	mfa, err := s.d.Admin.UsersWithActiveMFA(ctx, ids)
	if err != nil {
		return nil, err
	}
	last, err := s.d.Admin.LastSuccessfulLogins(ctx, ids)
	if err != nil {
		return nil, err
	}
	linked := map[string]bool{}
	if s.d.Federation != nil {
		if linked, err = s.d.Federation.d.Providers.LinkedUsers(ctx, ids); err != nil {
			return nil, err
		}
	}
	now := s.d.Now()
	out := make([]UserSummary, 0, len(users))
	for _, u := range users {
		sum := UserSummary{
			ID: u.ID, Username: u.Username, Email: u.Email, Name: displayName(u), Status: u.Status,
			EmailVerified: u.EmailVerifiedAt != nil, EmailVerifiedAt: u.EmailVerifiedAt,
			HasPassword: u.PasswordHash != "", Linked: linked[u.ID], MFAEnrolled: mfa[u.ID], Locked: u.Lockout.LockedAt(now),
			CreatedAt: u.CreatedAt, MustChangePassword: u.MustChangePassword, RequiredActions: requiredActionsOf(u), FailedLogins: u.Lockout.FailedCount,
			DeletionScheduledAt: u.DeletionScheduledAt,
			// Names loaded with the memberships: no query per group or role.
			Groups: namedRefs(members[u.ID].GroupIDs, members[u.ID].Names),
			Roles:  namedRefs(members[u.ID].RoleIDs, members[u.ID].Names),
		}
		if t, ok := last[u.ID]; ok {
			sum.LastLoginAt = &t
		}
		if sum.Locked {
			t := u.Lockout.LockedUntil
			sum.LockedUntil = &t
		}
		out = append(out, sum)
	}
	return out, nil
}

// GetUser returns the user drawer.
func (s *AdminService) GetUser(ctx context.Context, realm *domain.Realm, userID string) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	sums, err := s.summaries(ctx, []*domain.User{u})
	if err != nil {
		return nil, err
	}
	d := &UserDetail{UserSummary: sums[0], Profile: u.Profile, Factors: []FactorView{}}
	if d.Profile == nil {
		d.Profile = map[string]interface{}{}
	}
	factors, err := s.d.MFA.ListFactors(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, m := range factors.Methods {
		fv := FactorView{ID: m.ID, Type: m.Type, Name: m.Name, CreatedAt: m.CreatedAt}
		if !m.LastUsedAt.IsZero() {
			t := m.LastUsedAt
			fv.LastUsedAt = &t
		}
		d.Factors = append(d.Factors, fv)
	}
	d.BackupCodesLeft = factors.BackupCodes.Remaining
	if d.Effective, err = s.effectiveAccess(ctx, u.ID); err != nil {
		return nil, err
	}
	if d.TrustedDevices, err = s.trustedDevices(ctx, u.ID); err != nil {
		return nil, err
	}
	if d.LinkedAccounts, err = s.linkedAccounts(ctx, u.ID); err != nil {
		return nil, err
	}
	if d.Emails, err = s.userEmails(ctx, u.ID); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *AdminService) trustedDevices(ctx context.Context, userID string) ([]TrustedDeviceView, error) {
	out := []TrustedDeviceView{}
	if s.d.TrustedDevices == nil {
		return out, nil
	}
	rows, err := s.d.TrustedDevices.List(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, t := range rows {
		v := TrustedDeviceView{ID: t.ID, IPAddress: t.IPAddress, UserAgent: t.UserAgent, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt}
		if !t.LastUsedAt.IsZero() {
			at := t.LastUsedAt
			v.LastUsedAt = &at
		}
		out = append(out, v)
	}
	return out, nil
}

// RevokeTrustedDevice ends one trusted device of a user: the next sign-in
// there asks for the second factor again.
func (s *AdminService) RevokeTrustedDevice(ctx context.Context, actor AdminActor, realm *domain.Realm, userID, deviceID string) error {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return err
	}
	if s.d.TrustedDevices == nil {
		return adminNotFound(i18n.M("admin.error.not_found.trusted_device", "trusted device not found"))
	}
	if err := s.d.TrustedDevices.RevokeOne(ctx, u.ID, deviceID); err != nil {
		if errors.Is(err, ErrTrustedDeviceNotFound) {
			return adminNotFound(i18n.M("admin.error.not_found.trusted_device", "trusted device not found"))
		}
		return err
	}
	s.auditAdminAbout(ctx, actor, realm.ID, u.ID, audit.TrustedDeviceRevoked, "TrustedDevice", deviceID, domain.AuditLogWarning, map[string]interface{}{
		"user_id": u.ID,
	})
	return nil
}

// RevokeTrustedDevices ends every trusted device of a user.
func (s *AdminService) RevokeTrustedDevices(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string) error {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return err
	}
	if s.d.TrustedDevices == nil {
		return nil
	}
	n, err := s.d.TrustedDevices.RevokeAll(ctx, u.ID)
	if err != nil {
		return err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.TrustedDeviceRevokedAll, "User", u.ID, domain.AuditLogWarning, map[string]interface{}{
		"devices": n,
	})
	return nil
}

func (s *AdminService) effectiveAccess(ctx context.Context, userID string) (EffectiveAccess, error) {
	out := EffectiveAccess{Permissions: []EffectiveGrant{}, ClientScopes: []EffectiveGrant{}}
	access, err := s.d.Access.GetUserAccess(ctx, userID)
	if errors.Is(err, repository.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	perms := map[string]*EffectiveGrant{}
	scopes := map[string]*EffectiveGrant{}
	add := func(set map[string]*EffectiveGrant, id, name, source string) {
		g, ok := set[id]
		if !ok {
			g = &EffectiveGrant{ID: id, Name: name}
			set[id] = g
		}
		if !slices.Contains(g.Sources, source) {
			g.Sources = append(g.Sources, source)
		}
	}
	for _, src := range slices.Concat(access.Groups, access.Roles) {
		if !src.Active || src.RealmID != access.RealmID {
			continue
		}
		label := string(src.Kind) + ":" + src.Name
		for _, p := range src.Permissions {
			if p.Status == domain.PermissionActive || p.Status == "" {
				add(perms, p.ID, p.Name, label)
			}
		}
		for _, cs := range src.ClientScopes {
			add(scopes, cs.ID, cs.Name, label)
		}
	}
	for _, g := range perms {
		out.Permissions = append(out.Permissions, *g)
	}
	for _, g := range scopes {
		out.ClientScopes = append(out.ClientScopes, *g)
	}
	byName := func(a, b EffectiveGrant) int { return strings.Compare(a.Name, b.Name) }
	slices.SortFunc(out.Permissions, byName)
	slices.SortFunc(out.ClientScopes, byName)
	return out, nil
}

// InviteUserInput: the "+ Invite user" drawer.
type InviteUserInput struct {
	Username string
	Email    string
	Profile  map[string]interface{} // e.g. given_name, family_name
	GroupIDs []string
	RoleIDs  []string
	// SendEmail: e-mail the activation link (when e-mail is configured).
	// Otherwise the link is returned once, for the admin to pass on.
	SendEmail bool
}

// InviteResult: the new account and, when it was not e-mailed, its link.
type InviteResult struct {
	User          *UserDetail `json:"user"`
	Emailed       bool        `json:"emailed"`
	ActivationURL string      `json:"activation_url,omitempty"`
	ExpiresAt     time.Time   `json:"expires_at"`
}

// InviteUser creates an account without password and its activation link.
func (s *AdminService) InviteUser(ctx context.Context, actor AdminActor, realm *domain.Realm, in InviteUserInput) (*InviteResult, error) {
	p, err := s.normalizeInvite(ctx, realm, in)
	if err != nil {
		return nil, err
	}
	if err := s.checkUnique(ctx, realm.ID, "", p.username, p.email); err != nil {
		return nil, err
	}
	u, err := s.createInvited(ctx, actor, realm, p)
	if err != nil {
		return nil, err
	}
	res, err := s.issueActivation(ctx, actor, realm, u, in.SendEmail)
	if err != nil {
		return nil, err
	}
	if res.User, err = s.GetUser(ctx, realm, u.ID); err != nil {
		return nil, err
	}
	return res, nil
}

// invitedUser is an invitation that passed every check but the uniqueness
// of its username and e-mail.
type invitedUser struct {
	username, email string
	profile         map[string]interface{}
	groups, roles   []string
}

// normalizeInvite checks an invitation without writing anything. It is what
// the "+ Invite user" drawer and each line of an import have in common.
func (s *AdminService) normalizeInvite(ctx context.Context, realm *domain.Realm, in InviteUserInput) (*invitedUser, error) {
	username := domain.NormalizeIdentifier(in.Username)
	email, err := checkEmail(in.Email)
	if err != nil {
		return nil, err
	}
	if username == "" {
		username, _, _ = strings.Cut(email, "@")
	}
	if err := checkUsername(username); err != nil {
		return nil, err
	}
	profile, err := cleanProfile(nil, in.Profile)
	if err != nil {
		return nil, err
	}
	groups, err := s.checkGroupIDs(ctx, realm.ID, in.GroupIDs)
	if err != nil {
		return nil, err
	}
	roles, err := s.checkRoleIDs(ctx, realm.ID, in.RoleIDs)
	if err != nil {
		return nil, err
	}
	return &invitedUser{username: username, email: email, profile: profile, groups: groups, roles: roles}, nil
}

// createInvited creates the account of a checked invitation, and says so in
// the audit log.
func (s *AdminService) createInvited(ctx context.Context, actor AdminActor, realm *domain.Realm, p *invitedUser) (*domain.User, error) {
	u, err := s.createAccount(ctx, realm, p)
	if err != nil {
		return nil, err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserInvited, "User", u.ID, domain.AuditLogInfo, map[string]interface{}{
		"username": p.username, "email": p.email, "group_ids": p.groups, "role_ids": p.roles,
	})
	return u, nil
}

// createAccount creates an account without password: nobody can use it
// before an activation link is issued. One transaction: the account with
// its profile, groups and roles, or nothing (a retry does not stumble on
// its own username). No audit entry: an invitation writes its own, an
// import one for the whole file.
func (s *AdminService) createAccount(ctx context.Context, realm *domain.Realm, p *invitedUser) (*domain.User, error) {
	var u *domain.User
	err := s.d.Tx.InTx(ctx, func(ctx context.Context) error {
		var err error
		u, err = s.d.Users.Create(ctx, repository.CreateUserParams{
			RealmID: realm.ID, Username: p.username, Email: p.email, Status: domain.UserActive,
		})
		if err != nil {
			return fmt.Errorf("invite user: %w", err)
		}
		if len(p.profile) > 0 {
			if err := s.d.Admin.SetUserProfile(ctx, u.ID, p.profile); err != nil {
				return fmt.Errorf("invite user: profile: %w", err)
			}
		}
		if err := s.d.Admin.SetUserGroups(ctx, u.ID, p.groups); err != nil {
			return fmt.Errorf("invite user: groups: %w", err)
		}
		if err := s.d.Admin.SetUserRoles(ctx, u.ID, p.roles); err != nil {
			return fmt.Errorf("invite user: roles: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ResendActivation issues a new activation link for an account that has
// not chosen its password yet (the previous link stops working). For an
// activated account it is refused: users who forgot their password use
// "forgot password", an admin never sets or resets it for them.
func (s *AdminService) ResendActivation(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, sendEmail bool) (*InviteResult, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	if u.PasswordHash != "" {
		return nil, adminText(AdminRefused, "already_activated", "", i18n.M("admin.error.already_activated", "this account already chose its password: activation links are only for new accounts"))
	}
	res, err := s.issueActivation(ctx, actor, realm, u, sendEmail)
	if err != nil {
		return nil, err
	}
	if res.User, err = s.GetUser(ctx, realm, u.ID); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *AdminService) issueActivation(ctx context.Context, actor AdminActor, realm *domain.Realm, u *domain.User, sendEmail bool) (*InviteResult, error) {
	// notifyWait: an e-mail that cannot be queued shows its link instead.
	return s.issueActivationVia(ctx, actor, realm, u, sendEmail, false, s.notifyWait)
}

// issueActivationVia is issueActivation with the way the e-mail is queued.
// When it cannot be queued, the link is returned instead. bulk: one of many,
// which the caller audits as a whole: no entry per account, here or when the
// e-mail leaves (a failed e-mail is still written).
func (s *AdminService) issueActivationVia(ctx context.Context, actor AdminActor, realm *domain.Realm, u *domain.User, sendEmail, bulk bool,
	deliver func(context.Context, domain.NotificationEvent) error) (*InviteResult, error) {
	hours := defaultInviteTTLHours
	if st, serr := s.GetSettings(ctx, realm); serr == nil && st.InviteTTLHours > 0 {
		hours = st.InviteTTLHours
	}
	token, expires, err := s.d.PasswordReset.IssueActivationToken(ctx, u, time.Duration(hours)*time.Hour, actor.By())
	if err != nil {
		return nil, err
	}
	res := &InviteResult{ExpiresAt: expires}
	if sendEmail && s.d.EmailEnabled {
		res.Emailed = deliver(ctx, domain.NotificationEvent{
			Kind: domain.NotificationAccountInvite, RealmID: realm.ID, UserID: u.ID,
			OccurredAt: s.d.Now(), ResetToken: token, ExpiresAt: expires,
			IPAddress: actor.IPAddress, UserAgent: actor.UserAgent, QuietAudit: bulk,
		}) == nil
	}
	if !res.Emailed {
		res.ActivationURL = s.activationURL(realm.Name, token)
	}
	if !bulk {
		s.auditAdmin(ctx, actor, realm.ID, audit.UserActivationLinkSent, "User", u.ID, domain.AuditLogInfo, map[string]interface{}{
			"emailed": res.Emailed, "expires_at": expires.UTC().Format(time.RFC3339),
		})
	}
	return res, nil
}

// UpdateUserInput: nil fields are unchanged. Profile keys are merged; a nil
// value removes the key.
type UpdateUserInput struct {
	Username *string
	Email    *string
	Status   *domain.UserStatus
	Profile  map[string]interface{}
	// EmailVerified: mark the address verified (true) or not (false). A new
	// Email is not verified unless this says so.
	EmailVerified *bool
}

// UpdateUser changes a user. A user who is no longer active is signed out
// everywhere at once.
func (s *AdminService) UpdateUser(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, in UpdateUserInput) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	params := repository.UpdateUserParams{}
	changes := map[string]interface{}{}
	if in.Username != nil && domain.NormalizeIdentifier(*in.Username) != u.Username {
		name := domain.NormalizeIdentifier(*in.Username)
		if err := checkUsername(name); err != nil {
			return nil, err
		}
		params.Username = &name
		changes["username"] = name
	}
	if in.Email != nil && domain.NormalizeIdentifier(*in.Email) != u.Email {
		email, err := checkEmail(*in.Email)
		if err != nil {
			return nil, err
		}
		params.Email = &email
		changes["email"] = email
		if u.EmailVerifiedAt != nil && in.EmailVerified == nil {
			changes["email_verified"] = false // a new address is not verified
		}
	}
	if in.EmailVerified != nil && (*in.EmailVerified != (u.EmailVerifiedAt != nil) || params.Email != nil) {
		params.EmailVerified = in.EmailVerified
		changes["email_verified"] = *in.EmailVerified
	}
	if params.Username != nil || params.Email != nil {
		name, email := "", ""
		if params.Username != nil {
			name = *params.Username
		}
		if params.Email != nil {
			email = *params.Email
		}
		if err := s.checkUnique(ctx, realm.ID, u.ID, name, email); err != nil {
			return nil, err
		}
	}
	deactivate := false
	if in.Status != nil && *in.Status != u.Status {
		switch *in.Status {
		case domain.UserActive, domain.UserInactive, domain.UserSuspended:
		default:
			return nil, adminText(AdminInvalid, "invalid_request", "status", i18n.M("admin.error.user_status", "status must be active, inactive or suspended"))
		}
		if *in.Status != domain.UserActive {
			if err := s.guardAdminRemoval(ctx, actor, realm, u.ID, i18n.M("admin.error.self_change.deactivate", "you cannot suspend or deactivate your own account")); err != nil {
				return nil, err
			}
			deactivate = true
		}
		params.Status = in.Status
		changes["status"] = string(*in.Status)
	}
	var profile map[string]interface{}
	if in.Profile != nil {
		// Checked before anything is written.
		if profile, err = cleanProfile(u.Profile, in.Profile); err != nil {
			return nil, err
		}
		changes["profile_keys"] = slices.Sorted(maps.Keys(in.Profile))
	}
	// One transaction: a user who is no longer active is never left with
	// sessions, and a failure changes nothing.
	var revocation *StoredRevocation
	err = s.d.Tx.InTx(ctx, func(ctx context.Context) error {
		if params.Username != nil || params.Email != nil || params.Status != nil || params.EmailVerified != nil {
			if _, err := s.d.Users.Update(ctx, u.ID, params); err != nil {
				return fmt.Errorf("update user: %w", err)
			}
		}
		if profile != nil {
			if err := s.d.Admin.SetUserProfile(ctx, u.ID, profile); err != nil {
				return fmt.Errorf("update user: profile: %w", err)
			}
		}
		if deactivate {
			var err error
			if revocation, err = s.d.Sessions.RevokeUserSessionsInStore(ctx, u.ID, domain.SessionRevokedAdminRevoked); err != nil {
				return fmt.Errorf("update user: sign out: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if revocation != nil {
		// Committed: the cache is told at best (the next activity check
		// refuses a session it missed).
		if err := revocation.Finish(ctx); err != nil {
			s.d.Logger.WarnContext(ctx, "update user: session cache not updated", "user_id", u.ID, "error", err)
		}
	}
	if params.Email != nil {
		// Same e-mail as when the user changes it: the previous address learns the account moved.
		s.d.Notifier.Notify(ctx, domain.NotificationEvent{
			Kind: domain.NotificationEmailChanged, RealmID: realm.ID, UserID: u.ID, To: u.Email,
			OccurredAt: s.d.Now(), ByAdmin: true,
		})
	}
	if len(changes) > 0 {
		level := domain.AuditLogInfo
		if deactivate {
			level = domain.AuditLogWarning
		}
		s.auditAdmin(ctx, actor, realm.ID, audit.UserUpdated, "User", u.ID, level, changes)
	}
	return s.GetUser(ctx, realm, u.ID)
}

// DeleteUser removes an account for good, with what still names it
// (ErasureService: GDPR article 17). The audit log keeps its history under
// its id, without its name or address.
func (s *AdminService) DeleteUser(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string) error {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return err
	}
	if err := s.guardAdminRemoval(ctx, actor, realm, u.ID, i18n.M("admin.error.self_change.delete", "you cannot delete your own account")); err != nil {
		return err
	}
	apps := []string{}
	if s.d.Erasure != nil {
		var deleted bool
		if apps, deleted, err = s.d.Erasure.Erase(ctx, u); err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		if !deleted {
			// Deleted meanwhile (its owner's request came due): one
			// action, one entry, and it is not this one.
			return adminNotFound(msgUserNotFound)
		}
	} else {
		// shortcut: without an ErasureService (in-memory stores of tests),
		// only the account's own rows go; production always wires one.
		if err := s.d.Sessions.RevokeAllForUser(ctx, u.ID, domain.SessionRevokedAdminRevoked); err != nil {
			return fmt.Errorf("delete user: sign out: %w", err)
		}
		if err := s.d.Users.Delete(ctx, u.ID); err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserDeleted, "User", u.ID, domain.AuditLogWarning, map[string]interface{}{
		"reason": "administrator", "applications": apps,
	})
	return nil
}

// CancelUserDeletion takes back the deletion the user asked for (support:
// they changed their mind and cannot sign in).
func (s *AdminService) CancelUserDeletion(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	if u.DeletionScheduledAt == nil || s.d.Erasure == nil {
		return nil, adminText(AdminConflict, "not_scheduled", "", i18n.M("admin.error.deletion_not_scheduled", "this account is not waiting to be deleted"))
	}
	if err := s.d.Erasure.Schedule(ctx, u.ID, nil); err != nil {
		return nil, fmt.Errorf("cancel deletion: %w", err)
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserDeletionCancelled, "User", u.ID, domain.AuditLogInfo, map[string]interface{}{
		"scheduled_for": u.DeletionScheduledAt.UTC().Format(time.RFC3339),
	})
	return s.GetUser(ctx, realm, u.ID)
}

// SetUserGroups replaces the user's groups.
func (s *AdminService) SetUserGroups(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, groupIDs []string) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	ids, err := s.checkGroupIDs(ctx, realm.ID, groupIDs)
	if err != nil {
		return nil, err
	}
	if err := s.guardAdminGroupRemoval(ctx, actor, realm, u.ID, ids); err != nil {
		return nil, err
	}
	if err := s.d.Admin.SetUserGroups(ctx, u.ID, ids); err != nil {
		return nil, err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserGroupsChanged, "User", u.ID, domain.AuditLogInfo, map[string]interface{}{"group_ids": ids})
	return s.GetUser(ctx, realm, u.ID)
}

// guardAdminGroupRemoval refuses, in the master realm, that the new groups
// (ids) take the user out of the administrators' group when it is the actor.
func (s *AdminService) guardAdminGroupRemoval(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, ids []string) error {
	if !isMaster(realm) {
		return nil
	}
	admins, err := s.d.Groups.GetByRealmAndName(ctx, realm.ID, AdminGroupName)
	if err != nil || slices.Contains(ids, admins.ID) {
		return nil
	}
	m, err := s.d.Admin.Memberships(ctx, []string{userID})
	if err != nil {
		return err
	}
	if !slices.Contains(m[userID].GroupIDs, admins.ID) {
		return nil
	}
	return s.guardAdminRemoval(ctx, actor, realm, userID, i18n.M("admin.error.self_change.group", "you cannot remove yourself from {group}", "group", AdminGroupName))
}

// SetUserRoles replaces the user's direct roles. Prefer groups (spec:
// a role assigned directly is harder to audit at scale).
func (s *AdminService) SetUserRoles(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, roleIDs []string) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	ids, err := s.checkRoleIDs(ctx, realm.ID, roleIDs)
	if err != nil {
		return nil, err
	}
	if err := s.d.Admin.SetUserRoles(ctx, u.ID, ids); err != nil {
		return nil, err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserRolesChanged, "User", u.ID, domain.AuditLogInfo, map[string]interface{}{"role_ids": ids})
	return s.GetUser(ctx, realm, u.ID)
}

// requiredActionsOf: what an administrator requires of the account, in the
// order the user does it. Never nil.
func requiredActionsOf(u *domain.User) []domain.RequiredAction {
	out := []domain.RequiredAction{}
	for _, a := range domain.RequiredActions {
		if u.Requires(a) {
			out = append(out, a)
		}
	}
	return out
}

// ChangeRequiredActions adds and removes what the user must do at sign-in
// before any application accepts them (RequiredActionService). It takes the
// changes, not the whole list: an administrator with an old page open must
// not undo what another one just required. update_password is the forced
// password reset, and ends when the password changes; the others stay, and
// are asked again should the account stop satisfying them.
func (s *AdminService) ChangeRequiredActions(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, add, remove []string) (*UserDetail, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Concat(add, remove) {
		if !slices.Contains(domain.RequiredActions, domain.RequiredAction(name)) {
			return nil, adminInvalid("actions", i18n.M("admin.error.required_action_unknown", "\"{action}\" is not a required action", "action", name))
		}
	}
	want, reset, err := s.wantedActions(u, add, remove)
	if err != nil {
		return nil, err
	}
	// First: it is the one that may be refused, and then nothing has changed.
	if reset {
		if err := s.forcePasswordReset(ctx, actor, realm, u); err != nil {
			return nil, err
		}
		want.MustChangePassword = true
	}
	var params repository.UpdateUserParams
	if u.MustChangePassword && !want.MustChangePassword {
		params.MustChangePassword = &want.MustChangePassword
	}
	if !slices.Equal(want.RequiredActions, u.RequiredActions) {
		params.RequiredActions = &want.RequiredActions
	}
	if params.MustChangePassword != nil || params.RequiredActions != nil {
		if _, err := s.d.Users.Update(ctx, u.ID, params); err != nil {
			return nil, fmt.Errorf("change required actions: %w", err)
		}
		s.auditAdmin(ctx, actor, realm.ID, audit.UserRequiredActionSet, "User", u.ID, domain.AuditLogWarning,
			map[string]interface{}{"required_actions": requiredActionsOf(&want)})
	}
	return s.GetUser(ctx, realm, u.ID)
}

// wantedActions is the account once add and remove are applied, and whether
// the forced password reset must run (update_password newly required: it is
// not written here, forcePasswordReset does it with the sign-out and the link).
func (s *AdminService) wantedActions(u *domain.User, add, remove []string) (want domain.User, reset bool, err error) {
	want = *u
	want.RequiredActions = slices.DeleteFunc(slices.Clone(u.RequiredActions), func(a domain.RequiredAction) bool {
		return slices.Contains(remove, string(a))
	})
	if slices.Contains(remove, string(domain.RequiredActionUpdatePassword)) {
		want.MustChangePassword = false
	}
	for _, name := range add {
		a := domain.RequiredAction(name)
		switch {
		case want.Requires(a):
		case a == domain.RequiredActionUpdatePassword:
			reset = true
		case a == domain.RequiredActionVerifyEmail && !s.d.EmailEnabled:
			return want, false, bulkEmailDisabled() // the address is confirmed through a link
		default:
			want.RequiredActions = append(want.RequiredActions, a)
		}
	}
	return want, reset, nil
}

// ResetUserMFA removes every factor of a user and signs them out (the
// "Reset MFA (revoke all)" button). Not for yourself: use the account console.
func (s *AdminService) ResetUserMFA(ctx context.Context, actor AdminActor, realm *domain.Realm, userID, reason string) (*ResetResult, error) {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return nil, err
	}
	if isMaster(realm) && u.ID == actor.UserID {
		return nil, adminText(AdminRefused, "self_change", "", i18n.M("admin.error.self_change.factors", "you cannot reset your own factors here: use your account console"))
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, adminText(AdminInvalid, "invalid_request", "reason", i18n.M("admin.error.reason_required", "a reason is required (it goes to the audit log)"))
	}
	res, err := s.d.MFA.ResetUser(ctx, u, actor.By(), reason)
	if err != nil {
		return nil, err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.MFAReset, "User", u.ID, domain.AuditLogWarning, map[string]interface{}{
		"reason": reason, "methods_deleted": res.MethodsDeleted, "backup_codes_deleted": res.BackupCodesDeleted,
	})
	return res, nil
}

// UnlockUser clears the failed sign-ins and the lock of an account.
func (s *AdminService) UnlockUser(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string) error {
	u, err := s.userInRealm(ctx, realm.ID, userID)
	if err != nil {
		return err
	}
	if err := s.d.Lockout.Unlock(ctx, u); err != nil {
		return err
	}
	s.auditAdmin(ctx, actor, realm.ID, audit.UserUnlocked, "User", u.ID, domain.AuditLogWarning, nil)
	return nil
}

func isMaster(realm *domain.Realm) bool {
	return realm.IsSystemRealm && realm.Name == MasterRealmName
}

// guardAdminRemoval refuses, in the master realm, to lock yourself out or
// to leave the instance without any active administrator.
func (s *AdminService) guardAdminRemoval(ctx context.Context, actor AdminActor, realm *domain.Realm, userID string, what i18n.Text) error {
	if !isMaster(realm) {
		return nil
	}
	if userID == actor.UserID {
		return adminText(AdminRefused, "self_change", "", what)
	}
	admins, err := s.d.Groups.GetByRealmAndName(ctx, realm.ID, AdminGroupName)
	if errors.Is(err, repository.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	members, err := s.d.Admin.ActiveGroupMemberIDs(ctx, admins.ID)
	if err != nil {
		return err
	}
	if len(members) == 1 && members[0] == userID {
		return adminText(AdminRefused, "last_admin", "", i18n.M("admin.error.last_admin", "this is the last active administrator: add another one to {group} first", "group", AdminGroupName))
	}
	return nil
}

// checkUnique: username and e-mail are unique in a realm (database index);
// a clear error is better than a constraint violation.
func (s *AdminService) checkUnique(ctx context.Context, realmID, selfID, username, email string) error {
	if username != "" {
		taken, err := s.identifierTaken(ctx, realmID, selfID, username)
		if err != nil {
			return err
		}
		if taken {
			return adminText(AdminConflict, "username_taken", "", i18n.M("admin.error.username_taken", "username \"{username}\" is already used in this realm", "username", username))
		}
	}
	if email != "" {
		taken, err := s.identifierTaken(ctx, realmID, selfID, email)
		if err != nil {
			return err
		}
		if taken {
			return adminText(AdminConflict, "email_taken", "", i18n.M("admin.error.email_taken", "e-mail \"{email}\" is already used in this realm", "email", email))
		}
	}
	return nil
}

// identifierTaken: another account of the realm has identifier as its
// username or as its e-mail address. Both are checked for each: the sign-in
// form takes either in one field, so a username equal to somebody else's
// address would sign in, or reset the password, in their place.
func (s *AdminService) identifierTaken(ctx context.Context, realmID, selfID, identifier string) (bool, error) {
	return identifierTaken(ctx, s.d.Users, realmID, selfID, identifier)
}

// identifierTaken is AdminService.identifierTaken on any user repository
// (the account console's e-mail change checks the same).
func identifierTaken(ctx context.Context, users repository.UserRepository, realmID, selfID, identifier string) (bool, error) {
	for _, lookup := range []func(context.Context, string, string) (*domain.User, error){
		users.GetByRealmAndUsername, users.GetByRealmAndEmail,
	} {
		u, err := lookup(ctx, realmID, identifier)
		if err == nil && u.ID != selfID {
			return true, nil
		}
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			return false, err
		}
	}
	return false, nil
}

// cleanProfile merges patch into current. Only flat values (text, number,
// boolean) are accepted; a nil value removes the key. Keys are short
// identifiers (they become "profile.<key>" for claim mappers).
var profileKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func cleanProfile(current, patch map[string]interface{}) (map[string]interface{}, error) {
	out := maps.Clone(current)
	if out == nil {
		out = map[string]interface{}{}
	}
	for k, v := range patch {
		if k == "email_verified" {
			// Its own column now (B-13): EmailVerified of UpdateUserInput.
			return nil, adminText(AdminInvalid, "invalid_request", "profile", i18n.M("admin.error.profile_email_verified", "profile key \"email_verified\" is not a profile key: mark the address verified instead"))
		}
		if !profileKeyPattern.MatchString(k) {
			return nil, adminText(AdminInvalid, "invalid_request", "profile", i18n.M("admin.error.profile_key", "profile key \"{key}\": lowercase letters, digits and _ only", "key", k))
		}
		switch val := v.(type) {
		case nil:
			delete(out, k)
		case string:
			if len(val) > 1024 {
				return nil, adminText(AdminInvalid, "invalid_request", "profile", i18n.M("admin.error.profile_too_long", "profile value of \"{key}\" is too long", "key", k))
			}
			out[k] = strings.TrimSpace(val)
		case bool, float64, int, int64:
			out[k] = val
		default:
			return nil, adminText(AdminInvalid, "invalid_request", "profile", i18n.M("admin.error.profile_type", "profile value of \"{key}\" must be text, a number or a boolean", "key", k))
		}
	}
	if len(out) > 64 {
		return nil, adminText(AdminInvalid, "invalid_request", "profile", i18n.M("admin.error.profile_count", "at most 64 profile keys"))
	}
	return out, nil
}
