package httpserver

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/ratelimit"
)

// Required actions at sign-in (F-13): the JSON API of the pages that do them
// (login.js). configure_mfa uses the one of the second factors
// (/account/mfa). The account console stays shut until they are done:
// blockingAction.

// WithRequiredActions lets the users do their required actions during the
// sign-in (with WithAccountConsole). Without it, a forced or expired
// password is refused at sign-in.
func WithRequiredActions(a *service.RequiredActionService) Option {
	return func(s *Server) { s.actions = a }
}

func (s *Server) mountRequiredActions(r chi.Router) {
	r.Route("/auth/required-actions", func(r chi.Router) {
		r.Use(s.requireSession, requireJSON)
		r.Post("/update_password", s.requiredAction(domain.RequiredActionUpdatePassword, s.handleActionPassword))
		r.Post("/verify_email", s.requiredAction(domain.RequiredActionVerifyEmail, s.handleActionVerifyEmail))
		r.Post("/complete_profile", s.requiredAction(domain.RequiredActionCompleteProfile, s.handleActionProfile))
	})
}

// blockingAction returns the required action that keeps a session out of the
// account console, nil without one. configure_mfa does not: a factor can be
// added there too.
func (s *Server) blockingAction(ctx context.Context, sess *domain.Session, user *domain.User) (*core.RequiredActionError, error) {
	if s.actions == nil {
		return nil, nil
	}
	err := s.actions.Check(ctx, sess, user, nil, false)
	var action *core.RequiredActionError
	switch {
	case errors.As(err, &action):
		if action.Action == domain.RequiredActionConfigureMFA {
			return nil, nil
		}
		return action, nil
	// A second factor to verify, or policies nobody can satisfy: the
	// applications refuse the user, the account console stays open.
	case errors.Is(err, core.ErrMFARequired), errors.Is(err, service.ErrMFAPolicyConflict):
		return nil, nil
	}
	return nil, err
}

// requireNewPassword refuses a session that must replace its password first:
// whoever holds a stolen one must not add a second factor. The other actions
// come after configure_mfa, whose page calls these routes: an application
// may require the factor when the realm does not.
func (s *Server) requireNewPassword(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.sessionUser(w, r)
		if !ok {
			return
		}
		action, err := s.blockingAction(r.Context(), sessionFromContext(r), user)
		switch {
		case err != nil:
			writeError(w, http.StatusInternalServerError, "internal_error")
		case action != nil && action.Action == domain.RequiredActionUpdatePassword:
			writeError(w, http.StatusForbidden, "required_action")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

type actionHandler func(http.ResponseWriter, *http.Request, *acct, *core.RequiredActionError)

// requiredAction runs next only for the action the user must do now, so that
// a session cannot skip the one before it.
func (s *Server) requiredAction(want domain.RequiredAction, next actionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.sessionUser(w, r)
		if !ok {
			return
		}
		sess := sessionFromContext(r)
		action, err := s.blockingAction(r.Context(), sess, user)
		switch {
		case err != nil:
			writeError(w, http.StatusInternalServerError, "internal_error")
		case action == nil || action.Action != want:
			writeError(w, http.StatusConflict, "action_not_pending") // done in another tab: the page reloads
		default:
			next(w, r, &acct{realm: realmFromContext(r), sess: sess, user: user}, action)
		}
	}
}

type actionPasswordRequest struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

func (s *Server) handleActionPassword(w http.ResponseWriter, r *http.Request, a *acct, action *core.RequiredActionError) {
	if action.ByEmail {
		writeError(w, http.StatusForbidden, "email_link_required")
		return
	}
	var req actionPasswordRequest
	if !decodeSmallJSON(w, r, &req) || req.Current == "" || req.New == "" ||
		len(req.Current) > maxPasswordLen || len(req.New) > maxPasswordLen {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	// The same counter as the account console's "Change your password".
	ok, err := s.allowAll(r, limit{ratelimit.Key(routeAccountPassword, a.realm.ID, "user", a.user.ID), accountPasswordPerUser, loginRateLimitWindow})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if !ok {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	_, err = s.account.ChangePassword(r.Context(), service.ChangePasswordInput{
		User: a.user, SessionID: a.sess.ID, Current: req.Current, New: req.New, Event: s.accountEvent(r),
	})
	var policy *service.PasswordPolicyError
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, service.ErrWrongPassword):
		writeError(w, http.StatusBadRequest, "wrong_current_password")
	case errors.Is(err, service.ErrPasswordUnchanged):
		writeError(w, http.StatusBadRequest, "password_unchanged")
	case errors.As(err, &policy):
		writeJSON(w, http.StatusBadRequest, passwordPolicyErrorResponse{
			Error: passwordPolicyCode(policy), MinLength: policy.MinLength, MaxLength: policy.MaxLength,
		})
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

func (s *Server) handleActionVerifyEmail(w http.ResponseWriter, r *http.Request, a *acct, _ *core.RequiredActionError) {
	_, err := s.emailVerify.Send(r.Context(), a.user, selfRequester(r, a))
	switch {
	case err == nil, errors.Is(err, service.ErrEmailAlreadyVerified):
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, service.ErrEmailVerificationTooSoon):
		writeError(w, http.StatusTooManyRequests, "verification_too_soon")
	case errors.Is(err, service.ErrEmailVerificationUnavailable):
		writeError(w, http.StatusServiceUnavailable, "verification_unavailable")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

type actionProfileRequest struct {
	GivenName  string `json:"given_name"`
	FamilyName string `json:"family_name"`
}

func (s *Server) handleActionProfile(w http.ResponseWriter, r *http.Request, a *acct, action *core.RequiredActionError) {
	var req actionProfileRequest
	if !decodeSmallJSON(w, r, &req) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	given := map[string]string{"given_name": req.GivenName, "family_name": req.FamilyName}
	if slices.ContainsFunc(action.ProfileFields, func(f string) bool { return strings.TrimSpace(given[f]) == "" }) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	_, err := s.account.UpdateName(r.Context(), a.user, service.NameInput{GivenName: req.GivenName, FamilyName: req.FamilyName}, s.accountEvent(r))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, service.ErrInvalidName):
		writeError(w, http.StatusBadRequest, "invalid_name")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}
