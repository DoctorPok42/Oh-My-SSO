package oidc

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/i18n"
)

// Device authorization grant (RFC 8628). A device without a browser (a CLI,
// a TV) posts to /oidc/device_authorization and shows the user a code and
// the address of /oidc/device. There, on a phone or a computer, the user
// types the code, signs in and approves; meanwhile the device polls
// /oidc/token with its device_code until it gets its tokens.
//
// The sign-in is the one of /authorize: the code becomes an authorization
// request without a redirect URI (authRequest.DeviceID), and the consent
// page is always shown, once, never remembered (a code sent by someone else
// is the attack on this flow). Where a browser login ends with a redirect to
// the application, a device's ends by deciding its request
// (finishDevice, denyDevice). The core keeps the requests and their
// lifetime and poll interval, per realm.

const devicePath = "/oidc/device"

var (
	msgDeviceApproved = message{Title: i18n.M("oidc.message.device_approved.title", "Device signed in"),
		Text: i18n.M("oidc.message.device_approved.text", "Your device is now signed in. You can close this page and go back to it.")}
	msgDeviceDenied = message{Title: i18n.M("oidc.message.device_denied.title", "Device not signed in"),
		Text: i18n.M("oidc.message.device_denied.text", "The device was not signed in. You can close this page; to try again, start over on the device.")}
	msgDeviceExpired = message{Title: i18n.M("oidc.message.device_expired.title", "This code has expired"),
		Text: i18n.M("oidc.message.device_expired.text", "Start the sign-in again on your device to get a new code.")}
)

// handleDeviceAuthorization is the device authorization endpoint (RFC 8628,
// sections 3.1 and 3.2). The client authenticates as at /token.
func (a *Adapter) handleDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	pc, err := a.parClient(r)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	if !hasGrant(pc, oidc.GrantTypeDeviceCode) {
		op.RequestError(w, r, oidc.ErrUnauthorizedClient().WithDescription("the client may not use the device authorization grant"), a.logger)
		return
	}
	// shortcut: no resource indicators (RFC 8707) on this grant, a "resource"
	// at /token gets invalid_target; keep them on DeviceAuthorization when an
	// API needs device tokens of its own audience.
	requested := strings.Fields(r.PostForm.Get("scope"))
	if !slices.Contains(requested, scopeOpenID) {
		op.RequestError(w, r, oidc.ErrInvalidScope().WithDescription("the openid scope is required"), a.logger)
		return
	}

	deviceCode := rand.Text()
	var userCode string
	for range 3 { // a user code already taken in the realm: draw another one
		cfg := op.UserCodeBase20
		if userCode, err = op.NewUserCode([]rune(cfg.CharSet), cfg.CharAmount, cfg.DashInterval); err != nil {
			break
		}
		_, err = a.core.StartDeviceAuthorization(ctx, core.DeviceRequest{
			RealmID: realm.ID, ClientRef: pc.App.ID, DeviceCode: deviceCode, UserCode: canonicalUserCode(userCode),
			Scopes: grantedScopes(pc, requested), IPAddress: remoteIP(r), UserAgent: r.UserAgent(),
		})
		if !errors.Is(err, core.ErrDeviceUserCodeTaken) {
			break
		}
	}
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError().WithParent(err), a.logger)
		return
	}
	// The policy, not ExpiresAt read back: the database keeps microseconds.
	lifetime, interval := a.core.DeviceFlowPolicy(ctx, realm.ID)
	verification := a.issuer(realm.Name) + devicePath
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(oidc.DeviceAuthorizationResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verification,
		VerificationURIComplete: verification + "?user_code=" + url.QueryEscape(userCode),
		ExpiresIn:               int(lifetime / time.Second),
		Interval:                int(interval / time.Second),
	})
}

// canonicalUserCode: what is kept of a user code, so that "bcdf ghjk",
// "BCDF-GHJK" and "BCDFGHJK" are the same code (RFC 8628, section 6.1).
func canonicalUserCode(s string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(s) {
		if strings.ContainsRune(op.CharSetBase20, c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// handleDevicePage shows the code form, filled in when the user came with
// the verification_uri_complete link: they still check and confirm the
// code (RFC 8628, section 3.3.1), nothing starts on a mere GET.
func (a *Adapter) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	a.renderDevice(w, r, http.StatusOK, r.URL.Query().Get("user_code"), false)
}

// handleDeviceCode turns a pending device's code into an authorization
// request of this browser, then sends it to the sign-in page.
func (a *Adapter) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		a.renderDevice(w, r, http.StatusBadRequest, "", true)
		return
	}
	typed := r.PostForm.Get("user_code")
	d, err := a.core.PendingDeviceAuthorization(ctx, realm.ID, canonicalUserCode(typed))
	if errors.Is(err, core.ErrDeviceAuthorizationNotFound) {
		a.renderDevice(w, r, http.StatusBadRequest, typed, true)
		return
	}
	var pc *core.ProtocolClient
	if err == nil {
		pc, err = a.core.ClientByRef(ctx, d.ClientRefID)
	}
	browserHash, ok := browserHashFrom(ctx)
	if err != nil || !ok {
		a.logger.ErrorContext(ctx, "oidc: start a device sign-in", "error", err)
		a.renderDeviceMessage(w, r, http.StatusInternalServerError, msgDeviceDenied)
		return
	}
	ar := &authRequest{
		ID:           rand.Text(),
		RealmID:      realm.ID,
		ClientID:     pc.App.ClientID,
		ClientRef:    pc.App.ID,
		Scopes:       d.Scopes,
		ResponseType: string(oidc.ResponseTypeCode),
		BrowserHash:  browserHash,
		CreatedAt:    a.now(),
		DeviceID:     d.ID,
	}
	if err := a.saveAuthRequest(ctx, ar); err != nil {
		a.logger.ErrorContext(ctx, "oidc: save authorization request", "error", err)
		a.renderDeviceMessage(w, r, http.StatusInternalServerError, msgDeviceDenied)
		return
	}
	http.Redirect(w, r, a.issuer(realm.Name)+"/oidc/login?id="+url.QueryEscape(ar.ID), http.StatusSeeOther)
}

func (a *Adapter) renderDevice(w http.ResponseWriter, r *http.Request, status int, userCode string, wrong bool) {
	realm, _ := realmFrom(r.Context())
	base := "/r/" + realm.Name
	a.pages.RenderDevice(w, r, status, loginui.Device{
		RealmDisplay: firstNonEmpty(realm.DisplayName, realm.Name),
		Action:       base + devicePath,
		UserCode:     userCode,
		Error:        wrong,
		Assets:       base + assetsPath,
	})
}

// renderDeviceMessage: a message page without the "Back to the application"
// button: the application is on the device.
func (a *Adapter) renderDeviceMessage(w http.ResponseWriter, r *http.Request, status int, m message) {
	realm, _ := realmFrom(r.Context())
	a.pages.RenderMessage(w, r, status, m, "/r/"+realm.Name+assetsPath)
}

// finishDevice ends the sign-in of a device's request: the request is
// approved with this sign-in, which the device's tokens will belong to.
func (a *Adapter) finishDevice(w http.ResponseWriter, r *http.Request, ar *authRequest) {
	ctx := r.Context()
	a.forgetAuthRequest(r, ar)
	err := a.core.ApproveDeviceAuthorization(ctx, core.DeviceApproval{
		ID: ar.DeviceID, SessionID: ar.SessionID, Subject: ar.Subject, AuthTime: ar.AuthTime, AMR: ar.AMR,
		IPAddress: remoteIP(r), UserAgent: r.UserAgent(),
	})
	switch {
	case err == nil:
		a.renderDeviceMessage(w, r, http.StatusOK, msgDeviceApproved)
	case errors.Is(err, core.ErrDeviceAuthorizationNotFound), errors.Is(err, core.ErrSessionInvalid):
		a.renderDeviceMessage(w, r, http.StatusBadRequest, msgDeviceExpired)
	default:
		a.logger.ErrorContext(ctx, "oidc: approve a device", "error", err, "client_id", ar.ClientID)
		a.renderDeviceMessage(w, r, http.StatusInternalServerError, msgDeviceDenied)
	}
}

// denyDevice ends a device's sign-in that will not give tokens: the user
// cancelled or denied, or may not use the application. The device hears
// access_denied at its next poll.
func (a *Adapter) denyDevice(w http.ResponseWriter, r *http.Request, ar *authRequest, e *oidc.Error) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	a.forgetAuthRequest(r, ar)
	denial := core.DeviceDenial{ID: ar.DeviceID, Reason: e.Description, IPAddress: remoteIP(r), UserAgent: r.UserAgent()}
	if denial.Reason == "" {
		denial.Reason = string(e.ErrorType)
	}
	if sess := a.currentSession(r, realm); sess != nil {
		denial.SessionID = sess.ID
	}
	err := a.core.DenyDeviceAuthorization(ctx, denial)
	if err != nil && !errors.Is(err, core.ErrDeviceAuthorizationNotFound) {
		a.logger.ErrorContext(ctx, "oidc: deny a device", "error", err, "client_id", ar.ClientID)
	}
	a.renderDeviceMessage(w, r, http.StatusForbidden, msgDeviceDenied)
}

// forgetAuthRequest: the sign-in is over, a reload of its pages shows
// "expired" instead of deciding again.
func (a *Adapter) forgetAuthRequest(r *http.Request, ar *authRequest) {
	if err := a.storage.DeleteAuthRequest(r.Context(), ar.ID); err != nil {
		a.logger.WarnContext(r.Context(), "oidc: delete authorization request", "error", err)
	}
}

// deviceGrant serves the device_code grant of /oidc/token (RFC 8628,
// section 3.4); every other grant goes on to the library.
func (a *Adapter) deviceGrant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() == nil && r.PostForm.Get("grant_type") == string(oidc.GrantTypeDeviceCode) {
			a.handleDeviceToken(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func devicePollKey(realmID, deviceCode string) string {
	return "oidc:devicepoll:" + sha256Hex(realmID+"\x00"+deviceCode)
}

// handleDeviceToken answers a device's poll (RFC 8628, section 3.5). Once
// approved, the request is consumed and becomes the tokens of the session
// that approved it, built like those of an authorization code (DPoP,
// offline_access, ID token with openid).
func (a *Adapter) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	r = r.WithContext(op.ContextWithIssuer(ctx, a.issuer(realm.Name))) // the ID token's "iss"
	ctx = r.Context()
	pc, err := a.parClient(r)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	if !hasGrant(pc, oidc.GrantTypeDeviceCode) {
		op.RequestError(w, r, oidc.ErrUnauthorizedClient().WithDescription("the client may not use the device authorization grant"), a.logger)
		return
	}
	code := r.PostForm.Get("device_code")
	if code == "" {
		op.RequestError(w, r, oidc.ErrInvalidRequest().WithDescription("device_code is required"), a.logger)
		return
	}
	// One poll per interval and device code; a faster one is told to slow
	// down, and the device adds 5 seconds to its interval.
	_, interval := a.core.DeviceFlowPolicy(ctx, realm.ID)
	first, err := a.store.PutIfAbsent(ctx, devicePollKey(realm.ID, code), []byte{1}, interval)
	if err != nil {
		op.RequestError(w, r, oidc.ErrServerError().WithParent(err), a.logger)
		return
	}
	if !first {
		op.RequestError(w, r, oidc.ErrSlowDown(), a.logger)
		return
	}
	d, err := a.core.PollDeviceAuthorization(ctx, realm.ID, pc.App.ID, code)
	switch {
	case errors.Is(err, core.ErrDeviceAuthorizationNotFound):
		err = oidc.ErrInvalidGrant().WithDescription("the device code is unknown, or was already exchanged")
	case err != nil:
		err = oidc.ErrServerError().WithParent(err)
	case d.Status == domain.DeviceAuthorizationDenied:
		err = oidc.ErrAccessDenied()
	case d.Expired(a.now()):
		err = oidc.ErrExpiredDeviceCode()
	case d.Status != domain.DeviceAuthorizationApproved:
		err = oidc.ErrAuthorizationPending()
	}
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	client, err := a.storage.GetClientByClientID(ctx, pc.App.ClientID)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	ar := &authRequest{
		ID: d.ID, RealmID: realm.ID, ClientID: pc.App.ClientID, ClientRef: pc.App.ID, Scopes: d.Scopes,
		ResponseType: string(oidc.ResponseTypeCode), CreatedAt: d.CreatedAt, DeviceID: d.ID,
		Authenticated: true, SessionID: d.SessionID, Subject: d.Subject, AuthTime: d.AuthTime, AMR: d.AMR,
	}
	resp, err := op.CreateDeviceTokenResponse(ctx, ar, a.provider, client)
	if err != nil {
		op.RequestError(w, r, err, a.logger)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
