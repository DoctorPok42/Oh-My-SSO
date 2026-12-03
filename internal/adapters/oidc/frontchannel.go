package oidc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"sso.internal/sso/internal/adapters/loginui"
	"sso.internal/sso/internal/core/domain"
)

// OIDC Front-Channel Logout 1.0: when the user signs out in this browser
// (RP-initiated logout, the account console), the browser first goes
// through a page that loads, in hidden iframes, the frontchannel_logout_uri
// of every OIDC client of the session, with "iss" and "sid" (section 3),
// then goes on. The clients are read BEFORE the session is revoked: their
// participant records go with it.
//
// It only reaches the clients while the browser is there, and browsers that
// block third-party cookies keep some of them from working: back-channel
// logout (backchannel.go) is the reliable one.

// frontChannelTTL: how long the "Signing you out" page can be shown.
const frontChannelTTL = 5 * time.Minute

func frontChannelKey(id string) string { return "oidc:fc:{" + id + "}" }

// frontChannelRun: what the page needs, kept in the flow store.
type frontChannelRun struct {
	ID      string   `json:"id"`
	RealmID string   `json:"rid"`
	Frames  []string `json:"f"`
	Next    string   `json:"n"`
}

// frontChannelFrames returns the frontchannel_logout_uri of each OIDC client
// that got an id_token of the session, with iss and sid added.
func (a *Adapter) frontChannelFrames(ctx context.Context, realm Realm, sessionID string) []string {
	parts, err := a.core.SessionParticipants(ctx, sessionID)
	if err != nil {
		a.logger.WarnContext(ctx, "oidc: front-channel logout: list the session's clients", "error", err)
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		if p.Type != domain.TokenOIDCSession || seen[p.ClientRefID] {
			continue
		}
		seen[p.ClientRefID] = true
		pc, err := a.core.ClientByRef(ctx, p.ClientRefID)
		if err != nil || pc.App.FrontchannelLogoutURI == "" {
			continue // deleted or disabled since, or not listening
		}
		u, err := url.Parse(pc.App.FrontchannelLogoutURI)
		if err != nil {
			continue
		}
		q := u.Query()
		q.Set("iss", a.issuer(realm.Name))
		q.Set("sid", sessionID)
		u.RawQuery = q.Encode()
		out = append(out, u.String())
	}
	return out
}

// afterFrontChannel returns where the browser goes after a sign-out: next,
// or first the page that loads frames, which then goes to next.
func (a *Adapter) afterFrontChannel(ctx context.Context, realm Realm, frames []string, next string) string {
	if len(frames) == 0 {
		return next
	}
	run := frontChannelRun{ID: rand.Text(), RealmID: realm.ID, Frames: frames, Next: next}
	data, err := json.Marshal(run)
	if err == nil {
		err = a.store.Put(ctx, frontChannelKey(run.ID), data, frontChannelTTL)
	}
	if err != nil {
		// The sign-out itself is done; the back channel still tells them.
		a.logger.WarnContext(ctx, "oidc: front-channel logout skipped", "error", err)
		return next
	}
	return a.issuer(realm.Name) + "/oidc/logout/frontchannel?id=" + url.QueryEscape(run.ID)
}

// PrepareFrontChannelLogout is for a sign-out outside the OIDC endpoints
// (the account console): call it BEFORE ending the session, with the realm
// in ctx (WithRealm), and send the browser to the URL it returns: next, or
// the "Signing you out" page that goes to next.
func (a *Adapter) PrepareFrontChannelLogout(ctx context.Context, sessionID, next string) string {
	realm, ok := realmFrom(ctx)
	if !ok || sessionID == "" {
		return next
	}
	return a.afterFrontChannel(ctx, realm, a.frontChannelFrames(ctx, realm, sessionID), next)
}

// handleFrontChannelPage shows "Signing you out". An unknown or expired id
// (a reload minutes later) goes to the "signed out" page: the sign-out is
// done either way.
func (a *Adapter) handleFrontChannelPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	realm, _ := realmFrom(ctx)
	var run frontChannelRun
	data, err := a.store.Get(ctx, frontChannelKey(r.URL.Query().Get("id")))
	if err != nil || data == nil || json.Unmarshal(data, &run) != nil || run.RealmID != realm.ID {
		http.Redirect(w, r, a.issuer(realm.Name)+"/oidc/logged-out", http.StatusFound)
		return
	}
	base := "/r/" + realm.Name
	if err := a.pages.RenderFrontChannelLogout(w, r, loginui.FrontChannelLogout{
		RealmDisplay: firstNonEmpty(realm.DisplayName, realm.Name),
		Frames:       run.Frames,
		Next:         run.Next,
		Assets:       base + assetsPath,
	}); err != nil {
		a.logger.ErrorContext(ctx, "oidc: front-channel logout page", "error", err)
		http.Redirect(w, r, run.Next, http.StatusFound)
	}
}
