package adminapi

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/i18n"
	"sso.internal/sso/internal/notify"
)

type scopeChoiceJSON struct {
	ID       string `json:"id"`
	Required bool   `json:"required"`
}

type certificateJSON struct {
	PEM       string     `json:"pem"`
	NotBefore *time.Time `json:"not_before"`
	NotAfter  *time.Time `json:"not_after"`
}

func (c certificateJSON) domain() domain.ClientCertificate {
	out := domain.ClientCertificate{PEM: c.PEM}
	if c.NotBefore != nil {
		out.NotBefore = *c.NotBefore
	}
	if c.NotAfter != nil {
		out.NotAfter = *c.NotAfter
	}
	return out
}

// clientJSON is the body of POST/PATCH /clients. Absent fields are left
// unchanged (PATCH) or take their default (POST).
type clientJSON struct {
	Protocol string  `json:"protocol"` // POST only: oidc | saml2
	Name     *string `json:"name"`
	Active   *bool   `json:"active"`

	ClientID                  *string   `json:"client_id"` // POST only; empty: generated
	Public                    *bool     `json:"public"`    // POST only
	RedirectURIs              *[]string `json:"redirect_uris"`
	PostLogoutRedirectURIs    *[]string `json:"post_logout_redirect_uris"`
	WebOrigins                *[]string `json:"web_origins"`             // CORS; empty: those of the redirect URIs
	BackchannelLogoutURI      *string   `json:"backchannel_logout_uri"`  // "": none
	FrontchannelLogoutURI     *string   `json:"frontchannel_logout_uri"` // "": none
	StandardScopes            *[]string `json:"standard_scopes"`
	TokenEndpointAuthMethod   *string   `json:"token_endpoint_auth_method"`
	JWKS                      *string   `json:"jwks"`     // private_key_jwt: a JWK set (JSON text), or
	JWKSURI                   *string   `json:"jwks_uri"` // the https URL the client publishes it at
	RequirePKCE               *bool     `json:"require_pkce"`
	RequirePAR                *bool     `json:"require_par"`
	DPoPBoundAccessTokens     *bool     `json:"dpop_bound_access_tokens"`
	GrantTypes                *[]string `json:"grant_types"`
	ServiceRoleIDs            *[]string `json:"service_role_ids"` // replaces the list
	AccessTokenTTL            *int      `json:"access_token_ttl"`
	RefreshTokenTTL           *int      `json:"refresh_token_ttl"`
	RefreshTokenReuseInterval *int      `json:"refresh_token_reuse_interval"`
	IDTokenTTL                *int      `json:"id_token_ttl"`

	EntityID              *string               `json:"entity_id"`
	ACSURL                *string               `json:"acs_url"`
	ACSEndpoints          *[]domain.ACSEndpoint `json:"acs_endpoints"`
	SLOURL                *string               `json:"slo_url"`
	NameIDFormat          *string               `json:"name_id_format"`
	WantResponseSigned    *bool                 `json:"want_response_signed"`
	DefaultRelayState     *string               `json:"default_relay_state"`
	IdPInitiatedSSO       *bool                 `json:"idp_initiated_sso"`      // unsolicited responses, portal
	EncryptionCertificate *string               `json:"encryption_certificate"` // PEM; "": not encrypted
	Pairwise              *bool                 `json:"pairwise"`               // POST only
	MetadataURL           *string               `json:"metadata_url"`           // "": never refreshed
	MetadataAutoApply     *bool                 `json:"metadata_auto_apply"`    // false: a refresh waits for review
	Certificates          []certificateJSON     `json:"certificates"`           // POST only

	ClientScopes    *[]scopeChoiceJSON `json:"client_scopes"`
	AllowedRoleIDs  *[]string          `json:"allowed_role_ids"`
	AllowedGroupIDs *[]string          `json:"allowed_group_ids"`
	RequireConsent  *bool              `json:"require_consent"`
	MFAPolicy       *string            `json:"mfa_policy"`
	MFAMethods      *[]string          `json:"mfa_methods"`
}

func (c clientJSON) input() service.ClientInput {
	in := service.ClientInput{
		Protocol: domain.ClientAppProtocol(c.Protocol), Name: c.Name, Active: c.Active,
		ClientID: c.ClientID, Public: c.Public, RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
		WebOrigins:     c.WebOrigins,
		StandardScopes: c.StandardScopes, TokenEndpointAuthMethod: c.TokenEndpointAuthMethod, RequirePKCE: c.RequirePKCE, RequirePAR: c.RequirePAR,
		JWKS: c.JWKS, JWKSURI: c.JWKSURI, DPoPBoundAccessTokens: c.DPoPBoundAccessTokens,
		GrantTypes: c.GrantTypes, ServiceRoleIDs: c.ServiceRoleIDs,
		AccessTokenTTL: c.AccessTokenTTL, RefreshTokenTTL: c.RefreshTokenTTL, IDTokenTTL: c.IDTokenTTL,
		RefreshTokenReuseInterval: c.RefreshTokenReuseInterval,
		BackchannelLogoutURI:      c.BackchannelLogoutURI, FrontchannelLogoutURI: c.FrontchannelLogoutURI,
		EntityID: c.EntityID, ACSURL: c.ACSURL, SLOURL: c.SLOURL, NameIDFormat: c.NameIDFormat,
		WantResponseSigned: c.WantResponseSigned, DefaultRelayState: c.DefaultRelayState, IdPInitiatedSSO: c.IdPInitiatedSSO, Pairwise: c.Pairwise,
		EncryptionCertificate: c.EncryptionCertificate, ACSEndpoints: c.ACSEndpoints,
		MetadataURL: c.MetadataURL, MetadataAutoApply: c.MetadataAutoApply,
		AllowedRoleIDs: c.AllowedRoleIDs, AllowedGroupIDs: c.AllowedGroupIDs, RequireConsent: c.RequireConsent,
		MFAPolicy: c.MFAPolicy, MFAMethods: c.MFAMethods,
	}
	for _, cert := range c.Certificates {
		in.Certificates = append(in.Certificates, cert.domain())
	}
	if c.ClientScopes != nil {
		choices := make([]service.ScopeChoiceInput, 0, len(*c.ClientScopes))
		for _, ch := range *c.ClientScopes {
			choices = append(choices, service.ScopeChoiceInput{ID: ch.ID, Required: ch.Required})
		}
		in.ClientScopes = &choices
	}
	return in
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	protocol := domain.ClientAppProtocol(r.URL.Query().Get("protocol"))
	switch protocol {
	case "", domain.ClientAppProtocolOIDC, domain.ClientAppProtocolSAML2:
	default:
		writeErrorT(w, r, http.StatusBadRequest, "invalid_request", i18n.M("admin.error.protocol_oidc_saml2", "protocol must be oidc or saml2"))
		return
	}
	all, err := s.d.Admin.ListClients(r.Context(), realmFrom(r), protocol)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	p := page(r)
	writeJSON(w, http.StatusOK, list[service.ClientSummary]{Items: items(paginate(all, p)), Total: len(all), Offset: p.Offset, Limit: p.Limit})
}

func paginate[T any](all []T, p repository.Page) []T {
	if p.Offset >= len(all) {
		return []T{}
	}
	end := p.Offset + p.Limit
	if end > len(all) {
		end = len(all)
	}
	return all[p.Offset:end]
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var in clientJSON
	if !decode(w, r, &in) {
		return
	}
	res, err := s.d.Admin.CreateClient(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetClient(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.withLaunchURL(realmFrom(r), v))
}

// withLaunchURL adds the address that opens a SAML application with an
// IdP-initiated sign-in, for a portal outside the account console.
func (s *Server) withLaunchURL(realm *domain.Realm, v service.ClientView) service.ClientView {
	if v.SAML != nil && v.SAML.IdPInitiatedSSO {
		v.SAML.IdPInitiatedURL = trimSlash(s.cfg.PublicURL) + "/r/" + realm.Name + "/saml/idp-init?entity_id=" + url.QueryEscape(v.SAML.EntityID)
	}
	return v
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	var in clientJSON
	if !decode(w, r, &in) {
		return
	}
	if in.Protocol != "" || in.ClientID != nil || in.Public != nil || in.Pairwise != nil || in.Certificates != nil {
		writeErrorT(w, r, http.StatusBadRequest, "invalid_request", i18n.M("admin.error.protocol_fixed", "protocol, client_id, public, pairwise and certificates cannot change here (certificates: use /certificates)"))
		return
	}
	v, err := s.d.Admin.UpdateClient(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.withLaunchURL(realmFrom(r), v))
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteClient(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotateSecret(w http.ResponseWriter, r *http.Request) {
	secret, err := s.d.Admin.RotateClientSecret(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret})
}

func (s *Server) handleAddCertificate(w http.ResponseWriter, r *http.Request) {
	var in certificateJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.AddClientCertificate(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.domain())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleRemoveCertificate(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.RemoveClientCertificate(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), chi.URLParam(r, "fingerprint"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleClientMetadata(act func(*service.AdminService, *http.Request) (service.ClientView, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := act(s.d.Admin, r)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

type scopeJSON struct {
	Name        *string                `json:"name"`
	Description *string                `json:"description"`
	Protocol    *string                `json:"protocol"`
	IsDefault   *bool                  `json:"is_default"`
	Mappers     *[]service.ClaimMapper `json:"claim_mappers"`
}

func (j scopeJSON) input() service.ClientScopeInput {
	return service.ClientScopeInput{Name: j.Name, Description: j.Description, Protocol: j.Protocol, IsDefault: j.IsDefault, Mappers: j.Mappers}
}

func (s *Server) handleListScopes(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListClientScopes(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.ClientScopeView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateScope(w http.ResponseWriter, r *http.Request) {
	var in scopeJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateClientScope(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleGetScope(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetClientScope(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUpdateScope(w http.ResponseWriter, r *http.Request) {
	var in scopeJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateClientScope(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteScope(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteClientScope(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiResourceJSON: an API resource (RFC 8707). identifier: POST only.
type apiResourceJSON struct {
	Identifier  *string   `json:"identifier"`
	Name        *string   `json:"name"`
	Description *string   `json:"description"`
	ScopeIDs    *[]string `json:"scope_ids"` // replaces the list
}

func (j apiResourceJSON) input() service.APIResourceInput {
	return service.APIResourceInput{Identifier: j.Identifier, Name: j.Name, Description: j.Description, ScopeIDs: j.ScopeIDs}
}

func (s *Server) handleListAPIResources(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListAPIResources(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.APIResourceView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateAPIResource(w http.ResponseWriter, r *http.Request) {
	var in apiResourceJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateAPIResource(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleGetAPIResource(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetAPIResource(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUpdateAPIResource(w http.ResponseWriter, r *http.Request) {
	var in apiResourceJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateAPIResource(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteAPIResource(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteAPIResource(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p := page(r)
	q := r.URL.Query()
	v, total, err := s.d.Admin.ListSessions(r.Context(), realmFrom(r), service.SessionFilter{UserID: q.Get("user"), ClientRef: q.Get("client"),
		IPAddress: strings.TrimSpace(q.Get("ip")), Offline: q.Get("offline") == "true", Page: p})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	for i := range v {
		v[i].Device = notify.DescribeUserAgent(v[i].UserAgent)
	}
	writeJSON(w, http.StatusOK, list[service.SessionView]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.RevokeSession(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListDeviceAuthorizations(w http.ResponseWriter, r *http.Request) {
	p := page(r)
	v, total, err := s.d.Admin.ListDeviceAuthorizations(r.Context(), realmFrom(r), p)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	for i := range v {
		v[i].Device = notify.DescribeUserAgent(v[i].UserAgent)
	}
	writeJSON(w, http.StatusOK, list[service.DeviceAuthorizationView]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleCancelDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.CancelDeviceAuthorization(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	p := page(r)
	q := r.URL.Query()
	status := domain.UserStatus(q.Get("status"))
	switch status {
	case "", domain.UserActive, domain.UserInactive, domain.UserSuspended:
	default:
		writeErrorT(w, r, http.StatusBadRequest, "invalid_request", i18n.M("admin.error.user_status", "status must be active, inactive or suspended"))
		return
	}
	f := repository.UserSearch{
		Query: strings.TrimSpace(q.Get("q")), Status: status, GroupID: q.Get("group"), RoleID: q.Get("role"), Page: p,
	}
	if q.Get("locked") == "true" {
		f.LockedAt = s.now()
	}
	v, total, err := s.d.Admin.ListUsers(r.Context(), realmFrom(r), f)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.UserSummary]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleUserAttributeKeys(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.UserAttributeKeys(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.AttributeKey]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleInviteUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username  string                 `json:"username"`
		Email     string                 `json:"email"`
		Profile   map[string]interface{} `json:"profile"`
		GroupIDs  []string               `json:"group_ids"`
		RoleIDs   []string               `json:"role_ids"`
		SendEmail bool                   `json:"send_email"`
	}
	if !decode(w, r, &in) {
		return
	}
	res, err := s.d.Admin.InviteUser(r.Context(), adminFrom(r).actor, realmFrom(r), service.InviteUserInput{
		Username: in.Username, Email: in.Email, Profile: in.Profile, GroupIDs: in.GroupIDs, RoleIDs: in.RoleIDs, SendEmail: in.SendEmail,
	})
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetUser(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	for i := range v.TrustedDevices {
		v.TrustedDevices[i].Device = notify.DescribeUserAgent(v.TrustedDevices[i].UserAgent)
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username *string                `json:"username"`
		Email    *string                `json:"email"`
		Status   *string                `json:"status"`
		Profile  map[string]interface{} `json:"profile"`
		// EmailVerified: mark the address verified or not (B-13).
		EmailVerified *bool `json:"email_verified"`
	}
	if !decode(w, r, &in) {
		return
	}
	upd := service.UpdateUserInput{Username: in.Username, Email: in.Email, Profile: in.Profile, EmailVerified: in.EmailVerified}
	if in.Status != nil {
		st := domain.UserStatus(*in.Status)
		upd.Status = &st
	}
	v, err := s.d.Admin.UpdateUser(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), upd)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteUser(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetUserGroups(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupIDs []string `json:"group_ids"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.SetUserGroups(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.GroupIDs)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleSetUserRoles(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RoleIDs []string `json:"role_ids"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.SetUserRoles(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.RoleIDs)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// PATCH /users/{id}/required-actions: what the user must do at sign-in
// (update_password, configure_mfa, verify_email, complete_profile), as
// changes to what is required now.
func (s *Server) handleChangeRequiredActions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.ChangeRequiredActions(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.Add, in.Remove)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleResetUserMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if !decode(w, r, &in) {
		return
	}
	res, err := s.d.Admin.ResetUserMFA(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.Reason)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"methods_deleted": res.MethodsDeleted, "backup_codes_deleted": res.BackupCodesDeleted})
}

func (s *Server) handleUnlockUser(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.UnlockUser(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /users/{id}/deletion/cancel: the deletion the user asked for is
// taken back (409 not_scheduled when there is none).
func (s *Server) handleCancelUserDeletion(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.CancelUserDeletion(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleActivationLink(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SendEmail bool `json:"send_email"`
	}
	if !decode(w, r, &in) {
		return
	}
	res, err := s.d.Admin.ResendActivation(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.SendEmail)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleSendEmailVerification e-mails the user a link that confirms their
// address.
func (s *Server) handleSendEmailVerification(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.SendEmailVerification(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleResendEmail sends a failed (or waiting) e-mail of the user again.
func (s *Server) handleResendEmail(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ResendEmail(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), chi.URLParam(r, "emailID"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.RevokeUserSessions(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRevokeTrustedDevice: the next sign-in on that device asks for the
func (s *Server) handleRevokeTrustedDevice(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.RevokeTrustedDevice(r.Context(), adminFrom(r).actor, realmFrom(r),
		chi.URLParam(r, "id"), chi.URLParam(r, "deviceID")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeTrustedDevices(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.RevokeTrustedDevices(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type accessJSON struct {
	Name           *string   `json:"name"`
	Description    *string   `json:"description"`
	Active         *bool     `json:"active"`
	PermissionIDs  *[]string `json:"permission_ids"`
	ClientScopeIDs *[]string `json:"client_scope_ids"`
}

func (j accessJSON) input() service.AccessInput {
	return service.AccessInput{Name: j.Name, Description: j.Description, Active: j.Active,
		PermissionIDs: j.PermissionIDs, ClientScopeIDs: j.ClientScopeIDs}
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListRoles(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.AccessView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var in accessJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateRole(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	var in accessJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateRole(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteRole(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListGroups(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.AccessView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var in accessJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateGroup(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var in accessJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateGroup(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteGroup(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGroupMembers(w http.ResponseWriter, r *http.Request) {
	p := page(r)
	v, total, err := s.d.Admin.GroupMembers(r.Context(), realmFrom(r), chi.URLParam(r, "id"), p)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.UserSummary]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleListPermissions(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListPermissions(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.PermissionView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreatePermission(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Resource    string `json:"resource"`
		Action      string `json:"action"`
		Description string `json:"description"`
	}
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreatePermission(r.Context(), adminFrom(r).actor, realmFrom(r), service.CreatePermissionInput(in))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleDeletePermission(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeletePermission(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
