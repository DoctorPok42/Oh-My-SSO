package adminapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/core/service"
)

// identityProviderJSON: an external identity provider. Absent fields are
// unchanged; lists and maps replace the previous ones. client_secret ""
// removes the secret.
type identityProviderJSON struct {
	Alias             *string            `json:"alias"`
	Kind              *string            `json:"kind"`
	Name              *string            `json:"name"`
	Enabled           *bool              `json:"enabled"`
	IssuerURL         *string            `json:"issuer_url"`
	ClientID          *string            `json:"client_id"`
	ClientSecret      *string            `json:"client_secret"`
	Scopes            *[]string          `json:"scopes"`
	ClaimMapping      *map[string]string `json:"claim_mapping"`
	AutoProvisioning  *bool              `json:"auto_provisioning"`
	DefaultRoles      *[]string          `json:"default_roles"`
	DefaultGroups     *[]string          `json:"default_groups"`
	TrustEmail        *bool              `json:"trust_email"`
	LinkByEmail       *bool              `json:"link_by_email"`
	AllowedDomains    *[]string          `json:"allowed_domains"`
	AllowedTenants    *[]string          `json:"allowed_tenants"`
	RedirectByDefault *bool              `json:"redirect_by_default"`
	RemoveLinks       bool               `json:"remove_links"`
}

func (j identityProviderJSON) input() service.IdentityProviderInput {
	return service.IdentityProviderInput(j)
}

func (s *Server) handleListIdentityProviders(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListIdentityProviders(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.IdentityProviderView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateIdentityProvider(w http.ResponseWriter, r *http.Request) {
	var in identityProviderJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateIdentityProvider(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleGetIdentityProvider(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetIdentityProvider(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUpdateIdentityProvider(w http.ResponseWriter, r *http.Request) {
	var in identityProviderJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateIdentityProvider(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleUnlinkAccount removes the link of a user to an identity provider.
func (s *Server) handleUnlinkAccount(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.UnlinkAccount(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), chi.URLParam(r, "linkID")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteIdentityProvider(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteIdentityProvider(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
