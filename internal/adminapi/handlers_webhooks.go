package adminapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"sso.internal/sso/internal/core/service"
)

// webhookJSON: a webhook of the audit log. events replaces the list; empty:
// every action.
type webhookJSON struct {
	URL     *string   `json:"url"`
	Format  *string   `json:"format"`
	Events  *[]string `json:"events"`
	Enabled *bool     `json:"enabled"`
}

func (j webhookJSON) input() service.WebhookInput {
	return service.WebhookInput{URL: j.URL, Format: j.Format, Events: j.Events, Enabled: j.Enabled}
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ListWebhooks(r.Context(), realmFrom(r))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.WebhookView]{Items: items(v), Total: len(v), Limit: len(v)})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var in webhookJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.CreateWebhook(r.Context(), adminFrom(r).actor, realmFrom(r), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.GetWebhook(r.Context(), realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	var in webhookJSON
	if !decode(w, r, &in) {
		return
	}
	v, err := s.d.Admin.UpdateWebhook(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), in.input())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.d.Admin.DeleteWebhook(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRotateWebhookSecret answers with the new secret, shown once.
func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.RotateWebhookSecret(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	p := page(r)
	v, total, err := s.d.Admin.ListWebhookDeliveries(r.Context(), realmFrom(r), chi.URLParam(r, "id"), p)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[service.WebhookDeliveryView]{Items: items(v), Total: total, Offset: p.Offset, Limit: p.Limit})
}

func (s *Server) handleResendWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	v, err := s.d.Admin.ResendWebhookDelivery(r.Context(), adminFrom(r).actor, realmFrom(r), chi.URLParam(r, "id"), chi.URLParam(r, "deliveryID"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
