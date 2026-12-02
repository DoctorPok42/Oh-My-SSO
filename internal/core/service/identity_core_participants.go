package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

// participantType is the record of a client of that protocol.
func participantType(p domain.ClientAppProtocol) domain.TokenType {
	if p == domain.ClientAppProtocolOIDC {
		return domain.TokenOIDCSession
	}
	return domain.TokenSAMLSession
}

func (s *IdentityCoreService) RegisterSessionParticipant(ctx context.Context, p core.SessionParticipant) (*domain.Token, error) {
	if p.SessionID == "" || p.ClientRef == "" || p.Subject == "" {
		return nil, fmt.Errorf("register session participant: session, client and subject are required")
	}
	sess, err := s.sessions.GetActive(ctx, p.SessionID)
	if err != nil {
		return nil, err
	}
	client, err := s.clients.GetByID(ctx, p.ClientRef)
	if err != nil {
		return nil, fmt.Errorf("register session participant: load client: %w", err)
	}
	if client.RealmID != sess.RealmID || client.IsDeleted() || client.Status != domain.ClientAppActive {
		return nil, core.ErrClientNotFound
	}
	typ := participantType(client.Protocol)

	toks, err := s.tokens.ListBySession(ctx, sess.ID)
	if err != nil {
		return nil, fmt.Errorf("register session participant: list tokens: %w", err)
	}
	now := s.now()
	for _, t := range toks {
		if t.Type != typ || t.Revoked || t.ClientRefID != client.ID || !t.ExpiresAt.After(now) {
			continue
		}
		if t.SubjectFormat != p.SubjectFormat {
			continue // the client's configuration changed: a new record
		}
		// A transient NameID is random (SAML Core §8.3.8): keep the first one
		// for the whole session. Any other format must give the same value.
		if p.SubjectFormat == domain.NameIDFormatTransient || t.Subject == p.Subject {
			return t, nil
		}
	}

	return s.tokens.Create(ctx, repository.CreateTokenParams{
		SessionID:   sess.ID,
		ClientRefID: client.ID,
		Type:        typ,
		// SAML: the SessionIndex the client will know. Random and
		// unguessable: it is part of what identifies a session in a
		// LogoutRequest. OIDC: not shown to anyone (the client knows the
		// session by its "sid").
		JTI:           "_" + rand.Text(),
		ExpiresAt:     sess.ExpiresAt,
		Subject:       p.Subject,
		SubjectFormat: p.SubjectFormat,
	})
}

func (s *IdentityCoreService) SessionParticipants(ctx context.Context, sessionID string) ([]*domain.Token, error) {
	toks, err := s.tokens.ListBySession(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("session participants: %w", err)
	}
	out := make([]*domain.Token, 0, len(toks))
	for _, t := range toks {
		if (t.Type == domain.TokenSAMLSession || t.Type == domain.TokenOIDCSession) && !t.Revoked {
			out = append(out, t)
		}
	}
	slices.SortStableFunc(out, func(a, b *domain.Token) int { return a.IssuedAt.Compare(b.IssuedAt) })
	return out, nil
}
