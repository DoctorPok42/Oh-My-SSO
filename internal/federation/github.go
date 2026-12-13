package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"sso.internal/sso/internal/core"
)

// githubClaims makes the claims of a GitHub user from its REST API: GitHub
// signs in with OAuth 2, without an ID token. The subject is the numeric id:
// the login can be renamed, then taken by somebody else.
func (c *Client) githubClaims(ctx context.Context, token string) (core.FederationClaims, error) {
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if err := c.githubGet(ctx, token, "/user", &user); err != nil {
		return nil, err
	}
	if user.ID == 0 {
		return nil, errors.New("github /user: no id")
	}
	claims := core.FederationClaims{"sub": strconv.FormatInt(user.ID, 10), "preferred_username": user.Login, "name": user.Name,
		"email": "", "email_verified": false}
	// Only the primary address, and only if GitHub verified it. The profile's
	// public address is not used: nothing says it is verified.
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := c.githubGet(ctx, token, "/user/emails", &emails); err != nil {
		// Not fatal: a linked account does not need its address (scope user:email).
		slog.WarnContext(ctx, "federation: github emails", "error", err)
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			claims["email"], claims["email_verified"] = e.Email, true
		}
	}
	return claims, nil
}

func (c *Client) githubGet(ctx context.Context, token, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.githubAPI+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("github %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github %s: status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("github %s: %w", path, err)
	}
	return nil
}
