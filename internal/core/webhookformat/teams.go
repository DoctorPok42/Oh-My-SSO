package webhookformat

import (
	"strings"

	"sso.internal/sso/internal/core/domain"
)

// Microsoft Teams: an Adaptive Card, as a Workflows webhook ("When a Teams
// webhook request is received") and the former connectors take it. Teams
// takes up to 28 KB; the values are cut well before.
const (
	teamsMaxTitle = 200
	teamsMaxText  = 2000
	teamsMaxValue = 300
	teamsMaxFacts = 30
)

type teamsFact struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

// teams is a message holding one card. Teams reads a little markdown in the
// texts: teamsEscape keeps what people typed from making a link.
func teams(m Message) any {
	style := "accent"
	switch m.Level {
	case domain.AuditLogWarning, domain.AuditLogSuspicious:
		style = "warning"
	case domain.AuditLogError, domain.AuditLogCritical:
		style = "attention"
	}
	title := map[string]any{"type": "TextBlock", "text": teamsEscape(clip(m.Title, teamsMaxTitle)), "weight": "Bolder", "size": "Medium", "wrap": true}
	header := []map[string]any{title}
	if m.Image != "" { // the image to the left of the title
		header = []map[string]any{{"type": "ColumnSet", "columns": []map[string]any{
			{"type": "Column", "width": "auto", "items": []map[string]any{{"type": "Image", "url": m.Image, "size": "Small", "altText": m.Title}}},
			{"type": "Column", "width": "stretch", "verticalContentAlignment": "Center", "items": []map[string]any{title}},
		}}}
	}
	body := []map[string]any{{"type": "Container", "style": style, "bleed": true, "items": header}}
	if text := strings.TrimSpace(teamsEscape(clip(m.Text, teamsMaxText)) + "\n\n" + m.URL); text != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": text, "wrap": true})
	}
	if facts := teamsFacts(m.Fields); len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	if facts := teamsFacts(m.Details); len(facts) > 0 {
		body = append(body,
			map[string]any{"type": "TextBlock", "text": teamsEscape(m.DetailsTitle), "weight": "Bolder", "spacing": "Medium", "wrap": true},
			map[string]any{"type": "FactSet", "facts": facts})
	}
	// The date in the reader's time zone and language.
	at := m.Time.UTC().Format("2006-01-02T15:04:05Z")
	footer := "{{DATE(" + at + ", SHORT)}} {{TIME(" + at + ")}}"
	if m.Footer != "" {
		footer = teamsEscape(clip(m.Footer, teamsMaxTitle)) + " · " + footer
	}
	body = append(body, map[string]any{"type": "TextBlock", "text": footer, "isSubtle": true, "size": "Small", "wrap": true})
	card := map[string]any{
		"$schema": "https://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
		"msteams": map[string]any{"width": "Full"}, "body": body,
	}
	return map[string]any{"type": "message", "attachments": []map[string]any{{
		"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card,
	}}}
}

func teamsFacts(fields []Field) []teamsFact {
	var out []teamsFact
	for _, f := range fields {
		if f.Value == "" {
			continue
		}
		if len(out) == teamsMaxFacts {
			out = append(out, teamsFact{Title: "…", Value: "…"})
			break
		}
		out = append(out, teamsFact{Title: teamsEscape(f.Name), Value: teamsEscape(clip(f.Value, teamsMaxValue))})
	}
	return out
}

// teamsEscape breaks, with an invisible space, what Teams would read as a link
// ("[text](url)", or a plain address: "://") or as a date function of the card.
// Anyone can type a name at the sign-in page, and the card lands in a channel
// people trust. Emphasis is left: an identifier copied from the card stays whole.
var teamsEscape = strings.NewReplacer("](", "]\u200b(", "://", ":\u200b//", "{{", "{\u200b{").Replace
