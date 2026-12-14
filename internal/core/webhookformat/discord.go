package webhookformat

import (
	"strings"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// Discord refuses the whole message past 256 characters of title, 4096 of
// description, 1024 per field or 6000 in all.
const (
	discordMaxTitle = 120  // doubled at worst by the escapes
	discordMaxText  = 1000 // same
	discordMaxValue = 800
	discordMaxLine  = 300  // the value of a detail
	discordMaxLines = 1000 // all of them: one field
)

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordFooter struct {
	Text string `json:"text"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Footer      *discordFooter `json:"footer,omitempty"`
	Timestamp   string         `json:"timestamp"`
}

// discord is the body of "Execute Webhook": one embed, which pings nobody, from
// an author with the realm's picture if it has one.
func discord(m Message) any {
	e := discordEmbed{Title: discordEscape(clip(m.Title, discordMaxTitle)), Description: discordEscape(clip(m.Text, discordMaxText)),
		Color: 0x5865f2, Timestamp: m.Time.UTC().Format(time.RFC3339)}
	switch m.Level {
	case domain.AuditLogWarning, domain.AuditLogSuspicious:
		e.Color = 0xf0b232
	case domain.AuditLogError, domain.AuditLogCritical:
		e.Color = 0xda373c
	}
	if m.URL != "" {
		// Not the link of the title: Discord refuses the message when it does
		// not like the host (http://console:3000).
		e.Description = strings.TrimSpace(e.Description + "\n\n" + m.URL)
	}
	for _, f := range m.Fields {
		if f.Value == "" {
			continue
		}
		v := discordCode(f.Value, discordMaxValue)
		e.Fields = append(e.Fields, discordField{Name: f.Name, Value: v, Inline: len(v) <= 40})
	}
	if lines := lines(m.Details, discordMaxLines, discordLine); lines != "" {
		e.Fields = append(e.Fields, discordField{Name: m.DetailsTitle, Value: lines})
	}
	if m.Footer != "" {
		e.Footer = &discordFooter{Text: clip(m.Footer, discordMaxTitle)}
	}
	body := map[string]any{"embeds": []discordEmbed{e}, "allowed_mentions": map[string]any{"parse": []string{}}}
	if m.Image != "" {
		body["avatar_url"] = m.Image // the author's picture, instead of the webhook's own
	}
	return body
}

// discordCode shows s as code: no markdown, link or mention works in it.
func discordCode(s string, n int) string {
	return "`" + strings.ReplaceAll(clip(s, n), "`", "'") + "`"
}

func discordLine(d Field) string {
	return "**" + discordEscape(d.Name) + "** " + discordCode(d.Value, discordMaxLine)
}

var discordEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`,
	"[", `\[`, "]", `\]`, "<", `\<`, ">", `\>`, "#", `\#`).Replace
