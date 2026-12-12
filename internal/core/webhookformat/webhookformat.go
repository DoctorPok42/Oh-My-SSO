// Package webhookformat writes the body of a webhook post in the format its
// endpoint reads: the audit log webhooks (service.WebhookService) and the
// administrator alerts (notify.AlertSender).
package webhookformat

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"sso.internal/sso/internal/core/domain"
)

// Message is what a chat shows of an entry or an alert. Its texts may come
// from anyone (the name typed at a failed sign-in): a format must not let
// them become links or mentions.
type Message struct {
	Title  string
	Text   string  // may be empty
	Fields []Field // in short, side by side; the ones without a value are left out
	// Details: the rest, a line each, under DetailsTitle.
	DetailsTitle string
	Details      []Field
	Footer       string // plain text; may be empty
	URL          string // where to look; may be empty
	Image        string // an https image of the realm (a logo); may be empty. The author's avatar in Discord, an image of the card in Slack and Teams
	Level        domain.AuditLogLevel
	Time         time.Time
}

// Field: Name is a text of ours, Value may be anyone's.
type Field struct{ Name, Value string }

// chats: how each format other than JSON writes a Message. To add one: its
// constant in domain, its function (a file of this package), and its name in the console
// (admin/src/lib/webhook-format.ts).
var chats = map[domain.WebhookFormat]func(Message) any{
	domain.WebhookFormatDiscord: discord,
	domain.WebhookFormatSlack:   slack,
	domain.WebhookFormatTeams:   teams,
}

// urls: what the address of a chat's webhook looks like. A format that is not
// here (JSON, Teams: its Workflows addresses vary) takes any address.
var urls = map[domain.WebhookFormat]struct {
	name string
	re   *regexp.Regexp
}{
	domain.WebhookFormatDiscord: {"Discord", regexp.MustCompile(`(?i)^https://([a-z]+\.)?discord(app)?\.com/api/(v\d+/)?webhooks/\d+/[^/?#]+`)},
	domain.WebhookFormatSlack:   {"Slack", regexp.MustCompile(`(?i)^https://hooks\.slack\.com/(services|triggers|workflows)/`)},
}

// URLProblem is "" when raw can be the address of a webhook in format f,
// otherwise the name of the chat it does not belong to.
func URLProblem(f domain.WebhookFormat, raw string) string {
	if u, ok := urls[f]; ok && !u.re.MatchString(raw) {
		return u.name
	}
	return ""
}

// Known reports whether f is a format of this version.
func Known(f domain.WebhookFormat) bool {
	return f == domain.WebhookFormatJSON || IsChat(f)
}

// IsChat reports whether f is written for a chat, which shows the Message and
// checks no signature.
func IsChat(f domain.WebhookFormat) bool {
	_, ok := chats[f]
	return ok
}

// Body is the post: payload as JSON, or m as the chat f wants it.
func Body(f domain.WebhookFormat, payload any, m Message) ([]byte, error) {
	chat, ok := chats[f]
	if !ok {
		return json.Marshal(payload)
	}
	// Without \u003c for each "<": the chats count the size of the body.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(chat(m)); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// lines writes each detail on its line, as many as fit in limit (UTF-16
// units), then "…".
func lines(details []Field, limit int, line func(Field) string) string {
	var out []string
	size := 0
	for _, d := range details {
		l := line(d)
		if size += len(utf16.Encode([]rune(l))) + 1; size > limit {
			out = append(out, "…")
			break
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// clip cuts s at n UTF-16 units, the characters the chats count.
func clip(s string, n int) string {
	units := 0
	for i, r := range s {
		if units += utf16.RuneLen(r); units > n-1 && len(s) > n {
			return s[:i] + "…"
		}
	}
	return s
}
