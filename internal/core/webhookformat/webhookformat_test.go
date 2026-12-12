package webhookformat

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
)

type discordBody struct {
	Embeds []struct {
		Title, Description, Timestamp string
		Color                         int
		Footer                        struct{ Text string }
		Fields                        []struct{ Name, Value string }
	}
	AllowedMentions struct{ Parse []string } `json:"allowed_mentions"`
}

func discordOf(t *testing.T, m Message) discordBody {
	t.Helper()
	b, err := Body(domain.WebhookFormatDiscord, nil, m)
	require.NoError(t, err)
	var out discordBody
	require.NoError(t, json.Unmarshal(b, &out))
	require.Len(t, out.Embeds, 1)
	return out
}

func TestBody_JSONIsThePayload(t *testing.T) {
	b, err := Body(domain.WebhookFormatJSON, map[string]string{"type": "x"}, Message{Title: "ignored"})
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"x"}`, string(b))
	require.True(t, Known("json"))
	require.True(t, Known("discord"))
	require.True(t, Known("slack"))
	require.True(t, Known("teams"))
	require.False(t, Known("fax"))
	require.False(t, Known(""))
}

func TestDiscord(t *testing.T) {
	out := discordOf(t, Message{Title: "Sign-in failed", Level: domain.AuditLogError, URL: "https://admin.example.test",
		Time:   time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
		Fields: []Field{{"Actor", "alice"}, {"Target", ""}}, DetailsTitle: "Details", Details: []Field{{"Reason", "lost phone"}, {"Sessions", "2"}}, Footer: "mfa.reset"})
	e := out.Embeds[0]
	require.Equal(t, "Sign-in failed", e.Title)
	require.Equal(t, "https://admin.example.test", e.Description)
	require.Equal(t, "2026-12-11T10:00:00Z", e.Timestamp)
	require.Equal(t, 0xda373c, e.Color)
	require.Len(t, e.Fields, 2, "Discord refuses an empty field")
	require.Equal(t, "**Reason** `lost phone`\n**Sessions** `2`", e.Fields[1].Value)
	require.Equal(t, "mfa.reset", e.Footer.Text)
	require.Equal(t, "`alice`", e.Fields[0].Value)
}

// What someone typed on the sign-in page must not become a link or a ping.
func TestDiscord_UntrustedText(t *testing.T) {
	const evil = "` @everyone [reset](https://evil.example) `"
	out := discordOf(t, Message{Title: evil, Text: evil, Fields: []Field{{"Actor", evil}}})
	require.NotNil(t, out.AllowedMentions.Parse)
	require.Empty(t, out.AllowedMentions.Parse)
	e := out.Embeds[0]
	require.Equal(t, "`"+strings.ReplaceAll(evil, "`", "'")+"`", e.Fields[0].Value)
	require.Contains(t, e.Description, `\[reset\](`)
}

// Discord refuses the whole message when one of its limits is passed.
// Each chat refuses the whole message past its limits: Discord's are the
// tightest of the three, and Slack's sections and Teams' card stay small.
func TestChats_LongTexts(t *testing.T) {
	long := strings.Repeat("<&>", 5000)
	f := Field{"Details", long}
	for _, format := range []domain.WebhookFormat{domain.WebhookFormatSlack, domain.WebhookFormatTeams} {
		raw := bodyOf(t, format, Message{Title: long, Text: long, Fields: []Field{f, f, f}, DetailsTitle: "Details", Details: []Field{f, f, f, f, f, f, f, f, f, f}, Footer: long})
		require.Less(t, len(raw), 28_000, format)
		if format == domain.WebhookFormatSlack {
			var body struct {
				Attachments []struct {
					Blocks []struct {
						Text   struct{ Text string }
						Fields []struct{ Text string }
					}
				}
			}
			require.NoError(t, json.Unmarshal([]byte(raw), &body))
			for _, b := range body.Attachments[0].Blocks {
				require.LessOrEqual(t, len([]rune(b.Text.Text)), 3000)
				for _, x := range b.Fields {
					require.LessOrEqual(t, len([]rune(x.Text)), 2000)
				}
			}
			require.LessOrEqual(t, len([]rune(body.Attachments[0].Blocks[0].Text.Text)), 150)
		}
	}
}

func TestDiscord_Limits(t *testing.T) {
	for _, long := range []string{strings.Repeat("*", 9000), strings.Repeat("🔑", 9000)} {
		f := Field{"Details", long}
		e := discordOf(t, Message{Title: long, Text: long, Fields: []Field{f, f, f}, DetailsTitle: "Details", Details: []Field{f, f, f, f, f}, Footer: long}).Embeds[0]
		units := func(s string) int {
			n := 0
			for _, r := range s {
				n++
				if r > 0xffff {
					n++
				}
			}
			return n
		}
		total := units(e.Title) + units(e.Description) + units(e.Footer.Text)
		require.Len(t, e.Fields, 4)
		require.True(t, strings.HasSuffix(e.Fields[3].Value, "\n…"), "the lines that do not fit are told")
		require.LessOrEqual(t, units(e.Title), 256)
		require.LessOrEqual(t, units(e.Description), 4096)
		for _, got := range e.Fields {
			require.LessOrEqual(t, units(got.Value), 1024)
			total += units(got.Name) + units(got.Value)
		}
		require.LessOrEqual(t, total, 6000)
	}
}

func bodyOf(t *testing.T, f domain.WebhookFormat, m Message) string {
	t.Helper()
	b, err := Body(f, nil, m)
	require.NoError(t, err)
	return string(b)
}

func TestSlack(t *testing.T) {
	const evil = "<!channel> <https://evil.example|reset> & `x`"
	raw := bodyOf(t, domain.WebhookFormatSlack, Message{Title: "Sign-in failed", Level: domain.AuditLogWarning, Footer: "auth.login_failed",
		Time:   time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
		Fields: []Field{{"Actor", evil}, {"Target", ""}}, DetailsTitle: "Details", Details: []Field{{"Reason", "wrong password"}}})
	var body struct {
		Text        string
		Attachments []struct {
			Color  string
			Blocks []struct {
				Type     string
				Text     struct{ Type, Text string }
				Fields   []struct{ Text string }
				Elements []struct{ Text string }
			}
		}
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.Equal(t, "Sign-in failed", body.Text)
	a := body.Attachments[0]
	require.Equal(t, "#f0b232", a.Color)
	require.Equal(t, []string{"header", "section", "section", "context"}, []string{a.Blocks[0].Type, a.Blocks[1].Type, a.Blocks[2].Type, a.Blocks[3].Type})
	require.Equal(t, "plain_text", a.Blocks[0].Text.Type)
	require.Len(t, a.Blocks[1].Fields, 1, "an empty field is left out")
	require.Equal(t, "*Actor*\n`&lt;!channel&gt; &lt;https://evil.example|reset&gt; &amp; 'x'`", a.Blocks[1].Fields[0].Text)
	require.Equal(t, "*Details*\n*Reason* `wrong password`", a.Blocks[2].Text.Text)
	require.Equal(t, "auth.login_failed · <!date^1796983200^{date_short_pretty} {time}|2026-12-11T10:00:00Z>", a.Blocks[3].Elements[0].Text)
	require.NotContains(t, raw, "<!channel>")
}

func TestTeams(t *testing.T) {
	raw := bodyOf(t, domain.WebhookFormatTeams, Message{Title: "Purge failed", Text: "[reset](https://evil.example) {{DATE(x)}}", URL: "https://admin.example.test",
		Level: domain.AuditLogError, Time: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
		Fields: []Field{{"Realm", "acme"}, {"Detail", ""}}, DetailsTitle: "Details", Details: []Field{{"Name", "invoice_approve"}}})
	var body struct {
		Type        string
		Attachments []struct {
			ContentType string
			Content     struct {
				Type, Version string
				Body          []map[string]any
			}
		}
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.Equal(t, "message", body.Type)
	c := body.Attachments[0]
	require.Equal(t, "application/vnd.microsoft.card.adaptive", c.ContentType)
	require.Equal(t, "AdaptiveCard", c.Content.Type)
	b := c.Content.Body
	require.Equal(t, "attention", b[0]["style"])
	require.Equal(t, "[reset]\u200b(https:\u200b//evil.example) {\u200b{DATE(x)}}\n\nhttps://admin.example.test", b[1]["text"], "no link with a text of its own")
	require.Equal(t, []any{map[string]any{"title": "Realm", "value": "acme"}}, b[2]["facts"])
	require.Equal(t, []any{map[string]any{"title": "Name", "value": "invoice_approve"}}, b[4]["facts"], "an identifier stays whole")
	require.Equal(t, "{{DATE(2026-12-11T10:00:00Z, SHORT)}} {{TIME(2026-12-11T10:00:00Z)}}", b[5]["text"])

	many := make([]Field, 40)
	for i := range many {
		many[i] = Field{"k", "v"}
	}
	require.Equal(t, teamsMaxFacts+1, len(teamsFacts(many)), "the facts that do not fit are told")
}

// The image of the realm shows in each chat, and is left out when there is none.
func TestChats_Image(t *testing.T) {
	const img = "https://acme.example/logo.png"
	m := Message{Title: "Signed in", Time: time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)}
	for _, format := range []domain.WebhookFormat{domain.WebhookFormatDiscord, domain.WebhookFormatSlack, domain.WebhookFormatTeams} {
		require.NotContains(t, bodyOf(t, format, m), "logo.png", format)
		m.Image = img
		require.Contains(t, bodyOf(t, format, m), img, format)
		m.Image = ""
	}
	m.Image = img
	require.Contains(t, bodyOf(t, domain.WebhookFormatDiscord, m), `"avatar_url":"`+img+`"`)
	require.Contains(t, bodyOf(t, domain.WebhookFormatSlack, m), `"type":"image","image_url":"`+img+`"`)
	require.Contains(t, bodyOf(t, domain.WebhookFormatTeams, m), `"type":"Image","url":"`+img+`"`)
}
