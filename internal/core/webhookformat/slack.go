package webhookformat

import (
	"strconv"
	"strings"
	"time"

	"sso.internal/sso/internal/core/domain"
)

// Slack (an Incoming Webhook of a Slack app) refuses a header past 150
// characters, a text past 3000, a field past 2000. The escapes make a text up
// to 5 times longer ("<" is "&lt;"): it is cut before.
const (
	slackMaxTitle = 150
	slackMaxText  = 500
	slackMaxValue = 350
	slackMaxLine  = 200
	slackMaxLines = 2800 // escaped
)

type slackText struct {
	Type string `json:"type"` // plain_text or mrkdwn
	Text string `json:"text"`
}

type slackBlock struct {
	Type     string         `json:"type"`
	Text     *slackText     `json:"text,omitempty"`
	Fields   []slackText    `json:"fields,omitempty"`
	Elements []slackElement `json:"elements,omitempty"`
}

// slackElement is a text or an image of a context block.
type slackElement struct {
	Type     string `json:"type"` // mrkdwn or image
	Text     string `json:"text,omitempty"`
	ImageURL string `json:"image_url,omitempty"`
	AltText  string `json:"alt_text,omitempty"`
}

// slack is one attachment, for its colour bar, holding the blocks. Escaped,
// a text cannot mention anyone (<!channel>) nor hide a link.
func slack(m Message) any {
	color := "#5865f2"
	switch m.Level {
	case domain.AuditLogWarning, domain.AuditLogSuspicious:
		color = "#f0b232"
	case domain.AuditLogError, domain.AuditLogCritical:
		color = "#da373c"
	}
	title := clip(m.Title, slackMaxTitle)
	blocks := []slackBlock{{Type: "header", Text: &slackText{Type: "plain_text", Text: title}}}
	if text := strings.TrimSpace(slackEscape(clip(m.Text, slackMaxText)) + "\n\n" + slackEscape(m.URL)); text != "" {
		blocks = append(blocks, slackBlock{Type: "section", Text: &slackText{Type: "mrkdwn", Text: text}})
	}
	var fields []slackText
	for _, f := range m.Fields {
		if f.Value != "" {
			fields = append(fields, slackText{Type: "mrkdwn", Text: "*" + slackEscape(f.Name) + "*\n" + slackCode(f.Value, slackMaxValue)})
		}
	}
	if len(fields) > 0 {
		blocks = append(blocks, slackBlock{Type: "section", Fields: fields[:min(len(fields), 10)]})
	}
	if l := lines(m.Details, slackMaxLines, slackLine); l != "" {
		blocks = append(blocks, slackBlock{Type: "section", Text: &slackText{Type: "mrkdwn", Text: "*" + slackEscape(m.DetailsTitle) + "*\n" + l}})
	}
	// The date in the reader's time zone; the fallback for old clients.
	when := "<!date^" + strconv.FormatInt(m.Time.Unix(), 10) + "^{date_short_pretty} {time}|" + m.Time.UTC().Format(time.RFC3339) + ">"
	if m.Footer != "" {
		when = slackEscape(clip(m.Footer, slackMaxTitle)) + " · " + when
	}
	context := []slackElement{{Type: "mrkdwn", Text: when}}
	if m.Image != "" {
		context = append([]slackElement{{Type: "image", ImageURL: m.Image, AltText: title}}, context...)
	}
	blocks = append(blocks, slackBlock{Type: "context", Elements: context})
	return map[string]any{
		"text":        slackEscape(title), // the notification
		"attachments": []map[string]any{{"color": color, "blocks": blocks}},
	}
}

// slackEscape: the three characters Slack reads as markup.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace

func slackCode(s string, n int) string {
	return "`" + slackEscape(strings.ReplaceAll(clip(s, n), "`", "'")) + "`"
}

func slackLine(d Field) string {
	return "*" + slackEscape(d.Name) + "* " + slackCode(d.Value, slackMaxLine)
}
