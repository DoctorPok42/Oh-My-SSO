package loginui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"sso.internal/sso/internal/core"
	"sso.internal/sso/internal/core/domain"
)

// The provider buttons go with the first step (form or tiles), not with a
// second factor or a required action.
func TestRenderLogin_Providers(t *testing.T) {
	pages, err := New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hidden := regexp.MustCompile(`id="providers"\s+hidden`)
	for mode, shown := range map[string]bool{"login": true, "pick": true, "stepup": false, "complete_profile": false} {
		w := httptest.NewRecorder()
		page := Login{Base: "/r/acme", Mode: mode, Providers: []Provider{{Alias: "entra", Name: "Entra <b>", Default: true}}}
		if mode == "complete_profile" {
			page.SetRequiredAction(&core.RequiredActionError{Action: domain.RequiredActionCompleteProfile})
		}
		pages.RenderLogin(w, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, page)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, `href="/r/acme/federation/entra/start?`) ||
			!strings.Contains(body, "Sign in with Entra &lt;b&gt;") {
			t.Fatalf("%s: no button in the page (status %d)", mode, w.Code)
		}
		if way := strings.Contains(body, `id="switch-account"`); way != !shown {
			t.Errorf("%s: a way out of somebody else's account = %v", mode, way)
		}
		if hidden.MatchString(body) == shown {
			t.Errorf("%s: buttons shown = %v, want %v", mode, !shown, shown)
		}
	}
}
