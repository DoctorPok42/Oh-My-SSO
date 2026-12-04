package adminapi

import (
	"testing"

	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
)

func TestWithLaunchURL(t *testing.T) {
	s := &Server{cfg: Config{PublicURL: "https://sso.example.test/"}}
	realm := &domain.Realm{Name: "acme"}
	v := s.withLaunchURL(realm, service.ClientView{SAML: &service.ClientSAMLView{EntityID: "https://sp.example.test/md?a=1&b", IdPInitiatedSSO: true}})
	require.Equal(t, "https://sso.example.test/r/acme/saml/idp-init?entity_id=https%3A%2F%2Fsp.example.test%2Fmd%3Fa%3D1%26b", v.SAML.IdPInitiatedURL)

	v = s.withLaunchURL(realm, service.ClientView{SAML: &service.ClientSAMLView{EntityID: "https://sp.example.test/md"}})
	require.Empty(t, v.SAML.IdPInitiatedURL, "not in the portal: no address to hand out")
	require.Nil(t, s.withLaunchURL(realm, service.ClientView{}).SAML, "an OIDC client")
}
