package saml

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"sso.internal/sso/internal/adapters/oidc"
	"sso.internal/sso/internal/core/domain"
)

const (
	metadataFetchTimeout = 15 * time.Second
	metadataMaxBytes     = 1 << 20
)

// MetadataSource fetches the metadata of a service provider by URL and reads
// it: the periodic refresh (service.SAMLMetadataService) uses it.
type MetadataSource struct {
	client       *http.Client
	allowPrivate bool
}

// NewMetadataSource: allowPrivate lets the URL point at a private address
// (the operator's choice, as for back-channel logout); otherwise public
// addresses only, over https: a realm administrator sets the URL, and what
// comes back decides which certificates are trusted.
func NewMetadataSource(allowPrivate bool) *MetadataSource {
	return &MetadataSource{client: oidc.NewOutboundHTTPClient(metadataFetchTimeout, allowPrivate), allowPrivate: allowPrivate}
}

func (m *MetadataSource) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !m.allowPrivate)) {
		return nil, errors.New("fetch metadata: the URL must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch metadata: %w", err)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch metadata: HTTP %d (redirects are not followed)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, metadataMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetch metadata: %w", err)
	}
	if len(data) > metadataMaxBytes {
		return nil, errors.New("fetch metadata: the document is larger than 1 MiB")
	}
	return data, nil
}

func (m *MetadataSource) Parse(data []byte) (*domain.SPMetadata, error) {
	md, err := ParseSPMetadata(data)
	if err != nil {
		return nil, err
	}
	return &domain.SPMetadata{
		EntityID: md.EntityID, ACSURL: md.ACSURL, ACSEndpoints: md.ACSEndpoints, SLOURL: md.SLOURL,
		Certificates: md.Certificates, EncryptionCertificate: md.EncryptionCertificate,
	}, nil
}
