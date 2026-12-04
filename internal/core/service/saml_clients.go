package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sso.internal/sso/internal/i18n"
	"strings"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
)

const (
	maxEntityIDLength = 1024
	// maxACSEndpoints bounds what one provider may register; metadata
	// rarely lists more than a handful.
	maxACSEndpoints = 32
)

// SAMLClientInput is what an admin provides to create a SAML client.
type SAMLClientInput struct {
	RealmID string
	Name    string
	// EntityID of the service provider (its unique name, usually a URL).
	EntityID string
	// ACSURL receives the assertions (HTTP-POST binding) when the
	// AuthnRequest names no ACS. A request may name this URL or one of
	// ACSEndpoints (by URL or index); any other one is refused.
	ACSURL       string
	ACSEndpoints []domain.ACSEndpoint
	// SLOURL receives logout messages (HTTP-Redirect binding). Optional: a
	// client without it is not told when the user logs out elsewhere.
	SLOURL string
	// NameIDFormat: a URI, or a short name (persistent, transient, email,
	// unspecified). Empty: persistent.
	NameIDFormat string
	Certificates []domain.ClientCertificate
	// EncryptionCertificate: PEM or base64 DER certificate (RSA) of the
	// provider's encryption key. Empty: assertions are not encrypted.
	EncryptionCertificate string
	// WantResponseSigned also signs the <Response> (the <Assertion> inside
	// is always signed).
	WantResponseSigned bool
	// Pairwise gives this client its own NameID for each user (persistent
	// format), so that two clients cannot correlate their users.
	Pairwise bool
	// Scopes: names of ClientScopes (protocol saml2 or both) whose claim
	// mappers produce the SAML attributes.
	Scopes      []string
	AllowRoles  []string
	AllowGroups []string
	// AttributeMappings renames attributes ({"mail": "email"}).
	AttributeMappings map[string]string
	GrantedBy         string // "cli:alice"
	RequireConsent    bool
	// MetadataURL: where the provider's metadata is fetched again
	// periodically ("": never). ManualReview keeps what a refresh finds
	// until an administrator applies it, instead of applying it.
	MetadataURL  string
	ManualReview bool
}

// SAMLClientService creates and maintains SAML clients.
type SAMLClientService struct {
	clients repository.ClientRepository
	scopes  repository.ClientScopeRepository
	// grants resolves role and group names exactly like OIDC clients do.
	grants *OIDCClientService
}

func NewSAMLClientService(clients repository.ClientRepository, scopes repository.ClientScopeRepository,
	roles repository.RoleRepository, groups repository.GroupRepository) *SAMLClientService {
	return &SAMLClientService{
		clients: clients,
		scopes:  scopes,
		grants:  NewOIDCClientService(clients, scopes, roles, groups),
	}
}

// Create validates the input, creates the client and its grants.
func (s *SAMLClientService) Create(ctx context.Context, in SAMLClientInput) (*domain.ClientApp, error) {
	cfg, err := NormalizeSAMLClient(in)
	if err != nil {
		return nil, err
	}
	if _, err := s.clients.GetByRealmAndEntityID(ctx, in.RealmID, cfg.EntityID); err == nil {
		return nil, fmt.Errorf("%w: entity_id %q already exists in this realm", ErrInvalidClientConfig, cfg.EntityID)
	} else if !errors.Is(err, repository.ErrNotFound) {
		return nil, err
	}

	// Resolve every name BEFORE writing anything (same rule as OIDC).
	scopeIDs, err := s.resolveSAMLScopes(ctx, in.RealmID, in.Scopes)
	if err != nil {
		return nil, err
	}
	roleIDs, err := s.grants.resolveRoles(ctx, in.RealmID, in.AllowRoles)
	if err != nil {
		return nil, err
	}
	groupIDs, err := s.grants.resolveGroups(ctx, in.RealmID, in.AllowGroups)
	if err != nil {
		return nil, err
	}

	app, err := s.clients.Create(ctx, repository.CreateClientAppParams{
		RealmID:  in.RealmID,
		Name:     cfg.Name,
		Protocol: domain.ClientAppProtocolSAML2,
	})
	if err != nil {
		return nil, fmt.Errorf("create client: %w", err)
	}
	subjectType := domain.ClientAppSubjectPublic
	if in.Pairwise {
		subjectType = domain.ClientAppSubjectPairwise
	}
	assertionSigned := true
	upd := repository.UpdateClientAppParams{
		EntityID:              &cfg.EntityID,
		ACSURL:                &cfg.ACSURL,
		ACSEndpoints:          cfg.ACSEndpoints,
		SLOURL:                &cfg.SLOURL,
		NameIDFormat:          &cfg.NameIDFormat,
		ClientCertificates:    certificateMaps(cfg.Certificates),
		EncryptionCertificate: &cfg.EncryptionCertificate,
		WantAssertionSigned:   &assertionSigned,
		WantResponseSigned:    &in.WantResponseSigned,
		SubjectType:           &subjectType,
		AttributeMappings:     cfg.AttributeMappings,
		RequireConsent:        &in.RequireConsent,
	}
	if in.MetadataURL != "" {
		autoApply := !in.ManualReview
		upd.MetadataURL, upd.MetadataAutoApply = &in.MetadataURL, &autoApply
	}
	if app, err = s.clients.Update(ctx, app.ID, upd); err != nil {
		return nil, fmt.Errorf("configure client: %w", err)
	}
	for _, id := range scopeIDs {
		if err := s.clients.MapScope(ctx, app.ID, id); err != nil {
			return nil, fmt.Errorf("map scope: %w", err)
		}
	}
	for _, id := range roleIDs {
		if err := s.clients.GrantRole(ctx, app.ID, id, in.GrantedBy); err != nil {
			return nil, fmt.Errorf("grant role: %w", err)
		}
	}
	for _, id := range groupIDs {
		if err := s.clients.GrantGroup(ctx, app.ID, id, in.GrantedBy); err != nil {
			return nil, fmt.Errorf("grant group: %w", err)
		}
	}
	return app, nil
}

// List returns the SAML clients of a realm (deleted ones excluded).
func (s *SAMLClientService) List(ctx context.Context, realmID string) ([]*domain.ClientApp, error) {
	all, err := s.clients.ListByRealm(ctx, realmID)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.ClientApp, 0, len(all))
	for _, c := range all {
		if c.Protocol == domain.ClientAppProtocolSAML2 && !c.IsDeleted() {
			out = append(out, c)
		}
	}
	return out, nil
}

// AddCertificate registers one more certificate of a service provider:
// the first half of a rotation without downtime. Give it a NotBefore when
// the service provider will start using it, and the old one a NotAfter
// (RemoveCertificate, or AddCertificate again with the dates you want).
// Adding a certificate that is already there updates its dates.
func (s *SAMLClientService) AddCertificate(ctx context.Context, realmID, entityID string, cert domain.ClientCertificate) (*domain.ClientApp, error) {
	app, err := s.lookup(ctx, realmID, entityID)
	if err != nil {
		return nil, err
	}
	norm, fp, err := NormalizeClientCertificate(cert)
	if err != nil {
		return nil, err
	}
	current, err := app.Certificates()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientConfig, err)
	}
	next := make([]domain.ClientCertificate, 0, len(current)+1)
	for _, c := range current {
		if f, err := CertificateFingerprint(c.PEM); err == nil && f == fp {
			continue // replaced below
		}
		next = append(next, c)
	}
	next = append(next, norm)
	return s.clients.Update(ctx, app.ID, repository.UpdateClientAppParams{ClientCertificates: certificateMaps(next)})
}

// RemoveCertificate removes the certificate whose SHA-256 fingerprint (hex,
// colons allowed) starts with fingerprint. At least 8 hex digits are needed,
// and the prefix must match exactly one certificate.
func (s *SAMLClientService) RemoveCertificate(ctx context.Context, realmID, entityID, fingerprint string) (*domain.ClientApp, error) {
	app, err := s.lookup(ctx, realmID, entityID)
	if err != nil {
		return nil, err
	}
	prefix := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fingerprint), ":", ""))
	if len(prefix) < 8 {
		return nil, fmt.Errorf("%w: give at least 8 hex digits of the SHA-256 fingerprint", ErrInvalidClientConfig)
	}
	current, err := app.Certificates()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidClientConfig, err)
	}
	next := make([]domain.ClientCertificate, 0, len(current))
	matches := 0
	for _, c := range current {
		if f, err := CertificateFingerprint(c.PEM); err == nil && strings.HasPrefix(f, prefix) {
			matches++
			continue
		}
		next = append(next, c)
	}
	switch matches {
	case 0:
		return nil, fmt.Errorf("%w: no certificate with fingerprint %s", ErrInvalidClientConfig, fingerprint)
	case 1:
	default:
		return nil, fmt.Errorf("%w: %d certificates match %s, give more digits", ErrInvalidClientConfig, matches, fingerprint)
	}
	return s.clients.Update(ctx, app.ID, repository.UpdateClientAppParams{ClientCertificates: certificateMaps(next)})
}

func (s *SAMLClientService) lookup(ctx context.Context, realmID, entityID string) (*domain.ClientApp, error) {
	app, err := s.clients.GetByRealmAndEntityID(ctx, realmID, entityID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, fmt.Errorf("%w: unknown entity_id %q", ErrInvalidClientConfig, entityID)
	}
	if err != nil {
		return nil, err
	}
	if app.Protocol != domain.ClientAppProtocolSAML2 || app.IsDeleted() {
		return nil, fmt.Errorf("%w: unknown entity_id %q", ErrInvalidClientConfig, entityID)
	}
	return app, nil
}

func (s *SAMLClientService) resolveSAMLScopes(ctx context.Context, realmID string, names []string) ([]string, error) {
	ids := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		cs, err := s.scopes.GetByRealmAndName(ctx, realmID, n)
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown client scope %q", ErrInvalidClientConfig, n)
		}
		if err != nil {
			return nil, err
		}
		if cs.Protocol != domain.ClientScopeProtocolSAML2 && cs.Protocol != domain.ClientScopeProtocolBoth {
			return nil, fmt.Errorf("%w: client scope %q is for protocol %q, not saml2", ErrInvalidClientConfig, n, cs.Protocol)
		}
		if !slices.Contains(ids, cs.ID) {
			ids = append(ids, cs.ID)
		}
	}
	return ids, nil
}

// NormalizedSAMLClient is the validated form of SAMLClientInput.
type NormalizedSAMLClient struct {
	Name                  string
	EntityID              string
	ACSURL                string
	ACSEndpoints          []domain.ACSEndpoint // sorted by index, never nil
	SLOURL                string
	NameIDFormat          string
	Certificates          []domain.ClientCertificate
	EncryptionCertificate string // PEM; "": none
	AttributeMappings     map[string]interface{}
}

// NormalizeSAMLClient checks an input without touching the database.
func NormalizeSAMLClient(in SAMLClientInput) (*NormalizedSAMLClient, error) {
	bad := func(t i18n.Text) error {
		return newTextError(ErrInvalidClientConfig, t)
	}
	out := &NormalizedSAMLClient{
		Name:     strings.TrimSpace(in.Name),
		EntityID: strings.TrimSpace(in.EntityID),
	}
	if out.EntityID == "" || len(out.EntityID) > maxEntityIDLength || strings.ContainsAny(out.EntityID, " \t\r\n") {
		return nil, bad(i18n.M("admin.error.entity_id_bad", "entity_id is required, without spaces, at most {max} characters", "max", maxEntityIDLength))
	}
	if out.Name == "" {
		out.Name = out.EntityID
	}

	var err error
	if out.ACSURL, err = validateSAMLEndpoint(in.ACSURL); err != nil {
		return nil, bad(i18n.M("admin.error.acs_bad", "ACS URL \"{url}\": {error}", "url", in.ACSURL, "error", err))
	}
	if out.ACSEndpoints, err = normalizeACSEndpoints(in.ACSEndpoints); err != nil {
		return nil, err
	}
	if in.SLOURL != "" {
		if out.SLOURL, err = validateSAMLEndpoint(in.SLOURL); err != nil {
			return nil, bad(i18n.M("admin.error.slo_bad", "SLO URL \"{url}\": {error}", "url", in.SLOURL, "error", err))
		}
	}

	if out.NameIDFormat, err = NormalizeNameIDFormat(in.NameIDFormat); err != nil {
		return nil, bad(i18n.M("admin.error.client_detail", "{detail}", "detail", err))
	}
	if in.Pairwise && out.NameIDFormat != domain.NameIDFormatPersistent && out.NameIDFormat != domain.NameIDFormatUnspecified {
		return nil, bad(i18n.M("admin.error.pairwise_nameid", "pairwise only makes sense with the persistent NameID format"))
	}

	seen := map[string]bool{}
	for _, c := range in.Certificates {
		norm, fp, err := NormalizeClientCertificate(c)
		if err != nil {
			return nil, err
		}
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out.Certificates = append(out.Certificates, norm)
	}

	if out.EncryptionCertificate, err = normalizeEncryptionCertificate(in.EncryptionCertificate); err != nil {
		return nil, err
	}

	out.AttributeMappings = map[string]interface{}{}
	for from, to := range in.AttributeMappings {
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if from == "" || to == "" {
			return nil, bad(i18n.M("admin.error.attr_mapping", "attribute mapping \"{from}\" -> \"{to}\": both names are required", "from", from, "to", to))
		}
		out.AttributeMappings[from] = to
	}
	return out, nil
}

// normalizeACSEndpoints checks the indexed ACS endpoints: an index is the
// xs:unsignedShort of the provider's metadata, unique among them.
func normalizeACSEndpoints(in []domain.ACSEndpoint) ([]domain.ACSEndpoint, error) {
	bad := func(t i18n.Text) error { return newTextError(ErrInvalidClientConfig, t) }
	if len(in) > maxACSEndpoints {
		return nil, bad(i18n.M("admin.error.acs_endpoints_count", "at most {max} indexed ACS endpoints", "max", maxACSEndpoints))
	}
	out := make([]domain.ACSEndpoint, 0, len(in))
	seen := map[int]bool{}
	for _, e := range in {
		if e.Index < 0 { // the console's way to send an empty or non-numeric index
			return nil, bad(i18n.M("admin.error.acs_index_missing", "ACS index missing or invalid"))
		}
		if e.Index > 65535 || seen[e.Index] {
			return nil, bad(i18n.M("admin.error.acs_index_bad", "ACS index {index}: must be unique, between 0 and 65535", "index", e.Index))
		}
		seen[e.Index] = true
		u, err := validateSAMLEndpoint(e.URL)
		if err != nil {
			return nil, bad(i18n.M("admin.error.acs_bad", "ACS URL \"{url}\": {error}", "url", e.URL, "error", err))
		}
		out = append(out, domain.ACSEndpoint{Index: e.Index, URL: u})
	}
	slices.SortFunc(out, func(x, y domain.ACSEndpoint) int { return x.Index - y.Index })
	return out, nil
}

// normalizeEncryptionCertificate returns the certificate as PEM, "" for
// none. XML Encryption key transport (RSA-OAEP) needs an RSA key.
func normalizeEncryptionCertificate(text string) (string, error) {
	if strings.TrimSpace(text) == "" {
		return "", nil
	}
	cert, err := ParseCertificate(text)
	if err != nil {
		return "", newTextError(ErrInvalidClientConfig, i18n.M("admin.error.encryption_cert_detail", "encryption certificate: {detail}", "detail", err))
	}
	if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
		return "", newTextError(ErrInvalidClientConfig, i18n.M("admin.error.encryption_cert_key_type", "encryption certificate: only RSA keys are supported"))
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
}

// NormalizeNameIDFormat accepts a URI or a short name.
func NormalizeNameIDFormat(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "persistent", strings.ToLower(domain.NameIDFormatPersistent):
		return domain.NameIDFormatPersistent, nil
	case "transient", strings.ToLower(domain.NameIDFormatTransient):
		return domain.NameIDFormatTransient, nil
	case "email", "emailaddress", strings.ToLower(domain.NameIDFormatEmail):
		return domain.NameIDFormatEmail, nil
	case "unspecified", strings.ToLower(domain.NameIDFormatUnspecified):
		return domain.NameIDFormatUnspecified, nil
	default:
		return "", fmt.Errorf("NameID format %q is not supported (persistent, transient, email, unspecified)", v)
	}
}

// validateSAMLEndpoint: an absolute https URL (http only on loopback, for
// development), no fragment, no user info, no script scheme. The ACS URL is
// where the browser POSTs the assertion: a "javascript:" value would be XSS
// (CVE-2023-45683 in crewjam/saml was exactly that).
func validateSAMLEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if !u.IsAbs() || u.Host == "" {
		return "", errors.New("must be an absolute URL")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("must not contain a fragment")
	}
	if u.User != nil {
		return "", errors.New("must not contain user info")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", errors.New("http is only allowed for localhost / loopback addresses")
		}
	default:
		return "", fmt.Errorf("scheme %q is not allowed (https only)", u.Scheme)
	}
	return raw, nil
}

// NormalizeClientCertificate parses a certificate given as PEM or as bare
// base64 DER (the form found in SAML metadata), and returns it as PEM with
// its SHA-256 fingerprint (lowercase hex).
func NormalizeClientCertificate(c domain.ClientCertificate) (domain.ClientCertificate, string, error) {
	bad := func(t i18n.Text) error {
		return newTextError(ErrInvalidClientConfig, t)
	}
	cert, err := ParseCertificate(c.PEM)
	if err != nil {
		return domain.ClientCertificate{}, "", bad(i18n.M("admin.error.cert_detail", "certificate: {detail}", "detail", err))
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return domain.ClientCertificate{}, "", bad(i18n.M("admin.error.cert_key_type", "certificate: only RSA and EC keys are supported"))
	}
	if !c.NotBefore.IsZero() && !c.NotAfter.IsZero() && !c.NotBefore.Before(c.NotAfter) {
		return domain.ClientCertificate{}, "", bad(i18n.M("admin.error.cert_validity", "certificate: not_before must be before not_after"))
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	sum := sha256.Sum256(cert.Raw)
	return domain.ClientCertificate{PEM: pemText, NotBefore: c.NotBefore, NotAfter: c.NotAfter}, hex.EncodeToString(sum[:]), nil
}

// ParseCertificate reads one X.509 certificate, PEM or base64 DER.
func ParseCertificate(text string) (*x509.Certificate, error) {
	text = strings.TrimSpace(text)
	var der []byte
	if block, _ := pem.Decode([]byte(text)); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block %q is not a CERTIFICATE", block.Type)
		}
		der = block.Bytes
	} else {
		compact := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, text)
		var err error
		if der, err = base64.StdEncoding.DecodeString(compact); err != nil {
			return nil, errors.New("neither PEM nor base64 DER")
		}
	}
	return x509.ParseCertificate(der)
}

// CertificateFingerprint is the SHA-256 of the DER bytes, lowercase hex.
func CertificateFingerprint(text string) (string, error) {
	cert, err := ParseCertificate(text)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func certificateMaps(certs []domain.ClientCertificate) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(certs)) // [] not null: "no certificate"
	for _, c := range certs {
		out = append(out, c.ToMap())
	}
	return out
}
