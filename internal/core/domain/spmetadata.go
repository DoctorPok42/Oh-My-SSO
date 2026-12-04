package domain

// SPMetadata is what the refresh needs from the metadata of a service
// provider (the SAML adapter reads the XML).
type SPMetadata struct {
	EntityID     string
	ACSURL       string
	ACSEndpoints []ACSEndpoint
	SLOURL       string
	// Certificates: base64 DER (as in the XML) or PEM, signing keys.
	Certificates          []string
	EncryptionCertificate string
}
