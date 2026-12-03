package saml

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // rsa-oaep-mgf1p is defined with SHA-1
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

func TestEncryptAssertion(t *testing.T) {
	idp, sp, other := validSPKey(t, false), validSPKey(t, false), validSPKey(t, false)

	// A signed assertion, as assertionResponse makes it.
	assertion := etree.NewElement("saml:Assertion")
	assertion.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	assertion.CreateAttr("ID", "_a1")
	assertion.CreateElement("saml:Issuer").SetText("https://idp.example.test")
	sc := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore{PrivateKey: idp.key, Certificate: [][]byte{idp.cert.Raw}})
	sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := sc.SignEnveloped(assertion)
	require.NoError(t, err)

	enc, err := encryptAssertion(signed, sp.pem)
	require.NoError(t, err)
	require.Equal(t, "EncryptedAssertion", enc.Tag)
	data := enc.FindElement("./EncryptedData")
	require.NotNil(t, data)
	require.Equal(t, algAES256GCM, data.FindElement("./EncryptionMethod").SelectAttrValue("Algorithm", ""))
	require.NotContains(t, docString(t, enc), "idp.example.test", "the assertion is not readable")

	// The service provider: unwrap the key with its RSA key, AES-GCM with
	// the standard library (not our own Decrypt), then check the signature.
	ek := data.FindElement("./KeyInfo/EncryptedKey/CipherData/CipherValue")
	require.NotNil(t, ek)
	wrapped, err := base64.StdEncoding.DecodeString(ek.Text())
	require.NoError(t, err)
	key, err := rsa.DecryptOAEP(sha1.New(), nil, sp.key.(*rsa.PrivateKey), wrapped, nil)
	require.NoError(t, err)
	require.Len(t, key, 32)
	raw, err := base64.StdEncoding.DecodeString(data.FindElement("./CipherData/CipherValue").Text())
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	plain, err := aead.Open(nil, raw[:12], raw[12:], nil)
	require.NoError(t, err, "IV || ciphertext || tag, as XML Encryption 1.1 says")

	viaDecrypt, err := aes256GCM{}.Decrypt(sp.key, data)
	require.NoError(t, err)
	require.Equal(t, plain, viaDecrypt)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(plain))
	vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{idp.cert}})
	got, err := vc.Validate(doc.Root())
	require.NoError(t, err, "the signature survives encryption")
	require.Equal(t, "_a1", got.SelectAttrValue("ID", ""))

	_, err = aes256GCM{}.Decrypt(other.key, data)
	require.Error(t, err, "another key cannot read it")

	_, err = encryptAssertion(signed, "not a certificate")
	require.Error(t, err, "never a fallback to a clear assertion")
	_, err = encryptAssertion(signed, validSPKey(t, true).pem)
	require.Error(t, err, "EC keys cannot receive an RSA-OAEP key")
}

func docString(t *testing.T, el *etree.Element) string {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	s, err := doc.WriteToString()
	require.NoError(t, err)
	return strings.TrimSpace(s)
}
