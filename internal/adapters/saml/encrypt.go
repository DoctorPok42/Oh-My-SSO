package saml

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

// Assertion encryption (SAML Core §2.3.4, XML Encryption 1.1).

const algAES256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

// encryptAssertion wraps a signed <Assertion> in an <EncryptedAssertion>
// for the service provider's certificate: AES-256-GCM for the assertion,
// RSA-OAEP for its key. An unreadable certificate is an error, never a
// fallback to a clear assertion.
func encryptAssertion(assertion *etree.Element, certPEM string) (*etree.Element, error) {
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("encryption_certificate: %w", err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(assertion)
	plaintext, err := doc.WriteToBytes()
	if err != nil {
		return nil, err
	}

	enc := xmlenc.OAEP()
	enc.BlockCipher = aes256GCM{}
	// rsa-oaep-mgf1p fixes MGF1 to SHA-1 and Go's OAEP uses one hash for
	// both: SHA-1 here keeps the two equal, as decrypting stacks expect.
	enc.DigestMethod = xmlenc.SHA1
	data, err := enc.Encrypt(cert, plaintext, nil)
	if err != nil {
		return nil, err
	}
	out := etree.NewElement("saml:EncryptedAssertion")
	out.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	out.AddChild(data)
	return out, nil
}

// aes256GCM is an xmlenc.BlockCipher. crewjam/saml's own xmlenc.GCM
// (v0.5.1) cannot encrypt: its nonce stays nil and it seals zeros.
type aes256GCM struct{}

// Registered so that xmlenc.Decrypt (a crewjam service provider, as in the
// integration tests) reads what we send. The IdP itself decrypts nothing.
func init() { xmlenc.RegisterDecrypter(aes256GCM{}) }

func (aes256GCM) KeySize() int      { return 32 }
func (aes256GCM) Algorithm() string { return algAES256GCM }

// Encrypt returns an <EncryptedData> whose CipherValue is
// IV || ciphertext || tag (XML Encryption 1.1 §5.2.4).
func (aes256GCM) Encrypt(key any, plaintext []byte, _ []byte) (*etree.Element, error) {
	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	el := etree.NewElement("xenc:EncryptedData")
	el.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	el.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
	el.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", algAES256GCM)
	el.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").
		SetText(base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plaintext, nil)))
	return el, nil
}

// Decrypt is the reverse of Encrypt; key is the content key, or the RSA
// private key of an <EncryptedKey> inside the element.
func (aes256GCM) Decrypt(key any, el *etree.Element) ([]byte, error) {
	if _, isContentKey := key.([]byte); !isContentKey {
		ek := el.FindElement("./KeyInfo/EncryptedKey")
		if ek == nil {
			return nil, errors.New("xmlenc: no EncryptedKey")
		}
		var err error
		if key, err = xmlenc.Decrypt(key, ek); err != nil {
			return nil, err
		}
	}
	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	cv := el.FindElement("./CipherData/CipherValue")
	if cv == nil {
		return nil, errors.New("xmlenc: no CipherValue")
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(cv.Text()), ""))
	if err != nil {
		return nil, err
	}
	if len(data) < aead.NonceSize() {
		return nil, errors.New("xmlenc: ciphertext too short")
	}
	return aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], nil)
}

func newAESGCM(key any) (cipher.AEAD, error) {
	k, ok := key.([]byte)
	if !ok || len(k) != 32 {
		return nil, errors.New("xmlenc: aes256-gcm needs a 32-byte key")
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
