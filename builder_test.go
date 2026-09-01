package xmlsig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/isri-pqc/go-xmlsig"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
)

// makeSelfSignedCert generates a self-signed test certificate and returns its
// DER encoding (mirrors the cert helper pattern in xmldsig_test.go).
func makeSelfSignedCert(t *testing.T, commonName string) []byte {
	t.Helper()
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage:           x509.KeyUsageDigitalSignature,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	return certBytes
}

// newTestSignerModule generates a fresh RSA key and a std signer module.
func newTestSignerModule(t *testing.T) c.XMLSignatureSignerModule {
	t.Helper()
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	module, err := c.NewStdXMLSignatureSignerModule(sk, crypto.SHA256)
	if err != nil {
		t.Fatalf("failed to create signer module: %v", err)
	}
	return module
}

// elemXML serializes a detached element for error messages.
func elemXML(e *etree.Element) string {
	s, err := etree.NewDocumentWithRoot(e).WriteToString()
	if err != nil {
		return "<serialization error: " + err.Error() + ">"
	}
	return s
}

// flakyDigestModule succeeds on its first digest call (real SHA-256) and
// errors on the second, so the parent-element reference digests fine and the
// first embedded-element digest fails.
type flakyDigestModule struct {
	calls int
}

func (m *flakyDigestModule) GetDigestFunc(digestAlgoId spec.XMLDigestAlgorithmID) func(input []byte) ([]byte, error) {
	return func(input []byte) ([]byte, error) {
		m.calls++
		if m.calls >= 2 {
			return nil, fmt.Errorf("injected second-call digest failure")
		}
		sum := sha256.Sum256(input)
		return sum[:], nil
	}
}

// TestBuildSignature_EmbeddedElementError_RollsBackSignature (B4): when an
// embedded-element error occurs mid-build, the half-built ds:Signature must be
// detached from the caller's tree and the document must be left unchanged.
func TestBuildSignature_EmbeddedElementError_RollsBackSignature(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Emb</Data></Root>`)
	before, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("failed to serialize document: %v", err)
	}

	payload := etree.NewElement("Payload")
	payload.CreateAttr("Id", "emb-1")

	b := xmlsig.NewXMLSignatureBuilder(&flakyDigestModule{})
	b.WithCerts([][]byte{makeSelfSignedCert(t, "B4 cert")})
	b.WithEmbeddedElement(xmlsig.EmbeddedElement{Element: payload})
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})

	_, err = b.BuildSignature(newTestSignerModule(t))
	if err == nil {
		t.Fatal("expected BuildSignature to fail (embedded-element digest errors on second call)")
	}

	// No half-built signature leaks into the caller's tree.
	if sig := doc.Root().FindElement("./Signature"); sig != nil {
		t.Fatalf("signature leaked into parent tree on error: %s", elemXML(sig))
	}
	if sig := doc.Root().FindElement("./ds:Signature"); sig != nil {
		t.Fatalf("namespaced signature leaked into parent tree on error: %s", elemXML(sig))
	}
	got, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("failed to serialize document: %v", err)
	}
	if got != before {
		t.Fatalf("document mutated by failed build:\nbefore: %s\nafter:  %s", before, got)
	}
}

// TestBuildSignature_SingleUse (B5): the builder is consumed after the first
// successful BuildSignature; a second call fails fast and must not reparent
// the shared KeyInfo out of the first signature.
func TestBuildSignature_SingleUse(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Once</Data></Root>`)

	b := xmlsig.NewXMLSignatureBuilder(c.NewStdXMLDigestModule())
	b.WithCerts([][]byte{makeSelfSignedCert(t, "B5 cert")})
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})

	sig1, err := b.BuildSignature(newTestSignerModule(t))
	if err != nil {
		t.Fatalf("first BuildSignature failed: %v", err)
	}

	_, err = b.BuildSignature(newTestSignerModule(t))
	if err == nil || !strings.Contains(err.Error(), "single-use") {
		t.Fatalf("expected a single-use error on the second BuildSignature, got: %v", err)
	}

	// The first signature still owns its KeyInfo.
	if ki := sig1.FindElement("./ds:KeyInfo"); ki == nil {
		t.Fatal("first signature lost its KeyInfo after builder reuse")
	}
}

// TestWithCerts_AppendsToExistingX509Data (B3): repeated WithCerts calls must
// append X509Certificate elements to a single ds:X509Data, not create sibling
// X509Data blocks.
func TestWithCerts_AppendsToExistingX509Data(t *testing.T) {
	cert1 := makeSelfSignedCert(t, "Cert One")
	cert2 := makeSelfSignedCert(t, "Cert Two")

	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Certs</Data></Root>`)

	b := xmlsig.NewXMLSignatureBuilder(c.NewStdXMLDigestModule())
	b.WithCerts([][]byte{cert1})
	b.WithCerts([][]byte{cert2})
	b.WithKeyName("k")
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})

	sig, err := b.BuildSignature(newTestSignerModule(t))
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	keyInfo := sig.FindElement("./ds:KeyInfo")
	if keyInfo == nil {
		t.Fatal("missing KeyInfo")
	}
	x509DataEls := keyInfo.FindElements("./ds:X509Data")
	if len(x509DataEls) != 1 {
		t.Fatalf("expected exactly one X509Data child of KeyInfo, got %d", len(x509DataEls))
	}
	certs := x509DataEls[0].FindElements("./ds:X509Certificate")
	if len(certs) != 2 {
		t.Fatalf("expected exactly two X509Certificate children, got %d", len(certs))
	}
}
