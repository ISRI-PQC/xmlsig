package crypto_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/spec"
)

// selfSignedCert creates a self-signed certificate for key and
// returns it with its DER encoding.
func selfSignedCert(t *testing.T, key any, algo x509.SignatureAlgorithm) (*x509.Certificate, []byte) {
	t.Helper()
	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	default:
		t.Fatalf("unsupported key type %T", key)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "xmlsig crypto test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    algo,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert, der
}

// reEncodeToDER mirrors what spec-conformant XML-DSig verifiers do
// with a raw r||s value (W3C XML Signature 1.1 section 6.4.3,
// RFC 4050 section 3.3): split the fixed-width halves and re-encode
// to the ASN.1 form the platform ECDSA primitive expects.
func reEncodeToDER(t *testing.T, curve elliptic.Curve, sig []byte) []byte {
	t.Helper()
	n := (curve.Params().BitSize + 7) / 8
	if len(sig) != 2*n {
		t.Fatalf("signature length %d, want %d", len(sig), 2*n)
	}
	rs := struct{ R, S *big.Int }{
		R: new(big.Int).SetBytes(sig[:n]),
		S: new(big.Int).SetBytes(sig[n:]),
	}
	der, err := asn1.Marshal(rs)
	if err != nil {
		t.Fatalf("asn1 marshal: %v", err)
	}
	return der
}

// TestSignerECDSASignatureValueRawRS checks the spec-mandated
// encoding: the SignatureValue is the fixed-width r||s concatenation,
// and the spec-conformant verify flow (re-encode to ASN.1, then the
// platform check) accepts it.
func TestSignerECDSASignatureValueRawRS(t *testing.T) {
	cases := []struct {
		name  string
		curve elliptic.Curve
		hash  crypto.Hash
		algo  x509.SignatureAlgorithm
		width int
	}{
		{"P-256", elliptic.P256(), crypto.SHA256, x509.ECDSAWithSHA256, 32},
		{"P-384", elliptic.P384(), crypto.SHA384, x509.ECDSAWithSHA384, 48},
		{"P-521", elliptic.P521(), crypto.SHA512, x509.ECDSAWithSHA512, 66},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate key: %v", err)
			}
			sm, err := c.NewStdXMLSignatureSignerModule(key, tc.hash)
			if err != nil {
				t.Fatalf("NewStdXMLSignatureSignerModule: %v", err)
			}
			msg := []byte("signed data for the ECDSA signature value test")
			sig, err := sm.SignSignedInfo(msg)
			if err != nil {
				t.Fatalf("SignSignedInfo: %v", err)
			}
			if len(sig) != 2*tc.width {
				t.Fatalf("signature length %d, want %d (fixed-width r||s)", len(sig), 2*tc.width)
			}
			// The spec-conformant verify flow: re-encode r||s to
			// ASN.1, then the platform ECDSA check (CheckSignature
			// hashes msg internally per the certificate's algorithm).
			cert, _ := selfSignedCert(t, key, tc.algo)
			if err := cert.CheckSignature(tc.algo, msg, reEncodeToDER(t, tc.curve, sig)); err != nil {
				t.Fatalf("spec-conformant verify (re-encoded r||s): %v", err)
			}
		})
	}
}

// TestVerifierECDSARoundTrip: a module signature verifies through the
// standard verifier; corruption and wrong length are rejected.
func TestVerifierECDSARoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sm, err := c.NewStdXMLSignatureSignerModule(key, crypto.SHA256)
	if err != nil {
		t.Fatalf("NewStdXMLSignatureSignerModule: %v", err)
	}
	v := c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck()
	_, certDER := selfSignedCert(t, key, x509.ECDSAWithSHA256)
	msg := []byte("signed data for the verifier round-trip test")
	sig, err := sm.SignSignedInfo(msg)
	if err != nil {
		t.Fatalf("SignSignedInfo: %v", err)
	}
	const algoID = spec.ECDSASHA256SignatureMethod
	if err := v.VerifySignedInfo(msg, certDER, sig, algoID); err != nil {
		t.Fatalf("VerifySignedInfo: %v", err)
	}
	corrupted := append([]byte(nil), sig...)
	corrupted[10] ^= 0x01
	if err := v.VerifySignedInfo(msg, certDER, corrupted, algoID); err == nil {
		t.Fatal("VerifySignedInfo with a corrupted signature: want error, got nil")
	}
	if err := v.VerifySignedInfo(msg, certDER, sig[:63], algoID); err == nil {
		t.Fatal("VerifySignedInfo with a truncated signature: want error, got nil")
	}
}

// TestVerifierRejectsDERValue: an ASN.1 DER signature value (the
// pre-fix encoding) is not a fixed-width r||s value and must be
// rejected.
func TestVerifierRejectsDERValue(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	v := c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck()
	_, certDER := selfSignedCert(t, key, x509.ECDSAWithSHA256)
	msg := []byte("signed data for the DER rejection test")
	h := crypto.SHA256.New()
	h.Write(msg)
	der, err := ecdsa.SignASN1(rand.Reader, key, h.Sum(nil))
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	if len(der) == 64 {
		t.Skip("DER value happened to be 64 bytes; the length check cannot distinguish it from a raw value")
	}
	if err := v.VerifySignedInfo(msg, certDER, der, spec.ECDSASHA256SignatureMethod); err == nil {
		t.Fatal("VerifySignedInfo accepted an ASN.1 DER value: want error")
	}
}

// TestSignerVerifierRSARoundTrip: the ECDSA encoding change does not
// affect the RSA path.
func TestSignerVerifierRSARoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sm, err := c.NewStdXMLSignatureSignerModule(key, crypto.SHA256)
	if err != nil {
		t.Fatalf("NewStdXMLSignatureSignerModule: %v", err)
	}
	v := c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck()
	_, certDER := selfSignedCert(t, key, x509.SHA256WithRSA)
	msg := []byte("rsa regression")
	sig, err := sm.SignSignedInfo(msg)
	if err != nil {
		t.Fatalf("SignSignedInfo: %v", err)
	}
	if err := v.VerifySignedInfo(msg, certDER, sig, spec.RSASHA256SignatureMethod); err != nil {
		t.Fatalf("VerifySignedInfo: %v", err)
	}
}
