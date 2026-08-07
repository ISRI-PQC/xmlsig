package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"cyber.ee/agile/xmlsig/spec"
)

// Domain errors returned by standard crypto implementations.
var (
	ErrUnsupportedDigestAlgorithm = errors.New("xmldsig: unsupported digest algorithm")
	ErrSHA1NotAllowed             = errors.New("xmldsig: SHA-1 is not allowed as signature hash algorithm")
	ErrUnknownSignatureAlgorithm  = errors.New("xmldsig: unknown signature algorithm ID")
)

// === Implementation of XMLDigestModule using Go's standard crypto library ===
type standardDigestModule struct {}

var _ XMLDigestModule = (*standardDigestModule)(nil)

func NewStdXMLDigestModule() XMLDigestModule {
    return &standardDigestModule{}
}

func (s standardDigestModule) GetDigestFunc(digestAlgoId spec.XMLDigestAlgorithmID) func(input []byte) ([]byte, error) {
    m := map[spec.XMLDigestAlgorithmID]crypto.Hash{
    	spec.SHA1DigestAlgorithmId:   crypto.SHA1,
    	spec.SHA224DigestAlgorithmId: crypto.SHA224,
    	spec.SHA256DigestAlgorithmId: crypto.SHA256,
    	spec.SHA384DigestAlgorithmId: crypto.SHA384,
    	spec.SHA512DigestAlgorithmId: crypto.SHA512,
    }

    return func(input []byte) ([]byte, error){
        h, ok := m[digestAlgoId]
        if !ok {
            return nil, ErrUnsupportedDigestAlgorithm
        }

        hh := h.New()
        hh.Write(input)
        return hh.Sum(nil), nil
    }
}

// === Implementation of XMLSignatureSignerModule using Go's standard crypto library ===
type standardCryptoSignerModule struct {
	signer   crypto.Signer
	hashAlgo crypto.Hash
}

var _ XMLSignatureSignerModule = (*standardCryptoSignerModule)(nil)

func NewStdXMLSignatureSignerModule(signer crypto.Signer, hashAlgo crypto.Hash) (XMLSignatureSignerModule, error) {
	if signer == nil {
		return nil, fmt.Errorf("xmldsig: signer is nil")
	}
	return &standardCryptoSignerModule{signer, hashAlgo}, nil
}

func (m standardCryptoSignerModule) GetDigest(input []byte) []byte {
    if m.hashAlgo != 0 {
		h := m.hashAlgo.New()
		h.Write(input)
		return h.Sum(nil)
	}
	return input
}

func (m standardCryptoSignerModule) GetXMLSignatureAlgorithmID() (algoId spec.XMLSignatureAlgorithmID, err error) {
	switch m.signer.(type) {
	case *rsa.PrivateKey:
		switch m.hashAlgo {
		case crypto.SHA1:
			return "", ErrSHA1NotAllowed
		case crypto.SHA256:
			return spec.RSASHA256SignatureMethod, nil
		case crypto.SHA384:
			return spec.RSASHA384SignatureMethod, nil
		case crypto.SHA512:
			return spec.RSASHA512SignatureMethod, nil
		}
	case *ecdsa.PrivateKey:
		switch m.hashAlgo {
		case crypto.SHA1:
			return "", ErrSHA1NotAllowed
		case crypto.SHA256:
			return spec.ECDSASHA256SignatureMethod, nil
		case crypto.SHA384:
			return spec.ECDSASHA384SignatureMethod, nil
		case crypto.SHA512:
			return spec.ECDSASHA512SignatureMethod, nil
		}
	}

	return "", fmt.Errorf("xmldsig: signature algorithm %T is not supported for XML signing, implement it in xmldsig/crypto.go", m.signer)
}

func (m standardCryptoSignerModule) SignSignedInfo(signedInfo []byte) (sig []byte, err error) {
	return crypto.SignMessage(m.signer, rand.Reader, signedInfo, m.hashAlgo)
}

// ===

// === Implementation of XMLSignatureVerifierModule using Go's standard crypto library ===
// standardCryptoVerifierModuleWithNoRevocationCheck supports both certificate-based and raw public key
// verification. The PubKey field is set when verifying inline KeyValue/RSAKeyValue.
type standardCryptoVerifierModuleWithNoRevocationCheck struct {
	// PubKey is an optionally supplied RSA public key for inline-key verification.
	// When set, verifySignedInfo uses it directly instead of deriving from a cert.
	PubKey crypto.PublicKey
}

var _ XMLSignatureVerifierModule = (*standardCryptoVerifierModuleWithNoRevocationCheck)(nil)

func NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck() XMLSignatureVerifierModule {
	return &standardCryptoVerifierModuleWithNoRevocationCheck{}
}

func (m standardCryptoVerifierModuleWithNoRevocationCheck) ValidateCertificate(cert []byte) error {
	x509cert, err := x509.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("error parsing certificate: %w", err)
	}

	now := time.Now()

	if now.Before(x509cert.NotBefore) || now.After(x509cert.NotAfter) {
		return fmt.Errorf("xmldsig: certificate validity period has expired or has not yet started")
	}

	return nil
}

// verifySignedInfo verifies an RSA-PKCS#1 v1.5 signature.
// When PubKey is set (raw RSA public key from inline KeyValue), it verifies
// directly against the key. Otherwise it derives the public key from the
// DER-encoded certificate.
func (m standardCryptoVerifierModuleWithNoRevocationCheck) VerifySignedInfo(
	signedInfo, certOrPubKey, sig []byte, algoId spec.XMLSignatureAlgorithmID,
) error {
	// Reject SHA-1 signature methods consistently with the signer path
	switch algoId {
	case spec.RSASHA1SignatureMethod, spec.ECDSASHA1SignatureMethod:
		return ErrSHA1NotAllowed
	}

	var hash crypto.Hash
	switch algoId {
	case spec.RSASHA256SignatureMethod:
		hash = crypto.SHA256
	case spec.RSASHA384SignatureMethod:
		hash = crypto.SHA384
	case spec.RSASHA512SignatureMethod:
		hash = crypto.SHA512
	case spec.ECDSASHA256SignatureMethod:
		hash = crypto.SHA256
	case spec.ECDSASHA384SignatureMethod:
		hash = crypto.SHA384
	case spec.ECDSASHA512SignatureMethod:
		hash = crypto.SHA512
	default:
		return ErrUnknownSignatureAlgorithm
	}

	// Raw RSA public key path (from inline KeyValue/RSAKeyValue).
	// Validates integrity but provides zero identity/trust binding.
	if rsaPub, ok := m.PubKey.(*rsa.PublicKey); ok && rsaPub != nil {
		h := hash.New()
		h.Write(signedInfo)
		return rsa.VerifyPKCS1v15(rsaPub, hash, h.Sum(nil), sig)
	}

	// Certificate-derived path (original behaviour).
	var certAlgo x509.SignatureAlgorithm
	switch algoId {
	case spec.RSASHA256SignatureMethod:
		certAlgo = x509.SHA256WithRSA
	case spec.RSASHA384SignatureMethod:
		certAlgo = x509.SHA384WithRSA
	case spec.RSASHA512SignatureMethod:
		certAlgo = x509.SHA512WithRSA
	case spec.ECDSASHA256SignatureMethod:
		certAlgo = x509.ECDSAWithSHA256
	case spec.ECDSASHA384SignatureMethod:
		certAlgo = x509.ECDSAWithSHA384
	case spec.ECDSASHA512SignatureMethod:
		certAlgo = x509.ECDSAWithSHA512
	default:
		return ErrUnknownSignatureAlgorithm
	}

	x509cert, err := x509.ParseCertificate(certOrPubKey)
	if err != nil {
		return fmt.Errorf("error parsing certificate: %w", err)
	}

	err = x509cert.CheckSignature(certAlgo, signedInfo, sig)
	if err != nil {
		return fmt.Errorf("error validating the signature: %w", err)
	}

	return nil
}

// ===
