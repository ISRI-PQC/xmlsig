package xmlsig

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

// === KEY INTERFACES TO IMPLEMENT ===

type XMLSignatureSignerModule interface {
	getXMLSignatureAlgorithmID() (algoId spec.XMLSignatureAlgorithmID, err error)
	signSignedInfo(signedInfo []byte) (sig []byte, err error)
}

type XMLSignatureVerifierModule interface {
	validateCertificate(cert []byte) error
	verifySignedInfo(signedInfo, cert, sig []byte, algoId spec.XMLSignatureAlgorithmID) error
}

// ===


// === Implementation of XMLSignatureSignerModule using Go's standard crypto library ===
type standardCryptoSignerModule struct {
	signer   crypto.Signer
	hashAlgo crypto.Hash
}

var _ XMLSignatureSignerModule = (*standardCryptoSignerModule)(nil)

func NewXMLSignatureSignerModule(signer crypto.Signer, hashAlgo crypto.Hash) (XMLSignatureSignerModule, error) {
	if signer == nil {
		return nil, errors.New("signer cannot be nil")
	}
	return &standardCryptoSignerModule{signer, hashAlgo}, nil
}

func (m standardCryptoSignerModule) getXMLSignatureAlgorithmID() (algoId spec.XMLSignatureAlgorithmID, err error) {
	switch m.signer.(type) {
	case *rsa.PrivateKey:
		switch m.hashAlgo {
		case crypto.SHA1:
			return "", errors.New("xmldsig: SHA-1 is not allowed as signature hash algorithm")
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
			return "", errors.New("xmldsig: SHA-1 is not allowed as signature hash algorithm")
		case crypto.SHA256:
			return spec.ECDSASHA256SignatureMethod, nil
		case crypto.SHA384:
			return spec.ECDSASHA384SignatureMethod, nil
		case crypto.SHA512:
			return spec.ECDSASHA512SignatureMethod, nil
		}
	}

	return "", errors.New("xmldsig: signature algorithm is currently not supported for XML signing, implement it in xmldsig/crypto.go")
}

func (m standardCryptoSignerModule) signSignedInfo(signedInfo []byte) (sig []byte, err error) {
	return crypto.SignMessage(m.signer, rand.Reader, signedInfo, m.hashAlgo)
	// switch key := signer.(type) {
	//     // XMLDSIG allows only RSA PKCS#1
	//     case *rsa.PrivateKey:
	//     case *ecdsa.PrivateKey:
	//         d := hashAlgo.New()
	//         d.Write(dataToHashAndSign)
	//         return key.Sign(rand.Reader, d.Sum(nil), hashAlgo)
	// }
	// return nil, errors.New("xmldsig: unknown crypto.Signer, implement it in xmldsig/crypto.go")
}
// ===


// === Implementation of XMLSignatureVerifierModule using Go's standard crypto library ===
type standardCryptoVerifierModule struct {
}

var _ XMLSignatureVerifierModule = (*standardCryptoVerifierModule)(nil)

func NewXMLStandardCryptoVerifierModule() XMLSignatureVerifierModule {
	return &standardCryptoVerifierModule{}
}

func (m standardCryptoVerifierModule) validateCertificate(cert []byte) error {
	x509cert, err := x509.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("xmldsig: error parsing certificate: %w", err)
	}

	now := time.Now()

	if now.Before(x509cert.NotBefore) || now.After(x509cert.NotAfter) {
		return errors.New("xmldsig: cert is not valid at this time")
	}

	return nil
}

func (m standardCryptoVerifierModule) verifySignedInfo(signedInfo, cert, sig []byte, algoId spec.XMLSignatureAlgorithmID) error {
	var certAlgo x509.SignatureAlgorithm
	switch algoId {
	case spec.RSASHA1SignatureMethod:
		certAlgo = x509.SHA1WithRSA
	case spec.RSASHA256SignatureMethod:
		certAlgo = x509.SHA256WithRSA
	case spec.RSASHA384SignatureMethod:
		certAlgo = x509.SHA384WithRSA
	case spec.RSASHA512SignatureMethod:
		certAlgo = x509.SHA512WithRSA
	case spec.ECDSASHA1SignatureMethod:
		certAlgo = x509.ECDSAWithSHA1
	case spec.ECDSASHA256SignatureMethod:
		certAlgo = x509.ECDSAWithSHA256
	case spec.ECDSASHA384SignatureMethod:
		certAlgo = x509.ECDSAWithSHA384
	case spec.ECDSASHA512SignatureMethod:
		certAlgo = x509.ECDSAWithSHA512
	default:
		return errors.New("xmldsig: unknown XMLSignatureAlgorithmID")
	}

	x509cert, err := x509.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("xmldsig: error parsing certificate: %w", err)
	}

	err = x509cert.CheckSignature(certAlgo, signedInfo, sig)
	if err != nil {
		return fmt.Errorf("xmldsig: error validating the signature: %w", err)
	}

	return nil
}
// ===
