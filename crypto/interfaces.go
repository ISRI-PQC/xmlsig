package crypto

import "cyber.ee/agile/xmlsig/spec"

// === KEY INTERFACES TO IMPLEMENT ===

type XMLDigestModule interface {
	GetDigestFunc(digestAlgoId spec.XMLDigestAlgorithmID) func(input []byte) ([]byte, error)
}

type XMLSignatureSignerModule interface {
	GetXMLSignatureAlgorithmID() (algoId spec.XMLSignatureAlgorithmID, err error)
	SignSignedInfo(signedInfo []byte) (sig []byte, err error)
}

type XMLSignatureVerifierModule interface {
	ValidateCertificate(cert []byte) error
	VerifySignedInfo(signedInfo, cert, sig []byte, algoId spec.XMLSignatureAlgorithmID) error
}

// ===

// === DEFAULT MODULE (for test) ===
var NewDefaultXMLDigestModule = NewStdXMLDigestModule
var NewDefaultXMLSignatureSignerModule = NewStdXMLSignatureSignerModule
var NewDefaultXMLSignatureVerifierModule = NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck
