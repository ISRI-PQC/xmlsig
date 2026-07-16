package spec

import (
	"crypto"
)

const (
	DefaultPrefix    = "ds"
	XmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#"
)

// Tags
const (
	SignatureTag              = "Signature"
	SignedInfoTag             = "SignedInfo"
	CanonicalizationMethodTag = "CanonicalizationMethod"
	SignatureMethodTag        = "SignatureMethod"
	ReferenceTag              = "Reference"
	TransformsTag             = "Transforms"
	TransformTag              = "Transform"
	DigestMethodTag           = "DigestMethod"
	DigestValueTag            = "DigestValue"
	SignatureValueTag         = "SignatureValue"
	KeyInfoTag                = "KeyInfo"
	X509DataTag               = "X509Data"
	X509CertificateTag        = "X509Certificate"
	InclusiveNamespacesTag    = "InclusiveNamespaces"
	ObjectTag                 = "Object"
	ManifestTag               = "Manifest"
	SignaturePropertiesTag    = "SignatureProperties"
	SignaturePropertyTag      = "SignatureProperty"
	KeyNameTag                = "KeyName"
	KeyValueTag               = "KeyValue"
	RSAPublicKeyTag           = "RSAPublicKey"
	RetrievalMethodTag        = "RetrievalMethod"
	PGPDataTag                = "PGPData"
	SPKIDataTag               = "SPKIData"
	X509IssuerSerialTag       = "X509IssuerSerial"
	X509IssuerNameTag         = "X509IssuerName"
	X509SerialNumberTag       = "X509SerialNumber"
	X509SKITag                = "X509SKI"
	X509SubjectNameTag        = "X509SubjectName"
)

const (
	AlgorithmAttr  = "Algorithm"
	URIAttr        = "URI"
	DefaultIdAttr  = "ID"
	PrefixListAttr = "PrefixList"
)

type XMLCanonicalizationAlgorithmID string

func (id XMLCanonicalizationAlgorithmID) String() string {
	return string(id)
}

type XMLSignatureAlgorithmID string

func (id XMLSignatureAlgorithmID) String() string {
	return string(id)
}

const (
	RSASHA1SignatureMethod     XMLSignatureAlgorithmID = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	RSASHA256SignatureMethod   XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	RSASHA384SignatureMethod   XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	RSASHA512SignatureMethod   XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	ECDSASHA1SignatureMethod   XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
	ECDSASHA256SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	ECDSASHA384SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	ECDSASHA512SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"

	// https://github.com/w3c/strategy/issues/484
	// https://datatracker.ietf.org/doc/rfc9231/
	// https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-08#name-ml-dsa
	MLDSA44SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2021/04/xmldsig-more#ML-DSA-44"
	MLDSA65SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2021/04/xmldsig-more#ML-DSA-65"
	MLDSA87SignatureMethod XMLSignatureAlgorithmID = "http://www.w3.org/2021/04/xmldsig-more#ML-DSA-87"
)

const (
	// Supported canonicalization algorithms
	CanonicalXML10ExclusiveAlgorithmId             XMLCanonicalizationAlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#"
	CanonicalXML10ExclusiveWithCommentsAlgorithmId XMLCanonicalizationAlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"

	CanonicalXML11AlgorithmId             XMLCanonicalizationAlgorithmID = "http://www.w3.org/2006/12/xml-c14n11"
	CanonicalXML11WithCommentsAlgorithmId XMLCanonicalizationAlgorithmID = "http://www.w3.org/2006/12/xml-c14n11#WithComments"

	CanonicalXML10AlgorithmId             XMLCanonicalizationAlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	CanonicalXML10WithCommentsAlgorithmId XMLCanonicalizationAlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"

	EnvelopedSignatureAlgorithmId XMLCanonicalizationAlgorithmID = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

type XMLDigestAlgorithmID string

func (id XMLDigestAlgorithmID) String() string {
	return string(id)
}

const (
	// Supported digest algorithms
	SHA1DigestAlgorithmId   XMLDigestAlgorithmID = "http://www.w3.org/2000/09/xmldsig#sha1"
	SHA224DigestAlgorithmId XMLDigestAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#sha224"
	SHA256DigestAlgorithmId XMLDigestAlgorithmID = "http://www.w3.org/2001/04/xmlenc#sha256"
	SHA384DigestAlgorithmId XMLDigestAlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	SHA512DigestAlgorithmId XMLDigestAlgorithmID = "http://www.w3.org/2001/04/xmlenc#sha512"
)

var XMLDigestAlgorithmIdentifierToCryptoHash = map[XMLDigestAlgorithmID]crypto.Hash{
	SHA1DigestAlgorithmId:   crypto.SHA1,
	SHA224DigestAlgorithmId: crypto.SHA224,
	SHA256DigestAlgorithmId: crypto.SHA256,
	SHA384DigestAlgorithmId: crypto.SHA384,
	SHA512DigestAlgorithmId: crypto.SHA512,
}
