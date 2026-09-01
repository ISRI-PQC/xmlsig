package spec

import (
	"encoding/xml"

	"github.com/beevik/etree"
)

type InclusiveNamespaces struct {
	XMLName    xml.Name `xml:"http://www.w3.org/2001/10/xml-exc-c14n# InclusiveNamespaces"`
	PrefixList string   `xml:"PrefixList,attr"`
}

type Transform struct {
	XMLName             xml.Name             `xml:"http://www.w3.org/2000/09/xmldsig# Transform"`
	Algorithm           string               `xml:"Algorithm,attr"`
	InclusiveNamespaces *InclusiveNamespaces `xml:"InclusiveNamespaces"`
	InnerXML            string               `xml:",innerxml"`
}

type Transforms struct {
	XMLName    xml.Name    `xml:"http://www.w3.org/2000/09/xmldsig# Transforms"`
	Transforms []Transform `xml:"Transform"`
}

type DigestMethod struct {
	XMLName   xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# DigestMethod"`
	Algorithm string   `xml:"Algorithm,attr"`
}

type Reference struct {
	XMLName     xml.Name     `xml:"http://www.w3.org/2000/09/xmldsig# Reference"`
	URI         string       `xml:"URI,attr"`
	Type        string       `xml:"Type,attr"`
	Id          string       `xml:"Id,attr"`
	DigestValue string       `xml:"DigestValue"`
	DigestAlgo  DigestMethod `xml:"DigestMethod"`
	Transforms  Transforms   `xml:"Transforms"`
}

type CanonicalizationMethod struct {
	XMLName   xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# CanonicalizationMethod"`
	Algorithm string   `xml:"Algorithm,attr"`
}

type SignatureMethod struct {
	XMLName   xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# SignatureMethod"`
	Algorithm string   `xml:"Algorithm,attr"`
}

type SignedInfo struct {
	XMLName                xml.Name               `xml:"http://www.w3.org/2000/09/xmldsig# SignedInfo"`
	CanonicalizationMethod CanonicalizationMethod `xml:"CanonicalizationMethod"`
	SignatureMethod        SignatureMethod        `xml:"SignatureMethod"`
	References             []Reference            `xml:"Reference"`
}

type SignatureValue struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# SignatureValue"`
	Data    string   `xml:",chardata"`
}

// KeyInfo contains one or more key identification mechanisms.
// Per XML-DSIG, any combination of KeyName, KeyValue, RetrievalMethod,
// X509Data, PGPData, and SPKIData may appear.
type KeyInfo struct {
	XMLName         xml.Name         `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
	KeyName         *KeyName         `xml:"KeyName"`
	KeyValue        *KeyValue        `xml:"KeyValue"`
	RetrievalMethod *RetrievalMethod `xml:"RetrievalMethod"`
	X509Data        *X509Data        `xml:"X509Data"`
	PGPData         *PGPData         `xml:"PGPData"`
	SPKIData        *SPKIData        `xml:"SPKIData"`
}

// HasX509Data reports whether this KeyInfo contains X509 data.
func (ki *KeyInfo) HasX509Data() bool {
	return ki != nil && ki.X509Data != nil && len(ki.X509Data.X509Certificates) > 0
}

// GetX509Certificates returns the certificates if present, otherwise nil.
func (ki *KeyInfo) GetX509Certificates() []X509Certificate {
	if ki == nil || ki.X509Data == nil {
		return nil
	}
	return ki.X509Data.X509Certificates
}

// KeyName is a textual name associated with a key.
type KeyName struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# KeyName"`
	Name    string   `xml:",chardata"`
}

// KeyValue carries an embedded public key. Exactly one of its variant
// fields should be populated.
type KeyValue struct {
	XMLName      xml.Name      `xml:"http://www.w3.org/2000/09/xmldsig# KeyValue"`
	RSAPublicKey *RSAPublicKey `xml:"http://www.w3.org/2000/09/xmldsig# RSAPublicKey"`
}

// RSAPublicKey holds an RSA public key in XML-DSIG format.
// Per http://www.w3.org/TR/2002/REC-xmlenc-core-20020416/#rsa-key-type
type RSAPublicKey struct {
	XMLName  xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# RSAPublicKey"`
	Modulus  string   `xml:"Modulus"`  // base64-encoded modulus
	Exponent string   `xml:"Exponent"` // base64-encoded exponent
}

// RetrievalMethod points to external key material.
type RetrievalMethod struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# RetrievalMethod"`
	URI     string   `xml:"URI,attr,omitempty"`
}

// PGPData carries PGP key ring information.
type PGPData struct {
	XMLName      xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# PGPData"`
	PGPKeyID     string   `xml:"PGPKeyID"`
	PGPKeyPacket string   `xml:"PGPKeyPacket"`
}

// SPKIData carries X.509 SPKI certificate data.
type SPKIData struct {
	XMLName   xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# SPKIData"`
	SPKICerts []string `xml:"SPKICertificate"`
}

type X509Data struct {
	XMLName          xml.Name          `xml:"http://www.w3.org/2000/09/xmldsig# X509Data"`
	X509Certificates []X509Certificate `xml:"X509Certificate"`
	X509IssuerSerial *X509IssuerSerial `xml:"X509IssuerSerial"`
	X509SKI          string            `xml:"X509SKI"`
	X509SubjectName  string            `xml:"X509SubjectName"`
}

type X509Certificate struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# X509Certificate"`
	Data    string   `xml:",chardata"`
}

// X509IssuerSerial identifies a certificate by issuer name and serial number.
type X509IssuerSerial struct {
	XMLName      xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# X509IssuerSerial"`
	IssuerName   string   `xml:"X509IssuerName"`
	SerialNumber string   `xml:"X509SerialNumber"`
}

// Object element. See https://www.w3.org/TR/xmldsig-core/#sec-Object
type Object struct {
	XMLName             xml.Name             `xml:"http://www.w3.org/2000/09/xmldsig# Object"`
	ID                  string               `xml:"Id,attr"`
	MimeType            string               `xml:"MimeType,attr"`
	Encoding            string               `xml:"Encoding,attr"`
	SignatureProperties *SignatureProperties `xml:"SignatureProperties"`
	Manifest            *Manifest            `xml:"Manifest"`
	ArbitraryContent    []xml.Token          `xml:",any"`
}

// SignatureProperties element containing multiple SignatureProperty elements
type SignatureProperties struct {
	XMLName             xml.Name            `xml:"http://www.w3.org/2000/09/xmldsig# SignatureProperties"`
	ID                  string              `xml:"Id,attr,omitempty"`
	SignatureProperties []SignatureProperty `xml:"SignatureProperty"`
}

// SignatureProperty element with mixed content support
type SignatureProperty struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# SignatureProperty"`
	Target  string   `xml:"Target,attr"`       // Required
	ID      string   `xml:"Id,attr,omitempty"` // Optional

	// For mixed content and arbitrary elements from other namespaces
	InnerXML string `xml:",innerxml"` // Captures all inner content as raw XML
}

// Manifest element containing multiple Reference elements
type Manifest struct {
	XMLName    xml.Name    `xml:"http://www.w3.org/2000/09/xmldsig# Manifest"`
	ID         string      `xml:"Id,attr,omitempty"` // Optional ID attribute
	References []Reference `xml:"Reference"`         // One or more Reference elements
}

// Signature element. See https://www.w3.org/TR/xmldsig-core/#sec-Signature
type Signature struct {
	XMLName        xml.Name        `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`
	SignedInfo     *SignedInfo     `xml:"SignedInfo"`
	SignatureValue *SignatureValue `xml:"SignatureValue"`
	KeyInfo        *KeyInfo        `xml:"KeyInfo"`
	Objects        []Object        `xml:"Object"`
	ID             string          `xml:"Id"`
	el             *etree.Element
	// canonicalSignedInfo is the C14N-compliant byte representation of SignedInfo,
	// computed during findSignature. Used by verifySignedInfo to avoid duplicating
	// the canonicalization logic.
	canonicalSignedInfo []byte
}

// SetCanonicalSignedInfo stores the canonicalized SignedInfo bytes.
func (s *Signature) SetCanonicalSignedInfo(bytes []byte) {
	s.canonicalSignedInfo = bytes
}

// CanonicalSignedInfo returns the previously stored canonical SignedInfo bytes,
// or nil if not yet computed.
func (s *Signature) CanonicalSignedInfo() []byte {
	return s.canonicalSignedInfo
}

// SetUnderlyingElement will be called with a reference to the Element this Signature
// was unmarshaled from.
func (s *Signature) SetUnderlyingElement(el *etree.Element) {
	s.el = el
}

// UnderlyingElement returns a reference to the Element this signature was unmarshaled
// from, where applicable.
func (s *Signature) UnderlyingElement() *etree.Element {
	return s.el
}
