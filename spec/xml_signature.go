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

type KeyInfo struct {
	XMLName  xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
	X509Data X509Data `xml:"X509Data"`
	// TODO: implement more KeyInfos
}

type X509Data struct {
	XMLName          xml.Name          `xml:"http://www.w3.org/2000/09/xmldsig# X509Data"`
	X509Certificates []X509Certificate `xml:"X509Certificate"`
}

type X509Certificate struct {
	XMLName xml.Name `xml:"http://www.w3.org/2000/09/xmldsig# X509Certificate"`
	Data    string   `xml:",chardata"`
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
	XMLName              xml.Name        `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`
	SignedInfo           *SignedInfo     `xml:"SignedInfo"`
	SignatureValue       *SignatureValue `xml:"SignatureValue"`
	KeyInfo              *KeyInfo        `xml:"KeyInfo"`
	Objects              []Object        `xml:"Object"`
	ID                   string          `xml:"Id"`
	el                   *etree.Element
	// canonicalSignedInfo is the C14N-compliant byte representation of SignedInfo,
	// computed during findSignature. Used by verifySignedInfo to avoid duplicating
	// the canonicalization logic.
	canonicalSignedInfo  []byte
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
