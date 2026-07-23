package xmlsig

import (
	"encoding/base64"

	"cyber.ee/agile/xmlsig/canonicalizers"
	"cyber.ee/agile/xmlsig/crypto"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

// SignEntireElement is a sentinel value for IDsToSign passed to WithParent
// and WithObject, indicating that the entire parent/Object element should be
// signed as an enveloped signature.
//
// Unlike the deprecated empty-string literal (""), this named constant cannot
// accidentally collide with a real element's Id attribute. The leading '#'
// is illegal in XML NCNames, making collisions practically impossible.
// Both values are accepted for backward compatibility.
const SignEntireElement = "#_XMLODSIG_SIGN_ENTIRE_"

type ObjectEntry struct {
	Element   *etree.Element
	IDsToSign []string
}

// ExternalRef represents a detached (standalone) reference whose payload
// is provided in-memory rather than fetched from a URI.
//
// When Data is non-empty, the digest is computed directly from Data and no
// I/O (file read / HTTP fetch) is attempted.  The URI attribute is set to the
// given URI (empty string is valid per XML-DSIG).
type ExternalRef struct {
	URI  string
	Data []byte
}

type XMLSignatureBuilder struct {
	IdAttribute   string
	Prefix        string
	canonicalizer canonicalizers.Canonicalizer
	digestMethod  spec.XMLDigestAlgorithmID
	dm            crypto.XMLDigestModule

	keyInfo *etree.Element

	signatureId string

	parent                 *etree.Element
	parentElementIDsToSign []string

	objects []ObjectEntry

	externalReferenceURIs []string
	externalRefs          []ExternalRef
	signatureProperties   []*etree.Element

}

// NewXMLSignatureBuilder creates a new XMLSignatureBuilder
// The default ID attribute is "Id" and the default prefix is "ds".
// The default canonicalizer is C14N11.
// The default digest method is SHA256.
func NewXMLSignatureBuilder(dm crypto.XMLDigestModule) *XMLSignatureBuilder {
	return &XMLSignatureBuilder{
		IdAttribute:   spec.DefaultIdAttr,
		Prefix:        spec.DefaultPrefix,
		canonicalizer: canonicalizers.MakeC14N11Canonicalizer(),
		digestMethod:  spec.SHA256DigestAlgorithmId,
		dm:            dm,
	}
}

func (b *XMLSignatureBuilder) WithIdAttribute(idAttribute string) *XMLSignatureBuilder {
	b.IdAttribute = idAttribute
	return b
}

func (b *XMLSignatureBuilder) WithPrefix(prefix string) *XMLSignatureBuilder {
	b.Prefix = prefix
	return b
}

func (b *XMLSignatureBuilder) WithSignatureId(signatureId string) *XMLSignatureBuilder {
	b.signatureId = signatureId
	return b

}

func (b *XMLSignatureBuilder) WithCanonicalizer(canonicalizer canonicalizers.Canonicalizer) *XMLSignatureBuilder {
	b.canonicalizer = canonicalizer
	return b
}

func (b *XMLSignatureBuilder) WithDigestMethod(digestMethod spec.XMLDigestAlgorithmID) *XMLSignatureBuilder {
	b.digestMethod = digestMethod
	return b
}

func (b *XMLSignatureBuilder) WithKeyInfo(keyInfo *etree.Element) *XMLSignatureBuilder {
	b.keyInfo = keyInfo
	return b
}

func (b *XMLSignatureBuilder) WithCerts(certsDer [][]byte) {
	if b.keyInfo == nil {
		b.keyInfo = &etree.Element{
			Tag:   spec.KeyInfoTag,
			Space: b.Prefix,
		}
	}

	x509Data := b.createNamespacedElement(b.keyInfo, spec.X509DataTag)
	for _, cert := range certsDer {
		b.createNamespacedElement(x509Data, spec.X509CertificateTag).SetText(base64.StdEncoding.EncodeToString(cert))
	}
}

// WithName adds a <KeyName> element to the KeyInfo for identifying the key.
func (b *XMLSignatureBuilder) WithKeyName(name string) *XMLSignatureBuilder {
	if b.keyInfo == nil {
		b.keyInfo = &etree.Element{
			Tag:   spec.KeyInfoTag,
			Space: b.Prefix,
		}
	}
	b.createNamespacedElement(b.keyInfo, spec.KeyNameTag).SetText(name)
	return b
}

// IDsToSign accepts ordinary element IDs to sign individually, or spec.SignEntireElement
// to sign the entire parent element as an enveloped signature.
// Passing an empty string ("") is accepted for backward compatibility but deprecated;
// use spec.SignEntireElement instead.
func (b *XMLSignatureBuilder) WithParent(parent *etree.Element, IDsToSign []string) *XMLSignatureBuilder {
	b.parent = parent
	b.parentElementIDsToSign = IDsToSign
	return b
}

// - element will be copied into the signature within the generated <ds:Object> tag
//
// - IDsToSign specifies children of `element` which are supposed to be referenced (thus signed) in the signature
//
//   - spec.SignEntireElement denotes that <ds:Object> should receive its own ID and be signed as a whole
//   - An empty string ("") is accepted for backward compatibility but deprecated; use spec.SignEntireElement instead.
func (b *XMLSignatureBuilder) WithObject(element *etree.Element, IDsToSign []string) *XMLSignatureBuilder {
	b.objects = append(b.objects, ObjectEntry{Element: element, IDsToSign: IDsToSign})
	return b
}

// Read docstring for WithObject first. This function is here for bulk loading the objects
func (b *XMLSignatureBuilder) WithObjects(objects []ObjectEntry) *XMLSignatureBuilder {
	b.objects = append(b.objects, objects...)
	return b
}

// WithSignatureProperties adds pre-built signature property elements (typically
// <ds:SignatureProperties>) directly as children of the <ds:Signature> element.
// Callers construct the element with correct namespace, attributes, and nested
// content (e.g. timestamps). Follows the same pattern as WithObject.
func (b *XMLSignatureBuilder) WithSignatureProperties(
	props ...*etree.Element,
) *XMLSignatureBuilder {
	b.signatureProperties = append(b.signatureProperties, props...)
	return b
}

// WithExternalReferences adds external reference URIs to the signature.
// The data at each URI is loaded lazily at sign time (not at builder-
// construction time).  Loaded data is canonicalised using the builder's
// canonicaliser before hashing.  To supply data eagerly in-memory (avoiding
// I/O), use WithExternalRef instead.
func (b *XMLSignatureBuilder) WithExternalReferences(uris []string) *XMLSignatureBuilder {
	b.externalReferenceURIs = uris
	return b
}

// WithExternalRef adds a single detached reference with in-memory payload.
// The digest is computed from r.Data using the builder's canonicaliser
// (parsed as XML when valid; raw bytes otherwise).  No I/O is performed.
func (b *XMLSignatureBuilder) WithExternalRef(r ExternalRef) *XMLSignatureBuilder {
	b.externalRefs = append(b.externalRefs, r)
	return b
}
