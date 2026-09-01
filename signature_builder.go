// Package xmlsig provides a fluent builder API for creating and validating
// XML Digital Signatures (XML-DSIG) per the W3C specification.
//
// # Overview
//
// XML-DSIG attaches cryptographic signatures to XML documents. This library
// supports three signature shapes:
//
//   - Enveloped: the Signature is a child of the signed element.
//     (The element signs itself minus the Signature node.)
//   - Enveloping: the Signature wraps the signed data inside <Object> children.
//   - Detached: the Signature references external resources by URI.
//
// # Getting Started — Signing
//
//	// Prepare crypto materials
//	dm := crypto.NewStdXMLDigestModule()
//	signerMod, err := crypto.NewStdXMLSignatureSignerModule(privKey, crypto.SHA256)
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	// Build the signature structure
//	b := xmlsig.NewXMLSignatureBuilder(dm).
//		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
//		WithCerts([][]byte{certDER}).
//		WithKeyName("invoice-server")
//
//	// Produce the signed XML
//	signedEl, err := b.BuildSignature(signerMod)
//	if err != nil {
//		log.Fatal(err)
//	}
//
// # Getting Started — Validation
//
//	// Prepare a trust store and validation modules
//	certPool := []*x509.Certificate{trustedCert}
//	vcm := crypto.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck()
//	dm := crypto.NewStdXMLDigestModule()
//	vc := xmlsig.NewDefaultValidationContext(certPool, vcm, dm)
//
//	// Load and validate
//	doc := etree.NewDocument()
//	doc.ReadFromFile("signed.xml")
//	err = vc.Validate(doc.Root())
//	if err != nil {
//		log.Fatalf("validation failed: %v", err)
//	}
//	fmt.Println("signature verified successfully")
//
// # Key Concepts
//
//   - Element: any etree.Node representing an XML element (<Person>, <Invoice>, etc.).
//     Elements are identified by their "Id" attribute (W3C ID AS). By default
//     the library looks for the "Id" attribute; configure with WithIdAttribute.
//
//   - SignedInfo: the canonicalized component containing the digest algorithms,
//     reference URIs, transform chain, and the signature algorithm. This is what
//     the cryptographic signature protects.
//
//   - Object: an arbitrary container inside <Signature> that holds embedded data.
//     Useful for enveloping signatures where the signed content travels WITH the
//     signature. Each Object can reference zero or more child elements to sign.
//
//   - KeyInfo: metadata describing the public key or certificate used for
//     verification. Typically carries X509 certificates or a key name.
//
//   - External Reference: a reference to data outside the signed document (by URI
//     or in-memory byte slice). Used for detached signatures.
//
// # Architecture
//
// The package splits concerns into four sub-packages:
//
//   - [canonicalizers] — C14N algorithms (1.0, 1.1, exclusive, with/without comments)
//   - [crypto] — digest functions, RSA/ECDSA signers, X509 verifiers
//   - [spec] — XML-DSIG constants, URI registry, XML schema structs
//   - [etreeutils] — namespace helpers forked from russellhaering/goxmldsig
//
// Import these sub-packages only when you need fine-grained control (custom
// canonicalizers, alternate hash functions, etc.). Most applications interact
// exclusively with the top-level xmlsig types.
//
// # Thread Safety
//
// XMLSignatureBuilder is NOT thread-safe. Construct on one goroutine, sign on
// another — but never share a builder instance across goroutines concurrently.
//
// ValidationContext is designed for reuse across goroutines after construction.
//
// # Specification Support
//
// Primary: W3C REC-xmlsignature-20020212 (DSIG v1.1)
// Partial: W3C REC-xmlsignature-v2.0-20130401 (DSIG R2)
package xmlsig

import (
	"encoding/base64"

	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	"github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/spec"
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

// ObjectEntry groups an XML element with the subset of its children to sign.
//
// When appended to a signature via WithObject, the Element becomes the content
// of a <ds:Object> child of <ds:Signature>. The IDsToSign slice controls which
// descendants (or the object itself) appear as <Reference> elements inside
// SignedInfo:
//
//   - Use [SignEntireElement] to sign the entire <ds:Object> as-is.
//   - Provide concrete element IDs (e.g., []string{"item1", "item2"}) to sign
//     specific children.
//   - Avoid passing an empty string (""); it is kept for backward compatibility
//     but treated identically to [SignEntireElement].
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
	Type string
	Id   string

	// Raw digests the payload as raw octets: the ds:Reference carries NO
	// Transforms element and the payload is never parsed or canonicalized,
	// even when it is well-formed XML (XML-DSig §4.3.3.2 / §2.1.1: with no
	// Transforms the resource's content is digested directly).
	Raw bool
}

// EmbeddedElement couples a caller-built element with the ds:Reference that
// binds it into SignedInfo. This is the XML-DSig pattern for signed embedded
// data: the element is placed in the document and referenced by
// URI="#<element Id>" with a no-Transforms reference — its digest is the
// element's canonical form in its final namespace context (C14N 1.1 document
// subsets), per the document's CanonicalizationMethod.
//
// Element must carry an Id attribute (the builder's IdAttribute); the Id is
// the reference target and is caller-controlled (deterministic). The element
// must carry or inherit all namespace declarations it uses at its final
// position (e.g. a wrapper-root document declaring them on its root).
//
// InObject=false places the element directly under ds:Signature (last child);
// InObject=true places it inside a shared, attribute-free ds:Object (BDOC
// shape: the Object is a pure container — no Id, no attributes — and is not
// itself referenced).
type EmbeddedElement struct {
	Element     *etree.Element
	Type        string // optional @Type on the emitted ds:Reference
	RefId       string // optional @Id on the emitted ds:Reference
	InObject    bool   // false => under ds:Signature; true => inside ds:Object
	RefTargetId string // optional: when non-empty, the emitted
	// ds:Reference targets a DESCENDANT of Element
	// carrying this Id (URI="#"+RefTargetId) and the
	// digest is computed over that descendant at its
	// final in-document position. The embedded element
	// itself then needs no Id of its own. This is the
	// standard XAdES 1.3.2 pattern:
	// xades:QualifyingProperties (no Id) inside
	// ds:Object, reference targeting the nested
	// xades:SignedProperties.
}

// XMLSignatureBuilder constructs a complete XML Digital Signature
// (<ds:Signature>) ready for serialization and cryptographic signing.
//
// # Fluent API
//
// Configure the builder by chaining method calls, then invoke Sign to produce
// the signed XML. Every setter returns *XMLSignatureBuilder for chaining.
//
// # Typical Construction Flow
//
//  1. Create a builder: NewXMLSignatureBuilder(dm)
//  2. (Optional) Customize settings: WithIdAttribute, WithPrefix, WithCanonicalizer, WithDigestMethod
//  3. Attach the element to sign: WithParent(parentElem, idsToSign)
//  4. (Optional) Embed extra data: WithObject(childElem, idsToSign)
//  5. (Optional) Attach identity info: WithCerts(certDERs), WithKeyName(name)
//  6. (Optional) Add detached refs: WithExternalReferences(urls), WithExternalRef(extRef)
//  7. (Optional) Append UNSIGNED qualifying sig properties:
//     WithUnsignedSignatureProperties(...)
//     7b. (Optional) Append SIGNED qualifying sig properties (QSCD/EIDAS):
//     WithSignedSignatureProperties(...)
//  8. Serialize + sign: BuildSignature()
//
// # Method Interaction Rules
//
//   - WithParent must be called before Build. Its argument determines what
//     element serves as the root of the signature graph.
//   - WithCerts and WithKeyName both initialize b.keyInfo lazily. Calling
//     either one first ensures the KeyInfo subtree is created before the next
//     call appends to it. Order between these two does not matter.
//   - Objects accumulate: repeated WithObject/WithObjects calls append;
//     they do not replace prior entries.
//   - External references are processed in the order they are registered.
//
// # Default Configuration
//
// Unless overridden, the builder uses:
//
//   - ID attribute: "Id" (W3C-spec compliant; overrides legacy "ID")
//   - Prefix: "ds"
//   - Canonicalizer: Exclusive C14N 1.1
//   - Digest algorithm: SHA-256
//
// # Errors
//
// Building a signature never returns an error directly. Errors surface during
// the subsequent Sign() call as structured errors wrapping package-level
// sentinel values (e.g., [ErrParentElementNotFound]). Inspect with errors.Is().
//
// A builder is single-use: BuildSignature mutates its state in place and may
// be called at most once — create a new builder for each signature.
type XMLSignatureBuilder struct {
	IdAttribute   string
	Prefix        string
	canonicalizer canonicalizers.Canonicalizer
	digestMethod  spec.XMLDigestAlgorithmID
	dm            crypto.XMLDigestModule

	keyInfo *etree.Element

	signatureId string

	// built marks the builder as consumed. BuildSignature mutates builder
	// state in place (prepareObjects rewrites b.objects; keyInfo and objects
	// are attached to the signature, not copied), so a builder produces
	// exactly one signature.
	built bool

	parent                 *etree.Element
	parentElementIDsToSign []string

	// Wrapper root for root-mode (detached-signature) placement: the built
	// ds:Signature is appended under this caller-supplied container at sign
	// time (see WithRoot). The root is a container, not a signing target.
	root *etree.Element

	objects []ObjectEntry

	externalReferenceURIs       []string
	externalRefs                []ExternalRef
	unsignedSignatureProperties []*etree.Element
	signedSignatureProperties   []*etree.Element
	embeddedElements            []EmbeddedElement

	// Optional deterministic Id for the ds:SignedProperties wrapper created
	// by WithSignedSignatureProperties (default: wall-clock "sp-<UnixNano>").
	signedPropertiesId string
}

// NewXMLSignatureBuilder initializes a builder with sensible defaults.
//
// Parameters:
//   - dm: the digest module providing hash-function lookup and computation.
//     Obtain via crypto.StandardDigestModule{}.
//
// Defaults:
//
//	IdAttribute:   "Id"         (W3C XML-DSIG spec; camelCase)
//	Prefix:        "ds"         (standard XML-DSIG namespace prefix)
//	Canonicalizer: C14N 1.1    (exclusive, most efficient for modern parsers)
//	DigestMethod:  SHA-256     (secure default; upgrade to SHA-384/512 for HSM-grade)
//
// The caller retains responsibility for supplying a private key and certificate
// chain to the Sign() method. This constructor only sets up the XML structure.
func NewXMLSignatureBuilder(dm crypto.XMLDigestModule) *XMLSignatureBuilder {
	return &XMLSignatureBuilder{
		IdAttribute:   spec.DefaultIdAttr,
		Prefix:        spec.DefaultPrefix,
		canonicalizer: canonicalizers.MakeC14N11Canonicalizer(),
		digestMethod:  spec.SHA256DigestAlgorithmId,
		dm:            dm,
	}
}

// WithIdAttribute sets the name of the attribute used to identify XML elements
// for signing and referencing.
//
// Per W3C XML-DSIG, the recommended attribute is "Id" (camelCase). Override
// only when interacting with legacy systems that use "ID" (uppercase) or a
// custom name.
//
// Default: "Id"
func (b *XMLSignatureBuilder) WithIdAttribute(idAttribute string) *XMLSignatureBuilder {
	b.IdAttribute = idAttribute
	return b
}

// WithPrefix sets the namespace prefix used for XML-DSIG elements.
//
// The conventional prefix is "ds" mapping to http://www.w3.org/2000/09/xmldsig#.
// Changing this alters the serialized output and may break interoperability
// with off-the-shelf validators.
//
// Default: "ds"
func (b *XMLSignatureBuilder) WithPrefix(prefix string) *XMLSignatureBuilder {
	b.Prefix = prefix
	return b
}

// WithSignatureId sets an explicit Id attribute on the outermost <ds:Signature>
// element.
//
// Leave blank (default) to let the library assign a generated UUID-like value.
//
// Setting a custom ID enables other signatures or policies to reference this
// specific signature by URI fragment (e.g., #mysig).
func (b *XMLSignatureBuilder) WithSignatureId(signatureId string) *XMLSignatureBuilder {
	b.signatureId = signatureId
	return b
}

// WithCanonicalizer selects the canonicalization algorithm applied to SignedInfo
// and to each reference before hashing.
//
// Available choices (from the canonicalizers package):
//
//	MakeC14N11Canonicalizer()           - Exclusive C14N 1.1 (recommended, fastest)
//	MakeC14N11CommentCanonicalizer()    - C14N 1.1 retaining comments
//	MakeExcC14NCanonicalizer()          - Exclusive C14N 1.0 (legacy)
//	MakeExcC14NCommentCanonicalizer()   - C14N 1.0 retaining comments
//	MakeCanonCanonicalizer()            - Literal C14N 1.0 (broader compat, slower)
//	MakeCanonCommentCanonicalizer()     - C14N 1.0 retaining comments
//
// The canonicalizer chosen here also applies to external references parsed as
// XML. For non-XML external resources, raw bytes are hashed directly.
func (b *XMLSignatureBuilder) WithCanonicalizer(canonicalizer canonicalizers.Canonicalizer) *XMLSignatureBuilder {
	b.canonicalizer = canonicalizer
	return b
}

// WithDigestMethod selects the hash algorithm for computing reference digests.
//
// Accepted values (from spec package constants):
//
//	SHA256DigestAlgorithmId  - SHA-256 (recommended minimum)
//	SHA384DigestAlgorithmId  - SHA-384 (stronger)
//	SHA512DigestAlgorithmId  - SHA-512 (strongest widely supported)
//	SHA1DigestAlgorithmId    - SHA-1 (deprecated; always rejected — GetDigestFunc fails with ErrUnsupportedDigestAlgorithm)
//
// The digest algorithm must match what the crypto.SignerModule expects.
func (b *XMLSignatureBuilder) WithDigestMethod(digestMethod spec.XMLDigestAlgorithmID) *XMLSignatureBuilder {
	b.digestMethod = digestMethod
	return b
}

// WithKeyInfo replaces the entire KeyInfo subtree with a caller-supplied element.
//
// Use this when you need full control over KeyInfo content (e.g., embedding
// RSAKeyValue, RetrievalMethod, or proprietary extensions). If called after
// WithCerts or WithKeyName, those previously-added elements are discarded.
//
// For simple cases, prefer WithCerts and/or WithKeyName which build a
// standard X509Data/KeyName structure automatically.
func (b *XMLSignatureBuilder) WithKeyInfo(keyInfo *etree.Element) *XMLSignatureBuilder {
	b.keyInfo = keyInfo
	return b
}

// WithCerts populates the KeyInfo with X509 certificates.
//
// Each DER-encoded certificate is base64-encoded and placed inside a
// <ds:X509Certificate> element within <ds:X509Data>.
//
// If no KeyInfo exists yet, this method creates one. Subsequent calls to
// WithCerts append to the existing X509Data (do not replace it).
// Combine with WithKeyName for a complete KeyInfo.
func (b *XMLSignatureBuilder) WithCerts(certsDer [][]byte) {
	if b.keyInfo == nil {
		b.keyInfo = &etree.Element{
			Tag:   spec.KeyInfoTag,
			Space: b.Prefix,
		}
	}

	// Append to the existing X509Data (as documented): create it only on the
	// first call. The validator unmarshals KeyInfo into a single *X509Data
	// field, so multiple X509Data siblings hide earlier certificates from it.
	var x509Data *etree.Element
	if existing := b.keyInfo.FindElement("./" + spec.X509DataTag); existing != nil {
		x509Data = existing
	} else {
		x509Data = b.createNamespacedElement(b.keyInfo, spec.X509DataTag)
	}
	for _, cert := range certsDer {
		b.createNamespacedElement(x509Data, spec.X509CertificateTag).SetText(base64.StdEncoding.EncodeToString(cert))
	}
}

// WithKeyName adds a <KeyName> element to the KeyInfo for identifying the key.
//
// The key name is an opaque string chosen by the signer. Validators compare
// it against local policy (e.g., "match the key named 'invoice-server'").
//
// If no KeyInfo exists yet, this method creates one. Combining with WithCerts
// produces a standard KeyInfo carrying both identity (KeyName) and material
// (X509Data).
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

// WithParent declares the root element to sign and which of its descendants
// to reference.
//
// # Purpose
//
// The parent element is the anchor of the signature graph. For enveloped
// signatures, the Signature becomes a child of this element. For detached
// signatures, this element serves as the implicit reference target when
// IDsToSign is empty.
//
// # How IDsToSign Works
//
//   - [SignEntireElement]: sign the entire parent element as an enveloped
//     signature (adds enveloped-signature transform automatically).
//   - Concrete IDs like []string{"child1", "child2"}: create individual
//     <Reference URI="#child1"> entries targeting descendant elements.
//   - Avoid empty string (""): deprecated, behaves like [SignEntireElement].
//
// # Example
//
//	// Sign the <Invoice> element and its <LineItem> children
//	invoice := doc.FindElement("Invoice")
//	invoice.CreateAttr("Id", "inv-root")
//	for i, item := range doc.FindElements("//LineItem") {
//	    item.CreateAttr("Id", fmt.Sprintf("line-%d", i))
//	}
//	b.WithParent(invoice, []string{
//	    xmlsig.SignEntireElement,
//	    "line-0", "line-1", "line-2",
//	})
func (b *XMLSignatureBuilder) WithParent(parent *etree.Element, IDsToSign []string) *XMLSignatureBuilder {
	b.parent = parent
	b.parentElementIDsToSign = IDsToSign
	return b
}

// WithRoot places the constructed ds:Signature under the caller-supplied wrapper
// root element (e.g. a BDOC asic:XAdESSignatures root). The root is a container,
// NOT a signing target — no reference is created for it. The signature is
// appended to the root at sign time, so reference digests (embedded elements,
// in-document contexts) reflect the final document context.
//
// The ds:Signature element omits its own xmlns:<prefix> declaration when the
// prefix is already bound to the XML-DSig namespace in the in-scope namespace
// context at the root's position; otherwise the declaration is emitted.
//
// Multiple detached signatures under one root: create one builder per signature,
// each WithRoot(sameRoot); signatures appear in the order their builders are run.
// WithRoot may be combined with WithParent only when the parent IS the root
// itself (an enveloped signature inside the wrapper root). When both are set
// and the parent differs from the root, BuildSignature fails fast — the
// enveloped digest targets the parent while the signature lives under the
// root, which would yield a document no validator can verify.
//
// Validation: pass the wrapper root to ValidationContext.Validate (selects
// the first matching signature) or ValidationContext.ValidateSig(root, sigId)
// for a specific signature — the root provides the namespace context the
// signed digests were computed against.
func (b *XMLSignatureBuilder) WithRoot(root *etree.Element) *XMLSignatureBuilder {
	b.root = root
	return b
}

// WithObject embeds an XML element inside the signature as a <ds:Object> child
// and optionally references its descendants for signing.
//
// # Purpose
//
// An Object lets you carry additional data alongside the signature — for example,
// embedding the signed invoice body within an enveloping signature so the
// recipient receives everything in one blob.
//
// # How It Works
//
//  1. The supplied element is deep-copied into a newly-created <ds:Object>.
//  2. If IDsToSign contains [SignEntireElement], the Object itself gets an Id
//     attribute and a corresponding <Reference> pointing to it.
//  3. If IDsToSign lists concrete element IDs, each is turned into a
//     <Reference URI="#<id>"> inside SignedInfo.
//  4. The Object receives an auto-generated Id ("objN") for internal tracking.
//
// # Parameters
//
//   - element: the XML element to embed. Must belong to a known namespace.
//   - IDsToSign: which descendants (or self) to include in SignedInfo.<References>.
//     Use [SignEntireElement] to sign the whole Object, or a list of concrete
//     element IDs for granular references.
//
// # Example
//
//	// Embed an <Item> element and sign both the Item and its <Price> child
//	body := doc.SelectElements("//ns:Body", nsMap)[0]
//	item := body.FindElement("ns:Item")
//	item.CreateAttr("Id", "item-ref")
//	price := item.FindElement("ns:Price")
//	price.CreateAttr("Id", "price-val")
//	b.WithObject(item, []string{
//	    xmlsig.SignEntireElement,
//	    "price-val",
//	})
//
// # Notes
//
//   - Calling WithObject multiple times appends multiple <ds:Object> elements.
//   - Objects are independent — references inside one Object do not reach into
//     another Object or into the parent element.
//   - Deprecated: passing an empty string ("") in IDsToSign is equivalent to
//     [SignEntireElement] but will trigger a lint warning in strict mode.
func (b *XMLSignatureBuilder) WithObject(element *etree.Element, IDsToSign []string) *XMLSignatureBuilder {
	b.objects = append(b.objects, ObjectEntry{Element: element, IDsToSign: IDsToSign})
	return b
}

// WithObjects appends multiple ObjectEntries in a single call. Equivalent to
// calling WithObject repeatedly, but avoids per-call overhead.
//
// See WithObject for the semantics of ObjectEntry, IDsToSign, and
// [SignEntireElement].
func (b *XMLSignatureBuilder) WithObjects(objects []ObjectEntry) *XMLSignatureBuilder {
	b.objects = append(b.objects, objects...)
	return b
}

// WithUnsignedSignatureProperties attaches unqualified metadata elements
// directly beneath <ds:Signature>.
//
// Per XML-DSIG §5.5, <SignatureProperties> conveys supplemental information
// such as timestamps, policy identifiers, or countersignatures. This method
// inserts whatever elements you pass directly — the caller is responsible for
// wrapping them in <ds:SignatureProperties> if desired.
//
// These elements are NOT included in <SignedInfo>/<References> and therefore
// are NOT cryptographically protected by the signature.
//
// # Typical Usage
//
//	// Unqualified timestamp — visible but not signed
//	tp := etree.NewElement("ds:SignatureProperties")
//	tp.Space = "ds"
//	tp.CreateAttr("Id", "ts-unqual")
//	tp.AddChild(etree.NewElement("ds:SignatureProperty").SetText("2025-01-15T10:30:00Z"))
//	b.WithUnsignedSignatureProperties(tp)
//
// # Warning
//
// The caller is responsible for ensuring correct namespace prefixes and
// element names. Incorrectly formed elements will produce signatures that
// fail schema validation.
func (b *XMLSignatureBuilder) WithUnsignedSignatureProperties(
	props ...*etree.Element,
) *XMLSignatureBuilder {
	b.unsignedSignatureProperties = append(b.unsignedSignatureProperties, props...)
	return b
}

// WithSignedSignatureProperties attaches qualifying-signature metadata that IS
// cryptographically bound to the signature via a <Reference> in <SignedInfo>.
//
// This method:
//
//  1. Wraps the supplied <ds:SignatureProperty> elements in a
//     <ds:SignedProperties> wrapper element in the ds: (XML-DSig) namespace,
//     placed directly under <ds:Signature>, with a wall-clock auto-generated
//     Id ("sp-<UnixNano>").
//  2. Sets the Target attribute on each <SignatureProperty> to point to
//     the <ds:Signature> element (using its Id).
//  3. Injects a <Reference URI="#<signedPropsId">> into <SignedInfo> that
//     DECLARES the builder's canonicalization transform.
//
// The resulting structure:
//
//	<ds:Signature Id="sig-1">
//	  ...
//	  <ds:SignedProperties Id="sp-1">
//	    <ds:SignatureProperty Target="#sig-1">
//	      <etsi:SigningTime>2025-01-15T10:30:00Z</etsi:SigningTime>
//	    </ds:SignatureProperty>
//	  </ds:SignedProperties>
//	</ds:Signature>
//
// This emitted wrapper is NOT an XAdES element — XAdES SignedProperties
// belongs to the ETSI xades: namespace and is built by the caller — and it is
// not part of the base XML-DSig schema. Do not treat this method as an
// XAdES/BDOC conformance mechanism.
//
// # Typical Usage
//
//	// Create a SigningTime claim
//	cpDoc := etree.NewDocument()
//	cpDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:etsi="http://uri.etsi.org/01903/v1.3.2#">
//	  <etsi:SigningTime>2025-01-15T10:30:00Z</etsi:SigningTime>
//
// </ds:SignatureProperty>`)
//
//	b.WithSignedSignatureProperties(cpDoc.Root())
//
// # Warning
//
// Each supplied element must be a <ds:SignatureProperty>. The builder wraps
// them in <ds:SignedProperties>; do NOT pass a <ds:SignedProperties> element
// itself. Namespace prefixes on the <SignatureProperty> children are preserved
// as-is.
//
// Deprecated: use WithEmbeddedElement with a caller-built element in the
// appropriate profile namespace (e.g. xades:SignedProperties) for new code.
// Together with WithSignatureId and WithSignedPropertiesId the output is
// fully deterministic (no wall-clock Ids).
func (b *XMLSignatureBuilder) WithSignedSignatureProperties(
	props ...*etree.Element,
) *XMLSignatureBuilder {
	b.signedSignatureProperties = append(b.signedSignatureProperties, props...)
	return b
}

// WithSignedPropertiesId sets a deterministic Id for the <ds:SignedProperties>
// wrapper created by WithSignedSignatureProperties (default: wall-clock
// "sp-<UnixNano>"). The wrapper Id and its SignedInfo reference URI are set
// from this value, so combined with WithSignatureId the legacy mechanism's
// output carries no wall-clock Ids.
func (b *XMLSignatureBuilder) WithSignedPropertiesId(id string) *XMLSignatureBuilder {
	b.signedPropertiesId = id
	return b
}

// WithEmbeddedElement registers a caller-built element to embed and
// cryptographically bind into SignedInfo.
//
// The builder deep-COPIES the element into the signature (the caller's tree
// is not mutated — the same copy semantics as WithObject and
// WithSignedSignatureProperties). Multiple embedded elements are placed and
// bound in registration order. The builder is single-use with respect to
// embedded elements: BuildSignature consumes them (even on a late failure),
// so a reused builder will not re-sign them. See [EmbeddedElement] for the
// placement rules (InObject) and the Id / namespace requirements on Element.
//
// When RefTargetId is set, the emitted reference instead targets a
// DESCENDANT of the element carrying that Id and the digest is computed
// over that descendant at its final in-document position. This is the
// standard XAdES 1.3.2 QP → SP pattern: xades:QualifyingProperties
// (Target only, no Id) inside ds:Object, referenced via the nested
// xades:SignedProperties' Id.
func (b *XMLSignatureBuilder) WithEmbeddedElement(e EmbeddedElement) *XMLSignatureBuilder {
	b.embeddedElements = append(b.embeddedElements, e)
	return b
}

// WithExternalReferences registers detached-reference URIs whose payloads are
// fetched at sign-time.
//
// # How It Works
//
// For each URI:
//
//  1. At sign time, the library performs an HTTP GET to retrieve the resource.
//  2. If the response parses as well-formed XML, the canonicalizer (chosen via
//     WithCanonicalizer) processes it before hashing.
//  3. If the response is NOT valid XML (binary, JSON, etc.), the raw bytes
//     are hashed directly.
//
// # Limitations
//
//   - HTTP requests use a 10-second timeout with no configurability.
//   - Redirects are followed (etree's transport uses net/http defaults).
//   - Authentication headers, TLS client certs, and proxy configuration
//     are not supported. For advanced scenarios, use WithExternalRef with
//     manually fetched data.
//
// # Example
//
//	b.WithExternalReferences([]string{
//	    "https://example.com/invoice.pdf",
//	    "https://example.com/receipt.json",
//	})
func (b *XMLSignatureBuilder) WithExternalReferences(uris []string) *XMLSignatureBuilder {
	b.externalReferenceURIs = uris
	return b
}

// WithExternalRef registers a single detached reference backed by in-memory
// data — no network I/O occurs.
//
// # Parameters
//
//   - r.URI: the reference URI (used in <Reference URI="...">). May be empty
//     to refer to the root element, or a relative/local path for clarity.
//   - r.Data: the raw payload bytes. If parseable as XML, the builder's
//     canonicalizer processes the data before hashing. Otherwise, raw bytes
//     are hashed directly (identity canonicalization).
//
// # Difference from WithExternalReferences
//
//   - WithExternalRef: eager, in-memory, zero I/O. Ideal for testing or when
//     the payload is already available locally.
//   - WithExternalReferences: lazy, network-fetched. Ideal for remote resources.
//
// # Example
//
//	receiptJSON := []byte(`{"amount": 42.00}`)
//	b.WithExternalRef(xmlsig.ExternalRef{
//	    URI:  "/receipt",
//	    Data: receiptJSON,
//	})
func (b *XMLSignatureBuilder) WithExternalRef(r ExternalRef) *XMLSignatureBuilder {
	b.externalRefs = append(b.externalRefs, r)
	return b
}

// CanonicalizeElement canonicalizes an element of the current in-memory tree
// (as built by BuildSignature — e.g. a ds:SignatureValue element) at its
// in-tree location, using the builder's canonicalizer. This is the primitive
// for two-phase signature timestamping: after signing, canonicalize the target
// element, use the returned bytes as the TST imprint (hash them for the
// timestamp request), append the (unsigned) timestamp element to the tree, and
// re-serialize. Appending unsigned elements does not change the canonical form
// of the signed regions, so the signature remains valid after re-serialization.
//
// el must be attached to a tree; a detached element is canonicalized with the
// default namespace context (its own declarations only).
func (b *XMLSignatureBuilder) CanonicalizeElement(el *etree.Element) ([]byte, error) {
	return canonicalizers.CanonicalizeInContext(el, b.canonicalizer)
}
