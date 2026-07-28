package xmlsig

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"cyber.ee/agile/xmlsig/canonicalizers"
	c "cyber.ee/agile/xmlsig/crypto"
	"cyber.ee/agile/xmlsig/etreeutils"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

var whiteSpace = regexp.MustCompile(`\s+`)
// decodeFragment strips the leading '#' from a URI reference and URL-decodes
// the remainder per RFC 3986 §2.1 (using PathUnescape, not QueryUnescape,
// so '+' remains literal – correct for fragment identifiers).
func decodeFragment(uri string) (string, error) {
	if uri == "" {
		return "", nil
	}
	frag, err := url.PathUnescape(uri[1:])
	if err != nil {
		return "", fmt.Errorf("decode fragment %q: %w", uri, err)
	}
	return frag, nil
}

// escapeXPathString makes a raw string safe inside an XPath string literal
// delimited by single quotes (replaces ' -> '').
func escapeXPathString(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}


var (
	// ErrMissingSignature indicates that no enveloped signature was found referencing
	// the top level element passed for signature verification.
	ErrMissingSignature = errors.New("missing signature referencing the top-level element")
	// ErrInvalidSignature indicates the Signature element does not conform to the
	// expected XML-DSIG shape.
	ErrInvalidSignature = errors.New("invalid Signature")
	// ErrParentElementNotFound indicates that a parent element identified by ID
	// could not be located during signature construction.
	ErrParentElementNotFound = errors.New("xmldsig: parent element not found")
	// ErrObjectElementNotFound indicates that an element referenced by an Object
	// could not be located during signature construction.
	ErrObjectElementNotFound = errors.New("xmldsig: object element not found")
	// ErrUnknownTransform indicates a transform algorithm URI is not recognised.
	ErrUnknownTransform = errors.New("xmldsig: unknown transform algorithm")
	// ErrReferencedElementNotFound indicates that a URI-based reference could not
	// be resolved to an element during validation.
	ErrReferencedElementNotFound = errors.New("xmldsig: referenced element not found")
)

// ResolveFn resolves an external reference URI to its raw byte payload.
// Return nil when the URI is unavailable; the caller decides whether that
// constitutes a validation error.
type ResolveFn func(uri string) ([]byte, error)

type ValidationContext struct {
	TrustedCertificates [][]byte
	IdAttribute         string
	ResolveExternalRef  ResolveFn // optional; nil => unresolved externals are skipped
	verifier            c.XMLSignatureVerifierModule
	digester            c.XMLDigestModule
}

func NewDefaultValidationContext(trustedCerts [][]byte, vm c.XMLSignatureVerifierModule, dm c.XMLDigestModule) *ValidationContext {
	// Deep copy to avoid sharing backing arrays with the caller
	certs := make([][]byte, len(trustedCerts))
	for i, cert := range trustedCerts {
		certs[i] = make([]byte, len(cert))
		copy(certs[i], cert)
	}
	return &ValidationContext{
		TrustedCertificates: certs,
		IdAttribute:         spec.DefaultIdAttr,
		verifier:            vm,
		digester:            dm,
	}
}

// Validate verifies that the passed element contains a valid enveloped signature
// matching a currently-valid certificate in the context's CertificateStore.
// Returns validated
func (ctx *ValidationContext) Validate(el *etree.Element) error {
	if ctx.verifier == nil {
		return errors.New("signature verifier is nil")
	}

	if ctx.digester == nil {
		return errors.New("digest module is nil")
	}

	// Make a copy of the element to avoid mutating the one we were passed.
	el = el.Copy()

	sig, err := ctx.findSignature(el)
	if err != nil {
		return fmt.Errorf("error finding signature: %w", err)
	}

	cert, err := ctx.processKeyInfo(sig)
	if err != nil {
		return fmt.Errorf("error verifying certificate: %w", err)
	}

	return ctx.validateSignature(el, sig, cert)
}

// Transform returns a new element equivalent to the passed root el, but with
// the set of transformations described by the ref applied.
//
// The functionality of transform is currently very limited and purpose-specific.
func (ctx *ValidationContext) transform(
	el *etree.Element,
	ref *spec.Reference) (canonicalizers.Canonicalizer, error) {
	transforms := ref.Transforms.Transforms

	var canonicalizer canonicalizers.Canonicalizer

	for _, transform := range transforms {
		algo := transform.Algorithm

		switch spec.XMLCanonicalizationAlgorithmID(algo) {
		case spec.EnvelopedSignatureAlgorithmId:
			removeSignatureElement(el)

		case spec.CanonicalXML10ExclusiveAlgorithmId:
			var prefixList string
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}

			canonicalizer = canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId:
			var prefixList string
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}

			canonicalizer = canonicalizers.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML11AlgorithmId:
			canonicalizer = canonicalizers.MakeC14N11Canonicalizer()

		case spec.CanonicalXML11WithCommentsAlgorithmId:
			canonicalizer = canonicalizers.MakeC14N11WithCommentsCanonicalizer()

		case spec.CanonicalXML10AlgorithmId:
			canonicalizer = canonicalizers.MakeC14N10Canonicalizer()

		case spec.CanonicalXML10WithCommentsAlgorithmId:
			canonicalizer = canonicalizers.MakeC14N10WithCommentsCanonicalizer()

		default:
			return nil, fmt.Errorf("xmldsig: unknown transform algorithm %q: %w", algo, ErrUnknownTransform)
		}
	}

	if canonicalizer == nil {
		canonicalizer = canonicalizers.MakeNullCanonicalizer()
	}

	return canonicalizer, nil
}

func (ctx *ValidationContext) digestElement(el *etree.Element, digestAlgorithmId string, canonicalizer canonicalizers.Canonicalizer) ([]byte, error) {
	data, err := canonicalizer.Canonicalize(el)
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing element: %w", err)
	}

	return ctx.digester.GetDigestFunc(spec.XMLDigestAlgorithmID(digestAlgorithmId))(data)
}

// digestResolvedElement canonicalises raw bytes from ResolveExternalRef
// (if they constitute well-formed XML) and then hashes the canonical form.
// Non-XML data is treated as opaque and hashed verbatim.
// Applies the full transform chain declared in the reference per XML-DSIG §4.3.3.2.
func (ctx *ValidationContext) digestResolvedElement(
	raw []byte, digestAlgorithmId string, transforms []spec.Transform,
) ([]byte, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err == nil {
		elem := doc.Root()
		if elem != nil {
			canonicalizer, err := ctx.applyTransformChain(elem, transforms)
			if err != nil {
				return nil, err
			}
			canon, err := canonicalizer.Canonicalize(elem)
			if err != nil {
				return nil, fmt.Errorf("canonicalising external reference: %w", err)
			}
			return ctx.digester.GetDigestFunc(spec.XMLDigestAlgorithmID(digestAlgorithmId))(canon)
		}
	}
	// Fall back to identity canonicalisation (raw bytes).
	return ctx.digester.GetDigestFunc(spec.XMLDigestAlgorithmID(digestAlgorithmId))(raw)
}

// applyTransformChain executes the transform chain for a reference, returning
// the resulting canonicalizer. Unlike transform(), it skips enveloped-signature
// removal (not applicable to isolated payloads) and handles InclusiveNamespaces
// parameters correctly.
func (ctx *ValidationContext) applyTransformChain(
	el *etree.Element,
	transforms []spec.Transform,
) (canonicalizers.Canonicalizer, error) {
	var canonicalizer canonicalizers.Canonicalizer

	for _, transform := range transforms {
		algo := spec.XMLCanonicalizationAlgorithmID(transform.Algorithm)

		switch algo {
		case spec.EnvelopedSignatureAlgorithmId:
			// Skip — enveloped-signature transform is irrelevant for
			// isolated external payloads (no signature element to remove).
			continue

		case spec.CanonicalXML10ExclusiveAlgorithmId:
			prefixList := ""
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}
			canonicalizer = canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId:
			prefixList := ""
			if transform.InclusiveNamespaces != nil {
				prefixList = transform.InclusiveNamespaces.PrefixList
			}
			canonicalizer = canonicalizers.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML11AlgorithmId:
			canonicalizer = canonicalizers.MakeC14N11Canonicalizer()

		case spec.CanonicalXML11WithCommentsAlgorithmId:
			canonicalizer = canonicalizers.MakeC14N11WithCommentsCanonicalizer()

		case spec.CanonicalXML10AlgorithmId:
			canonicalizer = canonicalizers.MakeC14N10Canonicalizer()

		case spec.CanonicalXML10WithCommentsAlgorithmId:
			canonicalizer = canonicalizers.MakeC14N10WithCommentsCanonicalizer()

		default:
			return nil, fmt.Errorf("xmldsig: unknown transform algorithm %q: %w", transform.Algorithm, ErrUnknownTransform)
		}
	}

	if canonicalizer == nil {
		canonicalizer = canonicalizers.MakeNullCanonicalizer()
	}

	return canonicalizer, nil
}

func (ctx *ValidationContext) verifySignedInfo(sig *spec.Signature, signatureMethodId string, cert []byte, decodedSignature []byte) error {
	// Use the canonical SignedInfo bytes computed during findSignature.
	// This ensures we verify against the SAME bytes that were signed.
	canonicalSignedInfo := sig.CanonicalSignedInfo()
	if canonicalSignedInfo == nil {
		// Defensive fallback: recompute if somehow not available.
		// This should never happen in normal operation.
		signatureElement := sig.UnderlyingElement()
		nsCtx, err := etreeutils.NSBuildParentContext(signatureElement)
		if err != nil {
			return err
		}
		signedInfo, err := etreeutils.NSFindOneChildCtx(nsCtx, signatureElement, spec.XmlDSigNamespace, spec.SignedInfoTag)
		if err != nil {
			return err
		}
		if signedInfo == nil {
			return errors.New("missing SignedInfo")
		}
		// Determine canonicalization algorithm from SignedInfo
		c14nMethod := signedInfo.FindElement("./ds:CanonicalizationMethod")
		var canonAlg spec.XMLCanonicalizationAlgorithmID
		if c14nMethod != nil {
			alg := c14nMethod.SelectAttrValue(spec.AlgorithmAttr, "")
			canonAlg = spec.XMLCanonicalizationAlgorithmID(alg)
		}
		canonicalSignedInfo, err = canonicalizers.CanonicalizeSignedInfo(signedInfo, canonAlg, nsCtx)
		if err != nil {
			return err
		}
	}

	err := ctx.verifier.VerifySignedInfo(canonicalSignedInfo, cert, decodedSignature, spec.XMLSignatureAlgorithmID(signatureMethodId))
	if err != nil {
		return err
	}

	return nil
}

func (ctx *ValidationContext) validateSignature(el *etree.Element, sig *spec.Signature, cert []byte) error {
references_loop:
	for _, ref := range sig.SignedInfo.References {
		elContainingSig := el.Copy()

		// --- external references --------------------------------------------------------
		frag, err := decodeFragment(ref.URI)
		if err != nil {
			return err
		}
		if ref.URI != "" && !(ref.URI[0] == '#' && elContainingSig.SelectAttrValue(ctx.IdAttribute, "") == frag) {
			switch {
			case strings.HasPrefix(ref.URI, "/"),
				strings.HasPrefix(ref.URI, "http://"),
				strings.HasPrefix(ref.URI, "https://"),
				strings.HasPrefix(ref.URI, "file:"),
				ref.URI[0] != '#':
				// Truly external URI.
				if ctx.ResolveExternalRef == nil {
					continue references_loop
				}
				resolved, err := ctx.ResolveExternalRef(ref.URI)
				if err != nil {
					return fmt.Errorf("resolving external reference %q: %w", ref.URI, err)
				}
				if resolved == nil {
					// Resolver returned nil with no error — either the URI is
					// genuinely unknown or the payload is empty. Skip gracefully
					// so later references are still validated.
					continue references_loop
				}
				digest, err := ctx.digestResolvedElement(
					resolved, ref.DigestAlgo.Algorithm, ref.Transforms.Transforms)
				if err != nil {
					return fmt.Errorf("error digesting external reference: %w", err)
				}
				decodedDigestValue, err := base64.StdEncoding.DecodeString(ref.DigestValue)
				if err != nil {
					return fmt.Errorf("error decoding digest value: %w", err)
				}
				if subtle.ConstantTimeCompare(digest, decodedDigestValue) != 1 {
					return fmt.Errorf("digest is not valid for '%s'", ref.URI)
				}
				continue references_loop
			}
			// Fragment reference (#id) — fall through to the element lookup below.
		}

		// Only look up a referenced element if the URI actually points somewhere else.
		frag, err = decodeFragment(ref.URI)
		if err != nil {
			return err
		}
		if ref.URI != "" && (ref.URI[0] != '#' || elContainingSig.SelectAttrValue(ctx.IdAttribute, "") != frag) {
			var rawPath string

			switch ref.URI[0] {
			case '/':
				rawPath = ref.URI
			case '#':
			escaped := escapeXPathString(frag)
			rawPath = "//*[@" + ctx.IdAttribute + "='" + escaped + "']"
			}
			path, err := etree.CompilePath(rawPath)
			if err != nil {
				return fmt.Errorf("error compiling path: %w", err)
			}
			elContainingSig = el.FindElementPath(path)
			if elContainingSig == nil {
				return fmt.Errorf("xmldsig: error finding referenced element %q: %w", rawPath, ErrReferencedElementNotFound)
			}
		}

		// Perform all transformations listed in the 'SignedInfo'
		// Basically, this means removing the 'SignedInfo' and returning canonicalizer
		canonicalizer, err := ctx.transform(elContainingSig, &ref)
		if err != nil {
			return fmt.Errorf("error transforming element: %w", err)
		}

		if !canonicalizer.IsExclusive() {
			elContainingSig, err = canonicalizers.CollectAllNamespacesForNonExclusiveCanonicalizer(elContainingSig, elContainingSig)
		}

		// if alg := canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
		// 	// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
		// 	// of the element must declare all namespaces that are in scope at it's final
		// 	// enveloped location in the document. In order to do that, we're going to construct
		// 	// a series of cascading NSContexts to capture namespace declarations:

		// 	// First get the context surrounding the element we are signing.
		// 	rootNSCtx, err := etreeutils.NSBuildParentContext(elContainingSig)
		// 	if err != nil {
		// 		return nil, fmt.Errorf("error building parent context: %w", err)
		// 	}

		// 	// Then capture any declarations on the element itself.
		// 	digestNSCtx, err := rootNSCtx.SubContext(elContainingSig)
		// 	if err != nil {
		// 		return nil, fmt.Errorf("error capturing element context: %w", err)
		// 	}

		// 	// Finally dettach the element in order to capture all of the namespace
		// 	// declarations in the scope we've constructed.
		// 	elContainingSig, err = etreeutils.NSDetatch(digestNSCtx, elContainingSig.Copy())
		// 	if err != nil {
		// 		return nil, fmt.Errorf("error detatching element: %w", err)
		// 	}
		// }

		digestAlgorithm := ref.DigestAlgo.Algorithm

		// Digest the transformed XML and compare it to the 'DigestValue' from the 'SignedInfo'
		digest, err := ctx.digestElement(elContainingSig, digestAlgorithm, canonicalizer)
		if err != nil {
			return fmt.Errorf("error digesting element: %w", err)
		}

		decodedDigestValue, err := base64.StdEncoding.DecodeString(ref.DigestValue)
		if err != nil {
			return fmt.Errorf("error decoding digest value: %w", err)
		}

		if subtle.ConstantTimeCompare(digest, decodedDigestValue) != 1 {
			return fmt.Errorf("digest is not valid for '%s'", ref.URI)
		}
	}

	if sig.SignatureValue == nil {
		return errors.New("missing signature value")
	}

	// Decode the 'SignatureValue' so we can compare against it
	decodedSignature, err := base64.StdEncoding.DecodeString(sig.SignatureValue.Data)
	if err != nil {
		return fmt.Errorf("could not decode signature: %w", err)
	}

	// Verify the 'SignedInfo' was signed by a trusted source
	signatureMethod := sig.SignedInfo.SignatureMethod.Algorithm
	err = ctx.verifySignedInfo(sig, signatureMethod, cert, decodedSignature)
	if err != nil {
		return fmt.Errorf("could not verify signature: %w", err)
	}

	return nil
}

// removeSignatureElement removes the first <Signature> child from el.
// Used exclusively for the enveloped-signature transform during validation.
func removeSignatureElement(el *etree.Element) {
	for i, child := range el.Child {
		if elem, ok := child.(*etree.Element); ok && elem.Tag == spec.SignatureTag {
			el.RemoveChildAt(i)
			break
		}
	}
}

// In most places, we use etree Elements, but while deserializing the Signature, we use
// encoding/xml unmarshal directly to convert to a convenient go struct. This presents a problem in some cases because
// when an xml element repeats under the parent, the last element will win and/or be appended. We need to assert that
// the Signature object matches the expected shape of a Signature object.
// ErrMalformedSignatureElement signals that a candidate Signature element
// violates the XML-DSIG structural invariant: its required children either
// appear with the wrong multiplicity or belong to the wrong namespace.
var ErrMalformedSignatureElement = errors.New("malformed Signature element")

func validateShape(signatureEl *etree.Element) error {
	children := signatureEl.ChildElements()

	// Build a namespace context so we can resolve each child's Space prefix
	// to an actual namespace URI. Start from the parent chain, then fold
	// in the Signature element's own namespace declarations.
	nsCtx, err := etreeutils.NSBuildParentContext(signatureEl)
	if err != nil {
		return fmt.Errorf("building namespace context: %w", err)
	}
	nsCtx, err = nsCtx.SubContext(signatureEl)
	if err != nil {
		return fmt.Errorf("capturing signature namespace context: %w", err)
	}

	// DSIG-permitted children and their cardinality:
	//   SignedInfo   : exactly 1
	//   SignatureValue: exactly 1
	//   KeyInfo      : 0 .. 1
	//   Object       : 0 .. *
	//   SignatureProperties: 0 .. *
	var signedInfo, signatureValue, keyInfo int
	for _, child := range children {
		ns, ok := nsCtx.Prefixes[child.Space]
		if !ok || ns != spec.XmlDSigNamespace {
			continue // ignore elements from other namespaces
		}
		switch child.Tag {
		case spec.SignedInfoTag:
			signedInfo++
		case spec.SignatureValueTag:
			signatureValue++
		case spec.KeyInfoTag:
			keyInfo++
		case spec.ObjectTag,
			spec.SignaturePropertiesTag:
			// multiples allowed — no upper bound check
		default:
			// Unexpected DSIG-tagged child — ignore (loose tolerance);
			// the mandatory-element checks below still protect us.
		}
	}

	if signedInfo != 1 || signatureValue != 1 || keyInfo > 1 {
		return ErrInvalidSignature
	}
	return nil
}

// findSignature searches for a Signature element referencing the passed root element.
func (ctx *ValidationContext) findSignature(root *etree.Element) (*spec.Signature, error) {
	idAttrEl := root.SelectAttr(ctx.IdAttribute)
	idAttr := ""
	if idAttrEl != nil {
		idAttr = idAttrEl.Value
	}

	var sig *spec.Signature
	var lsig *spec.Signature

	// Traverse the tree looking for a Signature element
	err := etreeutils.NSFindIterate(root, spec.XmlDSigNamespace, spec.SignatureTag, func(sigCtx etreeutils.NSContext, signatureEl *etree.Element) error {
		err := validateShape(signatureEl)
		if err != nil {
			return err
		}
		found := false

		// Hoist _sig declaration before inner callback so the closure can capture it.
		var canonBytes []byte
		var canonAlg spec.XMLCanonicalizationAlgorithmID

		err = etreeutils.NSFindChildrenIterateCtx(sigCtx, signatureEl, spec.XmlDSigNamespace, spec.SignedInfoTag,
			func(ctx etreeutils.NSContext, signedInfo *etree.Element) error {
				c14NMethod, err := etreeutils.NSFindOneChildCtx(ctx, signedInfo, spec.XmlDSigNamespace, spec.CanonicalizationMethodTag)
				if err != nil {
					return err
				}

				if c14NMethod == nil {
					return errors.New("missing CanonicalizationMethod on Signature")
				}

				c14NAlgorithm := c14NMethod.SelectAttrValue(spec.AlgorithmAttr, "")
				canonAlg = spec.XMLCanonicalizationAlgorithmID(c14NAlgorithm)

				// Canonicalize SignedInfo using the shared helper.
				// This ensures validation computes identical bytes to signing (B-003).
				canonBytes, err = canonicalizers.CanonicalizeSignedInfo(signedInfo, canonAlg, sigCtx)
				if err != nil {
					return err
				}

				found = true

				return etreeutils.ErrTraversalHalted
			})
		if err != nil {
			return err
		}

		if !found {
			return errors.New("missing SignedInfo")
		}

		// Unmarshal the signature into a structured Signature type
		_sig := &spec.Signature{}
		err = etreeutils.NSUnmarshalElement(sigCtx, signatureEl, _sig)
		if err != nil {
			return err
		}

		// Store canonical SignedInfo bytes for verifySignedInfo.
		if canonBytes != nil {
			_sig.SetCanonicalSignedInfo(canonBytes)
		}

		// Replace SignedInfo in the tree with its canonical form for compatibility.
		if canonBytes != nil {
			var parsedEl *etree.Element
			parsedDoc := etree.NewDocument()
			if _, err := parsedDoc.ReadFrom(bytes.NewReader(canonBytes)); err == nil {
				parsedEl = parsedDoc.Root()
			}
			if parsedEl != nil {
				signatureEl.InsertChildAt(parsedEl.Index(), parsedEl)
				// Remove the old SignedInfo by tag name.
				for _, child := range signatureEl.ChildElements() {
					if child.Tag == spec.SignedInfoTag {
						signatureEl.RemoveChild(child)
						break
					}
				}
			}
		}

		lsig = _sig

		// Traverse references in the signature to determine whether it has at least
		// one reference to the top level element. If so, conclude the search.
		for _, ref := range _sig.SignedInfo.References {
			frag, err := decodeFragment(ref.URI)
			if err != nil {
				return fmt.Errorf("decode fragment %q: %w", ref.URI, err)
			}
			if ref.URI == "" || frag == idAttr {
				sig = _sig
				return etreeutils.ErrTraversalHalted
			}
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("error finding signature: %w", err)
	}

	if sig == nil && lsig != nil {
		// Accept the signature if:
		//  1. The root has no Id (can't be targeted by a reference URI), or
		//  2. The root IS the Signature itself — enveloping signatures where
		//     references target <Object> children inside the Signature, not the
		//     Signature element itself.
		if idAttr == "" || lsig.UnderlyingElement() == root {
			sig = lsig
		}
	}

	if sig == nil {
		return nil, ErrMissingSignature
	}

	return sig, nil
}
func (ctx *ValidationContext) processKeyInfo(sig *spec.Signature) (trustedCert []byte, err error) {
	if sig.KeyInfo != nil {
		if sig.KeyInfo.HasX509Data() {
			cert, err := ctx.extractFirstX509Cert(sig.KeyInfo)
			if err != nil {
				return nil, err
			}
			return ctx.pinAndValidate(cert)
		}

		typeNames := make([]string, 0, 6)
		if sig.KeyInfo.KeyName != nil {
			typeNames = append(typeNames, "KeyName")
		}
		if sig.KeyInfo.KeyValue != nil {
			typeNames = append(typeNames, "KeyValue")
		}
		if sig.KeyInfo.RetrievalMethod != nil {
			typeNames = append(typeNames, "RetrievalMethod")
		}
		if sig.KeyInfo.PGPData != nil {
			typeNames = append(typeNames, "PGPData")
		}
		if sig.KeyInfo.SPKIData != nil {
			typeNames = append(typeNames, "SPKIData")
		}
		return nil, fmt.Errorf("xmldsig: KeyInfo contains %s but no X509Data — this implementation cannot derive trusted verification material", joinStrings(typeNames, ", "))
	}
	// No KeyInfo present. Fall back to the trusted certificate store.
	switch n := len(ctx.TrustedCertificates); n {
	case 0:
		return nil, errors.New("signature contains no KeyInfo with X509Data and no trusted certificates")
	case 1:
		// Implicit trust: exactly one cert in the store is assumed valid.
		return ctx.TrustedCertificates[0], nil
	default:
		return nil, fmt.Errorf("no KeyInfo and multiple (%d) trusted certificates — unable to select verification material", n)
	}
}

// pinAndValidate compares the extracted cert against the trusted store and validates it.
func (ctx *ValidationContext) pinAndValidate(candidate []byte) ([]byte, error) {
	rootIdx := -1
	for i, root := range ctx.TrustedCertificates {
		if bytes.Equal(candidate, root) {
			rootIdx = i
		}
	}
	if rootIdx == -1 {
		return nil, errors.New("xmldsig: certificate not found in trusted store")
	}
	trustedCert := ctx.TrustedCertificates[rootIdx]
	if err := ctx.verifier.ValidateCertificate(trustedCert); err != nil {
		return nil, fmt.Errorf("certificate validation failed: %w", err)
	}
	return trustedCert, nil
}

// extractFirstX509Cert pulls the first certificate from a KeyInfo's X509Data.
func (ctx *ValidationContext) extractFirstX509Cert(ki *spec.KeyInfo) ([]byte, error) {
	certs := ki.GetX509Certificates()
	if len(certs) == 0 || certs[0].Data == "" {
		return nil, errors.New("xmldsig: missing X509Certificate within KeyInfo")
	}
	data, err := base64.StdEncoding.DecodeString(
		whiteSpace.ReplaceAllString(certs[0].Data, ""))
	if err != nil {
		return nil, errors.New("xmldsig: failed to parse certificate")
	}
	return data, nil
}

// joinStrings joins strings with commas, quoting empty results.
func joinStrings(ss []string, sep string) string {
	if len(ss) == 0 {
		return "(empty KeyInfo)"
	}
	out := ss[0]
	for _, s := range ss[1:] {
		out += sep + s
	}
	return out
}
