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

	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/isri-pqc/go-xmlsig/spec"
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
// delimited by single quotes (replaces ' -> ”).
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
	// ErrUnresolvedExternalRef indicates that an external-reference URI could not
	// be resolved and its content was never verified.
	ErrUnresolvedExternalRef = errors.New("xmldsig: external reference could not be resolved and was not verified")
)

// ResolveFn resolves an external reference URI to its raw byte payload.
// Return nil when the URI is unavailable; the caller decides whether that
// constitutes a validation error.
type ResolveFn func(uri string) ([]byte, error)

type ValidationContext struct {
	TrustedCertificates [][]byte
	IdAttribute         string
	// AllowUnresolvedExternalRefs controls handling of external-reference URIs that
	// cannot be resolved (no resolver configured, or the resolver returns nil).
	// When false (default) validation fails with ErrUnresolvedExternalRef: the
	// referenced content was never verified. When true such references are skipped.
	AllowUnresolvedExternalRefs bool
	ResolveExternalRef          ResolveFn // optional; unresolved externals fail unless AllowUnresolvedExternalRefs is set
	verifier                    c.XMLSignatureVerifierModule
	digester                    c.XMLDigestModule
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

// Validate validates the signature found in el.
//
// el must provide the signed document's full namespace context. For documents
// whose signatures rely on namespace declarations made on ancestor elements
// (BDOC shape: the wrapper root declares the namespaces and the
// ds:Signature elements carry none of their own), pass the wrapper root — a
// bare ds:Signature element cannot reproduce the ancestor-declared context
// that the signed digests were computed against.
//
// In a multi-signature wrapper, Validate selects the first signature whose
// references target the passed element. If no reference matches, the last
// signature found is used — but only when the passed element has no Id (it
// cannot be targeted by a reference URI) or is itself that signature; use
// ValidateSig to select a specific signature by its Id.
func (ctx *ValidationContext) Validate(el *etree.Element) error {
	return ctx.validateWith(el, "")
}

// ValidateSig validates the ds:Signature element whose Id attribute equals
// sigId, found within el. el must be the namespace-complete context of the
// signed document (e.g. the BDOC wrapper root) — see Validate.
func (ctx *ValidationContext) ValidateSig(el *etree.Element, sigId string) error {
	return ctx.validateWith(el, sigId)
}

func (ctx *ValidationContext) validateWith(el *etree.Element, sigId string) error {
	if ctx.verifier == nil {
		return fmt.Errorf("xmldsig: signature verifier is nil")
	}

	if ctx.digester == nil {
		return fmt.Errorf("xmldsig: digest module is nil")
	}

	// Make a copy of the element to avoid mutating the one we were passed.
	el = el.Copy()

	sig, err := ctx.findSignature(el, sigId)
	if err != nil {
		return fmt.Errorf("error finding signature: %w", err)
	}

	// Identity of the etree element holding this signature, so the
	// enveloped-signature transform removes exactly this node.
	sigElId := ""
	if sigEl := sig.UnderlyingElement(); sigEl != nil {
		sigElId = sigEl.SelectAttrValue(ctx.IdAttribute, "")
	}

	cert, err := ctx.processKeyInfo(sig)
	if err != nil {
		return fmt.Errorf("error verifying certificate: %w", err)
	}

	return ctx.validateSignature(el, sig, cert, sigElId)
}

// Transform returns a new element equivalent to the passed root el, but with
// the set of transformations described by the ref applied.
func (ctx *ValidationContext) transform(
	el *etree.Element,
	ref *spec.Reference,
	sigElId string,
) (canonicalizers.Canonicalizer, error) {
	c, err := canonicalizers.BuildCanonicalizerFromTransforms(ref.Transforms.Transforms)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: %w", err)
	}

	// Handle enveloped-signature transform: remove the specific Signature
	// element being validated from the element tree before the returned
	// canonicalizer processes it.
	for _, t := range ref.Transforms.Transforms {
		if spec.XMLCanonicalizationAlgorithmID(t.Algorithm) == spec.EnvelopedSignatureAlgorithmId {
			removeSignatureElement(el, sigElId, ctx.IdAttribute)
			break
		}
	}

	return c, nil
}

// digestResolvedElement canonicalises raw bytes from ResolveExternalRef
// (if they constitute well-formed XML) and then hashes the canonical form.
// Non-XML data is treated as opaque and hashed verbatim.
// Applies the full transform chain declared in the reference per XML-DSIG §4.3.3.2.
// If the reference declares NO transforms, identity applies: the raw octets
// are digested directly without parsing or canonicalizing (XML-DSIG §4.3.3.2 / §2.1.1).
func (ctx *ValidationContext) digestResolvedElement(
	raw []byte, digestAlgorithmId string, transforms []spec.Transform,
) ([]byte, error) {
	if len(transforms) == 0 {
		// No transforms declared: identity — digest the raw octets directly
		// (XML-DSig §4.3.3.2 / §2.1.1).
		return ctx.digester.GetDigestFunc(spec.XMLDigestAlgorithmID(digestAlgorithmId))(raw)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err == nil {
		elem := doc.Root()
		if elem != nil {
			canonicalizer, err := canonicalizers.BuildCanonicalizerFromTransforms(transforms)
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
			return fmt.Errorf("xmldsig: missing SignedInfo element")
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

func (ctx *ValidationContext) validateSignature(el *etree.Element, sig *spec.Signature, cert []byte, sigElId string) error {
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
					if !ctx.AllowUnresolvedExternalRefs {
						return fmt.Errorf("xmldsig: external reference %q not verified: no resolver configured: %w", ref.URI, ErrUnresolvedExternalRef)
					}
					continue references_loop
				}
				resolved, err := ctx.ResolveExternalRef(ref.URI)
				if err != nil {
					return fmt.Errorf("resolving external reference %q: %w", ref.URI, err)
				}
				if resolved == nil {
					// Resolver returned nil with no error — either the URI is
					// genuinely unknown or the payload is empty. Fail closed
					// unless skipping is explicitly allowed: the referenced
					// content was never verified.
					if !ctx.AllowUnresolvedExternalRefs {
						return fmt.Errorf("xmldsig: external reference %q not verified: resolver returned nil: %w", ref.URI, ErrUnresolvedExternalRef)
					}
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

		refForTransforms := ref
		if !hasCanonicalizationTransform(ref.Transforms.Transforms) {
			// Node-set reference whose transform chain declares no
			// canonicalization transform (empty, or e.g. only
			// enveloped-signature): per XML-DSig §4.3.3.2 the octets are
			// converted using the document's declared CanonicalizationMethod.
			// Append it to the chain so the remaining transforms (e.g.
			// enveloped-signature) still apply before canonicalization.
			chain := make([]spec.Transform, 0, len(ref.Transforms.Transforms)+1)
			chain = append(chain, ref.Transforms.Transforms...)
			chain = append(chain, spec.Transform{
				Algorithm: sig.SignedInfo.CanonicalizationMethod.Algorithm,
			})
			refForTransforms.Transforms = spec.Transforms{Transforms: chain}
		}

		// Perform all transformations listed in the 'SignedInfo'
		// Basically, this means removing the 'SignedInfo' and returning canonicalizer
		canonicalizer, err := ctx.transform(elContainingSig, &refForTransforms, sigElId)
		if err != nil {
			return fmt.Errorf("error transforming element: %w", err)
		}

		// Canonicalize the transformed element at its final in-document
		// location (shared sign/verify helper: non-exclusive canonicalizers
		// are first enriched with the in-scope ancestor namespace
		// declarations; exclusive canonicalizers walk the parent context
		// themselves).
		canon, err := canonicalizers.CanonicalizeInContext(elContainingSig, canonicalizer)
		if err != nil {
			return fmt.Errorf("error canonicalizing element: %w", err)
		}

		digestAlgorithm := ref.DigestAlgo.Algorithm

		// Digest the transformed XML and compare it to the 'DigestValue' from the 'SignedInfo'
		digest, err := ctx.digester.GetDigestFunc(spec.XMLDigestAlgorithmID(digestAlgorithm))(canon)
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
		return fmt.Errorf("xmldsig: missing SignatureValue element")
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

// removeSignatureElement removes the ds:Signature child that is the specific
// signature being validated from el. Used exclusively for the
// enveloped-signature transform during validation (XML-DSIG §6.2.2): the
// removed node must be the signature containing the reference being
// verified — matched by its Id attribute when available, and always by
// namespace (the child must be in the XML-DSig namespace, so a same-named
// element from another namespace is never treated as a signature). When no
// match is found nothing is removed; the subsequent digest check then fails,
// so the validator fails closed.
func removeSignatureElement(el *etree.Element, sigElId, idAttr string) {
	parentCtx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return
	}
	ctx, err := parentCtx.SubContext(el)
	if err != nil {
		return
	}

	for i, child := range el.Child {
		candidate, ok := child.(*etree.Element)
		if !ok || candidate.Tag != spec.SignatureTag {
			continue
		}
		childCtx, err := ctx.SubContext(candidate)
		if err != nil {
			return
		}
		ns, err := childCtx.LookupPrefix(candidate.Space)
		if err != nil || ns != spec.XmlDSigNamespace {
			continue
		}
		if sigElId != "" && candidate.SelectAttrValue(idAttr, "") != sigElId {
			continue
		}
		el.RemoveChildAt(i)
		return
	}
}

// hasCanonicalizationTransform reports whether the chain declares any
// canonicalization transform. Per XML-DSig §4.3.3.2, a node-set reference
// whose Transform list is empty or contains only non-canonicalizing
// transforms (e.g. enveloped-signature) converts to octets using the
// document's declared CanonicalizationMethod.
func hasCanonicalizationTransform(transforms []spec.Transform) bool {
	for _, t := range transforms {
		switch spec.XMLCanonicalizationAlgorithmID(t.Algorithm) {
		case spec.CanonicalXML10AlgorithmId, spec.CanonicalXML10WithCommentsAlgorithmId,
			spec.CanonicalXML10ExclusiveAlgorithmId, spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId,
			spec.CanonicalXML11AlgorithmId, spec.CanonicalXML11WithCommentsAlgorithmId:
			return true
		}
	}
	return false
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

	// The caller (findSignature) has already established that this element
	// belongs to the XML-DSig namespace. For per-signature validation
	// Validate() operates on a detached copy, so the outer wrapper root's
	// bindings are lost (BDOC shape: the ds prefix is declared on the
	// wrapper root and the Signature element carries no xmlns of its own) —
	// bind the element's own prefix to the XML-DSig namespace so the DSIG
	// children resolve.
	if nsCtx.Prefixes[signatureEl.Space] != spec.XmlDSigNamespace {
		nsCtx.Prefixes[signatureEl.Space] = spec.XmlDSigNamespace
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

// findSignature locates the signature to validate. When sigId is non-empty,
// exactly the signature carrying that Id is selected (ErrMissingSignature if
// absent). Otherwise the first signature whose references target the passed
// element is selected, falling back to the last signature found.
func (ctx *ValidationContext) findSignature(root *etree.Element, sigId string) (*spec.Signature, error) {
	idAttrEl := root.SelectAttr(ctx.IdAttribute)
	idAttr := ""
	if idAttrEl != nil {
		idAttr = idAttrEl.Value
	}

	// When the caller passes a ds:Signature element directly (per-signature
	// validation), Validate() operates on a detached copy: any namespace
	// binding declared OUTSIDE the signature (e.g. the wrapper root in BDOC
	// shape, where the Signature carries no xmlns of its own) is lost. Seed
	// the search context with the element's own prefix bound to the XML-DSig
	// namespace — the search target — so the element itself is found. No-op
	// whenever the prefix is already resolvable (the common paths are
	// unchanged).
	searchCtx := etreeutils.DefaultNSContext
	if root.Tag == spec.SignatureTag {
		if _, err := searchCtx.LookupPrefix(root.Space); err != nil {
			searchCtx = searchCtx.Copy()
			searchCtx.Prefixes[root.Space] = spec.XmlDSigNamespace
		}
	}

	var sig *spec.Signature
	var lsig *spec.Signature

	// Traverse the tree looking for a Signature element
	err := etreeutils.NSFindIterateCtx(searchCtx, root, spec.XmlDSigNamespace, spec.SignatureTag, func(sigCtx etreeutils.NSContext, signatureEl *etree.Element) error {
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
					return fmt.Errorf("xmldsig: missing CanonicalizationMethod on Signature element")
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
			return fmt.Errorf("xmldsig: missing SignedInfo element")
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

		// Explicit selection by signature Id wins and stops the search; any
		// reference-based match on a different signature must not halt.
		if sigId != "" {
			if signatureEl.SelectAttrValue(ctx.IdAttribute, "") == sigId {
				sig = _sig
				return etreeutils.ErrTraversalHalted
			}
			return nil
		}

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

	if sig == nil && sigId == "" && lsig != nil {
		// Accept the signature if:
		//  1. The root has no Id (can't be targeted by a reference URI), or
		//  2. The root IS the Signature itself — enveloping signatures where
		//     references target <Object> children inside the Signature, not the
		//     Signature element itself.
		// An explicit sigId selection that found no match must not fall back
		// to another signature (ErrMissingSignature below).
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
		return nil, fmt.Errorf("xmldsig: KeyInfo has no X509Data and trusted certificate store is empty")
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
		return nil, fmt.Errorf("xmldsig: certificate not found in trusted store")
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
		return nil, fmt.Errorf("xmldsig: no X509Certificate found within KeyInfo/X509Data")
	}
	data, err := base64.StdEncoding.DecodeString(
		whiteSpace.ReplaceAllString(certs[0].Data, ""))
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to parse X509 certificate (invalid base64 encoding)")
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
