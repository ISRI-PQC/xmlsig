package canonicalizers

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
)

// Canonicalizer is an implementation of a canonicalization algorithm.
type Canonicalizer interface {
	Canonicalize(el *etree.Element) ([]byte, error)
	Algorithm() spec.XMLCanonicalizationAlgorithmID
	IsExclusive() bool
}

// ContextualCanonicalizer is implemented by canonicalizers that accept the
// namespace context explicitly. Canonicalize derives the context from the
// element's parent chain, which fails for detached copies; callers that
// canonicalize a detached copy of an attached element pass the context
// built at the original element's position instead.
type ContextualCanonicalizer interface {
	CanonicalizeWithContext(ctx etreeutils.NSContext, el *etree.Element) ([]byte, error)
}

type NullCanonicalizer struct{}

func MakeNullCanonicalizer() Canonicalizer {
	return &NullCanonicalizer{}
}

func (c *NullCanonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	return spec.XMLCanonicalizationAlgorithmID("NULL")
}

func (c *NullCanonicalizer) Canonicalize(el *etree.Element) ([]byte, error) {
	scope := make(map[string]string)
	return CanonicalSerialize(canonicalPrep(el, scope, true))
}

func (c *NullCanonicalizer) IsExclusive() bool {
	return false
}

type c14N10ExclusiveCanonicalizer struct {
	prefixList string
	comments   bool
}

// MakeC14N10ExclusiveCanonicalizerWithPrefixList constructs an exclusive Canonicalizer
// from a PrefixList in NMTOKENS format (a white space separated list).
func MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixList string) Canonicalizer {
	return &c14N10ExclusiveCanonicalizer{
		prefixList: prefixList,
		comments:   false,
	}
}

// MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList constructs an exclusive Canonicalizer
// from a PrefixList in NMTOKENS format (a white space separated list).
func MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(prefixList string) Canonicalizer {
	return &c14N10ExclusiveCanonicalizer{
		prefixList: prefixList,
		comments:   true,
	}
}

// Canonicalize transforms the input Element into a serialized XML document in canonical form.
func (c *c14N10ExclusiveCanonicalizer) Canonicalize(el *etree.Element) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	return c.CanonicalizeWithContext(ctx, el)
}

// CanonicalizeWithContext canonicalizes the input Element against the given
// namespace context, which is the context in scope ABOVE the element
// (TransformExcC14nWithContext applies SubContext internally).
func (c *c14N10ExclusiveCanonicalizer) CanonicalizeWithContext(ctx etreeutils.NSContext, el *etree.Element) ([]byte, error) {
	el = el.Copy()
	if err := TransformExcC14nWithContext(ctx, el, c.prefixList, c.comments); err != nil {
		return nil, err
	}
	return CanonicalSerialize(el)
}

func (c *c14N10ExclusiveCanonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	if c.comments {
		return spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId
	}
	return spec.CanonicalXML10ExclusiveAlgorithmId
}

func (c *c14N10ExclusiveCanonicalizer) IsExclusive() bool {
	return true
}

type c14N11Canonicalizer struct {
	comments bool
}

// MakeC14N11Canonicalizer constructs an inclusive canonicalizer.
func MakeC14N11Canonicalizer() Canonicalizer {
	return &c14N11Canonicalizer{
		comments: false,
	}
}

// MakeC14N11WithCommentsCanonicalizer constructs an inclusive canonicalizer.
func MakeC14N11WithCommentsCanonicalizer() Canonicalizer {
	return &c14N11Canonicalizer{
		comments: true,
	}
}

// Canonicalize transforms the input Element into a serialized XML document in canonical form.
func (c *c14N11Canonicalizer) Canonicalize(el *etree.Element) ([]byte, error) {
	scope := make(map[string]string)
	b, err := CanonicalSerialize(canonicalPrep(el, scope, c.comments))
	if err != nil {
		return nil, err
	}
	return convertC14N11Characters(b), nil
}

func (c *c14N11Canonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	if c.comments {
		return spec.CanonicalXML11WithCommentsAlgorithmId
	}
	return spec.CanonicalXML11AlgorithmId
}

func (c *c14N11Canonicalizer) IsExclusive() bool {
	return false
}

type c14N10Canonicalizer struct {
	comments bool
}

// MakeC14N10Canonicalizer constructs an inclusive canonicalizer.
func MakeC14N10Canonicalizer() Canonicalizer {
	return &c14N10Canonicalizer{
		comments: false,
	}
}

// MakeC14N10WithCommentsCanonicalizer constructs an inclusive canonicalizer.
func MakeC14N10WithCommentsCanonicalizer() Canonicalizer {
	return &c14N10Canonicalizer{
		comments: true,
	}
}

// Canonicalize transforms the input Element into a serialized XML document in canonical form.
func (c *c14N10Canonicalizer) Canonicalize(el *etree.Element) ([]byte, error) {
	scope := make(map[string]string)
	return CanonicalSerialize(canonicalPrep(el, scope, c.comments))
}

func (c *c14N10Canonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	if c.comments {
		return spec.CanonicalXML10WithCommentsAlgorithmId
	}
	return spec.CanonicalXML10AlgorithmId
}

func (c *c14N10Canonicalizer) IsExclusive() bool {
	return false
}

const nsSpace = "xmlns"

// canonicalPrep accepts an *etree.Element and transforms it into one which is ready
// for serialization into inclusive canonical form. Specifically this
// entails:
//
// 1. Stripping REDUNDANT re-declarations of namespaces (same prefix bound
//    to the same URI); re-bindings (different URI) are retained
// 2. Sorting attributes into canonical order
//
// Inclusive canonicalization does not strip unused namespaces.
//
// TODO(russell_h): This is very similar to excCanonicalPrep - perhaps they should
// be unified into one parameterized function?
func canonicalPrep(el *etree.Element, seenSoFar map[string]string, comments bool) *etree.Element {
	sanitizeNullBytes(el)
	_seenSoFar := make(map[string]string, len(seenSoFar))
	for k, v := range seenSoFar {
		_seenSoFar[k] = v
	}

	ne := el.Copy()
	sort.Sort(etreeutils.NewSortedAttrs(etreeutils.DefaultNSContext, ne.Attr))
	n := 0
	for _, attr := range ne.Attr {
		if attr.Space != nsSpace {
			ne.Attr[n] = attr
			n++
			continue
		}
		key := attr.Space + ":" + attr.Key
		if prev, seen := _seenSoFar[key]; !seen || prev != attr.Value {
			ne.Attr[n] = attr
			n++
			_seenSoFar[key] = attr.Value
		}
	}
	ne.Attr = ne.Attr[:n]

	// Strip PIs unconditionally and comments for the no-comments variants;
	// the C14N 1.0 and 1.1 specs drop PIs from the canonical form in all
	// algorithm variants.
	c := 0
	for c < len(ne.Child) {
		switch ne.Child[c].(type) {
		case *etree.ProcInst:
			ne.RemoveChildAt(c)
		case *etree.Comment:
			if !comments {
				ne.RemoveChildAt(c)
			} else {
				c++
			}
		default:
			c++
		}
	}

	for i, token := range ne.Child {
		childElement, ok := token.(*etree.Element)
		if ok {
			ne.Child[i] = canonicalPrep(childElement, _seenSoFar, comments)
		}
	}

	return ne
}

// sanitizeNullBytes replaces all \x00 (null) characters in element text content,
// attributes, and comments with a space. This prevents attackers from crafting
// documents where the human-readable form differs from the hashed form.
// See: https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing
func sanitizeNullBytes(el *etree.Element) {
	// Strip null bytes from tag-space content (text nodes, CDATA, comments)
	for _, child := range el.Child {
		switch c := child.(type) {
		case *etree.CharData:
			c.Data = strings.ReplaceAll(c.Data, "\x00", " ")
		case *etree.Comment:
			c.Data = strings.ReplaceAll(c.Data, "\x00", " ")
		case *etree.Element:
			// Sanitize tag name and namespace prefix to prevent null-byte
			// injection in element identifiers (e.g. "\x00Data" vs "Data").
			c.Tag = strings.ReplaceAll(c.Tag, "\x00", " ")
			c.Space = strings.ReplaceAll(c.Space, "\x00", " ")
			sanitizeNullBytes(c) // recurse into children
		}
	}
	// Strip null bytes from attribute values
	for i := range el.Attr {
		el.Attr[i].Value = strings.ReplaceAll(el.Attr[i].Value, "\x00", " ")
	}
	// Strip null bytes from attribute namespace prefixes
	for i := range el.Attr {
		el.Attr[i].Space = strings.ReplaceAll(el.Attr[i].Space, "\x00", " ")
	}
}

// convertC14N11Characters implements the C14N 1.1 "Character references"
// rule (W3C REC, section 2.3): characters 0x01-0x08, 0x0B, 0x0C,
// 0x0E-0x1F, 0x7F-0x84 and 0x86-0x9F must be written as numeric character
// references in the canonical form; 0x85 (NEL) stays raw. A numeric
// character reference decodes to the same character whether it appears in
// element content or an attribute value, so replacing the raw UTF-8 bytes
// after serialization produces exactly the canonical form.
func convertC14N11Characters(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if needsC14N11Conversion(r) {
			out = append(out, fmt.Sprintf("&#x%X;", r)...)
		} else {
			out = append(out, b[i:i+size]...)
		}
		i += size
	}
	if out == nil {
		return b
	}
	return out
}

func needsC14N11Conversion(r rune) bool {
	switch {
	case r >= 0x01 && r <= 0x08:
		return true
	case r == 0x0B || r == 0x0C:
		return true
	case r >= 0x0E && r <= 0x1F:
		return true
	case r >= 0x7F && r <= 0x84:
		return true
	case r >= 0x86 && r <= 0x9F:
		return true
	}
	return false
}

func CanonicalSerialize(el *etree.Element) ([]byte, error) {
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	doc.WriteSettings = etree.WriteSettings{
		CanonicalAttrVal: true,
		CanonicalEndTags: true,
		CanonicalText:    true,
	}

	return doc.WriteToBytes()
}

// CanonicalizeSignedInfo produces a C14N-compliant byte representation of a SignedInfo
// element. It mirrors the namespace-detachment logic used during signing so that
// validation hashes the same bytes — preventing sign/validate asymmetry.
//
// The nsCtx parameter is the namespace context surrounding the SignedInfo element,
// as built by etreeutils.NSBuildParentContext + SubContext (identical to the signing path).
func CanonicalizeSignedInfo(signedInfo *etree.Element, alg spec.XMLCanonicalizationAlgorithmID, nsCtx etreeutils.NSContext) ([]byte, error) {
	switch alg {
	case spec.CanonicalXML10ExclusiveAlgorithmId, spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId:
		// Exclusive C14N 1.0 uses TransformExcC14n which handles namespace scoping.
		// Comments param controlled by whether this is the "WithComments" variant.
		detached := signedInfo.Copy()
		prefixList := ""
		comments := alg == spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId
		if err := TransformExcC14nWithContext(nsCtx, detached, prefixList, comments); err != nil {
			return nil, err
		}
		return CanonicalSerialize(detached)

	case spec.CanonicalXML11AlgorithmId, spec.CanonicalXML11WithCommentsAlgorithmId:
		// C14N 1.1: detach into namespace context, then prep + serialize.
		detached, err := etreeutils.NSDetatch(nsCtx, signedInfo)
		if err != nil {
			return nil, err
		}
		comments := alg == spec.CanonicalXML11WithCommentsAlgorithmId
		scope := make(map[string]string)
		prepped := canonicalPrep(detached, scope, comments)
		b, err := CanonicalSerialize(prepped)
		if err != nil {
			return nil, err
		}
		return convertC14N11Characters(b), nil

	case spec.CanonicalXML10AlgorithmId, spec.CanonicalXML10WithCommentsAlgorithmId:
		// Inclusive C14N 1.0: detach into namespace context to include ancestor
		// ns declarations, then prep + serialize.  This mirrors the signing path
		// which enriches SignedInfo via CollectAllNamespacesForNonExclusiveCanonicalizer
		// before canonicalizing — without the detachment the validator misses
		// the ds: xmlns:ds declaration inherited from the Signature parent.
		detached, err := etreeutils.NSDetatch(nsCtx, signedInfo)
		if err != nil {
			return nil, err
		}
		comments := alg == spec.CanonicalXML10WithCommentsAlgorithmId
		scope := make(map[string]string)
		prepped := canonicalPrep(detached, scope, comments)
		return CanonicalSerialize(prepped)

	default:
		// A nil canonical form here would make the signature check run over
		// an empty byte slice; fail with an explicit error instead.
		return nil, fmt.Errorf("xmldsig: unknown canonicalization algorithm %q", string(alg))
	}
}

func CollectAllNamespacesForNonExclusiveCanonicalizer(source, target *etree.Element) (*etree.Element, error) {
	// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
	// of the element must declare all namespaces that are in scope at it's final
	// enveloped location in the document. In order to do that, we're going to construct
	// a series of cascading NSContexts to capture namespace declarations:

	// First get the context surrounding the element we are signing.
	sourceRootNSCtx, err := etreeutils.NSBuildParentContext(source)
	if err != nil {
		return nil, fmt.Errorf("error building context: %w", err)
	}

	// Then capture any declarations on the element itself.
	sourceNSCtx, err := sourceRootNSCtx.SubContext(source)
	if err != nil {
		return nil, fmt.Errorf("error building context: %w", err)
	}

	// Finally detatch the element in order to capture all of the namespace
	// declarations in the scope we've constructed.
	return etreeutils.NSDetatch(sourceNSCtx, target)
}

// CanonicalizeInContext canonicalizes an element that is attached to its FINAL
// location in a document tree. It is the single shared flow for digesting an
// in-document element "at its final location" (C14N 1.1 §2.4/§4.6 document
// subsets: a fragment's canonical form is defined relative to the namespace
// context in scope at the element's position):
//   - non-exclusive canonicalizers (C14N 1.1, inclusive C14N 1.0) do NOT walk
//     parent trees themselves, so the element is first enriched with the
//     in-scope ancestor namespace declarations;
//   - exclusive canonicalizers (exclusive C14N 1.0) walk the parent context
//     themselves inside Canonicalize (NSBuildParentContext) and their
//     exclusive serialization drops superfluous declarations, so no
//     pre-enrichment is applied.
//
// The element must be attached to the tree before calling this.
func CanonicalizeInContext(el *etree.Element, c Canonicalizer) ([]byte, error) {
	target := el
	if !c.IsExclusive() {
		enriched, err := CollectAllNamespacesForNonExclusiveCanonicalizer(el, el)
		if err != nil {
			return nil, err
		}
		target = enriched
	}
	return c.Canonicalize(target)
}
