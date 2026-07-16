package canonicalizers

import (
	"sort"
	"strings"

	"cyber.ee/agile/xmlsig/etreeutils"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

// Canonicalizer is an implementation of a canonicalization algorithm.
type Canonicalizer interface {
	Canonicalize(el *etree.Element) ([]byte, error)
	Algorithm() spec.XMLCanonicalizationAlgorithmID
}

type NullCanonicalizer struct{}

func MakeNullCanonicalizer() Canonicalizer {
	return &NullCanonicalizer{}
}

func (c *NullCanonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	return spec.XMLCanonicalizationAlgorithmID("NULL")
}

func (c *NullCanonicalizer) Canonicalize(el *etree.Element) ([]byte, error) {
	scope := make(map[string]struct{})
	return CanonicalSerialize(CanonicalPrep(el, scope, false, true))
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

	el = el.Copy()
	if err = TransformExcC14nWithContext(ctx, el, c.prefixList, c.comments); err != nil {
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
	scope := make(map[string]struct{})
	return CanonicalSerialize(CanonicalPrep(el, scope, true, c.comments))
}

func (c *c14N11Canonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	if c.comments {
		return spec.CanonicalXML11WithCommentsAlgorithmId
	}
	return spec.CanonicalXML11AlgorithmId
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
	scope := make(map[string]struct{})
	return CanonicalSerialize(CanonicalPrep(el, scope, true, c.comments))
}

func (c *c14N10Canonicalizer) Algorithm() spec.XMLCanonicalizationAlgorithmID {
	if c.comments {
		return spec.CanonicalXML10WithCommentsAlgorithmId
	}
	return spec.CanonicalXML10AlgorithmId
}

const nsSpace = "xmlns"

// CanonicalPrep accepts an *etree.Element and transforms it into one which is ready
// for serialization into inclusive canonical form. Specifically this
// entails:
//
// 1. Stripping re-declarations of namespaces
// 2. Sorting attributes into canonical order
//
// Inclusive canonicalization does not strip unused namespaces.
//
// TODO(russell_h): This is very similar to excCanonicalPrep - perhaps they should
// be unified into one parameterized function?
func CanonicalPrep(el *etree.Element, seenSoFar map[string]struct{}, strip bool, comments bool) *etree.Element {
	sanitizeNullBytes(el)
	_seenSoFar := make(map[string]struct{})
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
		if _, seen := _seenSoFar[key]; !seen {
			ne.Attr[n] = attr
			n++
			_seenSoFar[key] = struct{}{}
		}
	}
	ne.Attr = ne.Attr[:n]

	if !comments {
		c := 0
		for c < len(ne.Child) {
			if _, ok := ne.Child[c].(*etree.Comment); ok {
				ne.RemoveChildAt(c)
			} else {
				c++
			}
		}
	}

	for i, token := range ne.Child {
		childElement, ok := token.(*etree.Element)
		if ok {
			ne.Child[i] = CanonicalPrep(childElement, _seenSoFar, strip, comments)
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
		}
	}
	// Strip null bytes from attribute values
	for i := range el.Attr {
		el.Attr[i].Value = strings.ReplaceAll(el.Attr[i].Value, "\x00", " ")
	}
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
		scope := make(map[string]struct{})
		prepped := CanonicalPrep(detached, scope, true, comments)
		return CanonicalSerialize(prepped)

	case spec.CanonicalXML10AlgorithmId, spec.CanonicalXML10WithCommentsAlgorithmId:
		// Inclusive C14N 1.0: just prep + serialize.
		comments := alg == spec.CanonicalXML10WithCommentsAlgorithmId
		scope := make(map[string]struct{})
		prepped := CanonicalPrep(signedInfo, scope, true, comments)
		return CanonicalSerialize(prepped)

	default:
		return nil, nil
	}
}
