package canonicalizers

import (
	"fmt"

	"github.com/isri-pqc/go-xmlsig/spec"
)

// BuildCanonicalizerFromTransforms applies a transform chain and returns the
// resulting canonicalizer. Enveloped-signature transforms are skipped — they
// have no effect on the canonicalizer itself (the Signature element must be
// removed from the DOM before canonicalization).
//
// InclusiveNamespaces parameters are correctly forwarded to exclusive C14N
// constructors so that prefix filtering works as specified by the reference.
func BuildCanonicalizerFromTransforms(transforms []spec.Transform) (Canonicalizer, error) {
	var c Canonicalizer

	for _, t := range transforms {
		algo := spec.XMLCanonicalizationAlgorithmID(t.Algorithm)

		switch algo {
		// Enveloped-signature transform has no effect on the canonicalizer;
		// the Signature element must be removed from the DOM before
		// canonicalization. Callers that need enveloped handling should
		// remove the Signature element themselves.
		case spec.EnvelopedSignatureAlgorithmId:
			continue

		case spec.CanonicalXML10ExclusiveAlgorithmId:
			prefixList := ""
			if t.InclusiveNamespaces != nil {
				prefixList = t.InclusiveNamespaces.PrefixList
			}
			c = MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId:
			prefixList := ""
			if t.InclusiveNamespaces != nil {
				prefixList = t.InclusiveNamespaces.PrefixList
			}
			c = MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(prefixList)

		case spec.CanonicalXML11AlgorithmId:
			c = MakeC14N11Canonicalizer()

		case spec.CanonicalXML11WithCommentsAlgorithmId:
			c = MakeC14N11WithCommentsCanonicalizer()

		case spec.CanonicalXML10AlgorithmId:
			c = MakeC14N10Canonicalizer()

		case spec.CanonicalXML10WithCommentsAlgorithmId:
			c = MakeC14N10WithCommentsCanonicalizer()

		default:
			return nil, fmt.Errorf("unknown transform algorithm %q", t.Algorithm)
		}
	}

	if c == nil {
		c = MakeNullCanonicalizer()
	}

	return c, nil
}
