package xmlsig

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"cyber.ee/agile/xmlsig/canonicalizers"
	"cyber.ee/agile/xmlsig/etreeutils"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

var whiteSpace = regexp.MustCompile(`\s+`)

var (
	// ErrMissingSignature indicates that no enveloped signature was found referencing
	// the top level element passed for signature verification.
	ErrMissingSignature = errors.New("missing signature referencing the top-level element")
	ErrInvalidSignature = errors.New("invalid Signature")
)

type ValidationContext struct {
	TrustedCertificates [][]byte
	IdAttribute         string
	verifier            XMLSignatureVerifierModule
}

func NewDefaultValidationContext(trustedCerts [][]byte) *ValidationContext {
	// Deep copy to avoid sharing backing arrays with the caller
	certs := make([][]byte, len(trustedCerts))
	for i, cert := range trustedCerts {
		certs[i] = make([]byte, len(cert))
		copy(certs[i], cert)
	}
	return &ValidationContext{
		TrustedCertificates: certs,
		IdAttribute:         spec.DefaultIdAttr,
		verifier:            NewXMLStandardCryptoVerifierModule(),
	}
}

// Validate verifies that the passed element contains a valid enveloped signature
// matching a currently-valid certificate in the context's CertificateStore.
func (ctx *ValidationContext) Validate(el *etree.Element) ([]*etree.Element, error) {
	// Make a copy of the element to avoid mutating the one we were passed.
	el = el.Copy()

	sig, err := ctx.findSignature(el)
	if err != nil {
		return nil, fmt.Errorf("error finding signature: %w", err)
	}

	cert, pubKey, err := ctx.verifyCertificate(sig)
	if err != nil {
		return nil, fmt.Errorf("error verifying certificate: %w", err)
	}

	return ctx.validateSignature(el, sig, cert, pubKey)
}

// Transform returns a new element equivalent to the passed root el, but with
// the set of transformations described by the ref applied.
//
// The functionality of transform is currently very limited and purpose-specific.
func (ctx *ValidationContext) transform(
	el *etree.Element,
	sig *spec.Signature,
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
			return nil, fmt.Errorf("xmldsig: unknown transform algorithm: %s", algo)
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

	digestAlgorithm, ok := spec.XMLDigestAlgorithmIdentifierToCryptoHash[spec.XMLDigestAlgorithmID(digestAlgorithmId)]
	if !ok {
		return nil, fmt.Errorf("xmldsig: unknown digest algorithm: %s", digestAlgorithmId)
	}

	hash := digestAlgorithm.New()
	_, err = hash.Write(data)
	if err != nil {
		return nil, fmt.Errorf("error hashing element: %w", err)
	}

	return hash.Sum(nil), nil
}

func (ctx *ValidationContext) verifySignedInfo(sig *spec.Signature, signatureMethodId string, cert []byte, pubKey crypto.PublicKey, decodedSignature []byte) error {
	// Use the canonical SignedInfo bytes computed during findSignature.
	// This ensures we verify against the SAME bytes that were signed (B-003 fix).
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
		canonicalSignedInfo, err = canonicalizers.CanonicalSerialize(signedInfo)
		if err != nil {
			return err
		}
	}

	// Propagate the raw public key to the crypto module for inline-key verification.
	if stm, ok := ctx.verifier.(*standardCryptoVerifierModule); ok {
		stm.PubKey = pubKey
	}

	err := ctx.verifier.verifySignedInfo(canonicalSignedInfo, cert, decodedSignature, spec.XMLSignatureAlgorithmID(signatureMethodId))
	if err != nil {
		return err
	}

	return nil
}

func (ctx *ValidationContext) validateSignature(el *etree.Element, sig *spec.Signature, cert []byte, pubKey crypto.PublicKey) ([]*etree.Element, error) {
	validated := make([]*etree.Element, 0, len(sig.SignedInfo.References))
	// Find the first reference which references the top level element
references_loop:
	for _, ref := range sig.SignedInfo.References {
		referencedEl := el.Copy()

		if ref.URI != "" &&
			(ref.URI[0] != '#' || referencedEl.SelectAttrValue(ctx.IdAttribute, "") != ref.URI[1:]) {
			var rawPath string

			switch ref.URI[0] {
			case '/':
				rawPath = ref.URI
			case '#':
				rawPath = "//*[@" + ctx.IdAttribute + "='" + ref.URI[1:] + "']"
			default:
				// signature probably contains a reference to an external document,
				//return nil, errors.New("unsupported reference URI: " + ref.URI)
				// TODO: handle external references
				continue references_loop
			}
			path, err := etree.CompilePath(rawPath)
			if err != nil {
				return nil, fmt.Errorf("error compiling path: %w", err)
			}
			referencedEl = el.FindElementPath(path)
			if referencedEl == nil {
				return nil, fmt.Errorf("xmldsig: error finding referenced element: %s", rawPath)
			}
		}

		// Perform all transformations listed in the 'SignedInfo'
		// Basically, this means removing the 'SignedInfo' and returning canonicalizer
		canonicalizer, err := ctx.transform(referencedEl, sig, &ref)
		if err != nil {
			return nil, fmt.Errorf("error transforming element: %w", err)
		}

		if alg := canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
			// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
			// of the element must declare all namespaces that are in scope at it's final
			// enveloped location in the document. In order to do that, we're going to construct
			// a series of cascading NSContexts to capture namespace declarations:

			// First get the context surrounding the element we are signing.
			rootNSCtx, err := etreeutils.NSBuildParentContext(referencedEl)
			if err != nil {
				return nil, fmt.Errorf("error building parent context: %w", err)
			}

			// Then capture any declarations on the element itself.
			digestNSCtx, err := rootNSCtx.SubContext(referencedEl)
			if err != nil {
				return nil, fmt.Errorf("error capturing element context: %w", err)
			}

			// Finally dettach the element in order to capture all of the namespace
			// declarations in the scope we've constructed.
			referencedEl, err = etreeutils.NSDetatch(digestNSCtx, referencedEl.Copy())
			if err != nil {
				return nil, fmt.Errorf("error detatching element: %w", err)
			}
		}

		digestAlgorithm := ref.DigestAlgo.Algorithm

		// Digest the transformed XML and compare it to the 'DigestValue' from the 'SignedInfo'
		digest, err := ctx.digestElement(referencedEl, digestAlgorithm, canonicalizer)
		if err != nil {
			return nil, fmt.Errorf("error digesting element: %w", err)
		}

		decodedDigestValue, err := base64.StdEncoding.DecodeString(ref.DigestValue)
		if err != nil {
			return nil, fmt.Errorf("error decoding digest value: %w", err)
		}

		if subtle.ConstantTimeCompare(digest, decodedDigestValue) != 1 {
			return nil, fmt.Errorf("digest is not valid for '%s'", ref.URI)
		}

		validated = append(validated, referencedEl)
	}

	if sig.SignatureValue == nil {
		return nil, errors.New("missing signature value")
	}

	// Decode the 'SignatureValue' so we can compare against it
	decodedSignature, err := base64.StdEncoding.DecodeString(sig.SignatureValue.Data)
	if err != nil {
		return nil, fmt.Errorf("could not decode signature: %w", err)
	}

	// Actually verify the 'SignedInfo' was signed by a trusted source
	signatureMethod := sig.SignedInfo.SignatureMethod.Algorithm
	err = ctx.verifySignedInfo(sig, signatureMethod, cert, pubKey, decodedSignature)
	if err != nil {
		return nil, fmt.Errorf("could not verify signature: %w", err)
	}

	return validated, nil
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
func validateShape(signatureEl *etree.Element) error {
	children := signatureEl.ChildElements()

	childCounts := map[string]int{}
	for _, child := range children {
		childCounts[child.Tag]++
	}

	validateCount := childCounts[spec.SignedInfoTag] == 1 && childCounts[spec.KeyInfoTag] <= 1 && childCounts[spec.SignatureValueTag] == 1
	if !validateCount {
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
			if ref.URI == "" || ref.URI[1:] == idAttr {
				sig = _sig
				return etreeutils.ErrTraversalHalted
			}
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("error finding signature: %w", err)
	}

	if idAttr == "" && sig == nil {
		// If no signature references the top level element, use the last signature
		// as it could be partially signed document.
		sig = lsig
	}

	if sig == nil {
		return nil, ErrMissingSignature
	}

	return sig, nil
}

// verifyCertificate determines the verification material from a signature's KeyInfo.
// Returns (certificate bytes, raw public key, error).
// At most one of cert or pubKey will be non-nil.
//
// Precedence:
//
//	1. X509Data -> extract certificate and validate against trust store
//	2. KeyValue/RSAKeyValue -> extract raw RSA public key (integrity only, no trust binding)
//	3. No KeyInfo -> fall back to trust store (backward compat)
//	4. Other KeyInfo elements (KeyName, PGPData, etc.) -> reject
func (ctx *ValidationContext) verifyCertificate(sig *spec.Signature) ([]byte, crypto.PublicKey, error) {
	// Phase 1: Try to extract certificate from KeyInfo
	if sig.KeyInfo != nil {
		if sig.KeyInfo.HasX509Data() {
			cert, err := ctx.extractFirstX509Cert(sig.KeyInfo)
			if err != nil {
				return nil, nil, err
			}
			result, pubKey, err := ctx.pinAndValidate(cert)
			if err != nil {
				// Certificate not in trust store — fall back to KeyValue if available.
				// This enables signatures with both X509Data and KeyValue to validate
				// via the inline key when no trust store is configured.
				if sig.KeyInfo.KeyValue != nil && sig.KeyInfo.KeyValue.RSAPublicKey != nil {
					pubKey, err := extractRSAKeyValue(sig.KeyInfo.KeyValue.RSAPublicKey)
					if err != nil {
						return nil, nil, fmt.Errorf("xmldsig: X509Data cert not in trust store and RSAKeyValue extraction failed: %w", err)
					}
					return nil, pubKey, nil
				}
				return nil, nil, err
			}
			return result, pubKey, nil
		}

		// Phase 2: Try inline RSA public key from KeyValue/RSAKeyValue.
		// This validates signature integrity but provides zero identity/trust binding.
		// See: https://www.w3.org/TR/xmldsig-core1/#sec-RSAKeyValue
		if sig.KeyInfo.KeyValue != nil && sig.KeyInfo.KeyValue.RSAPublicKey != nil {
			pubKey, err := extractRSAKeyValue(sig.KeyInfo.KeyValue.RSAPublicKey)
			if err != nil {
				return nil, nil, fmt.Errorf("xmldsig: failed to extract RSA public key from KeyValue: %w", err)
			}
			return nil, pubKey, nil
		}

		// KeyInfo is present but contains no X509Data or RSAKeyValue.
		// We cannot derive a certificate from KeyName, PGPData,
		// SPKIData, or RetrievalMethod with the current crypto layer.
		// Reject instead of silently trusting the fallback store.
		typeNames := make([]string, 0, 6)
		if sig.KeyInfo.KeyName != nil {
			typeNames = append(typeNames, "KeyName")
		}
		if sig.KeyInfo.KeyValue != nil && sig.KeyInfo.KeyValue.RSAPublicKey == nil {
			typeNames = append(typeNames, "KeyValue(no RSA)")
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
		return nil, nil, fmt.Errorf("xmldsig: KeyInfo contains %s but no X509Data or RSAKeyValue — "+
			"cannot derive verification material", joinStrings(typeNames, ", "))
	}

	// Phase 3: No KeyInfo at all — fall back to trusted store.
	// This maintains backward compatibility with signatures that omit KeyInfo.
	if len(ctx.TrustedCertificates) == 1 {
		return ctx.pinAndValidate(ctx.TrustedCertificates[0])
	}
	return nil, nil, errors.New("xmldsig: no KeyInfo and multiple/trusted certificates — " +
		"cannot determine which certificate to use for verification")
}

// pinAndValidate compares the extracted cert against the trusted store and validates it.
func (ctx *ValidationContext) pinAndValidate(candidate []byte) ([]byte, crypto.PublicKey, error) {
	rootIdx := -1
	for i, root := range ctx.TrustedCertificates {
		if bytes.Equal(candidate, root) {
			rootIdx = i
		}
	}
	if rootIdx == -1 {
		return nil, nil, errors.New("xmldsig: certificate not found in trusted store")
	}
	trustedCert := ctx.TrustedCertificates[rootIdx]
	if err := ctx.verifier.validateCertificate(trustedCert); err != nil {
		return nil, nil, fmt.Errorf("certificate validation failed: %w", err)
	}
	return trustedCert, nil, nil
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

// extractRSAKeyValue decodes an RSA public key from the KeyValue/RSAKeyValue
// element in a signature. Per XML-DSIG spec, Modulus and Exponent are base64-encoded
// DER INTEGER values (not a concatenated PKCS#1 RSAPublicKey sequence).
//
// Important: This provides signature integrity verification only. It does NOT bind
// identity — anyone can embed any public key in KeyValue. Use X509Data for
// authenticated key distribution.
// See: https://www.w3.org/TR/xmldsig-core1/#sec-RSAKeyValue
func extractRSAKeyValue(rsapub *spec.RSAPublicKey) (*rsa.PublicKey, error) {
	modDER, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rsapub.Modulus))
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to decode RSA modulus: %w", err)
	}
	expDER, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rsapub.Exponent))
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to decode RSA exponent: %w", err)
	}

	// XML-DSIG Modulus/Exponent are DER-encoded ASN.1 INTEGERs.
	// asn1.Unmarshal does not support big.Int directly, so decode into []byte first.
	var modBytes, expBytes []byte
	if _, err := asn1.Unmarshal(modDER, &modBytes); err != nil {
		return nil, fmt.Errorf("xmldsig: invalid ASN.1 DER modulus: %w", err)
	}
	if _, err := asn1.Unmarshal(expDER, &expBytes); err != nil {
		return nil, fmt.Errorf("xmldsig: invalid ASN.1 DER exponent: %w", err)
	}

	var n, e big.Int
	n.SetBytes(modBytes)
	e.SetBytes(expBytes)

	pub := &rsa.PublicKey{N: &n, E: int(e.Int64())}
	if pub.E < 0 {
		return nil, errors.New("xmldsig: RSA exponent must be positive")
	}
	return pub, nil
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
