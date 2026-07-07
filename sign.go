package xmlsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"maps"
	"slices"
	"strconv"

	"cyber.ee/agile/xmlsig/canonicalizers"
	"cyber.ee/agile/xmlsig/etreeutils"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

type XMLSignatureBuilder struct {
	IdAttribute   string
	Prefix        string
	canonicalizer canonicalizers.Canonicalizer
	digestMethod  spec.XMLDigestAlgorithmID

	keyInfo *etree.Element

	signatureId string

	parent                 *etree.Element
	parentElementIDsToSign []string

	unsignedObjects map[*etree.Element][]string

	signedObjects []*etree.Element

	externalReferences []*etree.Element
}

// NewXMLSignatureBuilder creates a new XMLSignatureBuilder
// The default ID attribute is "ID" and the default prefix is "ds".
// The default canonicalizer is C14N11.
// The default digest method is SHA256.
func NewXMLSignatureBuilder() *XMLSignatureBuilder {
	return &XMLSignatureBuilder{
		IdAttribute:   spec.DefaultIdAttr,
		Prefix:        spec.DefaultPrefix,
		canonicalizer: canonicalizers.MakeC14N11Canonicalizer(),
		digestMethod:  spec.SHA256DigestAlgorithmId,
	}
}

// func (b *XMLSignatureBuilder) GetCerts() [][]byte {
// 	// deep copy to prevent modifying b.certs
// 	c := make([][]byte, len(b.certs))
// 	for i, cert := range b.certs {
// 		c[i] = make([]byte, len(cert))
// 		copy(c[i], cert)
// 	}
// 	return c
// }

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

// "" empty string in IDsToSign represents signing the whole parent as enveloped signature
func (b *XMLSignatureBuilder) WithParent(parent *etree.Element, IDsToSign []string) *XMLSignatureBuilder {
	b.parent = parent
	b.parentElementIDsToSign = IDsToSign
	return b
}

// UnsignedObjects will be copied to the signature within the <ds:Object> tag, but not referenced in the signature as a whole.
// Instead, use objects[el] = list-if-IDs to identify, which XML elements from these objects should be referenced.
// Make sure the key of ID attribute is equal to b.IdAttribute.
func (b *XMLSignatureBuilder) WithUnsignedObjects(objects map[*etree.Element][]string) *XMLSignatureBuilder {
	b.unsignedObjects = objects
	return b
}

// SignedObjects will be automatically given <ds:Object ID=xy> and referenced as a whole.
func (b *XMLSignatureBuilder) WithSignedObjects(objects []*etree.Element) *XMLSignatureBuilder {
	b.signedObjects = objects
	return b
}

func (b *XMLSignatureBuilder) WithExternalReferences(uris []string) *XMLSignatureBuilder {
	b.externalReferences = make([]*etree.Element, len(uris))

	for i, uri := range uris {
		b.externalReferences[i] = b.buildExternalReference(uri)
	}

	return b
}

func (b *XMLSignatureBuilder) buildExternalReference(uri string) *etree.Element {
	// TODO: handle files and URL (maybe Go has some univeral URI parser that can get multiple types of URIs based on protocol?)
	// fill these values:
	var digestMethod spec.XMLDigestAlgorithmID
	var digestValue []byte

	// Reference
	ref := etree.NewElement(spec.ReferenceTag)
	// add URI attribute
	ref.CreateAttr(spec.URIAttr, uri)

	// do we need transforms when having external reference?
	// // Reference/Transforms
	// transforms := ref.CreateElement(spec.TransformsTag)

	// // Reference/Transforms/Transform1
	// t1 := transforms.CreateElement(spec.TransformTag)

	// Reference/DigestMethod
	ref.CreateElement(spec.DigestMethodTag).CreateAttr(spec.AlgorithmAttr, digestMethod.String())

	// Reference/DigestValue
	ref.CreateElement(spec.DigestValueTag).SetText(base64.StdEncoding.EncodeToString(digestValue))
	return nil
}

// Returns the signature element. If parent was set, it will have the signature appended to it in memory.
func (b *XMLSignatureBuilder) BuildSignature(sm XMLSignatureSignerModule) (*etree.Element, error) {
	xmlSignatureAlgorithmID, err := sm.getXMLSignatureAlgorithmID()
	if err != nil {
		return nil, err
	}

	if len(b.parentElementIDsToSign) == 0 && len(b.unsignedObjects) == 0 && len(b.signedObjects) == 0 && len(b.externalReferences) == 0 {
		return nil, errors.New("xmldsig: no elements to sign")
	}

	if len(b.parentElementIDsToSign) != 0 && b.parent == nil {
		return nil, errors.New("xmldsig: parent element missing")
	}

	// find parent elements to sign
	parentElementsToSign := make([]*etree.Element, len(b.parentElementIDsToSign))
	if b.parent != nil {
		for i, e := range b.parentElementIDsToSign {
			xpath := fmt.Sprintf(".//*[@%s='%s']", html.EscapeString(b.IdAttribute), html.EscapeString(e))
			if parentElementsToSign[i] = b.parent.FindElement(xpath); e != "" && parentElementsToSign[i] == nil {
				return nil, fmt.Errorf("xmldsig: parent element with key %s and value %s not found", b.IdAttribute, e)
			}
		}
	}

	// At this point, all objects might have their parents set from different XML document.
	// If that's the case, let's extract all namespace declarations above objects, that the objects themselves might use
	// note: implementation might not be working, not sure
	for _, o := range slices.Concat(slices.Collect(maps.Keys(b.unsignedObjects)), b.signedObjects) {
		if o == nil {
			return nil, errors.New("xmldsig: all objects to sign must be non-nil")
		}

		if o.Parent() != nil {
			// find all namespace declarations above object
			parentContext, err := etreeutils.NSBuildParentContext(o)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: failed to build parent context for object: %w", err)
			}

			// recursively traverse object and its child elements and check, whether they use any prefixes declared above
			var findPrefixFunc func(el *etree.Element) []string

			findPrefixFunc = func(el *etree.Element) (usedPrefixes []string) {
				var usesNSFromParent, isDefaultNamespace bool
				_, usesNSFromParent = parentContext.Prefixes[el.Space]
				_, isDefaultNamespace = etreeutils.DefaultNSContext.Prefixes[el.Space]

				if usesNSFromParent && !isDefaultNamespace {
					usedPrefixes = append(usedPrefixes, el.Space)
				}

				for _, c := range el.ChildElements() {
					usedPrefixes = append(usedPrefixes, findPrefixFunc(c)...)
				}

				return usedPrefixes
			}

			usedPrefixes := findPrefixFunc(o)

			// create xmlns declarations from above in case object uses them
			for _, p := range usedPrefixes {
				o.CreateAttr("xmlns:"+p, parentContext.Prefixes[p])
			}
		}

		// after that, put the object into <ds:Object> tag
		el := etree.NewElement(b.Prefix + ":" + spec.ObjectTag)
		el.AddChild(o)

		// o is a copy of a pointer to the original object
		// so we need to dereference it to modify the value
		*o = *el.Copy()
	}

	// add IDs to signedObjects
	for i, o := range b.signedObjects {
		o.CreateAttr(b.IdAttribute, "obj"+strconv.Itoa(i))
	}

	// create signature
	sig := &etree.Element{
		Tag:   spec.SignatureTag,
		Space: b.Prefix,
	}
	sig.CreateAttr("xmlns:"+b.Prefix, spec.XmlDSigNamespace)
	if b.signatureId != "" {
		sig.CreateAttr(b.IdAttribute, b.signatureId)
	}

	signedInfo, err := b.constructSignedInfo(xmlSignatureAlgorithmID)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to construct signed info: %w", err)
	}
	sig.AddChild(signedInfo)

	if b.parent != nil {
		b.parent.AddChild(sig)
	}

	// Capture and write all namespaces that are in scope for the signature
	signedInfoToSign := signedInfo.Copy()

	if alg := b.canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
		// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
		// of the SignedInfo must declare all namespaces that are in scope at it's final
		// enveloped location in the document. In order to do that, we're going to construct
		// a series of cascading NSContexts to capture namespace declarations:

		// First get the context surrounding the element we are signing.
		rootNSCtx, err := etreeutils.NSBuildParentContext(signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to build root namespace context: %w", err)
		}

		// Then capture any declarations on the element itself.
		signedInfoNSCtx, err := rootNSCtx.SubContext(signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to build signed info namespace context: %w", err)
		}

		// Finally detatch the SignedInfo in order to capture all of the namespace
		// declarations in the scope we've constructed.
		signedInfoToSign, err = etreeutils.NSDetatch(signedInfoNSCtx, signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to detatch signed info: %w", err)
		}
	}

	detatchedSignedInfoBytes, err := b.canonicalizer.Canonicalize(signedInfoToSign)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to canonicalize signed info: %w", err)
	}

	rawSignature, err := sm.signSignedInfo(detatchedSignedInfoBytes)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to sign signature: %w", err)
	}

	b.createNamespacedElement(sig, spec.SignatureValueTag).SetText(base64.StdEncoding.EncodeToString(rawSignature))

	if b.keyInfo != nil {
		sig.AddChild(b.keyInfo)
	}

	for el := range b.unsignedObjects {
		sig.AddChild(el)
	}
	for _, el := range b.signedObjects {
		sig.AddChild(el)
	}

	return sig, nil
}

func (b *XMLSignatureBuilder) constructSignedInfo(algoId spec.XMLSignatureAlgorithmID) (*etree.Element, error) {
	signedInfo := &etree.Element{
		Tag:   spec.SignedInfoTag,
		Space: b.Prefix,
	}

	// /SignedInfo/CanonicalizationMethod
	b.createNamespacedElement(signedInfo, spec.CanonicalizationMethodTag).CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

	// /SignedInfo/SignatureMethod
	b.createNamespacedElement(signedInfo, spec.SignatureMethodTag).CreateAttr(spec.AlgorithmAttr, algoId.String())

	// /SignedInfo/Reference
	for _, currentID := range b.parentElementIDsToSign {
		var elementToReference *etree.Element

		if currentID != "" {
			elementToReference = b.parent.FindElement(fmt.Sprintf(".//*[@%s='%s']", html.EscapeString(b.IdAttribute), html.EscapeString(currentID)))
			if elementToReference == nil {
				return nil, fmt.Errorf("parent element not found: %s", currentID)
			}
		} else {
			elementToReference = b.parent
		}

		referenceToAdd := b.createNamespacedElement(signedInfo, spec.ReferenceTag)

		if currentID == "" {
			referenceToAdd.CreateAttr(spec.URIAttr, "")
		} else {
			referenceToAdd.CreateAttr(spec.URIAttr, "#"+currentID)
		}

		// /SignedInfo/Reference/Transforms
		transforms := b.createNamespacedElement(referenceToAdd, spec.TransformsTag)

		// if the current element to sign is the parent (that is supposed to receive signature as a child), add enveloped transform
		if elementToReference == b.parent {
			b.createNamespacedElement(transforms, spec.TransformTag).
				CreateAttr(spec.AlgorithmAttr, spec.EnvelopedSignatureAltorithmId.String())
		}
		b.createNamespacedElement(transforms, spec.TransformTag).
			CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

		// /SignedInfo/Reference/DigestMethod
		b.createNamespacedElement(referenceToAdd, spec.DigestMethodTag).
			CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())

		// /SignedInfo/Reference/DigestValue
		elementToDigest := elementToReference.Copy()

		if alg := b.canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
			// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
			// of the element must declare all namespaces that are in scope at it's final
			// enveloped location in the document. In order to do that, we're going to construct
			// a series of cascading NSContexts to capture namespace declarations:

			// First get the context surrounding the element we are signing.
			rootNSCtx, err := etreeutils.NSBuildParentContext(elementToReference)
			if err != nil {
				return nil, fmt.Errorf("error building context: %w", err)
			}

			// Then capture any declarations on the element itself.
			elementNSCtx, err := rootNSCtx.SubContext(elementToReference)
			if err != nil {
				return nil, fmt.Errorf("error building context: %w", err)
			}

			// Finally detatch the element in order to capture all of the namespace
			// declarations in the scope we've constructed.
			elementToDigest, err = etreeutils.NSDetatch(elementNSCtx, elementToReference)
			if err != nil {
				return nil, fmt.Errorf("error detatching element: %w", err)
			}
		}

		digest, err := b.canonicalizeAndDigestElement(elementToDigest)
		if err != nil {
			return nil, fmt.Errorf("error digesting element: %w", err)
		}
		b.createNamespacedElement(referenceToAdd, spec.DigestValueTag).
			SetText(base64.StdEncoding.EncodeToString(digest))
	}

	for object, IDs := range b.unsignedObjects {
		for _, currentID := range IDs {
			elementToReference := object.FindElement(fmt.Sprintf(".//*[@%s='%s']", html.EscapeString(b.IdAttribute), html.EscapeString(currentID)))
			if elementToReference == nil {
				return nil, fmt.Errorf("element from object not found: %s", currentID)
			}

			referenceToAdd := b.createNamespacedElement(signedInfo, spec.ReferenceTag)
			referenceToAdd.CreateAttr(spec.URIAttr, "#"+currentID)

			// /SignedInfo/Reference/Transforms
			transforms := b.createNamespacedElement(referenceToAdd, spec.TransformsTag)

			b.createNamespacedElement(transforms, spec.TransformTag).
				CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

			// /SignedInfo/Reference/DigestMethod
			b.createNamespacedElement(referenceToAdd, spec.DigestMethodTag).
				CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())

			// /SignedInfo/Reference/DigestValue
			elementToDigest := elementToReference.Copy()

			if alg := b.canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
				// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
				// of the element must declare all namespaces that are in scope at it's final
				// enveloped location in the document. In order to do that, we're going to construct
				// a series of cascading NSContexts to capture namespace declarations:

				// First get the context surrounding the element we are signing.
				rootNSCtx, err := etreeutils.NSBuildParentContext(elementToReference)
				if err != nil {
					return nil, fmt.Errorf("error building context: %w", err)
				}

				// Then capture any declarations on the element itself.
				elementNSCtx, err := rootNSCtx.SubContext(elementToReference)
				if err != nil {
					return nil, fmt.Errorf("error building context: %w", err)
				}

				// add it xmlns:ds namespace (because at this point, object is not a child of a signature)
				elementNSCtx.Prefixes[b.Prefix] = spec.XmlDSigNamespace

				// if parent is present, we need to also add namespaces from it, since Object will be child of Parent->Signature->Object
				if b.parent != nil {
					parentNSCtx, err := etreeutils.DefaultNSContext.SubContext(b.parent)
					if err != nil {
						return nil, fmt.Errorf("error building context: %w", err)
					}

					for key, value := range parentNSCtx.Prefixes {
						if _, ok := elementNSCtx.Prefixes[key]; !ok {
							elementNSCtx.Prefixes[key] = value
						}
					}
				}

				// Finally detatch the element in order to capture all of the namespace
				// declarations in the scope we've constructed.
				elementToDigest, err = etreeutils.NSDetatch(elementNSCtx, elementToReference)
				if err != nil {
					return nil, fmt.Errorf("error detatching element: %w", err)
				}
			}

			digest, err := b.canonicalizeAndDigestElement(elementToDigest)
			if err != nil {
				return nil, fmt.Errorf("error digesting element: %w", err)
			}

			b.createNamespacedElement(referenceToAdd, spec.DigestValueTag).
				SetText(base64.StdEncoding.EncodeToString(digest))
		}
	}

	for i, o := range b.signedObjects {
		objectToReference := o
		currentID := "obj" + strconv.Itoa(i)

		referenceToAdd := b.createNamespacedElement(signedInfo, spec.ReferenceTag)
		referenceToAdd.CreateAttr(spec.URIAttr, "#"+currentID)

		// /SignedInfo/Reference/Transforms
		transforms := b.createNamespacedElement(referenceToAdd, spec.TransformsTag)

		// if the current element to sign is the parent (that is supposed to receive signature as a child), add enveloped transform
		b.createNamespacedElement(transforms, spec.TransformTag).
			CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

		// /SignedInfo/Reference/DigestMethod
		b.createNamespacedElement(referenceToAdd, spec.DigestMethodTag).
			CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())

		// /SignedInfo/Reference/DigestValue
		objectToDigest := objectToReference.Copy()

		if alg := b.canonicalizer.Algorithm(); alg == spec.CanonicalXML11AlgorithmId || alg == spec.CanonicalXML11WithCommentsAlgorithmId {
			// When using xml-c14n11 (ie, non-exclusive canonicalization) the canonical form
			// of the element must declare all namespaces that are in scope at it's final
			// enveloped location in the document. In order to do that, we're going to construct
			// a series of cascading NSContexts to capture namespace declarations:

			// First get the context surrounding the element we are signing.
			rootNSCtx, err := etreeutils.NSBuildParentContext(objectToReference)
			if err != nil {
				return nil, fmt.Errorf("error building context: %w", err)
			}

			// Then capture any declarations on the element itself.
			elementNSCtx, err := rootNSCtx.SubContext(objectToReference)
			if err != nil {
				return nil, fmt.Errorf("error building context: %w", err)
			}

			// add it xmlns:ds namespace (because at this point, object is not a child of a signature)
			elementNSCtx.Prefixes[b.Prefix] = spec.XmlDSigNamespace

			// if parent is present, we need to also add namespaces from it, since Object will be child of Parent->Signature->Object
			if b.parent != nil {
				parentNSCtx, err := etreeutils.DefaultNSContext.SubContext(b.parent)
				if err != nil {
					return nil, fmt.Errorf("error building context: %w", err)
				}

				for key, value := range parentNSCtx.Prefixes {
					if _, ok := elementNSCtx.Prefixes[key]; !ok {
						elementNSCtx.Prefixes[key] = value
					}
				}
			}

			// Finally detatch the element in order to capture all of the namespace
			// declarations in the scope we've constructed.
			objectToDigest, err = etreeutils.NSDetatch(elementNSCtx, objectToReference)
			if err != nil {
				return nil, fmt.Errorf("error detatching element: %w", err)
			}
		}

		digest, err := b.canonicalizeAndDigestElement(objectToDigest)
		if err != nil {
			return nil, fmt.Errorf("error digesting element: %w", err)
		}
		b.createNamespacedElement(referenceToAdd, spec.DigestValueTag).
			SetText(base64.StdEncoding.EncodeToString(digest))
	}

	for _, ref := range b.externalReferences {
		// set `ds:` prefixes
		if digestMethod := ref.FindElement(spec.DigestMethodTag); digestMethod != nil {
			digestMethod.Space = b.Prefix
		}
		if digestValue := ref.FindElement(spec.DigestValueTag); digestValue != nil {
			digestValue.Space = b.Prefix
		}

		if transform := ref.FindElement(spec.TransformsTag); transform != nil {
			transform.Space = b.Prefix
			transforms := transform.FindElements(spec.TransformTag)
			for _, transform := range transforms {
				transform.Space = b.Prefix
			}
		}

		ref.Space = b.Prefix
		signedInfo.AddChild(ref)
	}

	return signedInfo, nil
}

func (b *XMLSignatureBuilder) canonicalizeAndDigestElement(el *etree.Element) ([]byte, error) {
	data, err := b.canonicalizer.Canonicalize(el)
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing element: %w", err)
	}

	digestAlgorithm, ok := spec.XMLDigestAlgorithmIdentifierToCryptoHash[b.digestMethod]
	if !ok {
		return nil, errors.New("xmldsig: unknown digest algorithm: " + b.digestMethod.String())
	}

	hash := digestAlgorithm.New()
	_, err = hash.Write(data)
	if err != nil {
		return nil, fmt.Errorf("error hashing element: %w", err)
	}

	return hash.Sum(nil), nil
}

func (b *XMLSignatureBuilder) createNamespacedElement(el *etree.Element, tag string) *etree.Element {
	child := el.CreateElement(tag)
	child.Space = b.Prefix
	return child
}
