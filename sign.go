package xmlsig

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"time"

	"cyber.ee/agile/xmlsig/canonicalizers"
	"cyber.ee/agile/xmlsig/crypto"
	"cyber.ee/agile/xmlsig/etreeutils"
	"cyber.ee/agile/xmlsig/spec"
	"github.com/beevik/etree"
)

// isEntireElement reports whether id is the "sign the whole element" sentinel
// (either the named constant or the legacy empty-string).
func isEntireElement(id string) bool {
	return id == "" || id == SignEntireElement
}

// Returns the signature element. If parent was set, it will have the signature appended to it in memory.
func (b *XMLSignatureBuilder) BuildSignature(cm crypto.XMLSignatureSignerModule) (*etree.Element, error) {
	xmlSignatureAlgorithmID, err := cm.GetXMLSignatureAlgorithmID()
	if err != nil {
		return nil, err
	}

	if len(b.parentElementIDsToSign) == 0 && len(b.objects) == 0 &&
		len(b.externalReferenceURIs) == 0 && len(b.externalRefs) == 0 {
		return nil, fmt.Errorf("xmldsig: no elements or objects to sign — call WithParent, WithObject, or WithExternalRef")
	}

	if len(b.parentElementIDsToSign) != 0 && b.parent == nil {
		return nil, fmt.Errorf("xmldsig: parent element is nil — call WithParent before signing")
	}

	// make sure parentElementsToSign are not mising
	if b.parent != nil {
		for _, id := range b.parentElementIDsToSign {
			xpath := fmt.Sprintf(".//*[@%s='%s']", b.IdAttribute, (id))
			if e := b.parent.FindElement(xpath); !isEntireElement(id) && e == nil {
				return nil, fmt.Errorf("xmldsig: parent element with %s=%q not found: %w", b.IdAttribute, id, ErrParentElementNotFound)
			}
		}
	}

	err = b.prepareObjects()
	if err != nil {
		return nil, fmt.Errorf("xmldsig: error while preparing objects: %w", err)
	}

	// Pre-generate SignedProperties wrapper so the Target attr can reference
	// the soon-to-be-created <ds:Signature> element.
	var wrapped *etree.Element
	var signedPropsId string
	if len(b.signedSignatureProperties) > 0 {
		if b.signatureId == "" {
			b.signatureId = "sig-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		}
		target := "#" + b.signatureId
		wrapped = etree.NewElement(b.Prefix + ":" + spec.SignedPropertiesTag)
		wrapped.Space = b.Prefix
		signedPropsId = "sp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		wrapped.CreateAttr(b.IdAttribute, signedPropsId)
		for _, prop := range b.signedSignatureProperties {
			p := prop.Copy()
			p.CreateAttr("Target", target)
			wrapped.AddChild(p)
		}
		b.signedSignatureProperties = nil // consumed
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

	// Bind SignedProperties to SignedInfo (digest + reference) BEFORE copying.
	if wrapped != nil {
		// The C14N 1.1 canonicalizer in this library does NOT walk parent
		// trees to collect namespace declarations.  The validator compensates by
		// calling CollectAllNamespacesForNonExclusiveCanonicalizer (because
		// IsExclusive() returns false).  Mirror that enrichment so the digest
		// matches.
		//
		// Steps:
		// 1. Wire the tree: b.parent → sig → wrapped
		// 2. Enrich wrapped with ancestor namespace declarations (mirrors
		//    the validator's CollectAllNamespacesForNonExclusiveCanonicalizer)
		// 3. Canonicalize — the element now carries all needed decls
		// 4. Detach everything, leaving behind only the computed digest

		// Save the original element pointer before enrichment, because
		// CollectAllNamespacesForNonExclusiveCanonicalizer returns a NEW
		// enriched copy — the defer must remove the ORIGINAL that was added
		// to sig, not the enriched copy that lives nowhere near sig.
		originalWrapped := wrapped

		// Defer cleanup guarantees the DOM is restored on every return path
		// (success, error, or panic).
		needsCleanup := false
		defer func() {
			if needsCleanup {
				sig.RemoveChild(originalWrapped)
				if b.parent != nil {
					b.parent.RemoveChild(sig)
				}
			}
		}()

		// 1. Wire the tree
		if b.parent != nil {
			b.parent.AddChild(sig)
		}
		sig.AddChild(wrapped)
		needsCleanup = true

		// 2. Enrich wrapped with ancestor namespace declarations
		//    (mirrors validate.go line ~390)
		wrapped, err = canonicalizers.CollectAllNamespacesForNonExclusiveCanonicalizer(wrapped, wrapped)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: enrich SignedProperties: %w", err)
		}

		// 3. Canonicalize
		canonicalData, err := b.canonicalizer.Canonicalize(wrapped)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: canonicalize SignedProperties: %w", err)
		}
		digestBytes, err := b.dm.GetDigestFunc(b.digestMethod)(canonicalData)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: digest SignedProperties: %w", err)
		}

		// 4. Detach everything (cleanup before re-building below)
		needsCleanup = false // cleaned up by defer

		ref := b.createNamespacedElement(signedInfo, spec.ReferenceTag)
		ref.CreateAttr(spec.URIAttr, "#"+signedPropsId)

		transforms := b.createNamespacedElement(ref, spec.TransformsTag)
		b.createNamespacedElement(transforms, spec.TransformTag).
			CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

		b.createNamespacedElement(ref, spec.DigestMethodTag).
			CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())
		b.createNamespacedElement(ref, spec.DigestValueTag).
			SetText(base64.StdEncoding.EncodeToString(digestBytes))
	}

	sig.AddChild(signedInfo)

	if b.parent != nil {
		b.parent.AddChild(sig)
	}

	// Capture and write all namespaces that are in scope for the signature
	signedInfoToSign := signedInfo.Copy()
	if !b.canonicalizer.IsExclusive() {
		signedInfoToSign, err = canonicalizers.CollectAllNamespacesForNonExclusiveCanonicalizer(signedInfo, signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to detatch signed info: %w", err)
		}
	}

	canonicalSignedInfoToSign, err := b.canonicalizer.Canonicalize(signedInfoToSign)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to canonicalize signed info: %w", err)
	}

	rawSignature, err := cm.SignSignedInfo(canonicalSignedInfoToSign)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to sign signature: %w", err)
	}

	b.createNamespacedElement(sig, spec.SignatureValueTag).SetText(base64.StdEncoding.EncodeToString(rawSignature))

	if b.keyInfo != nil {
		sig.AddChild(b.keyInfo)
	}

	for _, objEntry := range b.objects {
		sig.AddChild(objEntry.Element)
	}

	for _, sp := range b.unsignedSignatureProperties {
		sig.AddChild(sp)
	}

	if wrapped != nil {
		sig.AddChild(wrapped)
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

	// Parent element references
	if err := b.constructParentReferences(signedInfo); err != nil {
		return nil, err
	}

	// Object references
	if err := b.constructObjectReferences(signedInfo); err != nil {
		return nil, err
	}

	// External references (URL-based and in-memory)
	if err := b.constructExternalReferences(signedInfo); err != nil {
		return nil, err
	}

	return signedInfo, nil
}

// constructParentReferences adds <Reference> elements for the parent element
// and its identified descendants.
func (b *XMLSignatureBuilder) constructParentReferences(signedInfo *etree.Element) error {
	for _, currentID := range b.parentElementIDsToSign {
		var elementToReference *etree.Element

		referenceToAdd := b.createNamespacedElement(signedInfo, spec.ReferenceTag)

		if !isEntireElement(currentID) {
			referenceToAdd.CreateAttr(spec.URIAttr, "#"+currentID)
			elementToReference = b.parent.FindElement(fmt.Sprintf(".//*[@%s='%s']", b.IdAttribute, currentID))
			if elementToReference == nil {
				return fmt.Errorf("xmldsig: parent element not found: %s: %w", currentID, ErrParentElementNotFound)
			}
		} else {
			referenceToAdd.CreateAttr(spec.URIAttr, "")
			elementToReference = b.parent
		}

		// /SignedInfo/Reference/Transforms
		transforms := b.createNamespacedElement(referenceToAdd, spec.TransformsTag)

		enveloped := elementToReference == b.parent
		if enveloped {
			b.createNamespacedElement(transforms, spec.TransformTag).
				CreateAttr(spec.AlgorithmAttr, spec.EnvelopedSignatureAlgorithmId.String())
		}
		b.createNamespacedElement(transforms, spec.TransformTag).
			CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

		// /SignedInfo/Reference/DigestMethod
		b.createNamespacedElement(referenceToAdd, spec.DigestMethodTag).
			CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())

		// Compute digest (handles enveloped transform + namespace enrichment)
		digest, err := b.digestElementReference(elementToReference, enveloped)
		if err != nil {
			return err
		}
		b.createNamespacedElement(referenceToAdd, spec.DigestValueTag).
			SetText(base64.StdEncoding.EncodeToString(digest))
	}
	return nil
}

// constructObjectReferences adds <Reference> elements for each ObjectEntry
// and its identified descendants.
func (b *XMLSignatureBuilder) constructObjectReferences(signedInfo *etree.Element) error {
	for _, objEntry := range b.objects {
		object := objEntry.Element
		IDs := objEntry.IDsToSign
		for _, currentID := range IDs {

			elementToReference := object.FindElement(fmt.Sprintf(".//[@%s='%s']", b.IdAttribute, currentID))
			if elementToReference == nil {
				return fmt.Errorf("xmldsig: object element not found: %s: %w", currentID, ErrObjectElementNotFound)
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

			// Compute digest (handles namespace context for Object-scoped references)
			digest, err := b.digestObjectReference(objEntry, elementToReference)
			if err != nil {
				return err
			}

			b.createNamespacedElement(referenceToAdd, spec.DigestValueTag).
				SetText(base64.StdEncoding.EncodeToString(digest))
		}
	}
	return nil
}

// constructExternalReferences adds <Reference> elements for all external
// references (URL-based and in-memory payloads).
func (b *XMLSignatureBuilder) constructExternalReferences(signedInfo *etree.Element) error {
	// URL-based external references
	for _, uri := range b.externalReferenceURIs {
		ref, err := b.buildExternalReference(uri, nil)
		if err != nil {
			return fmt.Errorf("error build external reference %s: %w", uri, err)
		}

		b.applyPrefixesToExternalRef(ref)
		ref.Space = b.Prefix
		signedInfo.AddChild(ref)
	}

	// In-memory external references
	for _, er := range b.externalRefs {
		ref, err := b.buildExternalReference(er.URI, er.Data)
		if err != nil {
			return fmt.Errorf("error building external reference %q: %w", er.URI, err)
		}

		b.applyPrefixesToExternalRef(ref)
		ref.Space = b.Prefix
		signedInfo.AddChild(ref)
	}
	return nil
}

// digestElementReference canonicalizes and hashes a parent element reference,
// applying enveloped-signature transform and namespace enrichment as needed.
func (b *XMLSignatureBuilder) digestElementReference(
	elementToReference *etree.Element, enveloped bool,
) ([]byte, error) {
	elementToDigest := elementToReference.Copy()

	// Remove the Signature element before canonicalization and hashing.
	// Mirrors the validator path, keeping signing and validation symmetric.
	if enveloped {
		removeSignatureElement(elementToDigest)
	}

	if !b.canonicalizer.IsExclusive() {
		// CollectAllNamespacesForNonExclusiveCanonicalizer returns a detached copy
		// of the target element enriched with all in-scope namespace declarations.
		var err error
		elementToDigest, err = canonicalizers.CollectAllNamespacesForNonExclusiveCanonicalizer(
			elementToReference, elementToDigest,
		)
		if err != nil {
			return nil, fmt.Errorf("error collecting namespaces: %w", err)
		}
	}

	return b.canonicalizeAndDigestElement(elementToDigest)
}

// digestObjectReference canonicalizes and hashes an element referenced from an Object,
// building a full namespace context along the attachment hierarchy.
func (b *XMLSignatureBuilder) digestObjectReference(
	entry ObjectEntry, elementToReference *etree.Element,
) ([]byte, error) {
	object := entry.Element
	elementToDigest := elementToReference.Copy()

	if !b.canonicalizer.IsExclusive() {
		// When using non-exclusive canonicalization, the canonical form
		// of the element must declare all namespaces that are in scope at its final
		// enveloped location in the document. We build a single namespace context
		// by chaining SubContext calls down the actual attachment hierarchy:
		// parent → Object → target element. This preserves every namespace
		// declaration along the path, unlike the previous fragmented approach
		// which lost intermediate scopes via shallow map merging.

		var ctx etreeutils.NSContext
		var err error

		if b.parent != nil {
			ctx, err = etreeutils.NSBuildParentContext(b.parent)
			if err != nil {
				return nil, fmt.Errorf("building parent namespace context: %w", err)
			}

			// Walk down the attachment hierarchy, picking up namespace
			// declarations at each level.
			ctx, err = ctx.SubContext(b.parent)
			if err != nil {
				return nil, fmt.Errorf("adding parent namespace context: %w", err)
			}
		} else {
			ctx = etreeutils.DefaultNSContext
		}

		ctx, err = ctx.SubContext(object)
		if err != nil {
			return nil, fmt.Errorf("adding object namespace context: %w", err)
		}

		// Capture namespaces on any intermediate elements between Object
		// and the target node (walking up from Object's direct child
		// towards the target element). Skipping these would lose xmlns
		// declarations and break Inclusive C14N compliance.
		curr := elementToReference.Parent()
		for curr != nil && curr != object {
			ctx, err = ctx.SubContext(curr)
			if err != nil {
				return nil, fmt.Errorf("adding intermediate namespace context: %w", err)
			}
			curr = curr.Parent()
		}

		ctx, err = ctx.SubContext(elementToDigest)
		if err != nil {
			return nil, fmt.Errorf("adding element namespace context: %w", err)
		}

		// Ensure ds namespace is in scope (at this point the object is not
		// yet a child of the signature element, so the ds prefix may not
		// be present in any parent's declarations).
		if _, exists := ctx.Prefixes[b.Prefix]; !exists {
			ctx.Prefixes[b.Prefix] = spec.XmlDSigNamespace
		}

		elementToDigest, err = etreeutils.NSDetatch(ctx, elementToDigest)
		if err != nil {
			return nil, fmt.Errorf("detaching element for canonicalization: %w", err)
		}
	}

	return b.canonicalizeAndDigestElement(elementToDigest)
}

// applyPrefixesToExternalRef sets the ds: namespace prefix on all sub-elements
// of an external reference element.
func (b *XMLSignatureBuilder) applyPrefixesToExternalRef(ref *etree.Element) {
	if digestMethod := ref.FindElement(spec.DigestMethodTag); digestMethod != nil {
		digestMethod.Space = b.Prefix
	}
	if digestValue := ref.FindElement(spec.DigestValueTag); digestValue != nil {
		digestValue.Space = b.Prefix
	}
	if transform := ref.FindElement(spec.TransformsTag); transform != nil {
		transform.Space = b.Prefix
		transforms := transform.FindElements(spec.TransformTag)
		for _, t := range transforms {
			t.Space = b.Prefix
		}
	}
}


func (b *XMLSignatureBuilder) canonicalizeAndDigestElement(el *etree.Element) ([]byte, error) {
	data, err := b.canonicalizer.Canonicalize(el)
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing element: %w", err)
	}
	return b.dm.GetDigestFunc(b.digestMethod)(data)
}

func (b *XMLSignatureBuilder) createNamespacedElement(el *etree.Element, tag string) *etree.Element {
	child := el.CreateElement(tag)
	child.Space = b.Prefix
	return child
}

func (b *XMLSignatureBuilder) buildExternalReference(uri string, data []byte) (*etree.Element, error) {
	if data == nil {
		u, err := url.ParseRequestURI(uri)
		if err != nil {
			// Plaintext path – read directly
			data, err = os.ReadFile(uri)
			if err != nil {
				return nil, fmt.Errorf("reading external reference: %w", err)
			}
		} else {
			switch u.Scheme {
			case "file":
				p := u.Path
				if runtime.GOOS == "windows" && len(p) >= 3 && p[1] == ':' {
					p = p[2:]
				}
				data, err = os.ReadFile(p)
			case "http", "https":
				client := &http.Client{Timeout: 10 * time.Second}
				resp, err := client.Get(u.String())
				if err != nil {
					return nil, fmt.Errorf("HTTP GET: %w", err)
				}
				defer resp.Body.Close()
				data, err = io.ReadAll(resp.Body)
			default:
				return nil, fmt.Errorf("unsupported URI scheme %q", u.Scheme)
			}
			if err != nil {
				return nil, fmt.Errorf("obtaining external reference data: %w", err)
			}
		}
	}

	// Build the spec.Reference struct (holds transform chain) and the etree element together.
	refStruct, refElem := b.newExternalReference(uri)

	// Compute the digest using the same transform chain declared in the reference.
	digest, err := b.computeReferenceDigest(refStruct, data)
	if err != nil {
		return nil, err
	}

	// Set the digest value on the etree element.
	refElem.FindElement(spec.DigestValueTag).SetText(base64.StdEncoding.EncodeToString(digest))

	return refElem, nil
}

// newExternalReference creates a *spec.Reference struct and a corresponding
// *etree.Element, both populated with the builder's default canonicalization
// and digest settings.
func (b *XMLSignatureBuilder) newExternalReference(uri string) (*spec.Reference, *etree.Element) {
	trans := spec.Transforms{
		Transforms: []spec.Transform{{
			Algorithm: string(b.canonicalizer.Algorithm()),
		}},
	}
	refStruct := &spec.Reference{
		URI:        uri,
		Transforms: trans,
		DigestAlgo: spec.DigestMethod{Algorithm: string(b.digestMethod)},
	}

	// Build the etree element.
	refElem := etree.NewElement(spec.ReferenceTag)
	refElem.CreateAttr(spec.URIAttr, uri)

	// /Reference/Transforms
	transformsEl := b.createNamespacedElement(refElem, spec.TransformsTag)
	b.createNamespacedElement(transformsEl, spec.TransformTag).
		CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))

	// /Reference/DigestMethod
	b.createNamespacedElement(refElem, spec.DigestMethodTag).
		CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())

	// /Reference/DigestValue (placeholder — filled in after digest computation)
	b.createNamespacedElement(refElem, spec.DigestValueTag)

	return refStruct, refElem
}

// computeReferenceDigest parses the data as XML, applies the reference's
// transform chain, and returns the resulting digest.  Non-XML data is
// treated as opaque and hashed verbatim (identity canonicalisation).
func (b *XMLSignatureBuilder) computeReferenceDigest(ref *spec.Reference, data []byte) ([]byte, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err == nil {
		elem := doc.Root()
		if elem != nil {
			canonicalizer, err := b.applyTransformChain(elem, ref.Transforms.Transforms)
			if err != nil {
				return nil, fmt.Errorf("applying transform chain: %w", err)
			}
			canon, err := canonicalizer.Canonicalize(elem)
			if err != nil {
				return nil, fmt.Errorf("canonicalising external reference: %w", err)
			}
			return b.dm.GetDigestFunc(b.digestMethod)(canon)
		}
	}
	// Fall back to identity canonicalisation (raw bytes).
	return b.dm.GetDigestFunc(b.digestMethod)(data)
}

// applyTransformChain executes the transform chain for a reference, returning
// the resulting canonicalizer. Handles InclusiveNamespaces parameters correctly.
func (b *XMLSignatureBuilder) applyTransformChain(
	el *etree.Element,
	transforms []spec.Transform,
) (canonicalizers.Canonicalizer, error) {
	var canonicalizer canonicalizers.Canonicalizer

	for _, transform := range transforms {
		algo := spec.XMLCanonicalizationAlgorithmID(transform.Algorithm)

		switch algo {
		case spec.EnvelopedSignatureAlgorithmId:
			// Irrelevant for isolated external payloads.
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

func (b *XMLSignatureBuilder) prepareObjects() error {
	i := 1
	for idx, objEntry := range b.objects {
		e := objEntry.Element
		IDsToSign := objEntry.IDsToSign

		if e == nil {
			return fmt.Errorf("xmldsig: all objects to sign must be non-nil")
		}

		// copy the element so we don't modify the externally supplied *etree.Element
		o := e.Copy()

		// Objects might have their parents set from different XML document.
		// If that's the case, let's extract all namespace declarations above objects, that the objects themselves might use
		if e.Parent() != nil {
			// find all namespace declarations above object
			parentContext, err := etreeutils.NSBuildParentContext(e)
			if err != nil {
				return fmt.Errorf("xmldsig: failed to build parent context for object: %w", err)
			}

			// recursively traverse object and its child elements and check, whether they use any prefixes declared in parentContext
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

			usedPrefixesFromParent := findPrefixFunc(e)

			// create xmlns declarations from above in case object uses them
			for _, p := range usedPrefixesFromParent {
				o.CreateAttr("xmlns:"+p, parentContext.Prefixes[p])
			}
		}

		// Put the object into <ds:Object> tag
		obj := etree.NewElement(b.Prefix + ":" + spec.ObjectTag)
		obj.AddChild(o)

		// if IDsToSign contains the entire-element sentinel, we need to add a new ID
		if slices.ContainsFunc(IDsToSign, isEntireElement) {
			obj.CreateAttr(b.IdAttribute, "obj"+strconv.Itoa(i))
			IDsToSign = append(IDsToSign, "obj"+strconv.Itoa(i))
			i += 1

			// also remove the original sentinel value
			IDsToSign = slices.DeleteFunc(IDsToSign, isEntireElement)
		}

		// replace the entry in place
		b.objects[idx] = ObjectEntry{Element: obj, IDsToSign: IDsToSign}
	}

	return nil
}
