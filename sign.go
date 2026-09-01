package xmlsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	"github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
)

// isEntireElement reports whether id is the "sign the whole element" sentinel
// (either the named constant or the legacy empty-string).
func isEntireElement(id string) bool {
	return id == "" || id == SignEntireElement
}

// Returns the signature element. If parent was set, it will have the signature
// appended to it in memory (when WithRoot is also set, the parent must be the
// root itself).
//
// The returned element is the signature node of the live tree (attached to the
// parent/root when configured); the caller owns serialization (XML declaration,
// indentation, base64 wrapping) — the library bakes no formatting into the
// document.
func (b *XMLSignatureBuilder) BuildSignature(signerModule crypto.XMLSignatureSignerModule) (*etree.Element, error) {
	xmlSignatureAlgorithmID, err := signerModule.GetXMLSignatureAlgorithmID()
	if err != nil {
		return nil, err
	}

	if len(b.parentElementIDsToSign) == 0 && len(b.objects) == 0 &&
		len(b.externalReferenceURIs) == 0 && len(b.externalRefs) == 0 &&
		len(b.embeddedElements) == 0 {
		return nil, fmt.Errorf("xmldsig: no elements or objects to sign — call WithParent, WithObject, WithExternalRef, or WithEmbeddedElement (WithRoot places the signature under a caller-supplied wrapper root)")
	}

	if len(b.parentElementIDsToSign) != 0 && b.parent == nil {
		return nil, fmt.Errorf("xmldsig: parent element is nil — call WithParent before signing")
	}

	// WithRoot attaches (re-attaches) the signature to the wrapper root, but
	// an enveloped reference must be digested over the element the signature
	// actually lives in. A DIFFERENT parent element would therefore yield a
	// document this library cannot validate — reject the combination
	// fail-fast. Parent == root (enveloped signature inside the wrapper root)
	// is coherent and allowed.
	if b.root != nil && b.parent != nil && b.parent != b.root {
		return nil, fmt.Errorf("xmldsig: WithParent and WithRoot conflict — the parent element must be the wrapper root itself; for detached signatures use WithRoot without WithParent")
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

	// Fail fast on embedded elements, before any heavy lifting. Each must be
	// non-nil and carry the reference target's Id — on the element itself,
	// or (RefTargetId) on a descendant of it.
	for i := range b.embeddedElements {
		e := b.embeddedElements[i]
		if e.Element == nil {
			return nil, fmt.Errorf("xmldsig: embedded element is nil — set Element before WithEmbeddedElement")
		}
		if e.RefTargetId != "" {
			// The reference targets a DESCENDANT of the element; the element
			// itself needs no Id. The descendant must exist.
			if e.Element.FindElement(fmt.Sprintf(".//*[@%s='%s']", b.IdAttribute, e.RefTargetId)) == nil {
				return nil, fmt.Errorf("xmldsig: embedded element does not contain a descendant with %s=%q — RefTargetId must reference an existing descendant", b.IdAttribute, e.RefTargetId)
			}
		} else if e.Element.SelectAttrValue(b.IdAttribute, "") == "" {
			return nil, fmt.Errorf("xmldsig: embedded element is missing its Id attribute (%s) — set it before WithEmbeddedElement", b.IdAttribute)
		}
	}

	// Single-use: everything below mutates builder state in place (objects
	// are wrapped, keyInfo/objects are attached). Fail fast on reuse instead
	// of reparenting the shared keyInfo/objects into a second signature.
	if b.built {
		return nil, errors.New("xmldsig: builder is single-use — BuildSignature was already called; create a new builder per signature")
	}
	b.built = true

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
		if b.signedPropertiesId != "" {
			signedPropsId = b.signedPropertiesId
		} else {
			signedPropsId = "sp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		}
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
	if b.root == nil {
		sig.CreateAttr("xmlns:"+b.Prefix, spec.XmlDSigNamespace)
	} else {
		// Namespace context in scope at the root's position, INCLUDING the
		// root's own declarations (NSBuildParentContext alone stops at the
		// root's parent — empty for a document root; same
		// build-then-SubContext pattern as digestObjectReference).
		nsCtx, err := etreeutils.NSBuildParentContext(b.root)
		if err == nil {
			nsCtx, err = nsCtx.SubContext(b.root)
		}
		if err != nil || nsCtx.GetPrefixes()[b.Prefix] != spec.XmlDSigNamespace {
			// Prefix not bound to the XML-DSig namespace at the root — declare
			// it on the signature (safety default).
			sig.CreateAttr("xmlns:"+b.Prefix, spec.XmlDSigNamespace)
		}
	}
	if b.signatureId != "" {
		sig.CreateAttr(b.IdAttribute, b.signatureId)
	}

	signedInfo, err := b.constructSignedInfo(xmlSignatureAlgorithmID)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to construct signed info: %w", err)
	}

	// Attach SignedInfo to the signature, and the signature to the parent
	// tree (parent → sig), so that SignedProperties can be digested at its FINAL
	// in-document location (C14N 1.1 §2.4/§4.6 document subsets: a fragment's
	// canonical form is defined relative to the namespace context in scope at
	// the element's position).
	//
	// Without SignedProperties this is exactly the historical order of
	// operations; with SignedProperties it is the same single attachment the
	// old temp-wiring did (and used to detach again), kept permanent.

	sig.AddChild(signedInfo)

	if b.parent != nil {
		b.parent.AddChild(sig)
	}
	// Root-mode container placement. Attached AFTER the parent so that when
	// both are set (and the parent is not the root), etree re-parenting leaves
	// the signature under the root — root wins.
	if b.root != nil {
		b.root.AddChild(sig)
	}

	// Bind SignedProperties to SignedInfo (digest + reference). The reference
	// must be added to signedInfo before the signedInfoToSign copy below, so
	// its digest is computed here.
	if wrapped != nil {
		// Attach at the FINAL in-document location, PERMANENT (no cleanup):
		// the shared CanonicalizeInContext helper digests the element relative
		// to the namespace context in scope here. On error in this window the
		// caller's tree is restored (the signature and wrapper are removed).
		sig.AddChild(wrapped)
		restoreOnErr := func() {
			sig.RemoveChild(wrapped)
			if b.parent != nil {
				b.parent.RemoveChild(sig)
			}
			if b.root != nil {
				b.root.RemoveChild(sig)
			}
		}

		canonicalData, err := canonicalizers.CanonicalizeInContext(wrapped, b.canonicalizer)
		if err != nil {
			restoreOnErr()
			return nil, fmt.Errorf("xmldsig: canonicalize SignedProperties: %w", err)
		}
		digestBytes, err := b.dm.GetDigestFunc(b.digestMethod)(canonicalData)
		if err != nil {
			restoreOnErr()
			return nil, fmt.Errorf("xmldsig: digest SignedProperties: %w", err)
		}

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

	// Embed caller-supplied elements and bind them with no-Transforms
	// references (the XML-DSig pattern for signed embedded data). The element
	// copy is placed FIRST at its FINAL in-document location — directly under
	// ds:Signature, or inside the shared bare ds:Object — and digested there
	// via the shared CanonicalizeInContext helper (C14N 1.1 §2.4/§4.6 document
	// subsets). The reference carries no Transforms: per §4.3.3.2 the octet
	// conversion of a same-document node-set defaults to Canonical XML, with
	// the document's declared CanonicalizationMethod as the interop contract.
	// References are appended to SignedInfo after the existing references, in
	// registration order.
	var embeddedObj *etree.Element
	var embeddedUnderSig []*etree.Element
	// On error in this window the partially built signature is detached from
	// the caller's tree (mirroring restoreOnErr for SignedProperties). The
	// placed embedded elements and the shared Object are copies that are
	// children of sig, so detaching sig removes them; the wrapped
	// SignedProperties element (if any) is also a child of sig and goes with it.
	restoreEmbedded := func() {
		if b.parent != nil {
			b.parent.RemoveChild(sig)
		}
		if b.root != nil {
			b.root.RemoveChild(sig)
		}
		b.embeddedElements = nil
	}
	for i := range b.embeddedElements {
		e := b.embeddedElements[i]
		// COPY the element before placing it (do not mutate the caller's
		// tree; matches WithObject / WithSignedSignatureProperties). No
		// namespace auto-enrichment: whatever declarations are in scope at
		// the final position is the context — the caller owns the ns layout.
		placed := e.Element.Copy()
		if e.InObject {
			if embeddedObj == nil {
				// BDOC shape: ONE shared, attribute-free ds:Object — a pure
				// container (no Id, no attributes) that is not itself
				// referenced.
				embeddedObj = etree.NewElement(b.Prefix + ":" + spec.ObjectTag)
				embeddedObj.Space = b.Prefix
				sig.AddChild(embeddedObj)
			}
			embeddedObj.AddChild(placed)
		} else {
			// Attach early (sig is already under its parent) so the digest
			// reflects the final in-document location; moved to the end of
			// ds:Signature after the unsigned props below.
			sig.AddChild(placed)
			embeddedUnderSig = append(embeddedUnderSig, placed)
		}

		// The digest target is the placed element itself, or — when
		// RefTargetId is set — a descendant carrying that Id (XAdES
		// QualifyingProperties → SignedProperties pattern). Either way the
		// target is at its FINAL in-document position here.
		target := placed
		if e.RefTargetId != "" {
			t := placed.FindElement(fmt.Sprintf(".//*[@%s='%s']", b.IdAttribute, e.RefTargetId))
			if t == nil {
				restoreEmbedded()
				return nil, fmt.Errorf("xmldsig: embedded element copy is missing descendant with %s=%q", b.IdAttribute, e.RefTargetId)
			}
			target = t
		}

		canonicalData, err := canonicalizers.CanonicalizeInContext(target, b.canonicalizer)
		if err != nil {
			restoreEmbedded()
			return nil, fmt.Errorf("xmldsig: canonicalize embedded element: %w", err)
		}
		digestBytes, err := b.dm.GetDigestFunc(b.digestMethod)(canonicalData)
		if err != nil {
			restoreEmbedded()
			return nil, fmt.Errorf("xmldsig: digest embedded element: %w", err)
		}

		ref := b.createNamespacedElement(signedInfo, spec.ReferenceTag)
		refURI := "#"+placed.SelectAttrValue(b.IdAttribute, "")
		if e.RefTargetId != "" {
			refURI = "#" + e.RefTargetId
		}
		ref.CreateAttr(spec.URIAttr, refURI)
		if e.Type != "" {
			ref.CreateAttr(spec.TypeAttr, e.Type)
		}
		if e.RefId != "" {
			ref.CreateAttr(spec.DefaultIdAttr, e.RefId)
		}
		// NO Transforms child.
		b.createNamespacedElement(ref, spec.DigestMethodTag).
			CreateAttr(spec.AlgorithmAttr, b.digestMethod.String())
		b.createNamespacedElement(ref, spec.DigestValueTag).
			SetText(base64.StdEncoding.EncodeToString(digestBytes))
	}

	// Capture and write all namespaces that are in scope for the signature
	signedInfoToSign := signedInfo.Copy()
	if !b.canonicalizer.IsExclusive() {
		signedInfoToSign, err = canonicalizers.CollectAllNamespacesForNonExclusiveCanonicalizer(signedInfo, signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to detatch signed info: %w", err)
		}
	}

	// The copy carries no namespace declarations of its own (the ds
	// prefix is declared on the parent Signature element), so contextual
	// canonicalizers must be given the context built at the attached
	// original's position.
	var canonicalSignedInfoToSign []byte
	if cc, ok := b.canonicalizer.(canonicalizers.ContextualCanonicalizer); ok {
		nsCtx, err := etreeutils.NSBuildParentContext(signedInfo)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: failed to build signed info namespace context: %w", err)
		}
		canonicalSignedInfoToSign, err = cc.CanonicalizeWithContext(nsCtx, signedInfoToSign)
	} else {
		canonicalSignedInfoToSign, err = b.canonicalizer.Canonicalize(signedInfoToSign)
	}
	if err != nil {
		return nil, fmt.Errorf("xmldsig: failed to canonicalize signed info: %w", err)
	}

	rawSignature, err := signerModule.SignSignedInfo(canonicalSignedInfoToSign)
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

	if embeddedObj != nil {
		// Move the shared bare Object into the Objects stage: after the
		// prepareObjects objects, before the unsigned props.
		sig.RemoveChild(embeddedObj)
		sig.AddChild(embeddedObj)
	}

	for _, sp := range b.unsignedSignatureProperties {
		sig.AddChild(sp)
	}

	if wrapped != nil {
		// wrapped was attached early so its digest reflects the final
		// in-document location; move it to the end of ds:Signature so the
		// serialized child order matches the historical output.
		sig.RemoveChild(wrapped)
		sig.AddChild(wrapped)
	}

	for _, el := range embeddedUnderSig {
		// Embedded (InObject=false) elements were attached early so their
		// digests reflect the final in-document location; move them to the
		// end of ds:Signature (after the unsigned props, in registration
		// order) — the same slot as the legacy SignedProperties wrapper.
		sig.RemoveChild(el)
		sig.AddChild(el)
	}
	b.embeddedElements = nil // consumed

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
		ref, err := b.buildExternalReference(ExternalRef{URI: uri})
		if err != nil {
			return fmt.Errorf("error build external reference %s: %w", uri, err)
		}

		b.applyPrefixesToExternalRef(ref)
		ref.Space = b.Prefix
		signedInfo.AddChild(ref)
	}

	// In-memory external references
	for _, er := range b.externalRefs {
		ref, err := b.buildExternalReference(er)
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

	// The signature being built is NOT part of this copy (it is attached
	// to the tree only after the digests are computed), so the enveloped
	// transform has nothing to remove here. Any OTHER signature already in
	// the document must REMAIN in the digest: the enveloped transform
	// removes only the signature being signed.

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

	return b.canonicalizeAndDigestElement(elementToReference, elementToDigest)
}

// digestObjectReference canonicalizes and hashes an element referenced from an Object,
// building a full namespace context along the attachment hierarchy.
func (b *XMLSignatureBuilder) digestObjectReference(
	entry ObjectEntry, elementToReference *etree.Element,
) ([]byte, error) {
	object := entry.Element
	elementToDigest := elementToReference.Copy()

	// When using non-exclusive canonicalization, the canonical form
	// of the element must declare all namespaces that are in scope at its final
	// enveloped location in the document. We build a single namespace context
	// by chaining SubContext calls down the actual attachment hierarchy:
	// parent → Object → target element. This preserves every namespace
	// declaration along the path, unlike the previous fragmented approach
	// which lost intermediate scopes via shallow map merging.
	//
	// The chain is shared by both branches: the non-exclusive branch detaches
	// the copy into it, the exclusive branch hands it to CanonicalizeWithContext
	// (elementToReference is a descendant of the not-yet-attached Object
	// wrapper, so a context built from its own parent chain would miss
	// b.parent's declarations).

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

	if !b.canonicalizer.IsExclusive() {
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
	} else {
		// Exclusive canonicalization walks the copy's own tree against the
		// context in scope above the element; do NOT SubContext the element
		// here (CanonicalizeWithContext applies it internally). Ensure the
		// ds namespace is in scope as well (the object is not yet a child
		// of the signature element, so the ds prefix may not be present in
		// any parent's declarations).
		if _, exists := ctx.Prefixes[b.Prefix]; !exists {
			// Copy before mutating: when b.parent is nil, ctx is the shared
			// DefaultNSContext.
			ctx = ctx.Copy()
			ctx.Prefixes[b.Prefix] = spec.XmlDSigNamespace
		}
		return b.canonicalizeAndDigestElementInContext(ctx, elementToDigest)
	}

	return b.canonicalizeAndDigestElement(elementToReference, elementToDigest)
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

// canonicalizeAndDigestElement canonicalizes the detached copy and digests
// the canonical form. source is the attached original element: contextual
// canonicalizers need the namespace context in scope above the element,
// which is only complete at the element's attached position, so it is
// derived from the original's parent chain, not the copy's.
func (b *XMLSignatureBuilder) canonicalizeAndDigestElement(source, copy *etree.Element) ([]byte, error) {
	var data []byte
	var err error
	if cc, ok := b.canonicalizer.(canonicalizers.ContextualCanonicalizer); ok {
		nsCtx, err := etreeutils.NSBuildParentContext(source)
		if err != nil {
			return nil, fmt.Errorf("building namespace context: %w", err)
		}
		data, err = cc.CanonicalizeWithContext(nsCtx, copy)
	} else {
		data, err = b.canonicalizer.Canonicalize(copy)
	}
	if err != nil {
		return nil, fmt.Errorf("error canonicalizing element: %w", err)
	}
	return b.dm.GetDigestFunc(b.digestMethod)(data)
}

// canonicalizeAndDigestElementInContext is like canonicalizeAndDigestElement
// but takes the namespace context explicitly, for call sites that build the
// context from a hierarchy the element's own parent chain does not cover
// (e.g. targets inside a not-yet-attached Object).
func (b *XMLSignatureBuilder) canonicalizeAndDigestElementInContext(nsCtx etreeutils.NSContext, copy *etree.Element) ([]byte, error) {
	var data []byte
	var err error
	if cc, ok := b.canonicalizer.(canonicalizers.ContextualCanonicalizer); ok {
		data, err = cc.CanonicalizeWithContext(nsCtx, copy)
	} else {
		data, err = b.canonicalizer.Canonicalize(copy)
	}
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

func (b *XMLSignatureBuilder) buildExternalReference(er ExternalRef) (*etree.Element, error) {
	uri := er.URI
	data := er.Data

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
	refStruct, refElem := b.newExternalReference(uri, er.Type, er.Id, er.Raw)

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
// and digest settings. When raw is true the reference declares NO Transforms
// (identity digest per XML-DSig §4.3.3.2 / §2.1.1).
func (b *XMLSignatureBuilder) newExternalReference(uri, typ, id string, raw bool) (*spec.Reference, *etree.Element) {
	refStruct := &spec.Reference{
		URI:        uri,
		Type:       typ,
		Id:         id,
		DigestAlgo: spec.DigestMethod{Algorithm: string(b.digestMethod)},
	}
	if !raw {
		refStruct.Transforms = spec.Transforms{
			Transforms: []spec.Transform{{
				Algorithm: string(b.canonicalizer.Algorithm()),
			}},
		}
	}

	// Build the etree element.
	refElem := etree.NewElement(spec.ReferenceTag)
	refElem.CreateAttr(spec.URIAttr, uri)
	if typ != "" {
		refElem.CreateAttr(spec.TypeAttr, typ)
	}
	if id != "" {
		refElem.CreateAttr(spec.DefaultIdAttr, id)
	}

	if !raw {
		// /Reference/Transforms
		transformsEl := b.createNamespacedElement(refElem, spec.TransformsTag)
		b.createNamespacedElement(transformsEl, spec.TransformTag).
			CreateAttr(spec.AlgorithmAttr, string(b.canonicalizer.Algorithm()))
	}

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
// If the reference declares NO transforms, identity applies: the raw octets
// are digested directly without parsing or canonicalizing (XML-DSig §4.3.3.2 / §2.1.1).
func (b *XMLSignatureBuilder) computeReferenceDigest(ref *spec.Reference, data []byte) ([]byte, error) {
	if len(ref.Transforms.Transforms) == 0 {
		// No transforms declared: identity — digest the raw octets directly
		// (XML-DSig §4.3.3.2 / §2.1.1).
		return b.dm.GetDigestFunc(b.digestMethod)(data)
	}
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
// buildCanonicalizerFromTransforms delegates to the shared canonicalizer builder.
// Kept as a method for API stability on XMLSignatureBuilder.
func (b *XMLSignatureBuilder) applyTransformChain(
	_ *etree.Element,
	transforms []spec.Transform,
) (canonicalizers.Canonicalizer, error) {
	return canonicalizers.BuildCanonicalizerFromTransforms(transforms)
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
