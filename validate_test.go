package xmlsig_test

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/beevik/etree"
	"github.com/isri-pqc/go-xmlsig"
	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/isri-pqc/go-xmlsig/spec"
)

// signAndReparse signs the in-memory document with b (attaching the built
// ds:Signature) and returns a freshly parsed copy of the serialized result.
// Serialize via doc.WriteToString: etree.NewDocumentWithRoot(doc.Root())
// detaches the root from doc, so callers must build the NEXT signature on
// the returned (re-parsed) document, not on doc.
func signAndReparse(t *testing.T, doc *etree.Document, b *xmlsig.XMLSignatureBuilder, module c.XMLSignatureSignerModule) *etree.Document {
	t.Helper()
	if _, err := b.BuildSignature(module); err != nil {
		t.Fatalf("BuildSignature: %v", err)
	}
	serialized, err := doc.WriteToString()
	requireNoErr(t, "serialize signed XML", err)
	valDoc := etree.NewDocument()
	requireNoErr(t, "parse serialized XML", valDoc.ReadFromString(serialized))
	return valDoc
}

// H1: the enveloped-signature transform must remove the SPECIFIC signature
// being validated (matched by Id + XML-DSig namespace), so a multi-signature
// enveloped document validates the later signature over content that
// includes the earlier one.
func TestValidate_MultiSignatureEnveloped(t *testing.T) {
	b, module, certBytes := createSignatureBuilder(t)
	// Second builder over the SAME key/cert so both signatures verify
	// against the single-cert trust store.
	b2 := xmlsig.NewXMLSignatureBuilder(c.NewStdXMLDigestModule())
	b2.WithCerts([][]byte{certBytes})

	doc := etree.NewDocument()
	requireNoErr(t, "parse document", doc.ReadFromString(`<document><data Id="d1">x</data></document>`))

	valDoc := signAndReparse(t, doc, b.WithSignatureId("sig1").WithParent(doc.Root(), []string{xmlsig.SignEntireElement}), module)
	// Sign the second signature against the re-parsed document: it carries
	// the first signature, which the enveloped digest must include.
	valDoc = signAndReparse(t, valDoc, b2.WithSignatureId("sig2").WithParent(valDoc.Root(), []string{xmlsig.SignEntireElement}), module)

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())

	// sig2 (the later signature) MUST validate: its digest covers the parent
	// including sig1, and the enveloped transform must remove exactly sig2.
	// Before the H1 fix the validator removed the FIRST Signature child
	// (sig1), leaving sig2 in the digest and rejecting this signature.
	if err := vc.ValidateSig(valDoc.Root(), "sig2"); err != nil {
		t.Errorf("ValidateSig(sig2): %v", err)
	}

	// sig1 (the earlier signature) is INVALIDATED by sig2's later
	// attachment: its digest was computed before sig2 existed, while the
	// enveloped transform correctly removes only the signature being
	// validated (sig1), leaving sig2 in the digest. This is standard
	// XML-DSIG behavior for two whole-element signatures on one element,
	// not a validator defect. (If a future change made the validator
	// remove BOTH signatures, this leg would start passing and must be
	// re-examined.)
	if err := vc.ValidateSig(valDoc.Root(), "sig1"); err == nil {
		t.Errorf("ValidateSig(sig1): expected digest failure (invalidated by later signature attachment), got nil")
	}
}

// H1: a same-named element in a non-XML-DSig namespace must never be treated
// as the signature to remove (namespace-blind first-match removal).
func TestValidate_EnvelopedSignatureIgnoresForeignNamespaceDecoy(t *testing.T) {
	b, module, certBytes := createSignatureBuilder(t)

	doc := etree.NewDocument()
	const xml = `<document>` +
		`<decoy:Signature xmlns:decoy="urn:x-decoy"><decoy:Note>not a ds signature</decoy:Note></decoy:Signature>` +
		`<data Id="d1">x</data>` +
		`</document>`
	requireNoErr(t, "parse document", doc.ReadFromString(xml))

	valDoc := signAndReparse(t, doc, b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}), module)

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	requireNoErr(t, "Validate with namespace decoy present", vc.Validate(valDoc.Root()))
}

// M2: an unresolvable external reference must fail validation by default;
// skipping it must be an explicit opt-in.
func TestValidate_UnresolvedExternalRefFailsClosed(t *testing.T) {
	b, module, certBytes := createSignatureBuilder(t)

	doc := etree.NewDocument()
	requireNoErr(t, "parse document", doc.ReadFromString(`<document><data Id="d1">x</data></document>`))

	valDoc := signAndReparse(t, doc,
		b.WithRoot(doc.Root()).
			WithSignatureId("extsig").
			WithExternalRef(xmlsig.ExternalRef{URI: "http://example.com/payload", Data: []byte("<p>hello</p>")}),
		module)

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err := vc.ValidateSig(valDoc.Root(), "extsig")
	if !errors.Is(err, xmlsig.ErrUnresolvedExternalRef) {
		t.Fatalf("expected ErrUnresolvedExternalRef, got: %v", err)
	}

	// Explicitly allow skipping unresolved externals.
	vc.AllowUnresolvedExternalRefs = true
	requireNoErr(t, "ValidateSig with AllowUnresolvedExternalRefs", vc.ValidateSig(valDoc.Root(), "extsig"))
}

// B1: a reference whose transform chain contains no canonicalization
// transform (e.g. enveloped-signature only) is digested with the document's
// declared CanonicalizationMethod, per XML-DSig §4.3.3.2.
func TestValidate_EnvelopedOnlyTransformChainUsesDocumentCanonicalization(t *testing.T) {
	b, module, certBytes := createSignatureBuilder(t)

	// The comment discriminates the canonicalizer: the document's declared
	// C14N 1.1 (no comments) drops it, while the NullCanonicalizer fallback
	// (pre-B1-fix) retains it — different bytes, different digest.
	doc := etree.NewDocument()
	requireNoErr(t, "parse document", doc.ReadFromString(`<document><data Id="d1">x<!-- signed --></data></document>`))
	valDoc := signAndReparse(t, doc, b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}), module)

	// Drop the c14n transform from the reference, leaving an enveloped-only
	// chain (the shape a conforming third-party signer may emit).
	var sigEl *etree.Element
	for _, el := range valDoc.Root().ChildElements() {
		if el.Tag == spec.SignatureTag {
			sigEl = el
		}
	}
	if sigEl == nil {
		t.Fatal("no Signature element in signed document")
	}
	refs := sigEl.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs))
	}
	transforms := refs[0].FindElement("./Transforms")
	if transforms == nil {
		t.Fatal("missing Transforms on Reference")
	}
	for _, tr := range transforms.ChildElements() {
		if tr.SelectAttrValue(spec.AlgorithmAttr, "") == string(spec.CanonicalXML11AlgorithmId) {
			transforms.RemoveChild(tr)
		}
	}

	// The chain change altered the SignedInfo bytes, so re-sign the
	// canonicalized SignedInfo with the same key — yielding the document a
	// third-party signer would emit for an enveloped-only chain. The context
	// below mirrors findSignature's (parent context + the signature's own
	// namespace declarations).
	signedInfo := sigEl.FindElement("./SignedInfo")
	if signedInfo == nil {
		t.Fatal("missing SignedInfo")
	}
	c14nMethod := signedInfo.FindElement("./CanonicalizationMethod")
	if c14nMethod == nil {
		t.Fatal("missing CanonicalizationMethod")
	}
	canonAlg := spec.XMLCanonicalizationAlgorithmID(c14nMethod.SelectAttrValue(spec.AlgorithmAttr, ""))
	nsCtx, err := etreeutils.NSBuildParentContext(sigEl)
	requireNoErr(t, "build parent namespace context", err)
	nsCtx, err = nsCtx.SubContext(sigEl)
	requireNoErr(t, "capture signature namespace context", err)
	canonSignedInfo, err := canonicalizers.CanonicalizeSignedInfo(signedInfo, canonAlg, nsCtx)
	requireNoErr(t, "canonicalize SignedInfo", err)
	sigBytes, err := module.SignSignedInfo(canonSignedInfo)
	requireNoErr(t, "sign canonicalized SignedInfo", err)
	sigValueEl := sigEl.FindElement("./SignatureValue")
	if sigValueEl == nil {
		t.Fatal("missing SignatureValue")
	}
	sigValueEl.SetText(base64.StdEncoding.EncodeToString(sigBytes))

	serialized, err := valDoc.WriteToString()
	requireNoErr(t, "serialize re-signed XML", err)
	finalDoc := etree.NewDocument()
	requireNoErr(t, "parse re-signed XML", finalDoc.ReadFromString(serialized))

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	requireNoErr(t, "Validate with enveloped-only transform chain", vc.Validate(finalDoc.Root()))
}
