package xmlsig_test

// Audit PoCs: checks the repo against the attack classes described in
// .temp/rc23691.md (IBM: XML Signature Element Wrapping Attacks) and
// .temp/xmlsec.txt (Gutmann: Why XML Security is Broken / Brad Hill's work).
//
// Convention:
//   - "_Rejected"/"FailsClosed" tests assert the library DETECTS the attack.
//   - "_Inherent" tests document where XML-DSig by design cannot detect the
//     change (position semantics are an application-policy concern); they
//     assert the (expected) acceptance so the gap is visible on purpose.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/isri-pqc/go-xmlsig"
	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/beevik/etree"
)

func auditValidator(t *testing.T, certBytes []byte) *xmlsig.ValidationContext {
	t.Helper()
	return xmlsig.NewDefaultValidationContext([][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule())
}

func signWholeWrapper(t *testing.T, xmlStr string) (string, []byte) {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xmlStr); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})
	if _, err := b.BuildSignature(mod); err != nil {
		t.Fatalf("sign: %v", err)
	}
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return signed, cert
}

// [IBM Ex.3] Wrapping attack on a whole-document (BDOC-shape) signature:
// the attacker moves the signed <Data> into a <Wrapper> and adds an
// unsigned replacement. The whole-document digest must catch this.
func TestAudit_WholeDocWrapAttack_Rejected(t *testing.T) {
	signed, cert := signWholeWrapper(t,
		`<Document xmlns="urn:ex"><Data Id="d1">IBM</Data></Document>`)

	tampered := strings.Replace(signed,
		`<Data Id="d1">IBM</Data>`,
		`<Wrapper><Data Id="d1">IBM</Data></Wrapper><Data2 Id="d2">MBI</Data2>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if err := auditValidator(t, cert).Validate(doc.Root()); err == nil {
		t.Fatal("WRAP ATTACK ACCEPTED: wrapped signed element + unsigned twin passed validation")
	}
}

// [IBM Ex.10] Sibling/timestamp move: attacker appends a second (foreign)
// ds:Signature under a whole-document-signed wrapper. The whole-document
// digest must catch the added signature.
func TestAudit_SecondSignatureUnderWholeDocSig_Rejected(t *testing.T) {
	signed, cert := signWholeWrapper(t,
		`<Document xmlns="urn:ex"><Data Id="d1">IBM</Data></Document>`)

	foreign := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>`
	tampered := strings.Replace(signed, `</Document>`, foreign+`</Document>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if err := auditValidator(t, cert).Validate(doc.Root()); err == nil {
		t.Fatal("SECOND-SIGNATURE ATTACK ACCEPTED: added signature under whole-doc sig passed validation")
	}
}

// [Inherent / policy] Enveloping signature whose reference does NOT target
// the wrapper: tampering with visible (unsigned) data is NOT detectable —
// the signature only covers the Object. Both audit documents call this out:
// "the signatures verify, but nothing's actually being secured" unless the
// signer references everything whose integrity matters.
func TestAudit_EnvelopingSignature_DoesNotCoverSiblings_Inherent(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><Data Id="visible">IBM</Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	obj := etree.NewElement("Obj")
	obj.CreateAttr("Id", "obj1")
	obj.SetText("payload")

	b, mod, cert := createSignatureBuilder(t)
	b.WithObject(obj, []string{xmlsig.SignEntireElement})
	b.WithRoot(doc.Root())
	if _, err := b.BuildSignature(mod); err != nil {
		t.Fatalf("sign: %v", err)
	}
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	// Attacker rewrites the visible, unsigned data.
	tampered := strings.Replace(signed, `<Data Id="visible">IBM</Data>`,
		`<Data Id="visible">MBI</Data>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	// EXPECTED: valid — the signature covers only the Object.
	if err := auditValidator(t, cert).Validate(doc2.Root()); err != nil {
		t.Fatalf("enveloping signature should validate (covers only the Object): %v", err)
	}
}

// Duplicate-Id confusion: attacker inserts an unsigned twin with the same
// Id BEFORE the signed element. //*[@Id='x'] resolves to the first match;
// the digest over the attacker's element must fail.
func TestAudit_DuplicateIdBeforeSignedElement_Rejected(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><Data Id="d1">IBM</Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithParent(doc.Root(), []string{"d1"})
	sig, err := b.BuildSignature(mod)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig.CreateAttr("Id", "sig1")
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	tampered := strings.Replace(signed, `<Data Id="d1">IBM</Data>`,
		`<Data Id="d1">MBI</Data><Data Id="d1">IBM</Data>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if err := auditValidator(t, cert).ValidateSig(doc2.Root(), "sig1"); err == nil {
		t.Fatal("DUPLICATE-ID ATTACK ACCEPTED: unsigned twin with same Id before signed element passed")
	}
}

// [IBM / exc-c14n] Exclusive C14N binds the fragment's canonical form to the
// namespace bindings in scope at its position. Moving a signed element to a
// context where its prefix maps to a DIFFERENT namespace must break the
// digest.
func TestAudit_ExcC14n_PrefixRemapToDifferentNS_Rejected(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(
		`<Document xmlns:x="urn:x"><x:Data Id="d1">v</x:Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithCanonicalizer(canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList(""))
	b.WithParent(doc.Root(), []string{"d1"})
	sig, err := b.BuildSignature(mod)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig.CreateAttr("Id", "sig1")
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	// Move the signed element under a context that rebinds x to another NS.
	tampered := strings.Replace(signed, `<x:Data Id="d1">v</x:Data>`,
		`<Other xmlns:x="urn:other"><x:Data Id="d1">v</x:Data></Other>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if err := auditValidator(t, cert).ValidateSig(doc2.Root(), "sig1"); err == nil {
		t.Fatal("PREFIX REMAP ACCEPTED: signed element re-bound to a different namespace passed validation")
	}
}

// [IBM / exc-c14n] [inherent] Moving the signed element under a context with
// the SAME prefix-to-NS binding leaves its exclusive-C14N form unchanged:
// the digest still matches. Position semantics are the app's policy problem;
// this test documents that the library does not (and per XML-DSig cannot)
// detect the relocation.
func TestAudit_ExcC14n_MoveSameBinding_PositionIndependent_Inherent(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(
		`<Document xmlns:x="urn:x"><x:Data Id="d1">v</x:Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithCanonicalizer(canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList(""))
	b.WithParent(doc.Root(), []string{"d1"})
	sig, err := b.BuildSignature(mod)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig.CreateAttr("Id", "sig1")
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	tampered := strings.Replace(signed, `<x:Data Id="d1">v</x:Data>`,
		`<Inner xmlns:x="urn:x"><x:Data Id="d1">v</x:Data></Inner>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	// EXPECTED: valid — same bindings, canonical form unchanged.
	if err := auditValidator(t, cert).ValidateSig(doc2.Root(), "sig1"); err != nil {
		t.Fatalf("same-binding relocation should keep the exc-c14n digest stable: %v", err)
	}
}

// [Gutmann] "the signature verifies, but nothing's actually being secured":
// a reference to a nonexistent fragment must fail closed.
func TestAudit_ReferenceToMissingFragment_FailsClosed(t *testing.T) {
	signed, cert := signWholeWrapper(t,
		`<Document xmlns="urn:ex"><Data Id="d1">IBM</Data></Document>`)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(signed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, ref := range doc.Root().FindElements(".//*[local-name()='Reference']") {
		ref.CreateAttr("URI", "#missing")
	}
	if err := auditValidator(t, cert).Validate(doc.Root()); err == nil {
		t.Fatal("REFERENCE TO MISSING ELEMENT ACCEPTED")
	}
}

// [Gutmann] External references: with no resolver configured, an
// unresolvable external reference must fail validation (fail closed), not
// be skipped.
func TestAudit_ExternalRefNoResolver_FailsClosed(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><Data>IBM</Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})
	// In-memory Data: no network fetch during signing (the signer would
	// otherwise HTTP-GET the URI). The URI stays external so validation
	// without a resolver must still fail closed.
	b.WithExternalRef(xmlsig.ExternalRef{URI: "http://example.com/external.txt", Data: []byte("external payload")})
	if _, err := b.BuildSignature(mod); err != nil {
		t.Fatalf("sign: %v", err)
	}
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(signed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = auditValidator(t, cert).Validate(doc2.Root())
	if err == nil {
		t.Fatal("UNRESOLVED EXTERNAL REF ACCEPTED without resolver")
	}
	if !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("expected fail-closed external-ref error, got: %v", err)
	}
}

// [Gutmann / Brad Hill] Algorithm confusion: rewriting the SignatureMethod
// to rsa-sha1 in a validated document must be rejected.
func TestAudit_Sha1SignatureMethodRejected(t *testing.T) {
	signed, cert := signWholeWrapper(t,
		`<Document xmlns="urn:ex"><Data Id="d1">IBM</Data></Document>`)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(signed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	sm := doc.Root().FindElement(".//*[local-name()='SignatureMethod']")
	if sm == nil {
		t.Fatal("no SignatureMethod found")
	}
	sm.CreateAttr("Algorithm", "http://www.w3.org/2000/09/xmldsig#rsa-sha1")
	if err := auditValidator(t, cert).Validate(doc.Root()); err == nil {
		t.Fatal("SHA-1 SIGNATURE METHOD ACCEPTED")
	}
}

// Signer side: the std module must refuse to sign with SHA-1.
func TestAudit_Sha1SignerRefused(t *testing.T) {
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	mod, err := c.NewStdXMLSignatureSignerModule(sk, crypto.SHA1)
	if err != nil {
		// Constructor-time rejection is acceptable too.
		return
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><Data>x</Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b := xmlsig.NewXMLSignatureBuilder(c.NewStdXMLDigestModule())
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})
	if _, err := b.BuildSignature(mod); err == nil {
		t.Fatal("BUILD SIGNATURE WITH SHA-1 SUCCEEDED")
	}
}

// KeyInfo is unsigned: swapping the certificate in KeyInfo for another
// trusted cert must still fail (signature won't verify against the new key).
func TestAudit_KeyInfoCertSwap_Rejected(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><Data>IBM</Data></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, modA, certA := createSignatureBuilder(t)
	b.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})
	if _, err := b.BuildSignature(modA); err != nil {
		t.Fatalf("sign: %v", err)
	}
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	_, _, certB := createSignatureBuilder(t)

	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(signed); err != nil {
		t.Fatalf("parse: %v", err)
	}
	certEl := doc2.Root().FindElement(".//*[local-name()='X509Certificate']")
	if certEl == nil {
		t.Fatal("no X509Certificate in KeyInfo")
	}
	certEl.SetText(base64.StdEncoding.EncodeToString(certB))

	vc := xmlsig.NewDefaultValidationContext([][]byte{certA, certB},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule())
	if err := vc.Validate(doc2.Root()); err == nil {
		t.Fatal("KEYINFO CERT SWAP ACCEPTED")
	}
}

// C14N conformance (Gutmann's "XML is an unstable format" / canonicalisation
// critique): the canonicalizers are the ONLY thing standing between the
// format's instability and the signature. Check spec-required behaviours.
//
// C14N 1.0/1.1 (non-#WithComments) MUST strip processing instructions from
// the canonical form.
func TestAudit_C14n_ProcessingInstructions(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<r><?pi x?>text</r>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	canon := map[string]canonicalizers.Canonicalizer{
		"c14n10":        canonicalizers.MakeC14N10Canonicalizer(),
		"c14n10-com":    canonicalizers.MakeC14N10WithCommentsCanonicalizer(),
		"c14n11":        canonicalizers.MakeC14N11Canonicalizer(),
		"c14n11-com":    canonicalizers.MakeC14N11WithCommentsCanonicalizer(),
		"exc-c14n":      canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList(""),
		"exc-c14n-com":  canonicalizers.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList(""),
	}
	for name, cn := range canon {
		out, err := cn.Canonicalize(doc.Root())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(out), "<?pi") {
			t.Errorf("%s: processing instruction retained in canonical form (spec: must be stripped): %q", name, out)
		}
	}
}

// C14N 1.1 MUST convert the XML-1.0-illegal character ranges 0x7F-0x84 and
// 0x86-0x9F to numeric character references. Check two representative chars.
func TestAudit_C14n11_ControlCharConversion(t *testing.T) {
	doc := etree.NewDocument()
	// Build the source with rune escapes: a bare 0x86 byte is not valid UTF-8.
	src := "<r>a\u007Fb\u0086c</r>"
	if err := doc.ReadFromString(src); err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, cn := range []canonicalizers.Canonicalizer{
		canonicalizers.MakeC14N11Canonicalizer(),
		canonicalizers.MakeC14N11WithCommentsCanonicalizer(),
	} {
		out, err := cn.Canonicalize(doc.Root())
		if err != nil {
			t.Fatalf("c14n11: %v", err)
		}
		if !strings.Contains(string(out), "&#x7F;") {
			t.Errorf("c14n11: 0x7F not converted to character reference: %q", out)
		}
		if !strings.Contains(string(out), "&#x86;") {
			t.Errorf("c14n11: 0x86 not converted to character reference: %q", out)
		}
	}
}

// [IBM, "Sibling Order Context"] Two individually signed sibling elements
// whose semantics depend on their order: swapping them leaves each element's
// own content (and digest) untouched, so the signature still verifies. The
// IBM report notes no clean XML-DSig countermeasure exists; this test
// documents the gap.
func TestAudit_SiblingSwap_NotDetected_Inherent(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<Document><First Id="a">A</First><Second Id="b">B</Second></Document>`); err != nil {
		t.Fatalf("parse: %v", err)
	}
	b, mod, cert := createSignatureBuilder(t)
	b.WithParent(doc.Root(), []string{"a", "b"})
	sig, err := b.BuildSignature(mod)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig.CreateAttr("Id", "sig1")
	signed, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	tampered := strings.Replace(signed,
		`<First Id="a">A</First><Second Id="b">B</Second>`,
		`<Second Id="b">B</Second><First Id="a">A</First>`, 1)
	if tampered == signed {
		t.Fatal("tamper did not apply")
	}
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(tampered); err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	// Root has no Id: validator falls back to the found signature and
	// verifies its references. Each element's digest is intact, so the swap
	// is EXPECTED to pass — ordering semantics are the app's problem.
	if err := auditValidator(t, cert).Validate(doc2.Root()); err != nil {
		t.Fatalf("sibling swap should not be detectable via per-element digests: %v", err)
	}
}

// [Gutmann / Brad Hill] XXE: the parser must never expand entities (internal
// or external). etree uses Go's stdlib decoder, which does no entity
// resolution and no network I/O — verify the internal-entity case fails
// closed (parse error) or leaves the reference unexpanded.
func TestAudit_XXE_NoEntityExpansion(t *testing.T) {
	src := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe "injected">]><r>&xxe;</r>`
	doc := etree.NewDocument()
	err := doc.ReadFromString(src)
	if err == nil {
		txt := doc.Root().Text()
		if strings.Contains(txt, "injected") {
			t.Fatalf("internal entity was expanded: %q", txt)
		}
	}
	// External DTD: must not be fetched (stdlib decoder performs no network
	// I/O); the document body itself still parses.
	src2 := `<!DOCTYPE r SYSTEM "http://127.0.0.1:1/none.dtd"><r>ok</r>`
	doc2 := etree.NewDocument()
	if err := doc2.ReadFromString(src2); err != nil {
		t.Fatalf("external-DTD document should still parse body: %v", err)
	}
	if doc2.Root().Text() != "ok" {
		t.Fatalf("unexpected body: %q", doc2.Root().Text())
	}
}
