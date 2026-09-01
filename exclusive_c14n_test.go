package xmlsig_test

import (
	"encoding/base64"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/isri-pqc/go-xmlsig"
	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
)

// H2: signing with an exclusive C14N 1.0 canonicalizer used to fail with
// "undeclared namespace prefix: ds" because the sign path passed detached
// copies to a canonicalizer that derives its NS context from the element's
// (now empty) parent chain. Both exclusive variants must sign and validate
// end-to-end.
func TestFixH2_ExclusiveC14NSignValidateRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		name  string
		canon canonicalizers.Canonicalizer
	}{
		{name: "exclusive", canon: canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")},
		{name: "exclusive_with_comments", canon: canonicalizers.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList("")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sb, signerModule, certBytes := createSignatureBuilder(t)

			doc := etree.NewDocument()
			if err := doc.ReadFromString(`<document><data Id="d1">x</data></document>`); err != nil {
				t.Fatalf("Failed to parse XML: %v", err)
			}

			_, err := sb.WithCanonicalizer(tt.canon).
				WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
				BuildSignature(signerModule)
			if err != nil {
				t.Fatalf("Failed to sign document: %v", err)
			}

			signedXML, err := doc.WriteToString()
			requireNoErr(t, "export signed XML", err)

			validationDoc := etree.NewDocument()
			requireNoErr(t, "parse signed XML for validation", validationDoc.ReadFromString(signedXML))

			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
			if err := vc.Validate(validationDoc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}
		})
	}
}

// H3: the transform-chain path for xml-exc-c14n#WithComments used to build
// the comment-STRIPPING constructor, so the declared algorithm silently
// canonicalized differently. WithComments must keep comments; the plain
// variant must strip them.
func TestFixH3_ExclusiveWithCommentsTransformKeepsComments(t *testing.T) {
	el := etree.NewElement("data")
	el.CreateComment("keepme")
	el.SetText("x")

	withComments, err := canonicalizers.BuildCanonicalizerFromTransforms(
		[]spec.Transform{{Algorithm: string(spec.CanonicalXML10ExclusiveWithCommentsAlgorithmId)}},
	)
	requireNoErr(t, "build with-comments canonicalizer", err)
	out, err := withComments.Canonicalize(el)
	requireNoErr(t, "canonicalize with comments", err)
	if !strings.Contains(string(out), "<!--") || !strings.Contains(string(out), "keepme") {
		t.Errorf("expected comment preserved in WithComments canonical form, got: %s", out)
	}

	plain, err := canonicalizers.BuildCanonicalizerFromTransforms(
		[]spec.Transform{{Algorithm: string(spec.CanonicalXML10ExclusiveAlgorithmId)}},
	)
	requireNoErr(t, "build plain exclusive canonicalizer", err)
	out, err = plain.Canonicalize(el)
	requireNoErr(t, "canonicalize plain", err)
	if strings.Contains(string(out), "keepme") {
		t.Errorf("expected comment stripped in plain exclusive canonical form, got: %s", out)
	}
}

// H1 (sign side): the second signature's enveloped reference must digest the
// parent WITH the first signature still present — the old code removed every
// Signature from the copy, so sig2's digest no longer matched the document
// as the validator sees it (validator-side fix lands separately; this test
// is self-contained and does not assert end-to-end validation).
func TestFixH1_SecondSignatureDigestIncludesFirstSignature(t *testing.T) {
	sb1, signer1, _ := createSignatureBuilder(t)
	sb2, signer2, _ := createSignatureBuilder(t)

	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<document><data Id="d1">x</data></document>`); err != nil {
		t.Fatalf("Failed to parse XML: %v", err)
	}

	if _, err := sb1.WithSignatureId("sig1").
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signer1); err != nil {
		t.Fatalf("Failed to sign first signature: %v", err)
	}

	// Canonical form of the parent as-attached: sig1 present, sig2 absent.
	canon, err := canonicalizers.CanonicalizeInContext(doc.Root(), canonicalizers.MakeC14N11Canonicalizer())
	requireNoErr(t, "canonicalize parent with sig1 present", err)
	sum := sha256.Sum256(canon)
	expected := base64.StdEncoding.EncodeToString(sum[:])

	if _, err := sb2.WithSignatureId("sig2").
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signer2); err != nil {
		t.Fatalf("Failed to sign second signature: %v", err)
	}

	var sig2 *etree.Element
	for _, child := range doc.Root().ChildElements() {
		if child.Tag == "Signature" && child.SelectAttrValue("Id", "") == "sig2" {
			sig2 = child
		}
	}
	if sig2 == nil {
		t.Fatal("second signature not found under document root")
	}
	dv := sig2.FindElement("./SignedInfo/Reference[@URI='']/DigestValue")
	if dv == nil {
		t.Fatal("Reference[@URI='']/DigestValue not found in second signature")
	}
	if got := strings.TrimSpace(dv.Text()); got != expected {
		t.Errorf("second signature digest does not cover the parent WITH the first signature present:\n got:  %s\n want: %s", got, expected)
	}
}

// H2 (object path): exclusive canonicalization of a reference target inside a
// not-yet-attached ds:Object must use the namespace context built from the
// attachment hierarchy, not the copy's (empty) parent chain — the
// canonicalizeAndDigestElementInContext path, uncovered by the enveloped
// round trip above.
func TestFixH2_ExclusiveC14NWithObjectRoundTrip(t *testing.T) {
	sb, signerModule, certBytes := createSignatureBuilder(t)

	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<document><data>plain</data></document>`); err != nil {
		t.Fatalf("Failed to parse XML: %v", err)
	}

	// Object payload carrying its own namespace declaration.
	obj := etree.NewElement("payload")
	obj.Attr = append(obj.Attr, etree.Attr{Space: "xmlns", Key: "p", Value: "urn:obj-test"})
	obj.CreateAttr("Id", "obj1")
	inner := obj.CreateElement("inner")
	inner.Space = "p"
	inner.SetText("x")

	if _, err := sb.WithCanonicalizer(canonicalizers.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")).
		WithObject(obj, []string{"obj1"}).
		WithSignatureId("excobj").
		WithRoot(doc.Root()).
		BuildSignature(signerModule); err != nil {
		t.Fatalf("Failed to sign (exclusive + object): %v", err)
	}

	signedXML, err := doc.WriteToString()
	requireNoErr(t, "export signed XML", err)

	validationDoc := etree.NewDocument()
	requireNoErr(t, "parse signed XML for validation", validationDoc.ReadFromString(signedXML))

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.ValidateSig(validationDoc.Root(), "excobj"); err != nil {
		t.Fatalf("Failed to validate (exclusive + object): %v", err)
	}
}

