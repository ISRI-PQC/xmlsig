package xmlsig_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/isri-pqc/go-xmlsig"
	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
)

// The tests in this file pin the fixes for the audit findings M1
// (SHA-1 accepted as Reference DigestMethod) and B2 (inclusive C14N
// diverging from the spec on namespace re-binding).

// --- M1: SHA-1 must be rejected as a reference digest method ---

func TestM1_SHA1DigestFuncRejected(t *testing.T) {
	dm := c.NewStdXMLDigestModule()
	fn := dm.GetDigestFunc(spec.SHA1DigestAlgorithmId)
	_, err := fn([]byte("x"))
	if !errors.Is(err, c.ErrUnsupportedDigestAlgorithm) {
		t.Fatalf("expected ErrUnsupportedDigestAlgorithm, got %v", err)
	}
}

func TestM1_BuildSignatureWithSHA1DigestRejected(t *testing.T) {
	sb, signerModule, _ := createSignatureBuilder(t)

	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<root>data</root>`); err != nil {
		t.Fatalf("parse: %v", err)
	}

	_, err := sb.WithDigestMethod(spec.SHA1DigestAlgorithmId).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err == nil {
		t.Fatal("expected BuildSignature to fail for a SHA-1 digest method")
	}
	if !strings.Contains(err.Error(), "unsupported digest") {
		t.Fatalf("expected an error mentioning an unsupported digest, got: %v", err)
	}
}

// --- B2: inclusive C14N must retain namespace re-bindings ---

const rebindingDocXML = `<root xmlns:a="urn:x"><a:child xmlns:a="urn:y">t</a:child></root>`

func parseRebindingDoc(t *testing.T) *etree.Document {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(rebindingDocXML); err != nil {
		t.Fatalf("parse rebinding document: %v", err)
	}
	return doc
}

func TestB2_C14N10CanonicalPrepRetainsRebinding(t *testing.T) {
	c14 := canonicalizers.MakeC14N10Canonicalizer()
	doc := parseRebindingDoc(t)

	out, err := c14.Canonicalize(doc.Root())
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, `xmlns:a="urn:x"`) {
		t.Errorf("missing root binding xmlns:a=%q; canonical form: %s", "urn:x", s)
	}
	if !strings.Contains(s, `xmlns:a="urn:y"`) {
		t.Errorf("missing re-binding xmlns:a=%q; canonical form: %s", "urn:y", s)
	}
}

func TestB2_CanonicalizeInContextRetainsRebinding(t *testing.T) {
	doc := parseRebindingDoc(t)

	out, err := canonicalizers.CanonicalizeInContext(doc.Root(), canonicalizers.MakeC14N11Canonicalizer())
	if err != nil {
		t.Fatalf("CanonicalizeInContext: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, `xmlns:a="urn:x"`) {
		t.Errorf("missing root binding xmlns:a=%q; canonical form: %s", "urn:x", s)
	}
	if !strings.Contains(s, `xmlns:a="urn:y"`) {
		t.Errorf("missing re-binding xmlns:a=%q; canonical form: %s", "urn:y", s)
	}
}

func TestB2_RebindingDocumentSignValidateRoundTrip(t *testing.T) {
	sb, signerModule, certBytes := createSignatureBuilder(t)
	doc := parseRebindingDoc(t)

	if _, err := sb.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule); err != nil {
		t.Fatalf("sign: %v", err)
	}

	signedXML, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialize signed document: %v", err)
	}

	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("parse signed document: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
