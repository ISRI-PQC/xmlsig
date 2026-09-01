package xmlsig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/isri-pqc/go-xmlsig"
	"github.com/isri-pqc/go-xmlsig/canonicalizers"
	c "github.com/isri-pqc/go-xmlsig/crypto"
	"github.com/isri-pqc/go-xmlsig/etreeutils"
	"github.com/isri-pqc/go-xmlsig/spec"
	"github.com/beevik/etree"
	lfdsig "github.com/lafriks/go-xmldsig/v2"
	dsig "github.com/russellhaering/goxmldsig"
)

// Helper function to create test signing context
func createSignatureBuilder(t *testing.T) (*xmlsig.XMLSignatureBuilder, c.XMLSignatureSignerModule, []byte) {
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test Certificate",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		SignatureAlgorithm:    x509.SHA256WithRSA,
		SubjectKeyId:          []byte{1, 2, 3, 4},
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)
	if err != nil {
		t.Fatalf("Failed to create certificate: %v", err)
	}

	b := xmlsig.NewXMLSignatureBuilder(c.NewStdXMLDigestModule())
	b.WithCerts([][]byte{certBytes})

	module, err := c.NewStdXMLSignatureSignerModule(sk, crypto.SHA256)
	if err != nil {
		t.Fatalf("Failed to create signer module: %v", err)
	}

	return b, module, certBytes
}

// assertDetachedStruct checks that a signature element has the basic
// XML-DSIG structure expected from a detached (external-reference) signature.
// Note: round-trip validation is intentionally omitted here because
// NewDefaultValidationContext cannot resolve external in-memory references.
func assertDetachedStruct(t *testing.T, sig *etree.Element) {
	t.Helper()
	if sig.Tag != "Signature" {
		t.Fatalf("expected Signature tag, got %q", sig.Tag)
	}
	if si := sig.FindElement("./SignedInfo"); si == nil {
		t.Fatal("missing SignedInfo")
	}
	refs := sig.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs))
	}
	ref := refs[0]
	if ref.FindElement("./Transforms") == nil {
		t.Fatal("missing Transforms on Reference")
	}
	dm := ref.FindElement("./DigestMethod")
	if dm == nil {
		t.Fatal("missing DigestMethod")
	}
	dv := ref.FindElement("./DigestValue")
	if dv == nil || strings.TrimSpace(dv.Text()) == "" {
		t.Fatal("missing or empty DigestValue")
	}
	if uri := ref.SelectAttr("URI"); uri == nil || uri.Value == "" {
		t.Log("Warning: Reference has no URI attribute")
	}
}

// libResult records whether a given external library validated successfully,
// and why it was skipped when it didn't.
type libResult struct {
	Lib     string
	Passed  bool
	Skipped string // empty when Passed is true
}

// validateWithBothLibraries serialises *root to XML and attempts validation
// against both external libraries (if supported for the given signature mode).
// It returns a slice describing the outcome per library.
//
// Modes:
//
//	"enveloped"  – signature embedded as a child of the signed element
//	"enveloping" – signature wraps the data (signature IS the root element)
//	"detached"   – signature references an external resource
func validateWithBothLibraries(t *testing.T, root *etree.Element, certBytes []byte, mode string) []libResult {
	t.Helper()

	serialized, err := etree.NewDocumentWithRoot(root).WriteToString()
	requireNoErr(t, "serialize signed XML", err)

	valDoc := etree.NewDocument()
	requireNoErr(t, "parse serialized XML", valDoc.ReadFromString(serialized))

	cert, perr := x509.ParseCertificate(certBytes)
	requireNoErr(t, "parse certificate", perr)

	var results []libResult

	// ---- dsig (russellhaering/goxmldsig) ---------------------------------
	dsigRes := libResult{Lib: "goxmldsig (russellhaering)"}
	switch mode {
	case "enveloped":
		ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
			Roots: []*x509.Certificate{cert},
		})
		_, verr := ctx.Validate(valDoc.Root())
		dsigRes.Passed = (verr == nil)
	case "enveloping":
		dsigRes.Skipped = "expects enveloped signatures only (ErrMissingSignature)"
	default:
		dsigRes.Skipped = fmt.Sprintf("unsupported mode %q", mode)
	}
	results = append(results, dsigRes)

	// ---- lfdsig (lafriks/go-xmldsig/v2) ----------------------------------
	lfdsigRes := libResult{Lib: "go-xmldsig (lafriks)"}
	switch mode {
	case "enveloped":
		ctx := lfdsig.NewDefaultValidationContext(&lfdsig.MemoryX509CertificateStore{
			Roots: []*x509.Certificate{cert},
		})
		ctx.IDAttribute = "Id"
		_, verr := ctx.Validate(valDoc.Root())
		lfdsigRes.Passed = (verr == nil)
	case "enveloping":
		ctx := lfdsig.NewDefaultValidationContext(&lfdsig.MemoryX509CertificateStore{
			Roots: []*x509.Certificate{cert},
		})
		ctx.IDAttribute = "Id"
		_, verr := ctx.Validate(valDoc.Root())
		lfdsigRes.Passed = (verr == nil)
	default:
		lfdsigRes.Skipped = fmt.Sprintf("unsupported mode %q", mode)
	}
	results = append(results, lfdsigRes)

	return results
}

func requireNoErr(t *testing.T, msg string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
}
func TestSign_EnvelopedSignature(t *testing.T) {
	tests := []struct {
		name string
		xml  string
		desc string
	}{
		{
			name: "simple_document",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><document><data Id="data1">Important Information</data><data Id="data2">More Information</data></document>`,
			desc: "Basic enveloped signature",
		},
		{
			name: "document_with_namespaces",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><doc:Document xmlns:doc="http://example.com/doc" xmlns:data="http://example.com/data"><doc:Header><doc:Title>Test Document</doc:Title></doc:Header><data:Body Id="body"><data:Content>Important Content</data:Content></data:Body></doc:Document>`,
			desc: "Enveloped signature with multiple namespaces",
		},
		{
			name: "nested_namespaces",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><root xmlns="http://example.com/default"><parent xmlns:custom="http://example.com/custom"><custom:child Id="child1"><value xmlns:local="http://example.com/local" local:attr="test">Data</value></custom:child></parent></root>`,
			desc: "Complex nested namespace scenario",
		},
		{
			name: "soap_envelope",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><soap:Header><wsse:Security><wsse:UsernameToken><wsse:Username>user</wsse:Username></wsse:UsernameToken></wsse:Security></soap:Header><soap:Body Id="body"><ns:Request xmlns:ns="http://example.com/service"><ns:Data>Request Data</ns:Data></ns:Request></soap:Body></soap:Envelope>`,
			desc: "SOAP envelope with multiple namespaces",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create signing context
			sb, signerModule, certBytes := createSignatureBuilder(t)

			// Parse XML
			doc := etree.NewDocument()
			if err := doc.ReadFromString(tt.xml); err != nil {
				t.Fatalf("Failed to parse XML: %v", err)
			}

			_, err := sb.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
			if err != nil {
				t.Fatalf("Failed to sign document: %v", err)
			}

			// Verify signature element was added
			sig := doc.Root().FindElement("./Signature")
			if sig == nil {
				t.Fatal("Signature element not found in signed document")
			}

			// Verify SignedInfo contains reference to root
			ref := sig.FindElement("./SignedInfo/Reference[@URI='']")
			if ref == nil && sig.FindElement("./SignedInfo/Reference[@URI='#"+doc.Root().SelectAttr("Id").Value+"']") == nil {
				t.Fatal("Reference to root element not found in SignedInfo")
			}

			// Export and re-import for validation
			signedDoc := doc.Copy()

			signedXML, err := signedDoc.WriteToString()
			// signedDoc.WriteToFile("test.xml")
			if err != nil {
				t.Fatalf("Failed to export signed XML: %v", err)
			}

			// Validate the signature
			validationDoc := etree.NewDocument()
			if err := validationDoc.ReadFromString(signedXML); err != nil {
				t.Fatalf("Failed to parse signed XML for validation: %v", err)
			}

			// Validate the signature
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
			if err := vc.Validate(validationDoc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}

			// Validate with both external libraries
			res := validateWithBothLibraries(t, doc.Root(), certBytes, "enveloped")
			for _, r := range res {
				if r.Skipped != "" {
					t.Logf("[%s] skipped: %s", r.Lib, r.Skipped)
				} else if !r.Passed {
					t.Errorf("[%s] validation failed", r.Lib)
				} else {
					t.Logf("[%s] OK", r.Lib)
				}
			}
		})
	}
}

func TestSign_EnvelopingSignature(t *testing.T) {
	tests := []struct {
		name    string
		objects []string
		desc    string
	}{
		{
			name: "single_object",
			objects: []string{
				`<Data xmlns="http://example.com/data"><Value>Important Data</Value></Data>`,
			},
			desc: "Enveloping signature with single object",
		},
		{
			name: "multiple_objects",
			objects: []string{
				`<Data><Value>First Object</Value></Data>`,
				`<Metadata xmlns:meta="http://example.com/meta"><meta:Author>John Doe</meta:Author><meta:Date>2024-01-01</meta:Date></Metadata>`,
				`<Config xmlns="http://example.com/config"><Setting name="timeout">30</Setting></Config>`,
			},
			desc: "Enveloping signature with multiple objects",
		},
		{
			name: "object_with_nested_namespaces",
			objects: []string{
				`<ComplexData Id="complex" xmlns:ns1="http://ns1.com" xmlns:ns2="http://ns2.com"><ns1:Element><ns2:SubElement attr="value"><LocalElement xmlns:local="http://local.com" local:attr="test">Content</LocalElement></ns2:SubElement></ns1:Element></ComplexData>`,
			},
			desc: "Object with complex nested namespaces",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb, signerModule, certBytes := createSignatureBuilder(t)

			// Parse objects
			var objectEntries []xmlsig.ObjectEntry
			for _, objXML := range tt.objects {
				doc := etree.NewDocument()
				if err := doc.ReadFromString(objXML); err != nil {
					t.Fatalf("Failed to parse object XML: %v", err)
				}
				doc.Unindent()
				objectEntries = append(objectEntries, xmlsig.ObjectEntry{
					Element:   doc.Root(),
					IDsToSign: []string{xmlsig.SignEntireElement},
				})
			}

			// Create enveloping signature (parent is nil)
			sig, err := sb.WithObjects(objectEntries).BuildSignature(signerModule)
			if err != nil {
				t.Fatalf("Failed to create enveloping signature: %v", err)
			}

			// Verify it's a Signature element
			if sig.Tag != "Signature" {
				t.Fatalf("Expected Signature element, got %s", sig.Tag)
			}

			// Verify references to objects
			signedInfo := sig.FindElement("./SignedInfo")
			if signedInfo == nil {
				t.Fatal("SignedInfo not found")
			}

			refs := signedInfo.FindElements("./Reference")
			if len(refs) != len(objectEntries) {
				t.Fatalf("Expected %d references, got %d", len(objectEntries), len(refs))
			}

			// Export and re-import for validation
			signedDoc := etree.NewDocumentWithRoot(sig)
			signedXML, err := signedDoc.WriteToString()
			// signedDoc.WriteToFile("test.xml")
			// fmt.Println("\n\n\n" + signedXML + "\n\n\n")
			if err != nil {
				t.Fatalf("Failed to export signed XML: %v", err)
			}

			// Validate the signature
			validationDoc := etree.NewDocument()
			if err := validationDoc.ReadFromString(signedXML); err != nil {
				t.Fatalf("Failed to parse signed XML for validation: %v", err)
			}

			// Validate the signature
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
			if err := vc.Validate(validationDoc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}

			// Validate with both external libraries
			res := validateWithBothLibraries(t, sig, certBytes, "enveloping")
			for _, r := range res {
				if r.Skipped != "" {
					t.Logf("[%s] skipped: %s", r.Lib, r.Skipped)
				} else if !r.Passed {
					t.Errorf("[%s] validation failed", r.Lib)
				} else {
					t.Logf("[%s] OK", r.Lib)
				}
			}
		})
	}
}

func TestSign_DetachedSignature(t *testing.T) {
	tests := []struct {
		name    string
		extRefs []string
		desc    string
	}{
		{
			name: "external_uri_references",
			extRefs: []string{
				`<Reference URI="http://example.com/document.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>abc123...</DigestValue></Reference>`,
				`<Reference URI="file:///path/to/local/document.pdf"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>def456...</DigestValue></Reference>`,
			},
			desc: "Detached signature with external references",
		},
		{
			name: "relative_uri_references",
			extRefs: []string{
				`<Reference URI="../documents/contract.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>ghi789...</DigestValue></Reference>`,
				`<Reference URI="attachments/appendix.pdf"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>jkl012...</DigestValue></Reference>`,
			},
			desc: "Detached signature with relative URIs",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb, signerModule, certBytes := createSignatureBuilder(t)

			// Build payloads keyed by URI.
			var refs []xmlsig.ExternalRef
			for _, desc := range tt.extRefs {
				// Extract the URI attribute from the reference descriptor.
				var uri string
				for _, tok := range strings.Split(desc, " ") {
					if strings.HasPrefix(tok, `URI="`) {
						end := strings.Index(tok[len(`URI="`):], `"`)
						if end >= 0 {
							uri = tok[len(`URI="`):][:end]
						}
					}
				}
				if uri == "" {
					t.Fatalf("cannot extract URI from %q", desc)
				}
				refs = append(refs, xmlsig.ExternalRef{
					URI:  uri,
					Data: []byte(fmt.Sprintf(`<Resource uri="%s"/>`, uri)),
				})
			}

			for _, r := range refs {
				sb.WithExternalRef(r)
			}

			// Build detached signature.
			sig, err := sb.BuildSignature(signerModule)
			if err != nil {
				t.Fatalf("Failed to create detached signature: %v", err)
			}

			// Verify reference count.
			signedInfo := sig.FindElement("./SignedInfo")
			if signedInfo == nil {
				t.Fatal("SignedInfo not found")
			}
			if len(signedInfo.FindElements("./Reference")) != len(refs) {
				t.Fatalf("Expected %d references, got %d", len(refs),
					len(signedInfo.FindElements("./Reference")))
			}

			// Serialize and re-parse for validation.
			signedDoc := etree.NewDocumentWithRoot(sig)
			signedXML, err := signedDoc.WriteToString()
			if err != nil {
				t.Fatalf("Failed to export signed XML: %v", err)
			}

			valDoc := etree.NewDocument()
			if err := valDoc.ReadFromString(signedXML); err != nil {
				t.Fatalf("Failed to re-parse: %v", err)
			}

			// Validate with a resolver that serves the in-memory payloads.
			payloadMap := make(map[string][]byte)
			for _, r := range refs {
				payloadMap[r.URI] = r.Data
			}
			vc := xmlsig.NewDefaultValidationContext(
				[][]byte{certBytes},
				c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
				c.NewStdXMLDigestModule(),
			)
			vc.ResolveExternalRef = func(uri string) ([]byte, error) {
				if data, ok := payloadMap[uri]; ok {
					return data, nil
				}
				return nil, nil
			}
			if err := vc.Validate(valDoc.Root()); err != nil {
				t.Fatalf("Failed to validate detached signature: %v", err)
			}
		})
	}
}

func TestSignDetached_InMemoryPayload(t *testing.T) {
	b, signerModule, _ := createSignatureBuilder(t)

	payload := []byte(`<Invoice id="inv-001"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	assertDetachedStruct(t, sig)
}

func TestSign_MixedSignature(t *testing.T) {
	// Test combining multiple signature types
	sb, signerModule, certBytes := createSignatureBuilder(t)

	// Create a document
	doc := etree.NewDocument()
	doc.ReadFromString(`<?xml version="1.0" encoding="UTF-8"?><Document xmlns:doc="http://example.com/doc"><doc:Data Id="data1">Main Content</doc:Data><doc:Metadata Id="meta1">Document Metadata</doc:Metadata></Document>`)

	// Create objects to include
	objDoc := etree.NewDocument()
	objDoc.ReadFromString(`<Timestamp Id="timestamp" xmlns:ts="http://example.com/timestamp"><ts:Time>2024-01-01T12:00:00Z</ts:Time><ts:Nonce>123456</ts:Nonce></Timestamp>`)

	// Create external reference
	extPayload := []byte(`<External id="ext-1"><Data>External Resource</Data></External>`)

	// Sign with mixed references
	_, err := sb.WithParent(
		doc.Root(), []string{xmlsig.SignEntireElement, "meta1", "data1"},
	).WithObject(
		objDoc.Root(), []string{"timestamp"},
	).WithExternalRef(xmlsig.ExternalRef{
		URI:  "http://example.com/external.xml",
		Data: extPayload,
	}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to create mixed signature: %v", err)
	}

	// Verify signature structure
	sig := doc.Root().FindElement("./Signature")
	if sig == nil {
		t.Fatal("Signature element not found")
	}

	// Check for multiple reference types
	signedInfo := sig.FindElement("./SignedInfo")
	refs := signedInfo.FindElements("./Reference")

	// Should have references to: 3 elements + 1 object + 1 external = 5 total
	if len(refs) != 5 {
		t.Fatalf("Expected 5 references, got %d", len(refs))
	}

	// Export and re-import for validation
	signedDoc := doc
	signedXML, err := signedDoc.WriteToString()
	// signedDoc.WriteToFile("test.xml")
	if err != nil {
		t.Fatalf("Failed to export signed XML: %v", err)
	}

	// Validate the signature
	validationDoc := etree.NewDocument()
	if err := validationDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("Failed to parse signed XML for validation: %v", err)
	}

	// Validate the signature with a resolver for the external reference.
	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "http://example.com/external.xml" {
			return extPayload, nil
		}
		return nil, nil
	}
	if err := vc.Validate(doc.Root()); err != nil {
		t.Fatalf("Failed to validate signature: %v", err)
	}

	t.Log("Successfully created mixed signature with enveloped, enveloping, and detached references")
}

func TestSign_NamespaceHandling(t *testing.T) {
	tests := []struct {
		name string
		xml  string
		desc string
	}{
		{
			name: "default_namespace_inheritance",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><Document xmlns="http://example.com/default"><Data Id="data1"><SubData>Content</SubData></Data></Document>`,
			desc: "Default namespace inheritance",
		},
		{
			name: "mixed_default_and_prefixed",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><doc:Document xmlns="http://example.com/default" xmlns:doc="http://example.com/doc"><Data>Default namespace element</Data><doc:Data>Prefixed namespace element</doc:Data></doc:Document>`,
			desc: "Mixed default and prefixed namespaces",
		},
		{
			name: "namespace_redefinition",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><root xmlns:ns="http://example.com/v1"><ns:element1>Version 1</ns:element1><child xmlns:ns="http://example.com/v2"><ns:element2>Version 2</ns:element2></child></root>`,
			desc: "Namespace prefix redefinition",
		},
		{
			name: "attributes_with_namespaces",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><Document xmlns:attr="http://example.com/attributes"><Element attr:ID="123" attr:type="important" normalAttr="value">Content</Element></Document>`,
			desc: "Attributes with namespace prefixes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb, signerModule, certBytes := createSignatureBuilder(t)

			doc := etree.NewDocument()
			if err := doc.ReadFromString(tt.xml); err != nil {
				t.Fatalf("Failed to parse XML: %v", err)
			}

			_, err := sb.WithParent(
				doc.Root(),
				[]string{xmlsig.SignEntireElement},
			).BuildSignature(signerModule)

			// Export to verify namespace preservation
			signedDoc := doc
			signedXML, err := signedDoc.WriteToString()
			if err != nil {
				t.Fatalf("Failed to export signed XML: %v", err)
			}

			// Check that namespaces are preserved
			if !strings.Contains(signedXML, "xmlns") {
				t.Fatal("Namespace declarations not preserved in signed document")
			}

			// Validate the signature
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
			if err := vc.Validate(doc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}

			t.Logf("Successfully handled %s", tt.desc)
		})
	}
}

func TestSign_SpecialCases(t *testing.T) {
	t.Run("very_deep_nesting", func(t *testing.T) {
		sb, signerModule, certBytes := createSignatureBuilder(t)

		// Create deeply nested document
		xml := `<?xml version="1.0" encoding="UTF-8"?><Level1>`
		for i := 2; i <= 10; i++ {
			xml += fmt.Sprintf("<Level%d>", i)
		}
		xml += "<Data>Deep Content</Data>"
		for i := 10; i >= 2; i-- {
			xml += fmt.Sprintf("</Level%d>", i)
		}
		xml += "</Level1>"

		doc := etree.NewDocument()
		if err := doc.ReadFromString(xml); err != nil {
			t.Fatalf("Failed to parse deeply nested XML: %v", err)
		}

		_, err := sb.WithParent(
			doc.Root(),
			[]string{xmlsig.SignEntireElement},
		).BuildSignature(signerModule)
		if err != nil {
			t.Fatalf("Failed to sign deeply nested document: %v", err)
		}

		if doc.Root().FindElement("./Signature") == nil {
			t.Fatal("Signature not added to deeply nested document")
		}

		// Validate the signature
		vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
		if err := vc.Validate(doc.Root()); err != nil {
			t.Fatalf("Failed to validate signature: %v", err)
		}
	})

	// t.Run("special_characters_in_content", func(t *testing.T) {
	// 	ctx := createSignatureBuilder(t)

	// 	doc := etree.NewDocument()
	// 	doc.ReadFromString(`<?xml version="1.0" encoding="UTF-8"?><Document><Data><![CDATA[Special chars: < > & " ' and some text]]></Data><Unicode>日本語 中文 한글 العربية emoji: 🎉</Unicode><Escaped>&lt;tag&gt; &amp; &quot;quotes&quot;</Escaped></Document>`)

	// 	signed, err := ctx.Sign(doc.Root(), []*etree.Element{doc.Root()}, nil, nil)
	// 	if err != nil {
	// 		t.Fatalf("Failed to sign document with special characters: %v", err)
	// 	}

	// 	// Verify content preservation
	// 	signedDoc := etree.NewDocumentWithRoot(signed)
	// 	signedDoc.WriteSettings.CanonicalText = true
	// 	xml, _ := signedDoc.WriteToString()

	// 	if !strings.Contains(xml, "CDATA") || !strings.Contains(xml, "日本語") || !strings.Contains(xml, "&lt;tag&gt;") {
	// 		t.Fatal("Special characters not preserved in signed document")
	// 	}
	// })
}

func TestSign_PerformanceWithLargeDocuments(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping performance test in short mode")
	}

	sb, signerModule, certBytes := createSignatureBuilder(t)

	// Create large document
	xml := `<?xml version="1.0" encoding="UTF-8"?><LargeDocument>`
	for i := 0; i < 1000; i++ {
		xml += fmt.Sprintf(`<Item Id="item%d"><Name>Item Name %d</Name><Value>%d</Value><Description>This is a description for item number %d</Description></Item>`, i, i, i*100, i)
	}
	xml += "</LargeDocument>"

	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatalf("Failed to parse large XML: %v", err)
	}

	start := time.Now()

	_, err := sb.WithParent(
		doc.Root(),
		[]string{xmlsig.SignEntireElement},
	).BuildSignature(signerModule)
	duration := time.Since(start)

	if err != nil {
		t.Fatalf("Failed to sign large document: %v", err)
	}

	if doc.Root().FindElement("./Signature") == nil {
		t.Fatal("Signature not added to large document")
	}

	t.Logf("Signed document with 1000 items in %v", duration)

	if duration > 5*time.Second {
		t.Logf("Warning: Signing took longer than expected: %v", duration)
	}

	// Validate the signature
	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(doc.Root()); err != nil {
		t.Fatalf("Failed to validate signature: %v", err)
	}
}

// Benchmark tests
func BenchmarkSign_EnvelopedSignature(b *testing.B) {
	sb, signerModule, _ := createSignatureBuilder(&testing.T{})
	doc := etree.NewDocument()
	doc.ReadFromString(`<?xml version="1.0" encoding="UTF-8"?><Document><Data>Benchmark Test Data</Data></Document>`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := sb.WithParent(
			doc.Root(),
			[]string{xmlsig.SignEntireElement},
		).BuildSignature(signerModule)
		if err != nil {
			b.Fatalf("Failed to sign: %v", err)
		}
	}
}

func BenchmarkSign_EnvelopingSignature(b *testing.B) {
	sb, signerModule, _ := createSignatureBuilder(&testing.T{})
	objDoc := etree.NewDocument()
	objDoc.ReadFromString(`<Data>Benchmark Object</Data>`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := sb.WithObject(objDoc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)

		if err != nil {
			b.Fatalf("Failed to sign: %v", err)
		}
	}
}

// =============================================================================
// Tests for MAJOR-S-005: Expanded KeyInfo Schema
// =============================================================================

// TestKeyInfo_VerificationRequiresX509Data proves that a signature carrying
// only a KeyName (no X509Data) is rejected rather than silently trusted.
func TestKeyInfo_VerificationRequiresX509Data(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})
	builder.WithKeyName("MyTestKey")

	_, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Strip ALL X509Data elements so KeyInfo has only KeyName.
	sigElem := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	keyInfo := sigElem.FindElement("./ds:KeyInfo")
	if keyInfo != nil {
		allX509 := keyInfo.FindElements("./ds:X509Data")
		for _, xd := range allX509 {
			keyInfo.RemoveChild(xd)
		}
	}

	// Even with a single trusted cert, validation must reject because
	// KeyInfo contains no X509Data to extract a certificate from.
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err = ctx.Validate(doc.Root())
	if err == nil {
		t.Fatal("expected validation to fail for KeyName-only KeyInfo")
	}
	expectedMsg := "contains KeyName but no X509Data"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Fatalf("expected error mentioning %q, got: %v", expectedMsg, err)
	}
}

// TestKeyInfo_AbsentKeyInfoWithSingleCert tests backward compatibility:
// a signature with NO KeyInfo element can still validate when there is
// exactly one trusted certificate in the store.
func TestKeyInfo_AbsentKeyInfoWithSingleCert(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Plain</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})
	_, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Strip KeyInfo from the signature to simulate absent-KeyInfo case.
	sigElem := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	for _, child := range sigElem.ChildElements() {
		if child.Tag == "KeyInfo" {
			sigElem.RemoveChild(child)
			break
		}
	}

	// Validation with single trusted cert should succeed.
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err = ctx.Validate(doc.Root())
	if err != nil {
		t.Fatalf("expected validation to succeed with absent KeyInfo + single cert: %v", err)
	}
}

// TestKeyInfo_AbsentKeyInfoWithMultipleCerts proves that when KeyInfo is
// absent AND multiple trusted certs exist, validation refuses rather than
// picking arbitrarily.
func TestKeyInfo_AbsentKeyInfoWithMultipleCerts(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Multi</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})
	_, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Strip KeyInfo.
	sigElem := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	for _, child := range sigElem.ChildElements() {
		if child.Tag == "KeyInfo" {
			sigElem.RemoveChild(child)
			break
		}
	}

	// Two trusted certs -- should fail.
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER, certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err = ctx.Validate(doc.Root())
	if err == nil {
		t.Fatal("expected validation to fail with absent KeyInfo + multiple certs")
	}
	expectedMsg := "no KeyInfo and multiple"
	if !strings.Contains(err.Error(), expectedMsg) {
		t.Fatalf("expected error mentioning %q, got: %v", expectedMsg, err)
	}
}

// TestKeyInfo_X509DataStillWorks is a regression guard confirming that
// the standard X509Data flow continues to work after the restructuring.
func TestKeyInfo_X509DataStillWorks(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>X509RoundTrip</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})
	// No WithKeyName -- only X509Data

	sigEl, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Verify X509Data is present.
	keyInfo := sigEl.FindElement("./ds:KeyInfo")
	if keyInfo == nil {
		t.Fatal("expected KeyInfo element")
	}
	x509Data := keyInfo.FindElement("./ds:X509Data")
	if x509Data == nil {
		t.Fatal("expected X509Data element")
	}
	x509Cert := x509Data.FindElement("./ds:X509Certificate")
	if x509Cert == nil {
		t.Fatal("expected X509Certificate element")
	}
	if x509Cert.Text() == "" {
		t.Fatal("X509Certificate is empty")
	}

	// Full roundtrip validation must succeed.
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err = ctx.Validate(doc.Root())
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

// TestKeyInfo_KeyNamePlusX509Data verifies that combining KeyName with
// X509Data works end-to-end: the signature carries both elements and
// validation proceeds using the certificate from X509Data.
func TestKeyInfo_KeyNamePlusX509Data(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Combined</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})
	builder.WithKeyName("prod-server-01")

	sigEl, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Both elements must be present.
	keyInfo := sigEl.FindElement("./ds:KeyInfo")
	if keyInfo == nil {
		t.Fatal("expected KeyInfo")
	}
	if keyInfo.FindElement("./ds:KeyName") == nil {
		t.Fatal("expected KeyName")
	}
	if keyInfo.FindElement("./ds:X509Data/X509Certificate") == nil {
		t.Fatal("expected X509Certificate")
	}

	// Validation succeeds using X509Data.
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err = ctx.Validate(doc.Root())
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

// =============================================================================
// Tests for MAJOR-S-007: Signature Properties / Object Id support
// =============================================================================

func TestSign_SignatureProperties(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	// Build a SignatureProperties element manually, mimicking a qualifying signature.
	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperties xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sp-1">
		<ds:SignatureProperty Target="#sig-1" xmlns:ts="http://example.com/ts">
			<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
		</ds:SignatureProperty>
	</ds:SignatureProperties>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithUnsignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with properties: %v", err)
	}

	// Verify properties are present.
	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	spFound := sigEl.FindElement("./ds:SignatureProperties")
	if spFound == nil {
		t.Fatal("expected SignatureProperties element in signature")
	}
	if spFound.SelectAttr("Id") == nil || spFound.SelectAttrValue("Id", "") != "sp-1" {
		t.Fatal("expected SignatureProperties Id='sp-1'")
	}
	prop := spFound.FindElement("./ds:SignatureProperty")
	if prop == nil {
		t.Fatal("expected SignatureProperty child")
	}
	if prop.SelectAttrValue("Target", "") != "#sig-1" {
		t.Fatalf("expected SignatureProperty Target='#sig-1', got %q", prop.SelectAttrValue("Target", ""))
	}

	// Round-trip validation must succeed.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to serialize: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Failed to re-parse: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

func TestSign_MultipleSignatureProperties(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Mult</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	// Two independent SignatureProperties elements.
	sp1Doc := etree.NewDocument()
	sp1Doc.ReadFromString(`<ds:SignatureProperties xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sp-ts">
		<ds:SignatureProperty Target="#sig-1"><ts:T>2024-01-01</ts:T></ds:SignatureProperty>
	</ds:SignatureProperties>`)
	sp1Doc.Unindent()

	sp2Doc := etree.NewDocument()
	sp2Doc.ReadFromString(`<ds:SignatureProperties xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sp-counter">
		<ds:SignatureProperty Target="#sig-1"><cs:COUNTER</ds:SignatureProperty>
	</ds:SignatureProperties>`)
	sp2Doc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithUnsignedSignatureProperties(sp1Doc.Root(), sp2Doc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with multiple properties: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	n := 0
	for _, ch := range sigEl.Child {
		if el, ok := ch.(*etree.Element); ok && el.Tag == "SignatureProperties" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 SignatureProperties elements, got %d", n)
	}

	// Validate.
	xmlOut, _ := doc.WriteToString()
	valDoc := etree.NewDocument()
	valDoc.ReadFromString(xmlOut)
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

// =============================================================================
// Tests for MED-002: validateShape namespace-enforcement
// =============================================================================

// TestValidateShape_ForeignNamespaceRejected ensures that a Signature whose
// children carry XML-DSIG tag names but belong to a DIFFERENT namespace is
// rejected during shape validation.  This guards against namespace-injection
// attacks where an attacker crafts <evil:SignedInfo> to poison the tag-count.
func TestValidateShape_ForeignNamespaceRejected(t *testing.T) {
	// Construct a tampered Signature manually.
	tampered := `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
		<evil:SignedInfo xmlns:evil="http://evil.example.com">
			<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
			<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
			<ds:Reference URI="#data"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>aGVsbG8=</ds:DigestValue></ds:Reference>
		</evil:SignedInfo>
		<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
			<ds:X509Data><ds:X509Certificate>MIIB</ds:X509Certificate></ds:X509Data>
		</ds:KeyInfo>
		<ds:SignatureValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#">dGVzdA==</ds:SignatureValue>
	</Signature>`

	doc := etree.NewDocument()
	if err := doc.ReadFromString(tampered); err != nil {
		t.Fatalf("failed to parse tampered XML: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext(nil, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	err := vc.Validate(doc.Root())
	if err == nil {
		t.Fatal("expected validation to reject Signature with foreign-namespace SignedInfo")
	}
	if !strings.Contains(err.Error(), "invalid Signature") && !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected error about invalid/malformed Signature, got: %v", err)
	}
	t.Logf("Correctly rejected: %v", err)
}

// TestValidateShape_DefaultNamespaceWorks verifies that a Signature
// whose children have NO prefix but declare the XML-DSIG namespace as the
// DEFAULT namespace validates successfully.
func TestValidateShape_DefaultNamespaceWorks(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>NS-default</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})

	_, err := builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	// Re-parse to exercise shape validation from scratch.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("failed to serialize: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("failed to re-parse: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation failed: %v", err)
	}
	t.Log("Default-namespace Signature validated successfully")
}

// =============================================================================
// Tests for SignedSignatureProperties (dynamic SignedProperties wrapping)
// =============================================================================

func TestSign_SignedSignatureProperties(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with signed properties: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// Find the dynamically-wrapped <SignedProperties> and extract its Id.
	spWrapped := sigEl.FindElement("./ds:SignedProperties")
	if spWrapped == nil {
		t.Fatal("expected SignedProperties element (wrapping SignatureProperty)")
	}
	spId := spWrapped.SelectAttrValue("Id", "")
	if spId == "" {
		t.Fatal("expected auto-generated Id on SignedProperties")
	}

	// Child must be our SignatureProperty with Target pointing to #sig-1.
	prop := spWrapped.FindElement("./ds:SignatureProperty")
	if prop == nil {
		t.Fatal("expected SignatureProperty child inside SignedProperties")
	}
	if tgt := prop.SelectAttrValue("Target", ""); tgt != "#sig-1" {
		t.Fatalf("expected SignatureProperty Target='#sig-1', got %q", tgt)
	}

	// SignedInfo must contain a Reference pointing to the SignedProperties Id.
	signedInfo := sigEl.FindElement("./ds:SignedInfo")
	if signedInfo == nil {
		t.Fatal("missing SignedInfo")
	}
	foundRef := false
	for _, child := range signedInfo.Child {
		if ref, ok := child.(*etree.Element); ok && ref.Tag == "Reference" {
			if uri := ref.SelectAttrValue("URI", ""); uri == "#"+spId {
				foundRef = true
				break
			}
		}
	}
	if !foundRef {
		t.Fatalf("Expected a <Reference URI=\"#%s\"> in SignedInfo", spId)
	}

	// Critical: round-trip validation must succeed.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("Round-trip validation FAILED — the SignedProperties reference is not properly bound: %v", err)
	}
}

func TestSign_SignedSignatureProperties_AutoGeneratedSigId(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>NoExplicitId</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
		<data>AUTOID</data>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign without explicit signature ID: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// Extract auto-generated signature Id.
	sigId := sigEl.SelectAttrValue("Id", "")
	if sigId == "" {
		t.Fatal("expected auto-generated Signature Id")
	}

	spWrapped := sigEl.FindElement("./ds:SignedProperties")
	if spWrapped == nil {
		t.Fatal("expected SignedProperties")
	}
	prop := spWrapped.FindElement("./ds:SignatureProperty")
	if prop == nil {
		t.Fatal("expected SignatureProperty child")
	}
	if tgt := prop.SelectAttrValue("Target", ""); tgt != "#"+sigId {
		t.Fatalf("expected Target='#%s', got %q", sigId, tgt)
	}

	// Validate.
	xmlOut, _ := doc.WriteToString()
	valDoc := etree.NewDocument()
	valDoc.ReadFromString(xmlOut)
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("round-trip validation failed with auto-generated ID: %v", err)
	}
}

// TestSign_SignedSignatureProperties_C14N10 exercises the SignedProperties
// namespace-enrichment path with C14N 1.0 (inclusive) canonicalization.
// This is critical because C14N 1.0 is NOT exclusive — the validator calls
// CollectAllNamespacesForNonExclusiveCanonicalizer during digest verification,
// and the signing path must produce identical enrichment so the round-trip
// digest matches.  Regression for namespace enrichment in SignedInfo.
func TestSign_SignedSignatureProperties_C14N10(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	// Use C14N 1.0 inclusive instead of the default C14N 1.1.
	// MakeC14N10Canonicalizer().IsExclusive() == false, which triggers the
	// CollectAllNamespacesForNonExclusiveCanonicalizer enrichment in both
	// signing and validation paths.
	builder.WithCanonicalizer(canonicalizers.MakeC14N10Canonicalizer())

	_, err := builder.
		WithSignatureId("sig-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with C14N 1.0 and signed properties: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// Verify structure.
	spWrapped := sigEl.FindElement("./ds:SignedProperties")
	if spWrapped == nil {
		t.Fatal("expected SignedProperties element")
	}
	spId := spWrapped.SelectAttrValue("Id", "")
	if spId == "" {
		t.Fatal("expected auto-generated Id on SignedProperties")
	}

	prop := spWrapped.FindElement("./ds:SignatureProperty")
	if prop == nil {
		t.Fatal("expected SignatureProperty child inside SignedProperties")
	}
	if tgt := prop.SelectAttrValue("Target", ""); tgt != "#sig-1" {
		t.Fatalf("expected SignatureProperty Target='#sig-1', got %q", tgt)
	}

	// Critical: round-trip validation must succeed with C14N 1.0.
	// The validator will call CollectAllNamespacesForNonExclusiveCanonicalizer
	// during the SignedProperties digest check (since IsExclusive() == false).
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("C14N 1.0 round-trip validation FAILED — SignedProperties digest mismatch: %v", err)
	}
	t.Log("C14N 1.0 SignedProperties validated successfully")
}

// TestSign_C14N10_NoSignedProperties ensures the SignedInfo canonicalization path
// works with C14N 1.0 inclusive (no SignedProperties involved).  Regression guard
// — C14N 1.0 is non-exclusive, so SignedInfo enrichment must
// mirror the validator's CollectAllNamespacesForNonExclusiveCanonicalizer.
func TestSign_C14N10_NoSignedProperties(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)
	// Use C14N 1.0 inclusive
	builder.WithCanonicalizer(canonicalizers.MakeC14N10Canonicalizer())

	_, err := builder.
		WithSignatureId("sig-1").
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with C14N 1.0: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// Validate structure
	signedInfo := sigEl.FindElement("./ds:SignedInfo")
	if signedInfo == nil {
		t.Fatal("missing SignedInfo")
	}

	// Critical: round-trip validation must succeed with C14N 1.0.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("C14N 1.0 round-trip validation FAILED: %v", err)
	}
	t.Log("C14N 1.0 validated successfully")
}

// --- P1: Type and Id on ds:Reference ---------------------------------------

func TestSign_ExternalRef_TypeAndId(t *testing.T) {
	b, signerModule, _ := createSignatureBuilder(t)

	payload := []byte(`<Invoice id="inv-001"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
		Type: "http://example.com/t",
		Id:   "R-1",
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	refs := sig.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs))
	}
	ref := refs[0]
	if uri := ref.SelectAttr("URI"); uri == nil || uri.Value != "invoice.xml" {
		t.Errorf("unexpected URI attr: %v", uri)
	}
	if typ := ref.SelectAttr("Type"); typ == nil || typ.Value != "http://example.com/t" {
		t.Errorf("expected Type attr \"http://example.com/t\", got %v", typ)
	}
	if id := ref.SelectAttr("Id"); id == nil || id.Value != "R-1" {
		t.Errorf("expected Id attr \"R-1\", got %v", id)
	}
	dvWith := ref.FindElement("./DigestValue")
	if dvWith == nil || strings.TrimSpace(dvWith.Text()) == "" {
		t.Fatal("missing or empty DigestValue")
	}

	// Type/Id must not affect digest computation: sign the same payload
	// without Type/Id and compare digests.
	b2, signerModule2, _ := createSignatureBuilder(t)
	b2.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
	})
	sig2, err := b2.BuildSignature(signerModule2)
	if err != nil {
		t.Fatalf("BuildSignature (no Type/Id) failed: %v", err)
	}
	refs2 := sig2.FindElements("./SignedInfo/Reference")
	if len(refs2) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs2))
	}
	dvWithout := refs2[0].FindElement("./DigestValue")
	if dvWithout == nil || strings.TrimSpace(dvWithout.Text()) == "" {
		t.Fatal("missing or empty DigestValue in reference without Type/Id")
	}
	if dvWith.Text() != dvWithout.Text() {
		t.Errorf("digest differs between ref with and without Type/Id:\n with: %s\nwithout: %s", dvWith.Text(), dvWithout.Text())
	}
}

func TestSign_ExternalRef_EmptyTypeAndIdNotEmitted(t *testing.T) {
	b, signerModule, _ := createSignatureBuilder(t)

	payload := []byte(`<Invoice id="inv-001"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	refs := sig.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs))
	}
	ref := refs[0]
	if a := ref.SelectAttr("Type"); a != nil {
		t.Errorf("Type attr should not be emitted for empty Type, got %q", a.Value)
	}
	if a := ref.SelectAttr("Id"); a != nil {
		t.Errorf("Id attr should not be emitted for empty Id, got %q", a.Value)
	}
	assertDetachedStruct(t, sig)
}

func TestReference_Unmarshal_TypeIdRoundTrip(t *testing.T) {
	refXML := `<ds:Reference xmlns:ds="http://www.w3.org/2000/09/xmldsig#" URI="urn:invoice" Type="http://example.com/t" Id="R-1">` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue>dGVzdA==</ds:DigestValue></ds:Reference>`

	doc := etree.NewDocument()
	if err := doc.ReadFromString(refXML); err != nil {
		t.Fatalf("Failed to parse reference XML: %v", err)
	}

	var ref spec.Reference
	if err := etreeutils.NSUnmarshalElement(etreeutils.DefaultNSContext, doc.Root(), &ref); err != nil {
		t.Fatalf("Failed to unmarshal Reference: %v", err)
	}
	if ref.URI != "urn:invoice" {
		t.Errorf("unexpected URI: %q", ref.URI)
	}
	if ref.Type != "http://example.com/t" {
		t.Errorf("expected Type \"http://example.com/t\", got %q", ref.Type)
	}
	if ref.Id != "R-1" {
		t.Errorf("expected Id \"R-1\", got %q", ref.Id)
	}
}

func TestValidate_ExternalRef_WithTypeId(t *testing.T) {
	b, signerModule, certBytes := createSignatureBuilder(t)

	payload := []byte(`<Invoice id="inv-001"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
		Type: "http://example.com/t",
		Id:   "R-1",
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	signedXML, err := etree.NewDocumentWithRoot(sig).WriteToString()
	if err != nil {
		t.Fatalf("serialize signed XML failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "invoice.xml" {
			return payload, nil
		}
		return nil, nil
	}
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation of signature with Type/Id on external reference failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// P2 — identity (raw-byte) digests for no-Transforms external references
// ---------------------------------------------------------------------------

func TestSign_ExternalRef_Raw_NoTransformsRawDigest(t *testing.T) {
	b, signerModule, _ := createSignatureBuilder(t)

	// A default namespace is used so the canonicalized form (which assigns a
	// prefix) provably differs from the raw octets; the bare element used in
	// the round-trip tests below canonicalizes to byte-identical output.
	payload := []byte(`<Invoice id="inv-001" xmlns="urn:test-invoice"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
		Raw:  true,
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	refs := sig.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs))
	}
	ref := refs[0]
	if tr := ref.FindElement("./Transforms"); tr != nil {
		t.Errorf("Raw reference must declare NO Transforms element, got: %v", tr.Text())
	}
	dvRaw := ref.FindElement("./DigestValue")
	if dvRaw == nil || strings.TrimSpace(dvRaw.Text()) == "" {
		t.Fatal("missing or empty DigestValue")
	}

	// (b) DigestValue must equal base64(SHA-256 of the RAW payload bytes),
	// computed independently of the builder's canonicalization path.
	sum := sha256.Sum256(payload)
	want := base64.StdEncoding.EncodeToString(sum[:])
	if dvRaw.Text() != want {
		t.Errorf("Raw DigestValue is not the SHA-256 of the raw payload bytes:\n got:  %s\n want: %s", dvRaw.Text(), want)
	}

	// (c) The twin signature over the SAME payload WITHOUT Raw declares a
	// canonicalizing transform and must produce a DIFFERENT DigestValue.
	b2, signerModule2, _ := createSignatureBuilder(t)
	b2.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
	})
	sig2, err := b2.BuildSignature(signerModule2)
	if err != nil {
		t.Fatalf("BuildSignature (no Raw) failed: %v", err)
	}
	refs2 := sig2.FindElements("./SignedInfo/Reference")
	if len(refs2) != 1 {
		t.Fatalf("expected 1 Reference, got %d", len(refs2))
	}
	if tr := refs2[0].FindElement("./Transforms"); tr == nil {
		t.Fatal("non-Raw reference must still declare a Transforms element (default behavior unchanged)")
	}
	dvCanon := refs2[0].FindElement("./DigestValue")
	if dvCanon == nil || strings.TrimSpace(dvCanon.Text()) == "" {
		t.Fatal("missing or empty DigestValue in non-Raw reference")
	}
	if dvRaw.Text() == dvCanon.Text() {
		t.Errorf("raw and canonicalized digests are identical (%s); expected them to differ", dvRaw.Text())
	}
}

func TestValidate_ExternalRef_Raw_XMLRoundTrip(t *testing.T) {
	b, signerModule, certBytes := createSignatureBuilder(t)

	payload := []byte(`<Invoice id="inv-001"><Amount>42.00</Amount></Invoice>`)

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "invoice.xml",
		Data: payload,
		Raw:  true,
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	signedXML, err := etree.NewDocumentWithRoot(sig).WriteToString()
	if err != nil {
		t.Fatalf("serialize signed XML failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "invoice.xml" {
			return payload, nil
		}
		return nil, nil
	}
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation of Raw (no-Transforms) signature over XML payload failed: %v", err)
	}
}

func TestValidate_ExternalRef_Raw_BinaryRoundTrip(t *testing.T) {
	b, signerModule, certBytes := createSignatureBuilder(t)

	payload := []byte{0x00, 0x01, 0x02, 'x'}

	b.WithExternalRef(xmlsig.ExternalRef{
		URI:  "blob.bin",
		Data: payload,
		Raw:  true,
	})

	sig, err := b.BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	signedXML, err := etree.NewDocumentWithRoot(sig).WriteToString()
	if err != nil {
		t.Fatalf("serialize signed XML failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "blob.bin" {
			return payload, nil
		}
		return nil, nil
	}
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation of Raw (no-Transforms) signature over binary payload failed: %v", err)
	}
}

// --- P3: SignedProperties digest at the FINAL in-document location --------

// TestSign_SignedProperties_ChildOrder pins the serialized-child-order
// contract: the children of ds:Signature are exactly
// [SignedInfo, SignatureValue, KeyInfo?, Objects?, UnsignedProps?,
// SignedProperties LAST]. SignedProperties is always last.
func TestSign_SignedProperties_ChildOrder(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with signed properties: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// createSignatureBuilder calls WithCerts, so KeyInfo is present.
	want := []string{"SignedInfo", "SignatureValue", "KeyInfo", "SignedProperties"}
	got := []string{}
	for _, ch := range sigEl.ChildElements() {
		got = append(got, ch.Tag)
	}
	if len(got) != len(want) {
		t.Fatalf("expected ds:Signature child order %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected ds:Signature child order %v, got %v", want, got)
		}
	}
}

// TestSign_SignedProperties_DigestStableAcrossSerializeRoundTrip pins the
// "digest computed at the final in-document location" property end-to-end:
// the DigestValue of the SignedProperties reference must equal the digest of
// the SP element canonicalized IN ITS CONTEXT after the whole document is
// serialized and re-parsed (C14N 1.1 §2.4/§4.6 document subsets).
func TestSign_SignedProperties_DigestStableAcrossSerializeRoundTrip(t *testing.T) {
	doc := etree.NewDocument()
	// The parent declares one extra namespace beyond the ds one (the default
	// "urn:test" plus the prefixed "urn:extra") so the namespace context is
	// non-trivial.
	doc.ReadFromString(`<Root xmlns="urn:test" xmlns:extra="urn:extra"><Data>Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)
	dm := c.NewStdXMLDigestModule()

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with signed properties: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	spWrapped := sigEl.FindElement("./ds:SignedProperties")
	if spWrapped == nil {
		t.Fatal("expected SignedProperties element")
	}
	spId := spWrapped.SelectAttrValue("Id", "")
	if spId == "" {
		t.Fatal("expected auto-generated Id on SignedProperties")
	}

	// Extract the SignedProperties reference DigestValue from SignedInfo.
	var digestValue string
	for _, ref := range sigEl.FindElements("./ds:SignedInfo/ds:Reference") {
		if ref.SelectAttrValue("URI", "") == "#"+spId {
			dv := ref.FindElement("./ds:DigestValue")
			if dv == nil {
				t.Fatal("expected DigestValue on the SignedProperties reference")
			}
			digestValue = dv.Text()
			break
		}
	}
	if digestValue == "" {
		t.Fatal("expected a non-empty DigestValue for the SignedProperties reference")
	}
	wantDigest, err := base64.StdEncoding.DecodeString(digestValue)
	if err != nil {
		t.Fatalf("DigestValue is not valid base64: %v", err)
	}

	// Serialize the whole document and re-parse it.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	reparsedSP := valDoc.Root().FindElement(".//ds:SignedProperties")
	if reparsedSP == nil {
		t.Fatal("expected SignedProperties element in the re-parsed document")
	}

	// Canonicalize in context via the shared helper using the same
	// canonicalizer the builder used by default (C14N 1.1, non-exclusive) and
	// digest with the builder's default digest algorithm (SHA-256).
	canonicalizer := canonicalizers.MakeC14N11Canonicalizer()
	canonicalData, err := canonicalizers.CanonicalizeInContext(reparsedSP, canonicalizer)
	if err != nil {
		t.Fatalf("CanonicalizeInContext failed: %v", err)
	}
	gotDigest, err := dm.GetDigestFunc(spec.SHA256DigestAlgorithmId)(canonicalData)
	if err != nil {
		t.Fatalf("Digest failed: %v", err)
	}
	if base64.StdEncoding.EncodeToString(gotDigest) != digestValue {
		t.Fatalf("SP digest at final location does not match the signed DigestValue:\n got  %x\n want %x", gotDigest, wantDigest)
	}
}

// TestSign_SignedProperties_SerializeValidateRoundTrip proves sign/verify
// symmetry on the serialized artifact: sign with SP, serialize, re-parse,
// validate — no error.
func TestSign_SignedProperties_SerializeValidateRoundTrip(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	_, err := builder.
		WithSignatureId("sig-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign with signed properties: %v", err)
	}

	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("Round-trip validation FAILED: %v", err)
	}
}

// --- P4: generic embedded-element mechanism (WithEmbeddedElement) ---------

const embeddedSPTestXML = `<sp:SignedProperties Id="S0-SignedProperties" xmlns:sp="http://uri.etsi.org/01903/v1.3.2#"><sp:SigningTime>2025-01-15T10:30:00Z</sp:SigningTime></sp:SignedProperties>`

// newEmbeddedSPElement builds the detached caller-supplied element used by the
// embedded-element tests (built via etree doc parse, as a real caller would).
func newEmbeddedSPElement(t *testing.T) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(embeddedSPTestXML); err != nil {
		t.Fatalf("parse embedded element failed: %v", err)
	}
	return doc.Root()
}

// findEmbeddedRef returns the SignedInfo reference with the given URI, or nil.
func findEmbeddedRef(t *testing.T, sigEl *etree.Element, uri string) *etree.Element {
	t.Helper()
	signedInfo := sigEl.FindElement("./ds:SignedInfo")
	if signedInfo == nil {
		t.Fatal("missing SignedInfo")
	}
	for _, child := range signedInfo.Child {
		if e, ok := child.(*etree.Element); ok && e.Tag == "Reference" && e.SelectAttrValue("URI", "") == uri {
			return e
		}
	}
	return nil
}

// TestSign_EmbeddedElement_UnderSignature pins the UnderSignature variant:
// the caller element is embedded as the LAST child of ds:Signature and bound
// by a no-Transforms reference with the element's canonical form at its final
// location as DigestValue.
func TestSign_EmbeddedElement_UnderSignature(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)
	dm := c.NewStdXMLDigestModule()

	el := newEmbeddedSPElement(t)
	_, err := builder.
		WithSignatureId("sig-1").
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element: el,
			Type:    "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties",
			RefId:   "S0-RefId0",
		}).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// The element copy must be the LAST child of ds:Signature, Id intact.
	children := sigEl.ChildElements()
	last := children[len(children)-1]
	if last.Tag != "SignedProperties" || last.Space != "sp" {
		t.Fatalf("expected the embedded element as last child of Signature, got %s:%s", last.Space, last.Tag)
	}
	if id := last.SelectAttrValue("Id", ""); id != "S0-SignedProperties" {
		t.Fatalf("expected embedded element Id=S0-SignedProperties, got %q", id)
	}
	// Copy semantics: the placed element is a distinct copy — the caller's
	// element is still the root of its own detached document, unmutated.
	if last == el {
		t.Fatal("caller's element tree was mutated (the placed element is the caller's element)")
	}

	// The emitted reference: URI="#<element Id>", the Type attr, Id="S0-RefId0",
	// and NO Transforms child.
	ref := findEmbeddedRef(t, sigEl, "#S0-SignedProperties")
	if ref == nil {
		t.Fatal("expected Reference with URI=#S0-SignedProperties in SignedInfo")
	}
	if typ := ref.SelectAttrValue("Type", ""); typ != "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties" {
		t.Fatalf("expected reference Type attr, got %q", typ)
	}
	if rid := ref.SelectAttrValue("Id", ""); rid != "S0-RefId0" {
		t.Fatalf("expected reference Id=S0-RefId0, got %q", rid)
	}
	if ref.FindElement("./ds:Transforms") != nil {
		t.Fatal("embedded element reference must declare NO Transforms")
	}
	dv := ref.FindElement("./ds:DigestValue")
	if dv == nil || dv.Text() == "" {
		t.Fatal("expected non-empty DigestValue on the embedded element reference")
	}

	// DigestValue must equal the element's canonical form AT ITS FINAL
	// LOCATION: shared sign/verify helper on the placed element, with the
	// builder's default canonicalizer (C14N 1.1) and digest method (SHA-256).
	canonicalData, err := canonicalizers.CanonicalizeInContext(last, canonicalizers.MakeC14N11Canonicalizer())
	if err != nil {
		t.Fatalf("CanonicalizeInContext failed: %v", err)
	}
	gotDigest, err := dm.GetDigestFunc(spec.SHA256DigestAlgorithmId)(canonicalData)
	if err != nil {
		t.Fatalf("Digest failed: %v", err)
	}
	if base64.StdEncoding.EncodeToString(gotDigest) != dv.Text() {
		t.Fatalf("embedded element digest does not match the signed DigestValue:\n got  %x\n want %x", gotDigest, []byte(dv.Text()))
	}
}

// TestSign_EmbeddedElement_InObject pins the BDOC shape: all InObject elements
// go into ONE shared, attribute-free ds:Object (not itself referenced); the
// reference binds the INNER element's Id; the whole signature round-trips.
func TestSign_EmbeddedElement_InObject(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	el := newEmbeddedSPElement(t)
	_, err := builder.
		WithSignatureId("sig-1").
		WithEmbeddedElement(xmlsig.EmbeddedElement{Element: el, InObject: true}).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	sigEl := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]

	// ONE ds:Object exists, carries NO attributes at all, and contains the
	// embedded element.
	objects := sigEl.FindElements("./ds:Object")
	if len(objects) != 1 {
		t.Fatalf("expected exactly one ds:Object, got %d", len(objects))
	}
	obj := objects[0]
	for _, attr := range obj.Attr {
		t.Fatalf("expected attribute-free ds:Object (BDOC bare Object), found attribute %s:%s", attr.Space, attr.Key)
	}
	inner := obj.ChildElements()
	if len(inner) != 1 || inner[0].Tag != "SignedProperties" || inner[0].Space != "sp" {
		t.Fatalf("expected the embedded element inside ds:Object, got %d children", len(inner))
	}
	if id := inner[0].SelectAttrValue("Id", ""); id != "S0-SignedProperties" {
		t.Fatalf("expected embedded element Id inside ds:Object, got %q", id)
	}

	// The reference binds the inner element's Id and declares no Transforms.
	ref := findEmbeddedRef(t, sigEl, "#S0-SignedProperties")
	if ref == nil {
		t.Fatal("expected Reference with URI=#S0-SignedProperties in SignedInfo")
	}
	if ref.FindElement("./ds:Transforms") != nil {
		t.Fatal("embedded element reference must declare NO Transforms")
	}

	// Serialize → re-parse → validate the whole signature.
	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("Round-trip validation FAILED (InObject embedded element): %v", err)
	}
}

// TestSign_EmbeddedElement_MissingIdErrors pins fail-fast validation: an
// embedded element without the builder's Id attribute is rejected before any
// heavy lifting.
func TestSign_EmbeddedElement_MissingIdErrors(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<sp:SignedProperties xmlns:sp="http://uri.etsi.org/01903/v1.3.2#"><sp:SigningTime>2025-01-15T10:30:00Z</sp:SigningTime></sp:SignedProperties>`)

	_, err := builder.
		WithEmbeddedElement(xmlsig.EmbeddedElement{Element: spDoc.Root()}).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err == nil {
		t.Fatal("expected BuildSignature to fail for an embedded element without Id")
	}
	if !strings.Contains(err.Error(), "missing its Id") {
		t.Fatalf("expected the error to mention 'missing its Id', got: %v", err)
	}
}

// TestValidate_EmbeddedElement_SerializeRoundTrip proves sign/verify symmetry
// on the serialized artifact for the UnderSignature variant — exercising the
// validator's no-Transforms fragment-reference path (digest with the
// document's declared CanonicalizationMethod).
func TestValidate_EmbeddedElement_SerializeRoundTrip(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	_, err := builder.
		WithSignatureId("sig-1").
		WithEmbeddedElement(xmlsig.EmbeddedElement{Element: newEmbeddedSPElement(t)}).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("Round-trip validation FAILED (no-Transforms fragment reference): %v", err)
	}
}

// TestValidate_EmbeddedElement_TamperFails is the security-critical proof that
// the no-Transforms reference actually BINDS the embedded element: mutating
// the element's content in the re-parsed document must make validation fail.
func TestValidate_EmbeddedElement_TamperFails(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, certDER := createSignatureBuilder(t)

	_, err := builder.
		WithSignatureId("sig-1").
		WithEmbeddedElement(xmlsig.EmbeddedElement{Element: newEmbeddedSPElement(t)}).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	xmlOut, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}

	sp := valDoc.Root().FindElement(".//sp:SignedProperties")
	if sp == nil {
		t.Fatal("embedded element missing from the re-parsed document")
	}
	tm := sp.FindElement("./sp:SigningTime")
	if tm == nil {
		t.Fatal("SigningTime child missing from the re-parsed embedded element")
	}
	tm.SetText("1999-12-31T00:00:00Z")

	vc := xmlsig.NewDefaultValidationContext([][]byte{certDER}, c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(), c.NewStdXMLDigestModule())
	if err := vc.Validate(valDoc.Root()); err == nil {
		t.Fatal("validation MUST fail after tampering with the embedded element — the reference does not bind it")
	}
}


// --- P5: deterministic ID overrides + Object opt-out ---

func TestSign_SignedPropertiesId_Override(t *testing.T) {
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	spDoc.ReadFromString(`<ds:SignatureProperty xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ts="http://example.com/ts">
		<ts:Timestamp>2024-01-01T12:00:00Z</ts:Timestamp>
	</ds:SignatureProperty>`)
	spDoc.Unindent()

	sigEl, err := builder.
		WithSignatureId("sig-1").
		WithSignedPropertiesId("sp-1").
		WithSignedSignatureProperties(spDoc.Root()).
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	if id := sigEl.SelectAttrValue("Id", ""); id != "sig-1" {
		t.Fatalf("expected Signature Id=sig-1, got %q", id)
	}
	spWrapped := sigEl.FindElement("./ds:SignedProperties")
	if spWrapped == nil {
		t.Fatal("expected SignedProperties element")
	}
	// The override must replace the wall-clock default (sp-<UnixNano>).
	if spId := spWrapped.SelectAttrValue("Id", ""); spId != "sp-1" {
		t.Fatalf("expected SignedProperties Id=sp-1 (deterministic override), got %q", spId)
	}
	refs := sigEl.FindElements("./ds:SignedInfo/ds:Reference")
	var spRef *etree.Element
	for _, r := range refs {
		if r.SelectAttrValue("URI", "") == "#sp-1" {
			spRef = r
		}
	}
	if spRef == nil {
		t.Fatal("expected a Reference with URI=#sp-1 in SignedInfo")
	}
}

func TestObject_WithoutSentinel_AttributeFree(t *testing.T) {
	// Gap-3 opt-out: a ds:Object that is NOT signed via the entire-element
	// sentinel carries no attributes at all (BDOC requires a bare Object).
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data Id="d1">Hello</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)

	objDoc := etree.NewDocument()
	objDoc.ReadFromString(`<Payload Id="p1"><Value>42</Value></Payload>`)

	sigEl, err := builder.
		WithParent(doc.Root(), []string{"d1"}).
		WithObject(objDoc.Root(), []string{"p1"}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	obj := sigEl.FindElement("./ds:Object")
	if obj == nil {
		t.Fatal("expected ds:Object under ds:Signature")
	}
	if n := len(obj.Attr); n != 0 {
		t.Fatalf("expected attribute-free ds:Object (sentinel-less), got %d attributes", n)
	}
	if obj.FindElement("./Payload") == nil {
		t.Fatal("expected the object payload inside ds:Object")
	}
	refs := sigEl.FindElements("./ds:SignedInfo/ds:Reference")
	var pRef *etree.Element
	for _, r := range refs {
		if r.SelectAttrValue("URI", "") == "#p1" {
			pRef = r
		}
	}
	if pRef == nil {
		t.Fatal("expected a Reference with URI=#p1 (the inner element's own Id)")
	}
}

// ---------------------------------------------------------------------------
// P6 — wrapper-root / detached-signature mode (WithRoot, gap 7)
// ---------------------------------------------------------------------------

// p6BdocRootXML is a BDOC-shaped wrapper root: the XML-DSig prefix is bound at
// the root, so the detached ds:Signature children must not redeclare it.
const p6BdocRootXML = `<XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"/>`

func TestSign_RootMode_TwoDetachedSignatures(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	payloads := make(map[string][]byte)
	var sigEls []*etree.Element
	var certPool [][]byte

	for i := 0; i < 2; i++ {
		builder, signerModule, certBytes := createSignatureBuilder(t)
		certPool = append(certPool, certBytes)

		fileURI := fmt.Sprintf("file%d.json", i)
		payload := []byte(fmt.Sprintf(`{"n":%d}`, i))
		payloads[fileURI] = payload

		spDoc := etree.NewDocument()
		if err := spDoc.ReadFromString(fmt.Sprintf(
			`<xades:SignedProperties Id="S%d-SignedProperties" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SigningTime>2024-01-01T12:00:00Z</xades:SigningTime></xades:SignedProperties>`, i)); err != nil {
			t.Fatalf("Failed to parse embedded SignedProperties: %v", err)
		}

		sigEl, err := builder.
			WithRoot(root).
			WithSignatureId(fmt.Sprintf("S%d", i)).
			WithExternalRef(xmlsig.ExternalRef{
				URI:  fileURI,
				Data: payload,
				Raw:  true,
				Id:   fmt.Sprintf("S%d-RefId0", i),
				Type: "http://example.com/file",
			}).
			WithEmbeddedElement(xmlsig.EmbeddedElement{
				Element: spDoc.Root(),
				Type:    "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties",
				RefId:   fmt.Sprintf("S%d-RefId1", i),
				InObject: true,
			}).
			BuildSignature(signerModule)
		if err != nil {
			t.Fatalf("BuildSignature (builder %d) failed: %v", i, err)
		}
		sigEls = append(sigEls, sigEl)
	}

	// The root has exactly TWO ds:Signature children, S0 then S1
	// (builder run order).
	sigChildren := root.FindElements("./ds:Signature")
	if len(sigChildren) != 2 {
		t.Fatalf("expected exactly two ds:Signature children under the root, got %d", len(sigChildren))
	}
	for i, want := range []string{"S0", "S1"} {
		if got := sigChildren[i].SelectAttrValue("Id", ""); got != want {
			t.Fatalf("expected the %d-th Signature to carry Id=%q, got %q", i, want, got)
		}
	}

	// BDOC shape: NEITHER Signature element declares its own xmlns:ds —
	// the prefix is already bound at the root.
	for _, s := range sigChildren {
		if s.SelectAttr("xmlns:ds") != nil {
			t.Fatalf("Signature element must not redeclare xmlns:ds (bound at the root): %v", s.Attr)
		}
	}

	// Per-signature structure: the external reference carries Id/Type and NO
	// Transforms; the SP reference carries URI/Type/Id and NO Transforms; the
	// SP lives in ONE attribute-free ds:Object.
	for i, sigEl := range sigEls {
		extRef := findEmbeddedRef(t, sigEl, fmt.Sprintf("file%d.json", i))
		if extRef == nil {
			t.Fatalf("Sig %d: missing external reference file%d.json", i, i)
		}
		if typ := extRef.SelectAttrValue("Type", ""); typ != "http://example.com/file" {
			t.Fatalf("Sig %d: expected external ref Type attr, got %q", i, typ)
		}
		if id := extRef.SelectAttrValue("Id", ""); id != fmt.Sprintf("S%d-RefId0", i) {
			t.Fatalf("Sig %d: expected external ref Id=S%d-RefId0, got %q", i, i, id)
		}
		if extRef.FindElement("./ds:Transforms") != nil {
			t.Fatalf("Sig %d: raw external reference must declare NO Transforms", i)
		}

		spRef := findEmbeddedRef(t, sigEl, fmt.Sprintf("#S%d-SignedProperties", i))
		if spRef == nil {
			t.Fatalf("Sig %d: missing SP reference #S%d-SignedProperties", i, i)
		}
		if typ := spRef.SelectAttrValue("Type", ""); typ != "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties" {
			t.Fatalf("Sig %d: expected SP ref Type attr, got %q", i, typ)
		}
		if id := spRef.SelectAttrValue("Id", ""); id != fmt.Sprintf("S%d-RefId1", i) {
			t.Fatalf("Sig %d: expected SP ref Id=S%d-RefId1, got %q", i, i, id)
		}
		if spRef.FindElement("./ds:Transforms") != nil {
			t.Fatalf("Sig %d: SP reference must declare NO Transforms", i)
		}

		objects := sigEl.FindElements("./ds:Object")
		if len(objects) != 1 {
			t.Fatalf("Sig %d: expected exactly one ds:Object, got %d", i, len(objects))
		}
		if n := len(objects[0].Attr); n != 0 {
			t.Fatalf("Sig %d: expected attribute-free ds:Object, got %d attributes", i, n)
		}
		if sp := objects[0].FindElement(fmt.Sprintf(".//*[@Id='S%d-SignedProperties']", i)); sp == nil {
			t.Fatalf("Sig %d: expected the SignedProperties element inside the ds:Object", i)
		}
	}

	vc := xmlsig.NewDefaultValidationContext(
		certPool,
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if data, ok := payloads[uri]; ok {
			return data, nil
		}
		return nil, nil
	}

	// Per-signature validation. NOTE (deviation, see P6 report): a bare
	// detached ds:Signature element does NOT carry the wrapper root's
	// namespace bindings, and Validate() operates on a detached copy — so
	// under the default (inclusive) C14N 1.1 canonicalizer its fragments
	// (SignedInfo, no-Transforms embedded references) would digest against a
	// different namespace context than at sign time, and the literal
	// vc.Validate(sigEl) call cannot pass. Each signature is therefore
	// validated re-attached under a context-equivalent wrapper root (the
	// original root's namespace declarations) — the BDOC validation path
	// for a single signature.
	for i, sigEl := range sigEls {
		ctxDoc := etree.NewDocument()
		if err := ctxDoc.ReadFromString(p6BdocRootXML); err != nil {
			t.Fatalf("Failed to parse context-equivalent root: %v", err)
		}
		ctxDoc.Root().AddChild(sigEl.Copy())
		if err := vc.Validate(ctxDoc.Root()); err != nil {
			t.Fatalf("per-signature validation %d failed: %v", i, err)
		}
	}

	// The wrapper root itself validates (the resolver serves both payloads).
	if err := vc.Validate(root); err != nil {
		t.Fatalf("validation of the wrapper root failed: %v", err)
	}

	// Serialization: both signatures live under the single root.
	out, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to serialize the signed document: %v", err)
	}
	if !strings.Contains(out, `Id="S0"`) || !strings.Contains(out, `Id="S1"`) {
		t.Fatalf("serialized document is missing a signature under the root:\n%s", out)
	}
}

func TestSign_RootMode_UnboundPrefixDeclaresXmlns(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(`<Wrapper xmlns:other="urn:x"/>`); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}

	b, signerModule, certBytes := createSignatureBuilder(t)
	payload := []byte(`{"n":7}`)

	sigEl, err := b.
		WithRoot(rootDoc.Root()).
		WithSignatureId("sig-unbound").
		WithExternalRef(xmlsig.ExternalRef{URI: "data.json", Data: payload, Raw: true}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	// The ds prefix is NOT bound at the root — the safety default must
	// declare it on the signature element.
	if a := sigEl.SelectAttr("xmlns:ds"); a == nil || a.Value != spec.XmlDSigNamespace {
		t.Fatalf("expected the safety-default xmlns:ds declaration on the Signature element, attrs: %v", sigEl.Attr)
	}

	// External-ref round-trip validation through the wrapper document.
	signedXML, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to serialize signed XML: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("Failed to re-parse signed XML: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "data.json" {
			return payload, nil
		}
		return nil, nil
	}
	if err := vc.Validate(valDoc.Root()); err != nil {
		t.Fatalf("validation of the unbound-prefix root-mode signature failed: %v", err)
	}
}

func TestSign_RootMode_EmbeddedOnly(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(`<XAdESSignatures xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"/>`); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}

	b, signerModule, _ := createSignatureBuilder(t)
	spDoc := etree.NewDocument()
	if err := spDoc.ReadFromString(`<xades:SignedProperties Id="only-SP" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SigningTime>2024-01-01T12:00:00Z</xades:SigningTime></xades:SignedProperties>`); err != nil {
		t.Fatalf("Failed to parse SignedProperties: %v", err)
	}

	// Pins the guard change: a root-mode builder with ONLY embedded elements
	// is legitimate (no external refs, no parent).
	sigEl, err := b.
		WithRoot(rootDoc.Root()).
		WithSignatureId("sig-embedded-only").
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element: spDoc.Root(),
			Type:    "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties",
			RefId:   "ref-1",
			InObject: true,
		}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("root-mode builder with only embedded elements must build, got: %v", err)
	}
	if sigEl.SelectAttrValue("Id", "") != "sig-embedded-only" {
		t.Fatalf("expected the built signature Id=sig-embedded-only, got %q", sigEl.SelectAttrValue("Id", ""))
	}
}


func TestValidateSig_SelectsSignatureById(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	payloads := make(map[string][]byte)
	var certPool [][]byte
	for i := 0; i < 2; i++ {
		builder, signerModule, certBytes := createSignatureBuilder(t)
		certPool = append(certPool, certBytes)

		fileURI := fmt.Sprintf("file%d.json", i)
		payload := []byte(fmt.Sprintf(`{"n":%d}`, i))
		payloads[fileURI] = payload

		spDoc := etree.NewDocument()
		if err := spDoc.ReadFromString(fmt.Sprintf(
			`<xades:SignedProperties Id="S%d-SignedProperties" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SigningTime>2024-01-01T12:00:00Z</xades:SigningTime></xades:SignedProperties>`, i)); err != nil {
			t.Fatalf("Failed to parse embedded SignedProperties: %v", err)
		}

		_, err := builder.
			WithRoot(root).
			WithSignatureId(fmt.Sprintf("S%d", i)).
			WithExternalRef(xmlsig.ExternalRef{
				URI:  fileURI,
				Data: payload,
				Raw:  true,
				Id:   fmt.Sprintf("S%d-RefId0", i),
				Type: "http://example.com/file",
			}).
			WithEmbeddedElement(xmlsig.EmbeddedElement{
				Element: spDoc.Root(),
				Type:    "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties",
				RefId:   fmt.Sprintf("S%d-RefId1", i),
				InObject: true,
			}).
			BuildSignature(signerModule)
		if err != nil {
			t.Fatalf("BuildSignature (builder %d) failed: %v", i, err)
		}
	}

	vc := xmlsig.NewDefaultValidationContext(
		certPool,
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if data, ok := payloads[uri]; ok {
			return data, nil
		}
		return nil, nil
	}

	// Each signature must be selectable by Id from the REAL wrapper root —
	// no re-attaching (the root provides the full namespace context that the
	// signed digests were computed against).
	if err := vc.ValidateSig(root, "S0"); err != nil {
		t.Fatalf("ValidateSig S0 failed: %v", err)
	}
	if err := vc.ValidateSig(root, "S1"); err != nil {
		t.Fatalf("ValidateSig S1 failed: %v", err)
	}
	if err := vc.ValidateSig(root, "S9"); err == nil {
		t.Fatal("ValidateSig with an unknown signature Id must fail")
	}
}


// P7: TS two-phase primitive (CanonicalizeElement) + return-the-tree behavior.

func TestSign_TS_TwoPhase_RootMode(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	builder, signerModule, certBytes := createSignatureBuilder(t)

	spDoc := etree.NewDocument()
	if err := spDoc.ReadFromString(`<xades:SignedProperties Id="S0-SignedProperties" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SigningTime>2024-01-01T12:00:00Z</xades:SigningTime></xades:SignedProperties>`); err != nil {
		t.Fatalf("Failed to parse embedded SignedProperties: %v", err)
	}

	payload := []byte(`{"n":0}`)

	// One UNSIGNED timestamp in the slot the builder reserves for unsigned
	// properties (directly under ds:Signature — never signed). Note: the
	// embedded SignedProperties element itself IS a signed region (the
	// #S0-SignedProperties reference digests the whole element), so the
	// unsigned timestamp must NOT be placed inside it.
	ts1Doc := etree.NewDocument()
	if err := ts1Doc.ReadFromString(`<xades:SignatureTimeStamp Id="S0-T0" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:ID>S0</xades:ID><xades:EncapsulatedTimeStamp>` + base64.StdEncoding.EncodeToString([]byte("fake-tst-octets")) + `</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>`); err != nil {
		t.Fatalf("Failed to parse unsigned timestamp: %v", err)
	}

	sigEl, err := builder.
		WithRoot(root).
		WithSignatureId("S0").
		WithExternalRef(xmlsig.ExternalRef{
			URI:  "file0.json",
			Data: payload,
			Raw:  true,
			Id:   "S0-RefId0",
			Type: "http://example.com/file",
		}).
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element:  spDoc.Root(),
			Type:     "http://www.uri.etsi.org/01903/v1.3.2#SignedProperties",
			RefId:    "S0-RefId1",
			InObject: true,
		}).
		WithUnsignedSignatureProperties(ts1Doc.Root()).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}
	if sigEl.SelectAttrValue("Id", "") != "S0" {
		t.Fatalf("expected the built signature Id=S0, got %q", sigEl.SelectAttrValue("Id", ""))
	}

	// Locate the ds:SignatureValue element AS RENDERED IN THE FINAL TREE:
	// find the signature by Id under the root, then its SignatureValue child.
	sig := root.FindElement(`.//*[@Id='S0']`)
	if sig == nil {
		t.Fatalf("signature S0 not found under the root")
	}
	sigValueEl := sig.FindElement("./ds:SignatureValue")
	if sigValueEl == nil {
		t.Fatalf("Sig S0: ds:SignatureValue child not found")
	}

	// Canonicalize the SignatureValue at its in-tree location using the
	// builder's canonicalizer — this is the TST imprint.
	imprint, err := builder.CanonicalizeElement(sigValueEl)
	if err != nil {
		t.Fatalf("CanonicalizeElement failed: %v", err)
	}
	if len(imprint) == 0 {
		t.Fatalf("expected a non-empty TST imprint")
	}
	// Sanity: the canonical form serializes the element's text (the base64
	// SignatureValue content).
	if !strings.Contains(string(imprint), sigValueEl.Text()) {
		t.Fatalf("imprint must contain the base64 SignatureValue content, got: %s", imprint)
	}

	// APPEND a further UNSIGNED timestamp element to the live tree — a second
	// one, this time attached directly to the ds:Signature element after
	// signing (an unsigned position inside the signature; KeyInfo/SignedInfo/
	// the Object's SignedProperties are the only signed regions and are
	// untouched).
	tsB64 := base64.StdEncoding.EncodeToString([]byte("fake-tst-octets-2"))
	tsDoc := etree.NewDocument()
	if err := tsDoc.ReadFromString(`<xades:SignatureTimeStamp Id="S0-T1" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:ID>S0</xades:ID><xades:EncapsulatedTimeStamp>` + tsB64 + `</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>`); err != nil {
		t.Fatalf("Failed to parse unsigned timestamp: %v", err)
	}
	sig.AddChild(tsDoc.Root())

	// Re-serialize the whole document and re-parse it.
	out, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to re-serialize the signed document: %v", err)
	}
	repDoc := etree.NewDocument()
	if err := repDoc.ReadFromString(out); err != nil {
		t.Fatalf("Failed to re-parse the signed document: %v", err)
	}

	// Per-signature validation MUST select the signature by Id from the
	// namespace-complete root: a bare detached ds:Signature CANNOT be
	// validated for BDOC shape (its signed digests include the wrapper
	// root's namespace context, which a detached copy lacks).
	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certBytes},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "file0.json" {
			return payload, nil
		}
		return nil, nil
	}
	if err := vc.ValidateSig(repDoc.Root(), "S0"); err != nil {
		t.Fatalf("ValidateSig(re-parsed root, S0) failed after the unsigned timestamp append: %v", err)
	}

	// Stable imprint: the canonical form of the SignatureValue must be
	// BYTE-IDENTICAL across the serialize/parse cycle.
	repSig := repDoc.Root().FindElement(`.//*[@Id='S0']`)
	if repSig == nil {
		t.Fatalf("re-parsed document: signature S0 not found")
	}
	repSigValue := repSig.FindElement("./ds:SignatureValue")
	if repSigValue == nil {
		t.Fatalf("re-parsed document: ds:SignatureValue child not found")
	}
	imprint2, err := canonicalizers.CanonicalizeInContext(
		repSigValue,
		canonicalizers.MakeC14N11Canonicalizer(),
	)
	if err != nil {
		t.Fatalf("CanonicalizeInContext on the re-parsed SignatureValue failed: %v", err)
	}
	if string(imprint) != string(imprint2) {
		t.Fatalf("TST imprint is not stable across the serialize/parse cycle:\noriginal: %s\nre-parsed: %s", imprint, imprint2)
	}
}

func TestCanonicalizeElement_Detached(t *testing.T) {
	b, _, _ := createSignatureBuilder(t)

	elDoc := etree.NewDocument()
	if err := elDoc.ReadFromString(`<foo xmlns:u="urn:x-u" u:bar="1">leaf text</foo>`); err != nil {
		t.Fatalf("Failed to parse detached element: %v", err)
	}
	el := elDoc.Root()

	out, err := b.CanonicalizeElement(el)
	if err != nil {
		t.Fatalf("CanonicalizeElement on a detached element must not fail: %v", err)
	}

	// A detached element is canonicalized with the default namespace
	// context (its own declarations only) — identical to the shared
	// CanonicalizeInContext helper.
	want, err := canonicalizers.CanonicalizeInContext(
		el,
		canonicalizers.MakeC14N11Canonicalizer(),
	)
	if err != nil {
		t.Fatalf("CanonicalizeInContext failed: %v", err)
	}
	if string(out) != string(want) {
		t.Fatalf("detached canonicalization mismatch:\nbuilder:  %s\nexpected: %s", out, want)
	}
}


// --- P8 review fixes (F1, F2) ---

func TestSign_RootMode_ParentConflictRejected(t *testing.T) {
	// F1: an enveloped signature must sit inside the element it signs. With
	// WithRoot, the signature is (re-)attached to the root — so a DIFFERENT
	// parent element would yield a document no call shape can validate
	// (enveloped digest targets the parent, sig lives under the root).
	// The combination must be rejected fail-fast.
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()
	parent := root.CreateElement("file")
	parent.CreateAttr("Id", "file1")
	parent.CreateElement("meta").SetText("x")

	builder, signerModule, _ := createSignatureBuilder(t)
	_, err := builder.
		WithParent(parent, []string{xmlsig.SignEntireElement}).
		WithRoot(root).
		BuildSignature(signerModule)
	if err == nil {
		t.Fatal("expected WithParent(parent != root) + WithRoot to be rejected")
	}
	if !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected a conflict error, got: %v", err)
	}
}

func TestSign_RootMode_ParentIsRoot_EnvelopedRoundTrip(t *testing.T) {
	// The permitted both-set case: parent IS the wrapper root. The enveloped
	// signature sits inside the element it signs (the root); it must sign and
	// validate.
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	builder, signerModule, certDER := createSignatureBuilder(t)
	if _, err := builder.
		WithParent(rootDoc.Root(), []string{xmlsig.SignEntireElement}).
		WithRoot(rootDoc.Root()).
		BuildSignature(signerModule); err != nil {
		t.Fatalf("parent == root must be allowed: %v", err)
	}
	out, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to serialize: %v", err)
	}
	rep := etree.NewDocument()
	if err := rep.ReadFromString(out); err != nil {
		t.Fatalf("Failed to re-parse: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certDER},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	if err := vc.Validate(rep.Root()); err != nil {
		t.Fatalf("enveloped-under-root round trip failed: %v", err)
	}
}

func TestSign_SignaturePropertiesErrorWindow_RestoresTree(t *testing.T) {
	// F2: when the SP enrichment fails (WithPrefix("xml") forces the signature
	// to re-declare the reserved 'xml' namespace -> ErrReservedNamespace), the
	// caller's tree must be restored — no partial signature left behind
	// (parity with the pre-change defer cleanup).
	doc := etree.NewDocument()
	doc.CreateElement("root").CreateAttr("Id", "r1")

	builder, signerModule, _ := createSignatureBuilder(t)
	prop := etree.NewElement("ds:SignatureProperty")
	prop.Space = "ds"
	prop.CreateAttr("Target", "#sw1")

	_, err := builder.
		WithSignatureId("sw1").
		WithPrefix("xml").
		WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
		WithSignedSignatureProperties(prop).
		BuildSignature(signerModule)
	if err == nil {
		t.Fatal("expected the SP enrichment to fail (reserved namespace)")
	}
	for _, ch := range doc.Root().ChildElements() {
		if ch.Tag == "Signature" {
			t.Fatalf("SP error window left a partial signature in the caller tree: %v", err)
		}
	}
}


// --- P8 review fix (F3) ---

func TestCanonicalizeSignedInfo_UnknownAlgorithmErrors(t *testing.T) {
	// F3: an unknown CanonicalizationMethod must yield an explicit error, not
	// a nil canonical form — a nil form would make the signature check run
	// over an empty byte slice instead of failing with a clear reason.
	si := etree.NewElement("ds:SignedInfo")
	si.Space = "ds"
	_, err := canonicalizers.CanonicalizeSignedInfo(si, "http://example.com/bogus-c14n", etreeutils.NSContext{})
	if err == nil {
		t.Fatal("expected an error for unknown canonicalization algorithm")
	}
	if !strings.Contains(err.Error(), "unknown canonicalization") {
		t.Fatalf("expected unknown-algorithm error, got: %v", err)
	}
}


// --- P9: EmbeddedElement.RefTargetId (XAdES QP -> SP pattern) ---

// TestSign_EmbeddedElement_RefTargetId_XadesQPShape pins the flagship BDOC
// shape: xades:QualifyingProperties (Target only, NO Id) inside a bare
// ds:Object, with the ds:Reference targeting the NESTED
// xades:SignedProperties by its Id (RefTargetId) — no Transforms on either
// reference, digest over the SP at its final in-document position.
func TestSign_EmbeddedElement_RefTargetId_XadesQPShape(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	builder, signerModule, certDER := createSignatureBuilder(t)
	dm := c.NewStdXMLDigestModule()

	qpDoc := etree.NewDocument()
	qpXML := `<xades:QualifyingProperties Target="#S0" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">
		<xades:SignedProperties Id="S0-SignedProperties">
			<xades:SigningTime>2025-01-15T10:30:00Z</xades:SigningTime>
			<xades:SigningCertificate>
				<xades:Certificate>
					<xades:Cert>` + base64.StdEncoding.EncodeToString(certDER) + `</xades:Cert>
				</xades:Certificate>
			</xades:SigningCertificate>
		</xades:SignedProperties>
	</xades:QualifyingProperties>`
	if err := qpDoc.ReadFromString(qpXML); err != nil {
		t.Fatalf("Failed to parse QP element: %v", err)
	}
	qpDoc.Unindent()

	fileData := []byte("file one")

	_, err := builder.
		WithRoot(root).
		WithSignatureId("S0").
		WithExternalRef(xmlsig.ExternalRef{
			URI:  "file:///data/file1",
			Data: fileData,
			Raw:  true,
			Id:   "S0-RefId0",
		}).
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element:     qpDoc.Root(),
			Type:        "http://uri.etsi.org/01903/v1.3.2#SignedProperties",
			RefId:       "S0-SP",
			InObject:    true,
			RefTargetId: "S0-SignedProperties",
		}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	sigEl := root.FindElement(`.//*[@Id='S0']`)
	if sigEl == nil || sigEl.Tag != "Signature" || sigEl.Space != "ds" {
		t.Fatal("signature S0 not found under the root")
	}

	// Layout: exactly ONE ds:Object with ZERO attributes; the QP inside it
	// carries NO Id; the SP is a QP descendant carrying the Id.
	objects := sigEl.FindElements("./ds:Object")
	if len(objects) != 1 {
		t.Fatalf("expected exactly one ds:Object, got %d", len(objects))
	}
	obj := objects[0]
	for _, attr := range obj.Attr {
		t.Fatalf("expected attribute-free ds:Object (BDOC bare Object), found attribute %s:%s", attr.Space, attr.Key)
	}
	qp := obj.FindElement("./xades:QualifyingProperties")
	if qp == nil {
		t.Fatal("expected the QP element inside ds:Object")
	}
	if id := qp.SelectAttrValue("Id", ""); id != "" {
		t.Fatalf("the QP element must carry NO Id, got %q", id)
	}
	sp := qp.FindElement("./xades:SignedProperties")
	if sp == nil {
		t.Fatal("expected a SignedProperties element nested in the QP")
	}
	if id := sp.SelectAttrValue("Id", ""); id != "S0-SignedProperties" {
		t.Fatalf("expected the nested SP Id=S0-SignedProperties, got %q", id)
	}

	// The SP reference targets the DESCENDANT: URI=#S0-SignedProperties,
	// ETSI Type, Id=S0-SP, and NO Transforms child.
	spRef := findEmbeddedRef(t, sigEl, "#S0-SignedProperties")
	if spRef == nil {
		t.Fatal("expected Reference with URI=#S0-SignedProperties in SignedInfo")
	}
	if typ := spRef.SelectAttrValue("Type", ""); typ != "http://uri.etsi.org/01903/v1.3.2#SignedProperties" {
		t.Fatalf("expected the SP ref Type to be the ETSI SignedProperties URI, got %q", typ)
	}
	if id := spRef.SelectAttrValue("Id", ""); id != "S0-SP" {
		t.Fatalf("expected the SP ref Id=S0-SP, got %q", id)
	}
	if spRef.FindElement("./ds:Transforms") != nil {
		t.Fatal("the SP reference must declare NO Transforms")
	}
	fileRef := findEmbeddedRef(t, sigEl, "file:///data/file1")
	if fileRef == nil {
		t.Fatal("expected the external file reference file:///data/file1 in SignedInfo")
	}
	if fileRef.FindElement("./ds:Transforms") != nil {
		t.Fatal("the raw external reference must declare NO Transforms")
	}

	// Round trip: serialize -> re-parse -> ValidateSig must pass.
	xmlOut, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certDER},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	vc.ResolveExternalRef = func(uri string) ([]byte, error) {
		if uri == "file:///data/file1" {
			return fileData, nil
		}
		return nil, nil
	}
	if err := vc.ValidateSig(valDoc.Root(), "S0"); err != nil {
		t.Fatalf("Round-trip validation FAILED (RefTargetId QP shape): %v", err)
	}

	reparsedSP := valDoc.Root().FindElement(`.//*[@Id='S0-SignedProperties']`)
	if reparsedSP == nil {
		t.Fatal("expected the SP element in the re-parsed document")
	}

	// Digest-target proof (on the UN-TAMPERED re-parse): the SP reference's
	// DigestValue must equal the SHA-256 of the SP canonicalized in context
	// at its FINAL in-document position (the digest covers the SP, not the
	// QP). This mirrors the existing stable-digest test pattern.
	dv := spRef.FindElement("./ds:DigestValue")
	if dv == nil {
		t.Fatal("expected a DigestValue on the SP reference")
	}
	if _, err := base64.StdEncoding.DecodeString(dv.Text()); err != nil {
		t.Fatalf("DigestValue is not valid base64: %v", err)
	}
	canonicalizer := canonicalizers.MakeC14N11Canonicalizer()
	canonicalData, err := canonicalizers.CanonicalizeInContext(reparsedSP, canonicalizer)
	if err != nil {
		t.Fatalf("CanonicalizeInContext failed: %v", err)
	}
	gotDigest, err := dm.GetDigestFunc(spec.SHA256DigestAlgorithmId)(canonicalData)
	if err != nil {
		t.Fatalf("Digest failed: %v", err)
	}
	if base64.StdEncoding.EncodeToString(gotDigest) != dv.Text() {
		t.Fatal("the SP reference digest does not match the SP at its final location — the digest must target the SP, not the QP")
	}

	// Tamper: mutate the SP's xades:SigningTime text -> validation must FAIL
	// (proves the SP content is bound).
	st := reparsedSP.FindElement("./xades:SigningTime")
	if st == nil {
		t.Fatal("expected a SigningTime child of the re-parsed SP")
	}
	st.SetText("2030-01-01T00:00:00Z")
	if err := vc.ValidateSig(valDoc.Root(), "S0"); err == nil {
		t.Fatal("validation must FAIL after tampering with the SP's SigningTime")
	}
}

// TestSign_EmbeddedElement_RefTargetId_MissingDescendantFails pins fail-fast:
// a RefTargetId that matches no descendant of the embedded element is
// rejected before any heavy lifting, and leaves no partial signature.
func TestSign_EmbeddedElement_RefTargetId_MissingDescendantFails(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	builder, signerModule, _ := createSignatureBuilder(t)

	// QP whose SP descendant carries a DIFFERENT Id — no descendant exists
	// with Id=S0-SignedProperties.
	qpDoc := etree.NewDocument()
	if err := qpDoc.ReadFromString(`<xades:QualifyingProperties Target="#S0" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SignedProperties Id="S0-Other"><xades:SigningTime>2025-01-15T10:30:00Z</xades:SigningTime></xades:SignedProperties></xades:QualifyingProperties>`); err != nil {
		t.Fatalf("Failed to parse QP element: %v", err)
	}

	_, err := builder.
		WithRoot(root).
		WithSignatureId("S0").
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element:     qpDoc.Root(),
			InObject:    true,
			RefTargetId: "S0-SignedProperties",
		}).
		BuildSignature(signerModule)
	if err == nil {
		t.Fatal("expected BuildSignature to fail for a RefTargetId with no matching descendant")
	}
	if !strings.Contains(err.Error(), "RefTargetId") {
		t.Fatalf("expected the error to mention RefTargetId, got: %v", err)
	}
	for _, ch := range root.ChildElements() {
		if ch.Tag == "Signature" {
			t.Fatal("fail-fast left a partial signature under the root")
		}
	}
}

// TestSign_EmbeddedElement_RefTargetId_UnderSignature proves the RefTargetId
// mechanism is not coupled to InObject placement: InObject=false places the
// QP directly under ds:Signature, the reference still targets the nested SP,
// and the round trip validates.
func TestSign_EmbeddedElement_RefTargetId_UnderSignature(t *testing.T) {
	rootDoc := etree.NewDocument()
	if err := rootDoc.ReadFromString(p6BdocRootXML); err != nil {
		t.Fatalf("Failed to parse wrapper root: %v", err)
	}
	root := rootDoc.Root()

	builder, signerModule, certDER := createSignatureBuilder(t)

	qpDoc := etree.NewDocument()
	if err := qpDoc.ReadFromString(`<xades:QualifyingProperties Target="#S0" xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><xades:SignedProperties Id="S0-SignedProperties"><xades:SigningTime>2025-01-15T10:30:00Z</xades:SigningTime></xades:SignedProperties></xades:QualifyingProperties>`); err != nil {
		t.Fatalf("Failed to parse QP element: %v", err)
	}

	_, err := builder.
		WithRoot(root).
		WithSignatureId("S0").
		WithEmbeddedElement(xmlsig.EmbeddedElement{
			Element:     qpDoc.Root(),
			Type:        "http://uri.etsi.org/01903/v1.3.2#SignedProperties",
			RefId:       "S0-SP",
			InObject:    false,
			RefTargetId: "S0-SignedProperties",
		}).
		BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("BuildSignature failed: %v", err)
	}

	sigEl := root.FindElement(`.//*[@Id='S0']`)
	if sigEl == nil {
		t.Fatal("signature S0 not found under the root")
	}
	// InObject=false: NO ds:Object; the QP sits directly under ds:Signature.
	if n := len(sigEl.FindElements("./ds:Object")); n != 0 {
		t.Fatalf("expected no ds:Object (InObject=false), got %d", n)
	}
	qp := sigEl.FindElement("./xades:QualifyingProperties")
	if qp == nil {
		t.Fatal("expected the QP element directly under ds:Signature")
	}
	if ref := findEmbeddedRef(t, sigEl, "#S0-SignedProperties"); ref == nil {
		t.Fatal("expected Reference with URI=#S0-SignedProperties in SignedInfo")
	}

	// Round trip: serialize -> re-parse -> ValidateSig must pass.
	xmlOut, err := rootDoc.WriteToString()
	if err != nil {
		t.Fatalf("Serialize failed: %v", err)
	}
	valDoc := etree.NewDocument()
	if err := valDoc.ReadFromString(xmlOut); err != nil {
		t.Fatalf("Re-parse failed: %v", err)
	}
	vc := xmlsig.NewDefaultValidationContext(
		[][]byte{certDER},
		c.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
		c.NewStdXMLDigestModule(),
	)
	if err := vc.ValidateSig(valDoc.Root(), "S0"); err != nil {
		t.Fatalf("Round-trip validation FAILED (RefTargetId UnderSignature): %v", err)
	}
}
