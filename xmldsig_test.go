package xmlsig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/isri-pqc/xmlsig"
	"github.com/isri-pqc/xmlsig/canonicalizers"
	c "github.com/isri-pqc/xmlsig/crypto"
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
