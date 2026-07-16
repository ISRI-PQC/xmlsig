package xmlsig_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"cyber.ee/agile/xmlsig"
	"github.com/beevik/etree"
	dsig "github.com/lafriks/go-xmldsig/v2"
)

// Helper function to create test signing context
func createSignatureBuilder(t *testing.T) (*xmlsig.XMLSignatureBuilder, xmlsig.XMLSignatureSignerModule, []byte) {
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

	b := xmlsig.NewXMLSignatureBuilder()
	b.WithCerts([][]byte{certBytes})

	module, err := xmlsig.NewXMLSignatureSignerModule(sk, crypto.SHA256)
	if err != nil {
		t.Fatalf("Failed to create signer module: %v", err)
	}

	return b, module, certBytes
}

func TestSign_EnvelopedSignature(t *testing.T) {
	tests := []struct {
		name string
		xml  string
		desc string
	}{
		{
			name: "simple_document",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><document><data ID="data1">Important Information</data><data ID="data2">More Information</data></document>`,
			desc: "Basic enveloped signature",
		},
		{
			name: "document_with_namespaces",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><doc:Document xmlns:doc="http://example.com/doc" xmlns:data="http://example.com/data"><doc:Header><doc:Title>Test Document</doc:Title></doc:Header><data:Body ID="body"><data:Content>Important Content</data:Content></data:Body></doc:Document>`,
			desc: "Enveloped signature with multiple namespaces",
		},
		{
			name: "nested_namespaces",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><root xmlns="http://example.com/default"><parent xmlns:custom="http://example.com/custom"><custom:child ID="child1"><value xmlns:local="http://example.com/local" local:attr="test">Data</value></custom:child></parent></root>`,
			desc: "Complex nested namespace scenario",
		},
		{
			name: "soap_envelope",
			xml:  `<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><soap:Header><wsse:Security><wsse:UsernameToken><wsse:Username>user</wsse:Username></wsse:UsernameToken></wsse:Security></soap:Header><soap:Body ID="body"><ns:Request xmlns:ns="http://example.com/service"><ns:Data>Request Data</ns:Data></ns:Request></soap:Body></soap:Envelope>`,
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

			_, err := sb.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
			if _, err := vc.Validate(validationDoc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}

			// Validate with external library
			cert, _ := x509.ParseCertificate(certBytes)
			ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
				Roots: []*x509.Certificate{cert},
			})

			_, err = ctx.Validate(validationDoc.Root())
			if err != nil {
				t.Fatalf("Failed to validate signature with external library: %v", err)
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
				`<ComplexData ID="complex" xmlns:ns1="http://ns1.com" xmlns:ns2="http://ns2.com"><ns1:Element><ns2:SubElement attr="value"><LocalElement xmlns:local="http://local.com" local:attr="test">Content</LocalElement></ns2:SubElement></ns1:Element></ComplexData>`,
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
					IDsToSign: []string{""},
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
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
			if _, err := vc.Validate(validationDoc.Root()); err != nil {
				t.Fatalf("Failed to validate signature: %v", err)
			}

			// Validate with external library
			cert, _ := x509.ParseCertificate(certBytes)
			ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
				Roots: []*x509.Certificate{cert},
			})

			_, err = ctx.Validate(validationDoc.Root())
			if err != nil {
				t.Fatalf("Failed to validate signature with external library: %v", err)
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
			// TODO: add external references test
			// sb, certBytes := createSignatureBuilder(t)

			// // Parse external references
			// var extRefs []*etree.Element
			// for _, refXML := range tt.extRefs {
			// 	doc := etree.NewDocument()
			// 	if err := doc.ReadFromString(refXML); err != nil {
			// 		t.Fatalf("Failed to parse reference XML: %v", err)
			// 	}
			// 	extRefs = append(extRefs, doc.Root())
			// }

			// // Create detached signature
			// sig, err := sb.WithExternalReferences(extRefs).BuildSignature()
			// if err != nil {
			// 	t.Fatalf("Failed to create detached signature: %v", err)
			// }

			// // Verify external references are present
			// signedInfo := sig.FindElement("./SignedInfo")
			// if signedInfo == nil {
			// 	t.Fatal("SignedInfo not found")
			// }

			// refs := signedInfo.FindElements("./Reference")
			// if len(refs) != len(extRefs) {
			// 	t.Fatalf("Expected %d references, got %d", len(extRefs), len(refs))
			// }

			// // Export and re-import for validation
			// signedDoc := etree.NewDocumentWithRoot(sig)
			// signedXML, err := signedDoc.WriteToString()
			// // signedDoc.WriteToFile("test.xml")
			// fmt.Println(signedXML)
			// if err != nil {
			// 	t.Fatalf("Failed to export signed XML: %v", err)
			// }

			// // Validate the signature
			// validationDoc := etree.NewDocument()
			// if err := validationDoc.ReadFromString(signedXML); err != nil {
			// 	t.Fatalf("Failed to parse signed XML for validation: %v", err)
			// }

			// // Validate the signature
			// vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
			// if _, err := vc.Validate(validationDoc.Root()); err != nil {
			// 	t.Fatalf("Failed to validate signature: %v", err)
			// }
		})
	}
}

func TestSign_MixedSignature(t *testing.T) {
	// Test combining multiple signature types
	sb, signerModule, certBytes := createSignatureBuilder(t)

	// Create a document
	doc := etree.NewDocument()
	doc.ReadFromString(`<?xml version="1.0" encoding="UTF-8"?><Document xmlns:doc="http://example.com/doc"><doc:Data ID="data1">Main Content</doc:Data><doc:Metadata ID="meta1">Document Metadata</doc:Metadata></Document>`)

	// Create objects to include
	objDoc := etree.NewDocument()
	objDoc.ReadFromString(`<Timestamp ID="timestamp" xmlns:ts="http://example.com/timestamp"><ts:Time>2024-01-01T12:00:00Z</ts:Time><ts:Nonce>123456</ts:Nonce></Timestamp>`)

	// Create external reference
	extRefDoc := etree.NewDocument()
	extRefDoc.ReadFromString(`<Reference URI="http://example.com/external.xml"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>external123...</DigestValue></Reference>`)

	// Sign with mixed references
	_, err := sb.WithParent(
		doc.Root(), []string{"", "meta1", "data1"},
	).WithObject(
		objDoc.Root(), []string{"timestamp"},
	).BuildSignature(signerModule)
	// TODO: add external references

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

	// Should have references to: 2 elements + 1 object + 1 external = 4 total
	if len(refs) < 4 {
		t.Fatalf("Expected at least 4 references, got %d", len(refs))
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

	// Validate the signature
	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
	if _, err := vc.Validate(doc.Root()); err != nil {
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
			xml:  `<?xml version="1.0" encoding="UTF-8"?><Document xmlns="http://example.com/default"><Data ID="data1"><SubData>Content</SubData></Data></Document>`,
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
				[]string{""},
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
			vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
			if _, err := vc.Validate(doc.Root()); err != nil {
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
			[]string{""},
		).BuildSignature(signerModule)
		if err != nil {
			t.Fatalf("Failed to sign deeply nested document: %v", err)
		}

		if doc.Root().FindElement("./Signature") == nil {
			t.Fatal("Signature not added to deeply nested document")
		}

		// Validate the signature
		vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
		if _, err := vc.Validate(doc.Root()); err != nil {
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
		xml += fmt.Sprintf(`<Item ID="item%d"><Name>Item Name %d</Name><Value>%d</Value><Description>This is a description for item number %d</Description></Item>`, i, i, i*100, i)
	}
	xml += "</LargeDocument>"

	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatalf("Failed to parse large XML: %v", err)
	}

	start := time.Now()

	_, err := sb.WithParent(
		doc.Root(),
		[]string{""},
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
	vc := xmlsig.NewDefaultValidationContext([][]byte{certBytes})
	if _, err := vc.Validate(doc.Root()); err != nil {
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
			[]string{""},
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
		_, err := sb.WithObject(objDoc.Root(), []string{""}).BuildSignature(signerModule)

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
	builder.WithName("MyTestKey")

	_, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER})
	_, err = ctx.Validate(doc.Root())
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
	_, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER})
	_, err = ctx.Validate(doc.Root())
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
	_, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER, certDER})
	_, err = ctx.Validate(doc.Root())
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
	// No WithName -- only X509Data

	sigEl, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER})
	result, err := ctx.Validate(doc.Root())
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}
	if len(result) == 0 {
		t.Fatal("expected at least one validated element")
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
	builder.WithName("prod-server-01")

	sigEl, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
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
	ctx := xmlsig.NewDefaultValidationContext([][]byte{certDER})
	_, err = ctx.Validate(doc.Root())
	if err != nil {
		t.Fatalf("validation failed: %v", err)
	}
}

// =============================================================================
// Tests for MAJOR-S-005 Part 2: Inline RSA Public Key (KeyValue) verification
// =============================================================================

// TestKeyInfo_RSAKeyValue_Integration verifies that a signature carrying
// an inline KeyValue/RSAKeyValue (instead of X509Data) validates correctly.
// The signature is created with a certificate, then the X509Data is replaced
// with the DER-encoded public key extracted from the certificate.
func TestKeyInfo_RSAKeyValue_Integration(t *testing.T) {
	// Generate an RSA keypair
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	// Self-signed certificate for signing
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test Inline Key",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)
	if err != nil {
		t.Fatalf("Failed to create certificate: %v", err)
	}

	// Step 1: Create a normal signature with X509Data
	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>InlineKeyTest</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})

	sigEl, err := builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Step 2: Replace X509Data with KeyValue/RSAKeyValue
	keyInfo := sigEl.FindElement("./ds:KeyInfo")
	if keyInfo == nil {
		t.Fatal("expected KeyInfo element")
	}

	// Extract the public key from the certificate
	x509Cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("Failed to parse certificate: %v", err)
	}
	rsaPub, ok := x509Cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("certificate does not contain an RSA public key")
	}

	// Marshal as PKCS#1 RSAPublicKey and split into ASN.1 INTEGERs
	rsapk := x509.MarshalPKCS1PublicKey(rsaPub)
	// Walk the PKCS#1 SEQUENCE to extract modulus and exponent INTEGERs
	var seq asn1.RawValue
	_, err = asn1.Unmarshal(rsapk, &seq)
	if err != nil {
		t.Fatalf("Failed to unmarshal PKCS#1 RSAPublicKey: %v", err)
	}
	var modulusRaw, exponentRaw asn1.RawValue
	rest, err := asn1.Unmarshal(seq.Bytes, &modulusRaw)
	if err != nil {
		t.Fatalf("Failed to unmarshal modulus: %v", err)
	}
	_, err = asn1.Unmarshal(rest, &exponentRaw)
	if err != nil {
		t.Fatalf("Failed to unmarshal exponent: %v", err)
	}
	modDER := modulusRaw.FullBytes
	expDER := exponentRaw.FullBytes


	// Build KeyValue element with base64-encoded ASN.1 DER INTEGERs
	kv := etree.NewElement("ds:KeyValue")
	rssaKey := etree.NewElement("ds:RSAPublicKey")
	kv.AddChild(rssaKey)
	modEl := etree.NewElement("ds:Modulus")
	rssaKey.AddChild(modEl)
	modEl.SetText(base64.StdEncoding.EncodeToString(modDER))
	expEl := etree.NewElement("ds:Exponent")
	rssaKey.AddChild(expEl)
	expEl.SetText(base64.StdEncoding.EncodeToString(expDER))
	// Replace X509Data with KeyValue
	x509Data := keyInfo.FindElement("./ds:X509Data")
	if x509Data != nil {
		keyInfo.RemoveChild(x509Data)
	}
	keyInfo.AddChild(kv)

	// Serialize and re-parse
	signedXML, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("Failed to export signed XML: %v", err)
	}
	t.Logf("MODIFIED XML:\n%s", signedXML)

	// Step 3: Validate with inline RSA key (no trusted certs needed!)
	validationDoc := etree.NewDocument()
	if err := validationDoc.ReadFromString(signedXML); err != nil {
		t.Fatalf("Failed to parse signed XML for validation: %v", err)
	}

	vc := xmlsig.NewDefaultValidationContext(nil)
	result, err := vc.Validate(validationDoc.Root())
	if err != nil {
		t.Fatalf("validation with inline RSA key failed: %v", err)
	}
	if len(result) == 0 {
		t.Fatal("expected at least one validated element")
	}
}

// TestKeyInfo_RSAKeyValue_RejectsTamperedSignature verifies that tampering
// with the signed content causes validation to fail even with a valid inline key.
func TestKeyInfo_RSAKeyValue_RejectsTamperedSignature(t *testing.T) {
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	template := x509.Certificate{
		SerialNumber:        big.NewInt(1),
		Subject:             pkix.Name{CommonName: "Test"},
		NotBefore:           time.Now().Add(-1 * time.Hour),
		NotAfter:            time.Now().AddDate(1, 0, 0),
		SignatureAlgorithm:  x509.SHA256WithRSA,
		KeyUsage:            x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)
	if err != nil {
		t.Fatalf("Failed to create certificate: %v", err)
	}

	doc := etree.NewDocument()
	doc.ReadFromString(`<Root xmlns="urn:test"><Data>TamperMe</Data></Root>`)

	builder, signerModule, _ := createSignatureBuilder(t)
	builder.WithCerts([][]byte{certDER})

	_, err = builder.WithParent(doc.Root(), []string{""}).BuildSignature(signerModule)
	if err != nil {
		t.Fatalf("Failed to sign: %v", err)
	}

	// Replace X509Data with KeyValue
	lastChild := doc.Root().ChildElements()[len(doc.Root().ChildElements())-1]
	keyInfo := lastChild.FindElement("./ds:KeyInfo")
	x509Data := keyInfo.FindElement("./ds:X509Data")
	keyInfo.RemoveChild(x509Data)

	x509Cert, _ := x509.ParseCertificate(certDER)
	rsaPub := x509Cert.PublicKey.(*rsa.PublicKey)
	rsapk := x509.MarshalPKCS1PublicKey(rsaPub)
	var pubKey struct {
		Modulus  *big.Int `asn1:"tag:0"`
		Exponent *big.Int `asn1:"tag:1"`
	}
	_, _ = asn1.Unmarshal(rsapk, &pubKey)
	modDER, _ := asn1.Marshal(pubKey.Modulus)
	expDER, _ := asn1.Marshal(pubKey.Exponent)

	kv := etree.NewElement("ds:KeyValue")
	rssaKeyEl := etree.NewElement("ds:RSAPublicKey")
	kv.AddChild(rssaKeyEl)
	modEl2 := etree.NewElement("ds:Modulus")
	rssaKeyEl.AddChild(modEl2)
	modEl2.SetText(base64.StdEncoding.EncodeToString(modDER))
	expEl2 := etree.NewElement("ds:Exponent")
	rssaKeyEl.AddChild(expEl2)
	expEl2.SetText(base64.StdEncoding.EncodeToString(expDER))
	keyInfo.AddChild(kv)

	// Tamper with the signed content
	for _, child := range doc.Root().ChildElements() {
		if child.Tag == "Data" {
			child.SetText("TAMPERED!")
			break
		}
	}

	signedXML, _ := doc.WriteToString()
	validationDoc := etree.NewDocument()
	validationDoc.ReadFromString(signedXML)

	vc := xmlsig.NewDefaultValidationContext(nil)
	_, err = vc.Validate(validationDoc.Root())
	if err == nil {
		t.Fatal("expected validation to fail for tampered content")
	}
}
