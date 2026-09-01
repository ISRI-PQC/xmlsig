# xmlsig

Fluent, crypto-agile XML Digital Signature (XML-DSIG) library for Go.

Creates and validates enveloped, enveloping, and detached signatures per
W3C REC-xmlsignature-20020212 (DSIG v1.1) with partial DSIG R2 support.


## Security Notice

This library has not been officially audited for security vulnerabilities. It should not be used blindly in production: review the code, validate its behavior against your threat model, and test with your own use cases before relying on it for production signing or validation.

The codebase was analyzed with [deepsec](https://github.com/vercel-labs/deepsec);
all findings from that analysis were reviewed and fixed. This is a
tool-assisted analysis, not a security audit — see the notice above.

See **Security Model** section at the bottom for more details on security assessment.

## Quick Start

### Signing

```go
package main

import (
    "crypto"
    "crypto/rand"
    "crypto/rsa"
    "crypto/x509"
    "crypto/x509/pkix"
    "fmt"
    "math/big"
    "time"

    "github.com/isri-pqc/go-xmlsig"
    "github.com/isri-pqc/go-xmlsig/crypto"
    "github.com/beevik/etree"
)

func main() {
    // 1. Generate a key pair (in production, load from HSM or key store)
    sk, _ := rsa.GenerateKey(rand.Reader, 2048)

    template := x509.Certificate{
        SerialNumber: big.NewInt(1),
        Subject:      pkix.Name{CommonName: "Signer"},
        NotBefore:    time.Now().Add(-1 * time.Hour),
        NotAfter:     time.Now().AddDate(1, 0, 0),
    }
    certBytes, _ := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)

    // 2. Prepare crypto modules
    dm := crypto.NewStdXMLDigestModule()
    signerMod, _ := crypto.NewStdXMLSignatureSignerModule(sk, crypto.SHA256)

    // 3. Load the document to sign
    doc := etree.NewDocument()
    doc.ReadFromString(`<Invoice id="inv-001"><Amount>100.00</Amount></Invoice>`)
    doc.Root().CreateAttr("Id", "inv-001")

    // 4. Build and sign (enveloped signature)
    builder := xmlsig.NewXMLSignatureBuilder(dm).
        WithParent(doc.Root(), []string{xmlsig.SignEntireElement}).
        WithCerts([][]byte{certBytes}).
        WithKeyName("invoice-server")

    sig, err := builder.BuildSignature(signerMod)
    if err != nil {
        panic(err)
    }

    // 5. Serialize
    doc.SetRoot(sig)
    signedXML, _ := doc.WriteToString()
    fmt.Println(signedXML)
}
```

### Validating

```go
// Load the signed document
doc := etree.NewDocument()
doc.ReadFromString(signedXML)

// Prepare validation context
vc := xmlsig.NewDefaultValidationContext(
    [][]byte{certBytes}, // trusted certificates
    crypto.NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck(),
    crypto.NewStdXMLDigestModule(),
)

err := vc.Validate(doc.Root())
if err != nil {
    panic(err) // invalid signature
}
fmt.Println("Signature verified successfully")
```

The element passed to `Validate` / `ValidateSig` must carry the signed
document's full namespace context. For wrapper-file shapes where the
signatures rely on namespace declarations made on the wrapper root (the
signatures declare none of their own), pass the wrapper root — a bare
`<ds:Signature>` element cannot reproduce the ancestor-declared context its
digests were computed against and cannot be validated on its own.

## Signature Shapes

### Enveloped

Signature is a child of the signed element. The element signs itself minus the
signature node.

```go
builder.WithParent(doc.Root(), []string{xmlsig.SignEntireElement})
```

### Enveloping

Signature wraps the signed data inside `<Object>` children.

```go
builder.WithObjects([]xmlsig.ObjectEntry{
    {Element: dataElement, IDsToSign: []string{xmlsig.SignEntireElement}},
})
```

### Detached

Signature references external resources by URI or in-memory byte slices.

```go
// External reference with in-memory data
builder.WithExternalRef(xmlsig.ExternalRef{
    URI:  "invoice.xml",
    Data: []byte(`<Invoice>...</Invoice>`),
})

// External reference with URL or file path
builder.WithExternalReferences([]string{
    "https://example.com/document.pdf",
    "/path/to/local/file.xml",
})
```

`ExternalRef` supports three optional fields:

- `Type` / `Id` — emitted as `@Type` / `@Id` on `<ds:Reference>` (omitted when
  empty).
- `Raw: true` — digest the raw bytes of `Data` (identity), without
  canonicalizing even when the data parses as XML. `Raw` references emit no
  `<Transforms>` child.

### Mixed

Combine all three — enveloped parent, enveloped objects, and detached references.

```go
builder.
    WithParent(doc.Root(), []string{xmlsig.SignEntireElement, "child-id"}).
    WithObject(objectElement, []string{xmlsig.SignEntireElement}).
    WithExternalRef(xmlsig.ExternalRef{URI: "ext.xml", Data: payload})
```

### Embedded elements

Embed a caller-built element into the signature and bind it with a reference
that carries no `<Transforms>` child — the shape XAdES uses for
`xades:QualifyingProperties` / `xades:SignedProperties`.

```go
// QP carries only Target (no Id); the reference targets the nested
// SignedProperties element via RefTargetId.
qp := etree.NewElement("xades:QualifyingProperties")
qp.Space = "xades"
qp.CreateAttr("Target", "#S0")
sp := etree.NewElement("xades:SignedProperties")
sp.Space = "xades"
sp.CreateAttr("Id", "S0-SignedProperties")
// ... fill sp (xades:SigningTime, xades:SigningCertificate, ...) ...
qp.AddChild(sp)

builder.WithEmbeddedElement(xmlsig.EmbeddedElement{
    Element:     qp,
    Type:        "http://uri.etsi.org/01903/v1.3.2#SignedProperties",
    RefId:       "S0-SP",
    InObject:    true, // place inside a bare <ds:Object> (no attributes)
    RefTargetId: "S0-SignedProperties",
})
```

- The element is deep-copied into the signature; the caller's tree is not
  mutated.
- The reference digest covers the element (or its `RefTargetId` descendant) at
  its final in-document position, against the in-scope namespace context — the
  same code path the validator uses, so the digest is stable across a
  serialize → re-parse round trip.
- `RefTargetId` set: the reference targets the descendant and the embedded
  element itself needs no `Id`. Unset: the element must carry the builder's Id
  attribute.
- `InObject: true` places elements in a single shared, attribute-free
  `<ds:Object>`; `InObject: false` places them directly under
  `<ds:Signature>`.

### Wrapper root / multi-signature

Place one or more detached signatures under a caller-supplied wrapper root
(e.g. a BDOC `asic:XAdESSignatures` file). The root is a container, not a
signing target; no reference is created for it.

```go
rootDoc := etree.NewDocument()
rootDoc.ReadFromString(wrapperXML) // root declares the in-scope namespaces

builder.WithRoot(rootDoc.Root())
sig, err := builder.BuildSignature(signerMod) // signature appended under the root
```

- Multiple signatures: one builder per signature, each `WithRoot(sameRoot)`;
  they appear in the order their builders run (each builder is single-use —
  `BuildSignature` may be called at most once per builder).
- When the root's in-scope context already binds the DS prefix, the
  `<ds:Signature>` element omits its own `xmlns:ds` declaration.
- `WithRoot` may be combined with `WithParent` only when the parent **is** the
  root (an enveloped signature inside the wrapper). A different parent is
  rejected fail-fast in `BuildSignature`.
- Validation: pass the wrapper root — `vc.Validate(root)` selects the first
  matching signature, `vc.ValidateSig(root, sigId)` selects by Id.

### Timestamped signatures (two-phase)

`BuildSignature` returns the **live** `<ds:Signature>` element; the caller owns
serialization. For timestamped profiles, imprint the TST over the
canonicalized `ds:SignatureValue` before appending the timestamp:

```go
sig, _ := builder.BuildSignature(signerMod)
sv := sig.FindElement("./ds:SignatureValue")
imprint, _ := builder.CanonicalizeElement(sv) // C14N 1.1, in document context
// ... obtain a TST over `imprint` from your TSA, append it (plus OCSP) to an
// xades:UnsignedProperties element under the signature ...
signedXML, _ := rootDoc.WriteToString() // signed regions are byte-stable
```

`CanonicalizeElement` applies the builder's canonicalizer to an element at its
current in-document position — the same code path the validator uses, so the
imprint recomputes identically after a serialize → re-parse round trip.

## API Reference

### Signing

| Method                                   | Purpose                                            |
| ---------------------------------------- | -------------------------------------------------- |
| `NewXMLSignatureBuilder(dm)`             | Create builder with digest module                  |
| `WithIdAttribute(name)`                  | Custom ID attribute name (default: `"Id"`)         |
| `WithPrefix(prefix)`                     | DS namespace prefix (default: `"ds"`)              |
| `WithSignatureId(id)`                    | Explicit `<ds:Signature Id="...">` value           |
| `WithCanonicalizer(c)`                   | C14N algorithm (default: C14N 1.1)                 |
| `WithDigestMethod(algo)`                 | Hash for reference digests (default: SHA-256)      |
| `WithParent(elem, ids)`                  | Enveloped reference target                         |
| `WithObject(elem, ids)`                  | Enveloping `<Object>` entry                        |
| `WithObjects(entries)`                   | Multiple enveloping entries                        |
| `WithExternalRef(ref)`                   | Detached in-memory reference                       |
| `WithExternalReferences(uris)`           | Detached URL/file references                       |
| `WithCerts(ders)`                        | Add X.509 certificates to KeyInfo                  |
| `WithKeyName(name)`                      | Add `<ds:KeyName>` to KeyInfo                      |
| `WithKeyInfo(el)`                        | Replace entire KeyInfo subtree                     |
| `WithUnsignedSignatureProperties(props)` | Add unsigned qualifying properties                       |
| `WithEmbeddedElement(e)`                 | Embed a caller-built element, bound by a no-Transforms reference (XAdES QP→SP) |
| `WithRoot(root)`                         | Place the signature under a caller-supplied wrapper root  |
| `WithSignedPropertiesId(id)`             | Deterministic `Id` for the legacy signed-properties wrapper |
| `WithSignedSignatureProperties(props)`   | **Deprecated** — legacy `ds:SignedProperties` wrapper, not an XAdES mechanism; use `WithEmbeddedElement` |
| `CanonicalizeElement(el)`                | Canonicalize an element at its in-document position (TST imprint) |
| `BuildSignature(signerMod)`              | Build + sign; returns the live `<ds:Signature>` element — the caller serializes |

### Validation

| Method                                       | Purpose                               |
| -------------------------------------------- | ------------------------------------- |
| `NewDefaultValidationContext(certs, vm, dm)` | Create validation context             |
| `WithIdAttribute(name)`                      | Custom ID attribute name              |
| `ResolveExternalRef(fn)`                     | Resolver for detached references      |
| `Validate(el)`                               | Verify the signature found in `el`      |
| `ValidateSig(el, sigId)`                      | Verify the signature with the given `Id` within `el` |

### Constants

| Constant            | Meaning                                           |
| ------------------- | ------------------------------------------------- |
| `SignEntireElement` | Sentinel: sign the entire element (default: `""`) |

## Supported Algorithms

| Category             | Algorithms                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| **Canonicalization** | C14N 1.0, C14N 1.0 (with comments), C14N 1.1, C14N 1.1 (with comments), exclusive C14N 1.0, exclusive C14N 1.0 (with comments) |
| **Signature**        | RSA-SHA256/384/512, ECDSA-SHA256/384/512, ML-DSA-44/65/87 (URIs registered; implementations may need custom modules)           |
| **Digest**           | SHA-256, SHA-384, SHA-512, SHA-224                                                                                             |
| **Transforms**       | Enveloped-signature, exclusive C14N (with optional InclusiveNamespaces)                                                        |

SHA-1 is rejected by default for signature hash algorithms.

## Crypto Agility

Algorithms are decoupled from the library behind three small interfaces in the
`xmlsig/crypto` package:

| Interface                    | Role                                                                              |
| ---------------------------- | --------------------------------------------------------------------------------- |
| `XMLDigestModule`            | Resolves a `DigestMethod` URI to a hash function                                  |
| `XMLSignatureSignerModule`   | Supplies the `SignatureMethod` URI and signs the canonicalized `SignedInfo`       |
| `XMLSignatureVerifierModule` | Validates certificates and verifies signatures, given the URI declared in the doc |

### Standard modules

The `xmlsig/crypto` package ships implementations backed by Go's stdlib `crypto`:

- `NewStdXMLDigestModule()` — SHA-1/224/256/384/512
- `NewStdXMLSignatureSignerModule(privKey, hashAlgo)` — RSA and ECDSA keys
  (`*rsa.PrivateKey`, `*ecdsa.PrivateKey`); rejects SHA-1
- `NewStdXMLStandardCryptoVerifierModuleWithNoRevocationCheck()` — RSA
  PKCS#1 v1.5 and ECDSA verification; checks certificate validity period but
  performs no revocation checks

### Custom modules

To use an HSM/PKCS#11 backend, Ed25519, or post-quantum algorithms
(ML-DSA URIs are already registered in `spec` but require a custom module),
implement the interfaces and pass your module to `BuildSignature` /
`NewDefaultValidationContext`:

```go
type hsmSignerModule struct {
    handle []byte // HSM key handle
}

func (m *hsmSignerModule) GetXMLSignatureAlgorithmID() (spec.XMLSignatureAlgorithmID, error) {
    return spec.RSASHA256SignatureMethod, nil
}

func (m *hsmSignerModule) SignSignedInfo(signedInfo []byte) ([]byte, error) {
    return hsm.Sign(m.handle, signedInfo) // your HSM call
}

builder := xmlsig.NewXMLSignatureBuilder(dm)
// ... configure references ...
sig, err := builder.BuildSignature(&hsmSignerModule{handle: handle})
```

### Security note

During validation, algorithm URIs come from the signed document — i.e. from
untrusted input. The library passes them through to your module unchanged; the
module is the **only** enforcement point for which algorithms are accepted.
A correct implementation pins itself to the algorithm(s) it supports and
returns an error for every other URI it receives.

## Architecture

```
xmlsig/               ← fluent builder + validation (public API)
├── canonicalizers/   ← C14N algorithms
├── crypto/           ← digest, signer, verifier modules
├── etreeutils/       ← namespace helpers (prefix from russellhaering/goxmldsig)
└── spec/             ← XML-DSIG constants, structs, URI registry
```

Import sub-packages only when building custom modules. Most code uses only the
top-level `xmlsig` package.

## Thread Safety

- `XMLSignatureBuilder` — **not** thread-safe. Construct on one goroutine, sign on one.
- `ValidationContext` — safe for concurrent reuse.

## Dependencies

| Dependency                            | Purpose                          |
| ------------------------------------- | -------------------------------- |
| `github.com/beevik/etree`             | XML DOM manipulation             |
| `github.com/lafriks/go-xmldsig/v2`    | Test cross-validation (indirect) |
| `github.com/russellhaering/goxmldsig` | Test cross-validation (indirect) |


## Security model

The behavior documented here was verified by executable PoC tests
(`security_docs_audit_test.go`) against the two wrapping-attack references
cited at the end of this section.

### What the library enforces

- SHA-1 is rejected for both signing and validation; the standard crypto
  module pins RSA/ECDSA to SHA-224/256/384/512.
- The validator accepts only canonicalization transforms plus
  enveloped-signature; any other transform (XSLT, XPath, ...) is a hard
  error — fail closed.
- Unresolvable external references fail validation unless
  `AllowUnresolvedExternalRefs` is explicitly set.
- The certificate used for validation must be byte-identical to one in the
  trust store; KeyInfo is not covered by the signature value, so swapping
  the KeyInfo certificate cannot pass validation.
- The parser (etree / Go stdlib decoder) performs no entity resolution, no
  external-DTD fetching, and no network I/O while parsing.
- The enveloped-signature transform removes only the ds-namespace Signature
  element being validated (matched by Id when present, always
  namespace-checked).

### Position and coverage caveats

XML signature protects element content, not document position. References
identify elements by Id, not by where they sit:

- Whole-wrapper signing — `WithParent(root, []string{xmlsig.SignEntireElement})`
  producing a Reference with `URI=""` — is the safe default: the digest covers
  the entire document minus the Signature, which defeats wrapping (moving the
  signed element into a wrapper element), added-signature, and swap attacks.
  (Verified by test.)
- Sub-element (`#Id`) references alone are position-independent: relocating
  the signed element under the same namespace bindings leaves the digest
  unchanged (a re-binding to a different namespace DOES break it).
  Applications that rely on where an element sits must enforce that the
  element they process is the one they validated.
- `Validate(el)` only selects signatures whose references target `el` — pass
  the wrapper root. If no reference targets `el` and `el` carries no Id,
  validation falls back to the last signature found (dormant for
  whole-wrapper/BDOC documents whose references use `URI=""`). Use
  `ValidateSig` to select a signature explicitly by Id.
- A signature protects only what its references cover: an enveloping
  signature over a `ds:Object` does not cover sibling elements; sibling
  ordering is not protected; KeyInfo and other `ds:Signature` children are
  not bound by the signature value (use `WithSignedSignatureProperties` if
  they must be).

The wrapping-attack classes above are the core of the two source documents
used as the analysis references for this section: McIntosh & Austel,
"XML Signature Element Wrapping Attacks and Countermeasures" (IBM Research
RC23691, 2005),
<https://web.archive.org/web/20160303193057/http://domino.research.ibm.com/library/cyberdig.nsf/papers/73053F26BFE5D1D385257067004CFD80/$File/rc23691.pdf>,
and Peter Gutmann, "Why XML Security is Broken" (2004),
<https://www.cs.auckland.ac.nz/~pgut001/pubs/xmlsec.txt>.

## Acknowledgements

This project is based in large part on [goxmldsig](https://github.com/russellhaering/goxmldsig)
by Russell Haering — a pure Go implementation of XML Digital Signatures, licensed
under Apache-2.0. Much of the code in this repo derives from that project, and
`etreeutils` is a fork of its namespace/tree helpers.

Security and correctness findings were identified with
[deepsec](https://github.com/vercel-labs/deepsec).

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).