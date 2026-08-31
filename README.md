# xmlsig

Fluent, crypto-agile XML Digital Signature (XML-DSIG) library for Go.

Creates and validates enveloped, enveloping, and detached signatures per
W3C REC-xmlsignature-20020212 (DSIG v1.1) with partial DSIG R2 support.

## Security Notice

This library has not been audited for security vulnerabilities. It should
not be used blindly in production: review the code, validate its behavior
against your threat model, and test with your own use cases before relying
on it for production signing or validation.

## Acknowledgements

This project is based in large part on [goxmldsig](https://github.com/russellhaering/goxmldsig)
by Russell Haering — a pure Go implementation of XML Digital Signatures, licensed
under Apache-2.0. Much of the code in this repo derives from that project, and
`etreeutils` is a fork of its namespace/tree helpers.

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

    "github.com/isri-pqc/xmlsig"
    "github.com/isri-pqc/xmlsig/crypto"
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

### Mixed

Combine all three — enveloped parent, enveloped objects, and detached references.

```go
builder.
    WithParent(doc.Root(), []string{xmlsig.SignEntireElement, "child-id"}).
    WithObject(objectElement, []string{xmlsig.SignEntireElement}).
    WithExternalRef(xmlsig.ExternalRef{URI: "ext.xml", Data: payload})
```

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
| `WithUnsignedSignatureProperties(props)` | Add unsigned qualifying properties                 |
| `WithSignedSignatureProperties(props)`   | Add signed qualifying properties (EIDAS/QSCD)      |
| `BuildSignature(signerMod)`              | Serialize + sign, returns `<ds:Signature>` element |

### Validation

| Method                                       | Purpose                               |
| -------------------------------------------- | ------------------------------------- |
| `NewDefaultValidationContext(certs, vm, dm)` | Create validation context             |
| `WithIdAttribute(name)`                      | Custom ID attribute name              |
| `ResolveExternalRef(fn)`                     | Resolver for detached references      |
| `Validate(el)`                               | Verify enveloped signature on element |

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

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
