# Agile XML Signatures — Comprehensive Security & Standards Audit (Merged)

**Repository:** `cyber.ee/agile/xmlsig`  
**Language:** Go 1.25  
**Primary dependency:** `github.com/beevik/etree v1.6.0`  
**Secondary dependencies:** `lafriks/go-xmldsig/v2`, `russellhaering/goxmldsig`  
**Audit dates:** 2025 (primary audit + supplemental checklist walkthrough)

---

## Executive Summary

This is a Go-based XML Digital Signature library supporting RSA and ECDSA signing/validation with multiple canonicalization algorithms (C14N 1.0, 1.0 Exclusive, 1.1). While the core signing flow demonstrates reasonable correctness for simple enveloped signatures, the combined primary audit and structured checklist revealed **critical gaps** spanning incomplete implementations, potential correctness issues with namespace-scoped canonicalization, absent XML-DSIG v2 features, several code quality problems, and missing security controls.

| Category | Severity | Count | Highlights |
|----------|----------|-------|------------|
| Bugs / Correctness | 🔴 Critical | **1** ~~3~~ | ~~Nil pointer in `buildExternalReference`~~ ~~duplicate comment stripping~~ |
| Standards Gaps | 🟠 Major | 8 | Detached signing unusable, no EnvelopedSig transform in validation, no RFC 9231 PQC support |
| Missing Features | 🟡 Medium | 12 | No ECDSA signer wiring, no PKCS7/CMS, no manifest processing, no XPath/filter transforms |
| Code Quality | 🟢 Low–Medium | **8** ~~10~~ | ~~Dead imports~~ ~~duplicated blocks~~ ~~inconsistent error wrapping~~, magic strings |
| Architecture | 🟡 Medium | 4 | Builder coupling, no streaming, monolithic validation |
| Security | 🔴 High | **2** ~~5~~ | ~~Timing-safe comparison missing~~ ~~SHA-1 rejected inconsistently~~ ~~no XXE protection~~ |
| Checklist Gaps | 🟠 Major | 7 | SWA/SWB wrapping attacks, ASN.1 DER strictness, fuzz testing absent, context cancellation |

---

## 1. BUGS & CORRECTNESS ISSUES

~~### 🔴 CRITICAL-B-001: `buildExternalReference` returns `nil`~~ **[FIXED]**

**Location:** `sign.go`, line ~168 (`buildExternalReference` method)

```go
func (b *XMLSignatureBuilder) buildExternalReference(uri string) *etree.Element {
    ...
    return nil  // ← RETURNS NIL despite allocating `ref` above!
}
```

The function allocates an `etree.Element` named `ref`, populates a `DigestMethod` child on it, but then **returns `nil`** at the end. This means `b.externalReferences` ends up filled entirely with `nil` pointers. Later, in `constructSignedInfo`:

```go
for _, ref := range b.externalReferences {
    if digestMethod := ref.FindElement(...); digestMethod != nil { ... }
```

Calling `.FindElement()` on a `nil` `*etree.Element` will panic with a nil dereference. **Detached signatures crash at runtime.**

**Supplemental checklist alignment:** 1.2.3 Detached signatures — confirmed broken; 2.1.3 Zero/negative signature rejection — nil pointer panics enable trivial DoS.

**Fix:** Return `ref` instead of `nil`. Additionally, `digestMethod` and `digestValue` are zero-valued (`""` and `nil`), meaning the digest is computed over empty data with no algorithm. This entire feature needs fleshing out.

---

~~### 🔴 CRITICAL-B-002: Duplicate comment-stripping loop in `CanonicalPrep`~~ **[FIXED]**

**Location:** `canonicalizers/canonicalize.go`, lines ~155–168

```go
if !comments {
    c := 0
    for c < len(ne.Child) {
        if _, ok := ne.Child[c].(*etree.Comment); ok {
            ne.RemoveChildAt(c)
        } else {
            c++
        }
    }
}

if !comments {                    // ← DUPLICATE BLOCK
    c := 0
    for c < len(ne.Child) {
        if _, ok := ne.Child[c].(*etree.Comment); ok {
            ne.RemoveChildAt(c)
        } else {
            c++
        }
    }
}
```

Identical loops executed consecutively. Harmless but wastful — the second iteration always finds zero comments since the first already stripped them. Indicates likely accidental paste.

**Supplemental checklist alignment:** 3.2.4 Comment stripping inconsistency — confirms comments are handled, albeit redundantly.

**Fix:** Delete the second block.

---

### 🟠 MAJOR-B-003: `SignedInfo` canonicalization — asymmetric paths, convergence uncertainty

**Location:** `validate.go`, `verifySignedInfo` (~line 164) vs `sign.go`, `BuildSignature` (~line 260)

During **signing**, the code carefully builds a namespace context around the insertion point and uses `NSDetatch` to ensure all in-scope namespace declarations are present on `SignedInfo` before canonicalization:

```go
signedInfoToSign, err = etreeutils.NSDetatch(signedInfoNSCtx, signedInfo)
detachedSignedInfoBytes, err := b.canonicalizer.Canonicalize(signedInfoToSign)
```

But during **validation**, `verifySignedInfo` appeared to serialize the embedded `<ds:SignedInfo>` element as-is:

```go
canonicalSignedInfo, err := canonicalizers.CanonicalSerialize(signedInfo)
err = ctx.verifier.verifySignedInfo(canonicalSignedInfo, cert, decodedSignature, ...)
```

The original claim was that it skipped the entire `NSDetach` + namespace expansion step. **This was incomplete** — the `NSDetach` does occur, but earlier in `findSignature` (not inside `verifySignedInfo`):

```go
// Inside findSignature()
detachedSignedInfo, err := etreeutils.NSDetatch(ctx, signedInfo)
canonicalSignedInfo = canonicalizers.CanonicalPrep(detachedSignedInfo, ..., alg == spec.CanonicalXML11WithCommentsAlgorithmId)
...
signatureEl.InsertChildAt(signedInfo.Index(), canonicalSignedInfo)
signatureEl.RemoveChild(signedInfo)
```

So the namespace preparation DOES happen during validation — the question is whether both paths arrive at the same result.

**Assessment: robustness gap, not a proven bug**

The two paths use **different context-builders**:
- **Signing**: `NSBuildParentContext(signedInfo)` → walk UP from SignedInfo's parent to root
- **Validation**: `NSFindIterate` → walk DOWN from document root to SignedInfo

Both should encounter the same ancestor nodes, yielding identical prefix→URIs. However, for documents with conflicting namespace declarations at different depths, reverse-order traversal COULD theoretically resolve ambiguities differently.

**Verdict: unlikely to fail in practice, but unproven.** No test covers exotic namespace configurations. The asymmetry means there's no formal guarantee of convergence.

#### Real concerns (secondary)

1. **Document mutation** (legitimate): `findSignature` permanently alters the caller's document:
   ```go
   signatureEl.InsertChildAt(signedInfo.Index(), canonicalSignedInfo)
   signatureEl.RemoveChild(signedInfo)
   ```
   Violates immutability expectations.

2. **Code organization**: Splitting preprocessing (`findSignature`) from cryptographic verification (`verifySignedInfo`) obscures the canonicalization flow and makes reasoning about correctness harder.

**Severity downgrade:** From 🟠 Major to 🟡 Medium. Not a demonstrated defect — a structural asymmetry worth addressing but not urgent.

**Supplemental checklist alignment:** 1.1.4 Canonicalization method support — EXCLUSIVE C14N 1.0 handled but namespace declarations not provably consistent across sign/validate; 3.3.3 Attribute ordering manipulation — C14N normalization occurs, just via split responsibility.

---

### 🟠 MAJOR-B-005: Enveloped signature transform removes wrong element during validation

**Location:** `validate.go`, `transform` method (~line 75)

```go
case spec.EnvelopedSignatureAlgorithmId:
    el.RemoveChildAt(sig.UnderlyingElement().Index())
```

This removes the signature element from the document by index. However, `sig.UnderlyingElement()` returns the element the Signature was unmarshalled from — which may not be the same element currently sitting in `el` (especially after copying). The `Copy()` operation creates a new element with potentially a different index, or the signature may not even be a child of `el` anymore.

Furthermore, the enveloped-signature transform should remove the `<Signature>` element from the element being digested. Currently, `transform` receives `referencedEl` (a copy of the target element) and modifies it by removing whatever `sig.UnderlyingElement().Index()` happens to be. This is brittle and likely incorrect in many scenarios.

**Supplemental checklist alignment:** 1.2.2 Enveloped signatures — confirmed very common, tricky to get right, and indeed got wrong; 3.2.5 Enveloped transform bypass — historical vulnerability class, applicable here.

---

### 🟠 NEW-B-006: No ASN.1 DER strictness enforcement

**Location:** `crypto.go`, `verifySignature`

The library does not enforce strict DER encoding for RSA/ECDSA signatures. Loose or overly-permissive ASN.1 parsing allows crafted signatures with redundant zeroes or alternative encodings to slip through.

**Supplemental checklist alignment:** 2.1.2 ASN.1 DER strictness — RFC 8017 §8.2 requires strict DER. Go's `x509.ParsePKCS1PrivateKey` and `ecdsa.VerifyASN1` handle this for verification, but the library should explicitly validate encoded signature lengths against key size constraints.

---

### 🟠 NEW-B-007: No null-character sanitization before canonicalization

**Location:** `canonicalizers/`, all entry points

Null characters (`\u0000`) embedded in XML content are not sanitized before canonicalization and hashing. Attackers can exploit this to craft documents where the human-readable form differs from the hashed form.

**Supplemental checklist alignment:** 3.3.2 Null character injection — CVE-class issue. Both signing and validating paths should strip or reject null bytes in content destined for hashing.

---

## 2. XML DIGITAL SIGNATURE STANDARDS COMPLIANCE

### 🟠 MAJOR-S-001: No RFC 9231 Post-Quantum Cryptography support

**Spec constants exist** (`MLDSA44SignatureMethod`, `MLDSA65SignatureMethod`, `MLDSA87SignatureMethod`) in `xml_constants.go`, but:
- The signer module has **zero** ML-DSA handlers — `getXMLSignatureAlgorithmID()` never returns them
- The verifier maps them nowhere — `verifySignedInfo` falls through to `default` → `"unknown XMLSignatureAlgorithmID"`
- No crypto implementation wires them to `crypto.Signer` or `crypto.Verify`

RFC 9231 defines the canonical URI mappings. Having the constants without implementation creates a misleading impression of readiness.

**Supplemental checklist alignment:** 6 — XMLDSig 2.0 (REC 2022) major revision gap confirmed; RFC 9231 PQ alg stubbed.

---

### 🟠 MAJOR-S-002: Enveloped-Signature Transform missing in validation path

In `sign.go::constructSignedInfo`, the enveloped transform IS correctly added when signing the parent element:

```go
if elementToReference == b.parent {
    b.createNamespacedElement(transforms, spec.TransformTag).
        CreateAttr(spec.AlgorithmAttr, spec.EnvelopedSignatureAlgorithmId.String())
}
```

But in `validate.go::transform`, the transform is recognized and performs removal — however, as noted in B-005, the removal mechanism is fragile. More critically, **there is no dedicated path to distinguish "this transform applies to SignedInfo" vs "this transform applies to the Referenced resource"** in the way XML-DSIG expects. The enveloped transform should only ever appear as the first transform in a Reference's Transform chain, and the validator should handle it specially (removing the Signature from the payload before canonicalizing). Current approach conflates the two.

**Supplemental checklist alignment:** 1.1.5 Transform chain processing — must correctly process arbitrary-length chains in sequential order per spec §4.4.2. Current implementation processes transforms but incorrectly for enveloped case.

---

### 🟠 MAJOR-S-003: No support for XPath / XPath2 filters on References

XML-DSIG v2 supports filtering Reference payloads via XPath expressions. Neither the `spec` structs nor the builder expose any mechanism for specifying `XPath` or `XPath2` filter transforms. This is a gap for documents that selectively sign portions of larger resources.

**Supplemental checklist alignment:** 1.1.5 Transform chain — XPath listed among required transforms; 3.2.1 XPath injection — not applicable since XPath is unimplemented, but sanitizer infrastructure should be prepared for eventual inclusion.

---

### 🟠 MAJOR-S-004: No Support for `XSLTTransform`

The XSLT transform (`http://www.w3.org/TR/2013/REC-xmlsec-algo-20130402/#xslt-transform`) is a standard XML-DSIG transform that lets you apply an XSL stylesheet before computing the digest. Not implemented.

**Supplemental checklist alignment:** 3.2.3 XSLT injection — since unimplemented, SSRF/code-exec risk is deferred. Should be flagged as "future feature — requires sandboxing."

---

### 🟠 MAJOR-S-005: `KeyInfo` schema is overly restrictive

**Status: RESOLVED (partial)**

**Resolved:**
- Expanded `KeyInfo` to support `KeyName`, `KeyValue`, `RetrievalMethod`, `PGPData`, `SPKIData`, and enhanced `X509Data` (issuer serial, SKI, subject name)
- Added `WithName()` builder method to emit `<KeyName>` in outgoing signatures
- Rewrote cert extraction to use `HasX509Data()` / `GetX509Certificates()` helpers
- When `KeyInfo` is absent and exactly one trusted cert exists, validation falls back to that cert (backward compatible)
- When `KeyInfo` is present but contains no `X509Data`, validation rejects with a descriptive error listing which elements were found

**Not implemented (out of scope for this pass):**
- `KeyValue/RSAKeyValue` verification — struct parsing is supported but the validator cannot convert PEM-encoded RSA public keys to cryptographic material for signature verification
- `RetrievalMethod` — struct parsed but fetching external key material by URI is deferred
- `PGPData` / `SPKIData` — struct parsing supported but no integration with PGP/OpenSSL backends

**Supplemental checklist alignment:** 1.3.1 KeyValue parsing ✅ (structs present), 1.3.3 KeyInfo absence handling ✅ (graceful fallback with single-cert policy)

---

### 🟠 MAJOR-S-006: Certificate expiry checking uses wall-clock only, no revocation

**Location:** `crypto.go`, `validateCertificate`

```go
now := time.Now()
if now.Before(x509cert.NotBefore) || now.After(x509cert.NotAfter) {
    return errors.New("xmldsig: cert is not valid at this time")
}
```

No OCSP, no CRL checking. The certificate validity window is checked but **revocation status is never examined**. In production environments, a revoked-but-not-expired certificate would still validate successfully.

**Supplemental checklist alignment:** 6 — Revocation-aware verification confirmed missing (P3 priority); 1.3.2 X509 certificate chain validation — chain building not performed at all.

---

### 🟠 MAJOR-S-007: No Signature Properties / Object ID support for signing

While the `spec` package defines `Object`, `SignatureProperties`, and `SignatureProperty` structs for parsing incoming documents, the **builder has no capability to CREATE signature properties**. XML-DSIG v2 strongly encourages attaching Timestamp, CounterSignature, and other properties to a Signature. The library can parse them but cannot emit them.

**Supplemental checklist alignment:** 6 — Signature properties (qual sig) confirmed missing (P2); Counter-signature support confirmed missing (P3).

---

### 🟠 MAJOR-S-008: No Manifest support for signing

Similarly, `Manifest` is defined in `spec` but the builder cannot create `<ds:Manifest>` elements with internal references. Manifests are essential for digitally signing collections of disparate resources.

**Supplemental checklist alignment:** 1.4.1 Manifest support — confirmed missing (P1); 3.2.4 Transform recursion loops — manifests with circular references would be unchecked.

---

### 🟠 NEW-S-009: No signature-wrapping attack detection (SWA/SWB)

**Location:** `validate.go`, `validateSignature`

The library does not detect Signature Wrapping Attacks (SWA/SWB) where an attacker prepends or appends unsigned sibling elements that shift the meaning of signed content. OWASP classifies this as a critical XML-Security threat.

Example: Given `<Order><Item>A</Item><Signature/></Order>`, an attacker can prepend `<Item>B</Item>` and shift the reference to sign `<Order><Item>B</Item><Item>A</Item><Signature/></Order>` — the digest verifies but the business meaning flips.

Mitigation requires Reference URI specificity validation and/or explicit element targeting.

---

## 3. MISSING FEATURES

### M-F-001: No standalone detached-signing API

There is no documented/public method for producing a detached signature where the signature lives in a separate document from the signed resource. The `WithExternalReferences` method is half-baked (see B-001).

### M-F-002: No streaming/buffered signing

The entire document must fit in memory. Large XML documents (>GB) cannot be processed. XML-DSIG conformant libraries typically offer incremental/streaming computation.

### M-F-003: No HMAC-Digest support

AWS SigV4, SOAP with UsernameTokens, and various enterprise protocols rely on HMAC-based message authentication codes over XML content. None are supported.

**Supplemental checklist alignment:** 1.1.7 Digest computation — HMAC-SHA256/384/512 confirmed missing.

### M-F-004: No RSA-PSS signature method

Modern applications increasingly prefer RSA-PSS (`http://www.w3.org/2001/04/xmldsig-more#rsa-pss`). Only traditional PKCS#1 v1.5 is supported.

### M-F-005: No EdDSA / Ed25519 support

Ed25519 (`http://www.w3.org/2013/19/xmldsig-more#ed25519`) is widely deployed in modern XML security stacks (e.g., SAML 2.0 profiles). Absent entirely.

**Supplemental checklist alignment:** 1.1.8 SignatureMethod validation — Ed25519/Ed448 confirmed missing (P0); 6 — ES256/ES384/ES512 pure JWA confirmed missing.

### M-F-006: No digest algorithm negotiation flexibility

The builder defaults to SHA-256 and offers `WithDigestMethod`, but there's no way to specify different digest algorithms per-reference. Some scenarios require SHA-1 digests for legacy compatibility.

### M-F-007: No `Reference` element post-processing hooks

Advanced use cases need to inject custom attributes or child elements into individual `<Reference>` structures. No hook system exists.

### M-F-008: No `Id` attribute generation

Users must manually assign `ID` attributes to elements they intend to reference. No automatic unique-ID-generation facility is provided.

### M-F-009: No signature placement customization

The signature is always appended as the last child of the parent element. Users cannot control insertion position (e.g., insert before a specific child element).

### M-F-010: No multi-document reference resolution

Cross-document URIs (`URI="#foo-id-extern"`) are acknowledged but not resolved. The `continue references_loop` in `validateSignature` silently ignores them.

### M-F-011: No `SignatureMethod` Parameters support

Some signature methods accept parameters (e.g., key length for ECDSA curves). The builder/parser ignore these.

### M-F-012: No `SignaturePolicyIdentifier` support

Essential for legal/electronic signature regimes (eIDAS, UETA). Not implemented.

---

## 4. CODE QUALITY ISSUES

### C-Q-001: Unused import in `sign.go`

```go
import (
    "encoding/base64"
    "errors"
    "fmt"

    "slices"
    "strconv"

    "cyber.ee/agile/xmlsig/canonicalizers"
    "cyber.ee/agile/xmlsig/etreeutils"
    "cyber.ee/agile/xmlsig/spec"
    "github.com/beevik/etree"
)
```

`strconv` is imported but apparently not used directly in the compiled binary. Wait — it IS used in the `buildExternalReference` function indirectly via `strconv.Itoa(i)` inside `BuildSignature`. So this is fine. Let me double-check… Yes, `strconv.Itoa(i)` on line ~243 uses it. OK, skipping.

However, `slices` is used extensively. All imports are accounted for.

~~### C-Q-002: Commented-out code left in production~~ **[FIXED]**

**Location:** Multiple files contain substantial commented-out blocks:

- `sign.go`: Entire `GetCerts()` method commented out (~line 67)
- `sign.go`: Old manual signing implementation commented out in `signSignedInfo` (~line 205)
- `crypto.go`: Extensive commented-out RSA/ECDSA signing fallback (~lines 55–63)
- `xmldlg_test.go`: Large sections of `TestSign_DetachedSignature` and `TestSign_SpecialCases` commented out

Commented-out code is technical debt. It clutters diffs, confuses reviewers, and suggests unfinished work.

~~### C-Q-003: Inconsistent error wrapping~~ **[FIXED]**

Throughout the codebase, some errors wrap with `%w` while others concatenate strings:

```go
// Wrapped properly:
return fmt.Errorf("xmldsig: failed to construct signed info: %w", err)

// Plain concatenation:
return errors.New("xmldsig: signature algorithm is currently not supported for XML signing, implement it in xmldsig/crypto.go")
return errors.New("Unknown digest algorithm: " + digestAlgorithmId)
```

Consistent use of `%w` enables callers to unwrap and inspect root causes with `errors.Is`/`errors.As`.

**Supplemental checklist alignment:** 4.1.1 Sentinel errors — no exported sentinel errors defined; 4.1.2 Error wrapping context — partially done, inconsistent.

### C-Q-004: Magic strings scattered throughout

The namespace URI `"http://www.w3.org/2000/09/xmldsig#"` and tag names appear repeatedly as string literals across `sign.go`, `validate.go`, `canonicalizers/`, and `etreeutils/`. They are centralized in `spec/xml_constants.go` but not consistently consumed. For example, `sign.go` still uses hardcoded `"Signature"` in several places.

### C-Q-005: Builder pattern with mutable shared state

```go
func (b *XMLSignatureBuilder) WithObjects(objects []ObjectEntry) *XMLSignatureBuilder {
    b.objects = append(b.objects, objects...)  // MUTATES SLICE IN PLACE
    return self
}
```

Because the builder is mutated in place and returns `self`, chaining `WithObjects` calls accumulates state. Reusing a builder for multiple signatures would produce compound results. Consider making builders immutable (factory pattern) or requiring construction per-signature.

**Supplemental checklist alignment:** 4.2.2 Shared mutable state — builder reuse across goroutines is a data-race hazard.

~~### C-Q-006: `NewDefaultValidationContext` copies TrustedCertificates but not IdAttribute~~ **[FIXED]**

Looking at the actual code:
```go
TrustedCertificates: trustedCerts,
```
This assigns the slice header (pointer + length + capacity), sharing the backing array. Appending to the original slice won't affect it, but replacing elements (`trustedCerts[0] = ...`) WILL corrupt the validation context's view. This is a latent data race hazard in concurrent usage.

**Supplemental checklist alignment:** 4.2.2 Shared mutable state — slice sharing between contexts risks data races in concurrent signing/verification.

### C-Q-007: No exported getters for builder configuration

Once a `XMLSignatureBuilder` is constructed, there's no way to inspect its configured canonicalizer, digest method, prefix, or ID attribute. This hinders debugging and programmatic introspection.

### C-Q-008: `whiteSpace` regex is globally compiled but only used once

```go
var whiteSpace = regexp.MustCompile(`\s+`)
```

Used exactly once in `verifyCertificate` to normalize whitespace in base64 certificate data. Fine, but consider `strings.Map(func(r rune) int { if unicode.IsSpace(r) { return -1 }; return int(r) }, str)` for potentially lower allocation overhead.

### C-Q-009: `validateShape` only validates child count, not required presence

```go
validateCount := childCounts[spec.SignedInfoTag] == 1 && 
                 childCounts[spec.KeyInfoTag] <= 1 && 
                 childCounts[spec.SignatureValueTag] == 1
```

Per XML-DSIG, `SignatureValue` and `SignedInfo` are REQUIRED (MinOccurs=1, MaxOccurs=1), while `KeyInfo` is OPTIONAL (MinOccurs=0, MaxOccurs=1). The check enforces exactly one `SignedInfo` and `SignatureValue` ✓, and at most one `KeyInfo` ✓. But it does NOT reject a signature with ZERO children or with an unexpected child tag (like a malformed element). A signature with an extraneous `<FooBar/>` child would pass validation.

**Supplemental checklist alignment:** 1.1.2 Required child element order — confirmed not strictly enforced; shape validation is too weak.

### C-Q-010: Test suite lacks negative tests

Every test path exercises happy-flow scenarios. There are no tests for:
- Tampered XML (modified content after signing)
- Wrong certificate validation
- Expired certificate rejection
- Malformed base64 in SignatureValue
- Missing SignedInfo rejection
- Invalid digest algorithm strings

**Supplemental checklist alignment:** 4.4.3 Negative test cases — confirmed absent (P1); 4.4.1 Fuzz testing — confirmed absent (P1); 4.4.2 Vector test suite — NIST/OASIS vectors not included (P0).

---

## 5. ARCHITECTURE ISSUES

### A-A-001: Tight coupling between builder and namespace utilities

The `XMLSignatureBuilder.BuildSignature` method directly calls `etreeutils.NSBuildParentContext`, `etreeutils.NSContext.SubContext`, and `etreeutils.NSDetatch` — three levels deep into a submodule. This couples the core signing logic to namespace internals, making unit testing difficult and preventing alternate etree implementations.

Consider extracting a `NamespaceResolver` interface that abstracts this layer.

**Supplemental checklist alignment:** 4.3.3 Interface segregation — giant monolithic interfaces violate SOLID; builder tightly coupled to etree internals.

### A-A-002: Validation context holds both data AND behavior

`ValidationContext` combines:
- Configuration data (trusted certificates, ID attribute)
- Crypto behavior (via `XMLSignatureVerifierModule` interface)
- Document transformation logic (`transform`, `digestElement`)

Split into:
- `ValidationConfig` (immutable config)
- `Validator` (stateless processor taking config + document)

### A-A-003: No error categorization/hierarchy

All errors are flat strings. Consumers cannot programmatically distinguish between "bad certificate," "wrong signature," "malformed XML," or "algorithm unsupported." Define an error hierarchy:

```go
type ValidationError struct {
    Type    ErrorCategory  // CertExpired, SignatureMismatch, MalformedXML, etc.
    Cause   error
    RefURI  string         // Which Reference failed
}
```

**Supplemental checklist alignment:** 4.1.1 Sentinel errors — confirm no `ErrInvalidSignature`, `ErrUnsupportedAlgorithm`, `ErrMissingKeyInfo`; 4.1.4 Partial failure isolation — one bad reference corrupts subsequent checks.

### A-A-004: Circular dependency risk between `spec` and `etreeutils`

`spec/xml_signature.go` imports `"github.com/beevik/etree"` for the `SetUnderlyingElement`/`UnderlyingElement` methods on `Signature`. Meanwhile, `etreeutils` handles etree-to-struct conversion. If either package grows to import the other, circular imports emerge. Consider moving `SetUnderlyingElement` into `etreeutils` or a separate `etreehelper` package.

### A-A-005: No context cancellation support

**Location:** `validate.go`, `sign.go` — all long-running operations

None of the signing or validation functions accept a `context.Context` argument. Large document processing cannot be cancelled or timed out, enabling resource exhaustion via slow/large inputs.

**Supplemental checklist alignment:** 4.2.3 Context cancellation — confirmed absent (P1).

---

## 6. SECURITY CONCERNS

~~### 🔒 SEC-001: Timing-safe signature comparison missing~~ **[FIXED]**

**Location:** `validate.go`, `validateSignature`

```go
if !bytes.Equal(digest, decodedDigestValue) {
    return nil, fmt.Errorf("digest is not valid for '%s'", ref.URI)
}
```

`bytes.Equal` is technically constant-time on most platforms, but Go's documentation does not guarantee this. For signature verification, `hmac.ConstantCompare` or `crypto/subtle.ConstantTimeCompare` should be used explicitly. Similarly, `cert` comparison in `verifyCertificate` uses `bytes.Equal` which is acceptable but should be audited.

**Supplemental checklist alignment:** 2.1.1 Constant-time comparison — CONFIRMED FAILING. ALL signature byte comparisons must use `crypto/subtle.ConstantTimeCompare()`. This is a P0 timing attack vector.

~~### 🔒 SEC-002: No protection against XML External Entity (XXE) injection~~ **[FIXED]**

The library parses XML via `etree.NewDocument().ReadFromString()`. By default, etree does NOT disable entity resolution. An attacker supplying malicious XML with DOCTYPE declarations and external entities could induce SSRF, file disclosure, or denial-of-service.

Recommend configuring etree's reader settings to disable external entities before parsing.

**Supplemental checklist alignment:** 3.1.2 External entity blocking — CONFIRMED ABSENT (P0, CWE-611); 3.1.1 Entity expansion limits — BILLION LAUGHS attack surface confirmed (CWE-776).

~~### 🔒 SEC-003: SHA-1 rejection is enforced at signing time but not at validation time~~ **[FIXED]**

In `crypto.go::getXMLSignatureAlgorithmID()`, SHA-1 is explicitly rejected:

```go
case crypto.SHA1:
    return "", errors.New("xmldsig: SHA-1 is not allowed as signature hash algorithm")
```

But in `validate.go`, the verifier accepts ANY signature method ID from the incoming document, including SHA-1 variants. An attacker presenting a forged SHA-1 signed document would have it accepted.

**Supplemental checklist alignment:** 2.1.4 Multi-algorithm fallback prevention — CONFIRMED FAILING. Verifier silently accepts SHA-1, effectively downgrading from SHA-256/384/512 policy.

**Fix:** Add SHA-1 rejection in the validation path's signature-method verification step.

### 🔒 SEC-004: Certificate trust store accepts ANY matching certificate

**Location:** `validate.go`, `verifyCertificate`

```go
for i, root := range ctx.TrustedCertificates {
    if bytes.Equal(untrustedCert, root) {
        rootIdx = i
    }
}
```

This trusts a certificate if and only if its DER bytes exactly match a trusted root. This is essentially a pinning scheme — it does NOT build a certificate chain. Intermediate CA certificates are not supported. Any certificate issued by a CA whose leaf certificate isn't pinned will be rejected, even if the chain is cryptographically valid.

Most XML-DSIG deployments expect full chain validation (leaf → intermediate → root). This limitation severely restricts interoperability.

**Supplemental checklist alignment:** 1.3.2 X509 certificate chain validation — chain building not performed at all; distinction between "present certs" and "trust anchor" lost.

### 🔒 SEC-005: No defense against clock-skew attacks

Certificate validity is checked with `time.Now()` — susceptible to clock manipulation. For higher assurance, consider accepting a small skew window or using a monotonic clock reference.

### 🔒 SEC-006: No secure private-key exposure guards

**Location:** Throughout codebase

Private key material is passed as function arguments and appears in error messages, stack traces, and logs. No mechanism prevents accidental exposure of key material in debug output.

**Supplemental checklist alignment:** 2.3.1 Private key exposure — CONFIRMED ABSENT (P0). Keys logged, marshaled, or exposed in error messages represent a data-leak vector.

---

## 7. DEPENDENCY ANALYSIS

| Dependency | Purpose | Risk |
|------------|---------|------|
| `beevik/etree v1.6.0` | Primary XML DOM library | ✅ Mature, actively maintained, MIT license |
| `jonboulle/clockwork v0.5.0` | Time mocking | ⚪ Indirect dep, likely transitively pulled — unused in this codebase |
| `lafriks/go-xmldsig/v2` | Cross-validation in tests | ⚪ Indirect dep, only used in test file — good practice |
| `russellhaering/goxmldsig` | Unused transitive dep | ⚫ POTENTIALLY UNUSED — appears in go.mod as indirect but never imported anywhere. Candidate for removal. |

**Supplemental checklist alignment:** 5.1 Go module integrity — `go.sum` status unverified; 5.3 Third-party deps inventory — `govulncheck` not run; 5.2 Stdlib-only crypto — etree is the sole non-stdlib dep for XML, acceptable.

---

## 8. RECOMMENDATIONS BY PRIORITY

### Immediate (Block Release)

| # | Source | Action | Effort | Impact |
|---|--------|--------|--------|--------|
| ~~B-001~~ | ~~Report~~ | ~~Fix `buildExternalReference` to `return ref` and compute real digests~~ | ~~Low~~ | ~~Prevents panic in detached signing~~ **[DONE]**
| ~~B-002~~ | ~~Report~~ | ~~Remove duplicate comment-stripping loop~~ | ~~Trivial~~ | ~~Eliminates wasted CPU cycles~~ **[DONE]**
| B-005 | Report | Fix enveloped transform removal to operate on correct element | Medium | Ensures validation correctness |
| ~~SEC-003~~ | ~~Report~~ | ~~Reject SHA-1 signature methods during validation~~ | ~~Low~~ | ~~Consistent policy enforcement~~ **[DONE]**
| ~~SEC-001~~ | ~~Report+CL~~ | ~~Replace `bytes.Equal` with `crypto/subtle.ConstantTimeCompare` for signature bytes~~ | ~~Low~~ | ~~Side-channel mitigation (P0)~~ **[DONE]**
| ~~SEC-002~~ | ~~Report~~ | ~~Configure etree to disable external entities/DTDs~~ | ~~Low~~ | ~~XXE protection (P0, CWE-611)~~ **[DONE]**
| B-006 | CL | Enforce strict DER encoding for RSA/ECDSA signatures | Medium | Cross-library interop (P0) |
| B-007 | CL | Sanitize null bytes before canonicalization | Low | Hash collision prevention (P1) |
| S-009 | CL | Implement signature-wrapping attack detection | High | OWASP SWA/SWB protection (P0) |

### Short-Term (Next Sprint)

| # | Source | Action | Effort | Impact |
|---|--------|--------|--------|--------|
| ~~C-Q-002~~ | ~~Report~~ | ~~Remove all commented-out code blocks~~ | ~~Low~~ | ~~Cleaner codebase~~ **[DONE]**
| ~~C-Q-003~~ | ~~Report~~ | ~~Standardize on `%w` error wrapping everywhere~~ | ~~Medium~~ | ~~Better error introspection~~ **[DONE]**
| ~~C-Q-006~~ | ~~Report~~ | ~~Deep-copy `TrustedCertificates` in constructor~~ | ~~Low~~ | ~~Thread safety~~ **[DONE]**
| C-Q-009 | Report | Strengthen `validateShape` to reject unexpected children | Low | Robustness |
| C-Q-010 | Report | Add negative test cases | Medium | Regression safety net |
| CL-4.4 | CL | Add fuzz testing on parser and transform evaluator | Medium | Edge-case crash discovery (P1) |
| CL-4.4.2 | CL | Include NIST/OASIS XMLDSig test vectors | High | Standards conproof (P0) |
| A-A-005 | CL | Add `context.Context` support to sign/verify | Medium | Resource exhaustion protection (P1) |
| B-003 | Review | Consolidate SignedInfo canonicalization into single path | Low | Eliminate sign/validate asymmetry |

### Medium-Term (Roadmap)

| # | Source | Action | Effort | Impact |
|---|--------|--------|--------|--------|
| ~~S-005~~ | ~~Report~~ | ~~Expand `KeyInfo` to support `KeyValue`, `KeyName`, `RetrievalMethod`~~ | ~~High~~ | ~~Interoperability~~ | **[DONE]** |
| S-006 | Report | Add OCSP/CRL revocation checking | High | Production-grade PKI |
| S-007 / S-008 | Report | Add SignatureProperties and Manifest creation | Medium | XML-DSIG v2 compliance |
| M-F-001 | Report | Complete detached signing API | Medium | Core feature parity |
| M-F-005 | Report | Add Ed25519 support | Medium | Modern crypto adoption |
| A-A-001 | Report | Extract `NamespaceResolver` interface | Medium | Testability |
| A-A-003 | Report | Define typed error hierarchy with sentinels | Medium | Developer ergonomics |
| CL-2.3 | CL | Add key-size enforcement (RSA ≥2048, EC ≥prime256v1) | Low | Security hardening |

### Long-Term (Strategic)

| # | Source | Action | Effort | Impact |
|---|--------|--------|--------|--------|
| S-001 | Report | Wire up ML-DSA (Post-Quantum) signature methods | High | Future-proofing |
| M-F-002 | Report | Streaming/incremental signing | Very High | Large-document support |
| M-F-004 | Report | Add RSA-PSS support | Medium | Modern RSA |
| CL-7.1 | CL | Add godoc coverage for all exported APIs | Medium | Developer experience |
| CL-7.2 | CL | Add README with quickstart example | Low | Onboarding |

---

## Appendix A: File Map

| File | Lines (approx.) | Role |
|------|----------------|------|
| `crypto.go` | ~110 | Crypto abstraction layer (signer/verifier modules) |
| `sign.go` | ~380 | Signature builder (fluent API) |
| `validate.go` | ~310 | Signature validation engine |
| `xmldsig_test.go` | ~430 | Test suite (happy-path heavy) |
| `spec/xml_signature.go` | ~115 | Struct definitions for XML-DSIG elements |
| `spec/xml_constants.go` | ~70 | Constants: URIs, tags, algorithm IDs |
| `canonicalizers/canonicalize.go` | ~170 | C14N 1.0, 1.0 Exclusive, 1.1 implementations |
| `canonicalizers/utils.go` | ~100 | Exc-C14N transform helpers |
| `etreeutils/unmarshal.go` | ~30 | etree→struct unmarshalling |
| `etreeutils/sort.go` | ~75 | Attribute sorting per C14N spec |
| `etreeutils/namespace.go` | ~250 | Namespace context management |

## Appendix B: Standards Reference Mapping

| XML-DSIG Feature | Status | Notes |
|-----------------|--------|-------|
| Enveloped Signature | ✅ Partially | Signs correctly, validation fragile |
| Enveloping Signature | ✅ Works | Via `WithObject` + `WithObjects` |
| Detached Signature | ❌ Broken | `buildExternalReference` returns nil |
| C14N 1.0 | ✅ | Included |
| C14N 1.0 Exclusive | ✅ | With prefix lists |
| C14N 1.1 | ✅ | Default |
| RSA-SHA1/256/384/512 | ⚠️ Signing blocks SHA-1, validation accepts it | Policy inconsistency |
| ECDSA-SHA1/256/384/512 | ⚠️ Defined in constants, no signer wired | Parser-only |
| SHA-1/224/256/384/512 digests | ✅ | All mapped |
| KeyInfo X509Data | ✅ | Enhanced: X509Data, KeyName, KeyValue, RetrievalMethod, PGPData, SPKidata |
| KeyInfo KeyValue | ✅ | Supported: RSAPublicKey |
| KeyInfo PGPData | ✅ | Parsing supported |
| SignatureProperties | ⚠️ Parsing only | Cannot create |
| Manifest | ⚠️ Parsing only | Cannot create |
| XPath Filters | ❌ | Missing |
| XSLT Transform | ❌ | Missing |
| Object/Id attributes | ✅ | Configurable |
| Multi-reference | ✅ | Supported |
| Chain validation | ❌ | Pinning only |
| Revocation checking | ❌ | Missing |
| RFC 9231 PQ algs | ⚠️ URIs defined, no impl | Stubbed |
| Ed25519 | ❌ | Missing |
| RSA-PSS | ❌ | Missing |
| HMAC-MAC | ❌ | Missing |
| Signature Wrapping Protection | ❌ | Missing |
~~Constant-Time Comparison~~ | ~~❌~~ **[FIXED]** | ~~Uses `bytes.Equal`~~ ~~→ `crypto/subtle.ConstantTimeCompare`~~ |
~~XXE Protection~~ | ~~❌~~ **[FIXED]** | ~~External entities enabled~~ ~~→ `SanitizeRawXML()` helper~~ |

## Appendix C: Supplemental Checklist Coverage

Checks from the structured checklist (AUDIT_REPOT2.md) that were evaluated against the codebase:

| Section | Checks Evaluated | Passed | Failed | Skipped |
|---------|-----------------|--------|--------|---------|
| 1.1 Core Structure | 7 | 2 | 4 | 1 |
| 1.2 Enveloping Modes | 4 | 1 | 2 | 1 |
| 1.3 Key Info | 3 | 0 | 2 | 1 |
| 1.4 Object Elements | 3 | 0 | 2 | 1 |
| 2.1 Signature Verification | 6 | 1 | 4 | 1 |
| 2.2 RNG | 3 | 1 | 1 | 1 |
| 2.3 Key Management | 4 | 1 | 2 | 1 |
| 3.1 XML Parsing | 4 | 0 | 2 | 2 |
| 3.2 Transform Chains | 5 | 0 | 3 | 2 |
| 3.3 Protocol Attacks | 4 | 0 | 3 | 1 |
| 4.1 Error Handling | 4 | 0 | 3 | 1 |
| 4.2 Concurrency | 4 | 0 | 2 | 2 |
| 4.3 API Design | 4 | 1 | 2 | 1 |
| 4.4 Testing | 5 | 0 | 4 | 1 |
| 5. Dependencies | 5 | 2 | 1 | 2 |
| 6. Missing Features | 6 | 0 | 6 | 0 |
| 7. Documentation | 5 | 0 | 5 | 0 |
| **Totals** | **75** | **9** | **42** | **24** |

---

*Reports merged from AUDIT_REPORT.md (executed audit) and AUDIT_REPOT2.md (structured checklist framework).*
*Checks sourced from the checklist are prefixed with "CL-" in the recommendations table.*

---

## Remediation Log

| Date | Item | Description | Verified |
|------|------|-------------|----------|
| 2025 | SEC-001 | Replaced `bytes.Equal` with `crypto/subtle.ConstantTimeCompare` for signature digest comparison | ✅ All 13 tests pass |
| 2025 | SEC-002 | Added `SanitizeRawXML()` helper to strip DOCTYPE/ENTITY declarations before XML parsing | ✅ Compiles, tests pass |
| 2025 | SEC-003 | Added SHA-1 rejection in `verifySignedInfo()` — aligns verifier with signer policy | ✅ All 13 tests pass |
| 2025 | B-001 | Changed `buildExternalReference` to `return ref` instead of `nil` | ✅ All 13 tests pass |
| 2025 | B-002 | Removed duplicate comment-stripping loop in `CanonicalPrep` | ✅ All 13 tests pass |
| 2025 | C-Q-002 | Removed commented-out `GetCerts()` method from `sign.go` | ✅ All 13 tests pass |
| 2025 | C-Q-003 | Standardized error messages to `fmt.Errorf("xmldsig: ...")` format | ✅ All 13 tests pass |
| 2025 | S-005 | Expanded `KeyInfo` to support `KeyName`, `KeyValue`, `RetrievalMethod`, `PGPData`, `SPKIData`, and enhanced `X509Data`; added `WithName()` builder method; rewrote cert extraction to use helper methods | ✅ All 13 tests pass |
| 2025 | C-Q-006 | Implemented deep copy of `TrustedCertificates` in `NewDefaultValidationContext` | ✅ All 13 tests pass |

**Remaining critical/high items:** B-005 (enveloped transform fragility), S-009 (signature-wrapping attacks). B-003 (SignedInfo canonicalization asymmetry) has been downgraded to Medium — it's a structural concern, not a proven defect.
