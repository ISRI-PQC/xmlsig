# Audit — XML-DSIG Library Gap Analysis

**Date:** 2026-07-28
**Scope:** `cyber.ee/agile/xmlsig` — signing, validation, canonicalization, crypto abstractions

---

## Missing Features

### F1 — No certificate chain / revocation validation
`crypto/std_crypto.go:127-139`

`ValidateCertificate` checks only the validity dates (`NotBefore` / `NotAfter`). No CRL, OCSP, or chain building. A certificate signed by an untrusted CA will be accepted as long as it happens to match one in the trusted store by byte coincidence.

### F2 — No enveloping signature validation
`validate.go:findSignature`

The builder supports enveloping signatures (`WithObjects` with no parent), but `findSignature` only traverses *children* looking for `<Signature>`. When `<Signature>` IS the root element, it is never found. Signing works; validation does not.

### F3 — No Manifest support
`spec/xml_signature.go:176-180`

The spec structs define `Manifest` and `Object.Manifest`, but the builder has no API for creating Manifests (grouped references with `URIs` pointing to other Objects). This is a standard XML-DSIG feature.

### F4 — SHA-1 declared but blocked; inconsistent for reading
`spec/xml_constants.go:62`, `crypto/std_crypto.go:81-82`

SHA-1 signature methods are declared as constants but blocked during signing. The validation path also rejects them (`std_crypto.go:150-152`). The constants should either be removed or the library should support *reading* (but not creating) SHA-1 signatures for interoperability.

### F5 — Post-quantum URIs declared without implementations
`spec/xml_constants.go:74-76`

ML-DSA-44/65/87 URIs are registered but `std_crypto.go` has no implementations. They resolve to `ErrUnknownSignatureAlgorithm`.

### F6 — No XAdES / qualifying-signature helper methods
`signature_builder.go:WithSignedSignatureProperties`

The raw builder method exists, but there are no convenience helpers for common XAdES claims: `SigningTime`, `SigningCertificate` (certificate digest), `SigPolicyId`. Users must construct raw etree elements manually.

### F7 — No multi-signature support
`validate.go:findSignature:526-644`

The search stops at the first `<Signature>` referencing the top-level element. The fallback (`sig == nil ? lsig`) picks the last found signature, which is a heuristic that can select the wrong one. Documents with two signers are not supported.

### F8 — No HSM / PKCS#11 integration helpers
While `crypto.Signer` is accepted by `NewStdXMLSignatureSignerModule`, there are no helpers for common HSM patterns (slot selection, PIN handling, PKCS#11 wrapping).

---

## Bugs & Correctness Issues

### B1 — SignedProperties namespace enrichment test gap
`sign.go:96-167`, `validate.go:388-389`

The signing path enriches SignedProperties with ancestor namespaces and the validation path mirrors it. These two code paths must stay in sync for every canonicalizer variant. **Only C14N 1.1 is tested** (`xmldsig_test.go:1139+`). C14N 1.0 (inclusive) with SignedProperties has no test and could silently produce digest mismatches.

### B2 — External reference transform chain: last-wins
`sign.go:564-615`, `validate.go:215-266`

The `applyTransformChain` / `transform` methods loop over transforms but the `switch` falls through without `break`. For a chain like `[enveloped-signature, c14n-1.1]` the last canonicalizer wins, which is correct here. But if someone adds a second canonicalizer transform (legal per spec), only the last one is applied.

### B3 — Detached signature round-trip is impossible
`xmldsig_test.go:63`

The comment says "round-trip validation is intentionally omitted here because NewDefaultValidationContext cannot resolve external in-memory references." The builder signs data using a URI, but the `ValidationContext` has no way to know which in-memory payload maps to that URI. Users must manually wire a `ResolveExternalRef` callback — the library doesn't store the mapping.

### B4 — `findSignature` fallback picks the wrong signature
`validate.go:634-638`

When no signature references the top-level element (e.g., no `Id` attribute on root), the fallback to `lsig` picks the last found signature. In a multi-signature document this selects the wrong one.

---

## Code Quality Issues

### Q1 — Dead commented-out code
`validate.go:392-416`

A large block of commented-out namespace context building should be removed.

### Q2 — Dev dependencies in main `go.mod`
`go.mod:7-8`

`lafriks/go-xmldsig/v2` and `russellhaering/goxmldsig` are only imported in `_test.go`. They should be cleaned out of the main dependency graph (`go mod tidy`).

### Q3 — Inconsistent error wrapping
Some errors use `errors.New` without context (`validate.go:93,98`), while others use `fmt.Errorf`. A consistent `errgroup`-style or `fmt.Errorf("…: %w", err)` approach would improve debugging.

### Q4 — Builder does not document reuse / reset behavior
The docs state the builder is not thread-safe but don't say it can't be reused. Calling `WithParent` twice does not clear prior `WithObject` / `WithExternalRef` calls. No `Reset()` method exists.

---

## Recommendations (by priority)

| Prio | Item | Impact | Effort |
|------|------|--------|--------|
| **P0** | B3 — Fix detached round-trip | Known broken flow | Low |
| **P0** | B1 — Add C14N 1.0 SignedProperties test | Silent digest mismatch risk | Low |
| **P1** | B2 — Fix transform chain to apply full chain | Spec non-compliance | Medium |
| **P1** | F2 — Add enveloping signature validation | Incomplete feature set | Medium |
| **P1** | F3 — Add Manifest support | Spec gap | Low |
| **P2** | F6 — XAdES helper methods | DX improvement | Low |
| **P2** | Q2 — Clean dev dependencies | Dependency hygiene | Low |
| **P2** | Q1 — Remove dead code | Maintainability | Low |
| **P3** | F1 — Certificate revocation | Security hardening | High |
| **P3** | F7 — Multi-signature support | Advanced use case | Medium |
