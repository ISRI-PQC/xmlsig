# Agile XML Signatures

## Example Usage

```go

	// create keypair
	sa := rsa.SHA256WithRSA
	pk, sk, err := sa.GenerateKeyPair(rand.Reader, &rsa.RSAKeyGenParameters{Bits: 2048})
	if err != nil {
		panic(err)
	}

	// create self-signed certificate
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "petr",
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().AddDate(1, 0, 0),

		SignatureAlgorithm: sa,

		SubjectKeyId: []byte{1, 2, 3, 4},
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, pk, sk)
	if err != nil {
		panic(err)
	}
	x509cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		panic(err)
	}

	// create signing context
	sc := xmldsig.NewBasicSigningContext(sk, sa, [][]byte{certBytes}, spec.SHA256DigestAlgorithmId)

	// create example XML document
	el := etree.NewDocument()
	el.ReadFromString(`
	<?xml version="1.0" encoding="UTF-8"?>
<bookstore>
  <book category="fiction" id="001">
    <title>The Great Gatsby</title>
    <author>F. Scott Fitzgerald</author>
    <year>1925</year>
    <price currency="USD">12.99</price>
  </book>
  <book category="technology" id="002">
    <title>Learning XML</title>
    <author>Erik T. Ray</author>
    <year>2003</year>
    <price currency="USD">39.95</price>
  </book>
</bookstore>
`)

	// sign XML
	signed, err := sc.SignEnveloped(el.Root())
	if err != nil {
		panic(err)
	}

	// export signed XML to string
	signedXMLstring, err := etree.NewDocumentWithRoot(signed).WriteToString()
	if err != nil {
		panic(err)
	}

	// import signed XML from string
	XMLtoValidate := etree.NewDocument()
	err = XMLtoValidate.ReadFromString(signedXMLstring)
	if err != nil {
		panic(err)
	}

	// create validation context
	vc := xmldsig.NewDefaultValidationContext([]*x509.Certificate{x509cert})

	// validate XML
	_, err = vc.Validate(XMLtoValidate.Root())
	if err != nil {
		panic(err)
	}

	fmt.Println("SUCCESS")
```
