package auth

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func makeCert(t *testing.T, pub crypto.PublicKey, priv crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func assertionXML(notBefore, notOnOrAfter string) string {
	return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp1" InResponseTo="_req1" Destination="https://hexu.example.com/api/v1/auth/saml/corp/acs"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Assertion ID="_assert1"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">ada@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="_req1" NotBefore="` + notBefore + `" NotOnOrAfter="` + notOnOrAfter + `" Recipient="https://hexu.example.com/api/v1/auth/saml/corp/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="` + notBefore + `" NotOnOrAfter="` + notOnOrAfter + `"><saml:Audience>https://hexu.example.com/sp</saml:Audience></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>ada@example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="name"><saml:AttributeValue>Ada Lovelace</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>appsec</saml:AttributeValue><saml:AttributeValue>developers</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`
}

func signAssertion(t *testing.T, xmlStr string, signer crypto.Signer, certPEM string, omitSig bool) string {
	t.Helper()
	root, err := parseXMLTree([]byte(xmlStr))
	if err != nil {
		t.Fatalf("parse xml: %v", err)
	}
	asrtNode := root
	if root.Local == "Response" {
		asrtNode = root.firstChild("Assertion")
	}
	if asrtNode == nil {
		t.Fatal("no Assertion element")
	}
	var canonicalBuf strings.Builder
	serializeCanonicalNode(&canonicalBuf, asrtNode, true)
	canonical := []byte(canonicalBuf.String())
	digest := sha256.Sum256(canonical)
	h := sha256.Sum256(canonical)
	var sig []byte
	var method string
	switch key := signer.(type) {
	case *rsa.PrivateKey:
		s, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
		method = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		sig = der
		method = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	default:
		t.Fatalf("unsupported %T", signer)
	}
	if omitSig {
		return base64.StdEncoding.EncodeToString([]byte(xmlStr))
	}
	sigElem := `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="` + method + `"/><ds:Reference URI="#_assert1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></ds:Signature>`
	// Insert signature right after Assertion opening tag's Issuer element end: simplest before </saml:Assertion> close is enveloped after issuer; canonicalization removes it wherever.
	signed := strings.Replace(xmlStr, `<saml:Assertion ID="_assert1">`, `<saml:Assertion ID="_assert1">`+sigElem, 1)
	_ = certPEM
	return base64.StdEncoding.EncodeToString([]byte(signed))
}

func validWindow() (string, string) {
	nb := time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	noa := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	return nb, noa
}

func testConfig(cert string) SAMLConfig {
	return SAMLConfig{
		CertificatePEM:      cert,
		ExpectedAudience:    "https://hexu.example.com/sp",
		ExpectedDestination: "https://hexu.example.com/api/v1/auth/saml/corp/acs",
		ExpectedRequestID:   "_req1",
		ClockSkew:           time.Minute,
	}
}

func TestSAMLValidRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	claims, err := VerifyAndParseSAMLResponse(encoded, testConfig(certPEM))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.NameID != "ada@example.com" {
		t.Fatalf("NameID=%q", claims.NameID)
	}
	if claims.AttributeFirst("email") != "ada@example.com" {
		t.Fatalf("email attr=%v", claims.Attributes)
	}
	if got := claims.Attribute("groups"); len(got) != 2 {
		t.Fatalf("groups=%v", got)
	}
}

func TestSAMLValidECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	claims, err := VerifyAndParseSAMLResponse(encoded, testConfig(certPEM))
	if err != nil {
		t.Fatalf("verify ecdsa: %v", err)
	}
	if claims.NameID == "" {
		t.Fatal("empty NameID")
	}
}

func TestSAMLTamperedFails(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	raw, _ := base64.StdEncoding.DecodeString(encoded)
	tampered := strings.Replace(string(raw), "ada@example.com", "eve@example.com", 1)
	// Replace second occurrence only is fine too; first NameID tamper breaks digest/sig.
	enc2 := base64.StdEncoding.EncodeToString([]byte(tampered))
	if _, err := VerifyAndParseSAMLResponse(enc2, testConfig(certPEM)); err == nil {
		t.Fatal("tampered assertion must fail")
	}
}

func TestSAMLExpiredFails(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	nb := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	noa := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	if _, err := VerifyAndParseSAMLResponse(encoded, testConfig(certPEM)); err == nil {
		t.Fatal("expired must fail")
	}
}

func TestSAMLWrongCertFails(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	otherPEM := makeCert(t, &other.PublicKey, other)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	if _, err := VerifyAndParseSAMLResponse(encoded, testConfig(otherPEM)); err == nil {
		t.Fatal("wrong cert must fail")
	}
}

func TestSAMLMissingSignatureFails(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, true)
	_, err := VerifyAndParseSAMLResponse(encoded, testConfig(certPEM))
	if err == nil {
		t.Fatal("missing signature must fail")
	}
}

func TestSAMLInvalidCertFailsClosed(t *testing.T) {
	nb, noa := validWindow()
	encoded := base64.StdEncoding.EncodeToString([]byte(assertionXML(nb, noa)))
	cfg := testConfig("not a cert")
	if _, err := VerifyAndParseSAMLResponse(encoded, cfg); err == nil {
		t.Fatal("invalid cert must fail")
	}
}

func TestSAMLMetadataAndRedirect(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	md := BuildMetadata("https://hexu.example.com/sp", "https://hexu.example.com/api/v1/auth/saml/corp/acs", certPEM)
	if !strings.Contains(md, "EntityDescriptor") || !strings.Contains(md, "AssertionConsumerService") {
		t.Fatalf("metadata: %s", md)
	}
	reqID, _ := NewSAMLRequestID()
	reqXML := BuildAuthnRequest(reqID, "https://hexu.example.com/sp", "https://hexu.example.com/api/v1/auth/saml/corp/acs", "", "https://idp.example.com/sso")
	redirect, err := BuildRedirectURL("https://idp.example.com/sso", reqXML, "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(redirect, "SAMLRequest=") {
		t.Fatalf("redirect %s", redirect)
	}
	// Inflate and check (query values are percent-encoded).
	u, _ := url.Parse(redirect)
	encoded := u.Query().Get("SAMLRequest")
	raw, _ := base64.StdEncoding.DecodeString(encoded)
	r := flate.NewReader(bytes.NewReader(raw))
	out, _ := io.ReadAll(r)
	if !bytes.Contains(out, []byte(reqID)) {
		t.Fatalf("inflated %s", out)
	}
}

func TestSAMLRejectsXSWAndDTDAttacks(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	encoded := signAssertion(t, assertionXML(nb, noa), key, certPEM, false)
	signedRaw, _ := base64.StdEncoding.DecodeString(encoded)
	signedStr := string(signedRaw)

	// 1. Multiple Assertions (XSW classic cloned assertion injection).
	evilAsrt := `<saml:Assertion ID="_evil"><saml:Subject><saml:NameID>admin@example.com</saml:NameID><saml:SubjectConfirmation><saml:SubjectConfirmationData InResponseTo="_req1" NotBefore="` + nb + `" NotOnOrAfter="` + noa + `" Recipient="https://hexu.example.com/api/v1/auth/saml/corp/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="` + nb + `" NotOnOrAfter="` + noa + `"><saml:Audience>https://hexu.example.com/sp</saml:Audience></saml:Conditions></saml:Assertion>`
	xswDual := strings.Replace(signedStr, "</samlp:Response>", evilAsrt+"</samlp:Response>", 1)
	if _, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(xswDual)), testConfig(certPEM)); err == nil {
		t.Fatal("expected dual assertion XSW attack to fail")
	}

	// 2. Assertion wrapped inside Extensions (non-direct child).
	xswExt := strings.Replace(signedStr, `<saml:Assertion ID="_assert1">`, `<samlp:Extensions><saml:Assertion ID="_assert1">`, 1)
	xswExt = strings.Replace(xswExt, `</saml:Assertion>`, `</saml:Assertion></samlp:Extensions>`, 1)
	if _, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(xswExt)), testConfig(certPEM)); err == nil {
		t.Fatal("expected Extensions-wrapped assertion XSW attack to fail")
	}

	// 3. Reference URI mismatch against signed element ID.
	xswBadRef := strings.Replace(signedStr, `URI="#_assert1"`, `URI="#_other"`, 1)
	if _, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(xswBadRef)), testConfig(certPEM)); err == nil {
		t.Fatal("expected Reference URI mismatch to fail")
	}

	// 4. DOCTYPE directive rejected.
	dtdXML := `<!DOCTYPE Response [<!ENTITY xxe "bad">]>` + signedStr
	if _, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(dtdXML)), testConfig(certPEM)); err == nil {
		t.Fatal("expected DOCTYPE directive to fail")
	}

	// 5. Detached Signature moved into <Extensions> (non-direct child) fails.
	sigStart := strings.Index(signedStr, "<ds:Signature>")
	sigEnd := strings.Index(signedStr, "</ds:Signature>") + len("</ds:Signature>")
	sigBlock := signedStr[sigStart:sigEnd]
	noSig := signedStr[:sigStart] + signedStr[sigEnd:]
	xswSigExt := strings.Replace(noSig, "</samlp:Response>", "<samlp:Extensions>"+sigBlock+"</samlp:Extensions></samlp:Response>", 1)
	if _, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(xswSigExt)), testConfig(certPEM)); err == nil {
		t.Fatal("expected Signature inside Extensions to fail")
	}
}
