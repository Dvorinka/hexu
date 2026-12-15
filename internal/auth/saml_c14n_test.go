//go:build linux

package auth

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

// xmllint carries comments in both modes; the corpus is comment-free, so
// its output equals the without-comments canonical form XMLDSig uses.
func xmllintC14N(t *testing.T, mode, doc string) []byte {
	t.Helper()
	path, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skipf("xmllint unavailable: %v", err)
	}
	cmd := exec.Command(path, mode, "-")
	cmd.Stdin = strings.NewReader(doc)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("xmllint %s failed: %v", mode, err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

// TestExclusiveC14NAgainstLibxml2 byte-compares HEXU Exclusive C14N with
// libxml2 (xmllint --exc-c14n), the reference implementation independent
// IdP stacks canonicalize with. This is the interop evidence for real
// IdP-signed assertions beyond HEXU's own signer/verifier pair.
func TestExclusiveC14NAgainstLibxml2(t *testing.T) {
	if _, err := exec.LookPath("xmllint"); err != nil {
		t.Skipf("xmllint unavailable: %v", err)
	}
	corpus := map[string]string{
		"default-and-prefixed":  `<root xmlns="urn:def" xmlns:p="urn:p"><p:child a="1" b="2">text</p:child></root>`,
		"unused-ns-dropped":     `<root xmlns:unused="urn:u" xmlns:p="urn:p"><p:c/></root>`,
		"attr-ns-sorting":       `<r xmlns:a="urn:a" xmlns:b="urn:b" a:x="1" b:x="2" c="3" a:a="0"/>`,
		"text-preserved":        `<r>  spaced <b> inner </b> tail </r>`,
		"escapes":               `<r a="x&amp;y &#x9;z">1 &lt; 2 &amp;&amp; 3 &gt; 2</r>`,
		"default-undeclare":     `<r xmlns="urn:x"><c xmlns=""><d/></c></r>`,
		"prefix-shadowing":      `<r xmlns:p="urn:1"><p:a xmlns:p="urn:2"><p:b/></p:a></r>`,
		"xml-lang":              `<r xml:lang="en"><c/></r>`,
		"empty-elements":        `<a><b><c></c></b><d/></a>`,
		"ancestor-render-once":  `<r xmlns:p="urn:p"><p:a><p:b><p:c/></p:b></p:a></r>`,
		"attr-escapes":          `<r a="&quot;q&quot; &#xA;&#xD;" b="&lt;x&gt;">t</r>`,
		"saml-shaped":           `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_a1"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>ada@example.com</saml:NameID></saml:Subject></saml:Assertion>`,
		"default-then-prefixed": `<r xmlns="urn:d"><p:c xmlns:p="urn:p" p:a="1"><d xmlns="urn:e"/></p:c></r>`,
	}
	for name, doc := range corpus {
		t.Run(name, func(t *testing.T) {
			want := xmllintC14N(t, "--exc-c14n", doc)
			got := CanonicalizeSignedElement(doc)
			if got == nil {
				t.Fatalf("CanonicalizeSignedElement(%s) = nil\nwant:\n%s", doc, want)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("doc: %s\ngot:  %s\nwant: %s", doc, got, want)
			}
		})
	}
}

// TestInclusiveC14NAgainstLibxml2 byte-compares inclusive canonicalization
// (Canonical XML 1.0) with libxml2 for the SignedInfo/digest paths that
// declare the inclusive method.
func TestInclusiveC14NAgainstLibxml2(t *testing.T) {
	if _, err := exec.LookPath("xmllint"); err != nil {
		t.Skipf("xmllint unavailable: %v", err)
	}
	corpus := map[string]string{
		"unused-retained":      `<root xmlns:unused="urn:u" xmlns:p="urn:p"><p:c/></root>`,
		"default-and-prefixed": `<root xmlns="urn:def" xmlns:p="urn:p"><p:child a="1">text</p:child></root>`,
		"shadowed":             `<r xmlns:p="urn:1"><p:a xmlns:p="urn:2"><p:b/></p:a></r>`,
		"attr-sorting":         `<r xmlns:a="urn:a" b="2" a:x="1" c="3"/>`,
	}
	for name, doc := range corpus {
		t.Run(name, func(t *testing.T) {
			want := xmllintC14N(t, "--c14n", doc)
			root, err := parseXMLTree([]byte(doc))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got, err := canonicalizeElement(root, root, c14nOptions{exclusive: false})
			if err != nil {
				t.Fatalf("canonicalize: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("doc: %s\ngot:  %s\nwant: %s", doc, got, want)
			}
		})
	}
}

// TestLibxml2SignedAssertionVerifies proves HEXU accepts an assertion whose
// digest and SignedInfo canonicalization were produced by libxml2 (the
// independent reference implementation real IdP stacks use), forging the
// signature externally with only xmllint'd canonical bytes.
func TestLibxml2SignedAssertionVerifies(t *testing.T) {
	if _, err := exec.LookPath("xmllint"); err != nil {
		t.Skipf("xmllint unavailable: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := makeCert(t, &key.PublicKey, key)
	nb, noa := validWindow()
	xmlStr := assertionXML(nb, noa)

	// Enveloped digest input: assertion subtree with namespaces declared
	// on the fragment (exclusive C14N renders only utilized prefixes, so
	// this equals the verifier's ancestor-scoped canonicalization).
	start := strings.Index(xmlStr, "<saml:Assertion")
	end := strings.Index(xmlStr, "</saml:Assertion>") + len("</saml:Assertion>")
	if start < 0 || end < 0 {
		t.Fatal("assertion boundaries not found")
	}
	frag := xmlStr[start:end]
	frag = strings.Replace(frag, "<saml:Assertion ", `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" `, 1)
	canonAssertion := xmllintC14N(t, "--exc-c14n", frag)
	digest := sha256.Sum256(canonAssertion)

	signedInfo := `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_assert1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	siCanon := xmllintC14N(t, "--exc-c14n", signedInfo)
	h := sha256.Sum256(siCanon)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sigElem := `<ds:Signature>` + signedInfo + `<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></ds:Signature>`
	signed := strings.Replace(xmlStr, `<saml:Assertion ID="_assert1">`, `<saml:Assertion ID="_assert1">`+sigElem, 1)

	claims, err := VerifyAndParseSAMLResponse(base64.StdEncoding.EncodeToString([]byte(signed)), testConfig(certPEM))
	if err != nil {
		t.Fatalf("VerifyAndParseSAMLResponse rejected libxml2-signed assertion: %v", err)
	}
	if claims.NameID != "ada@example.com" {
		t.Fatalf("NameID=%q, want ada@example.com", claims.NameID)
	}
}
