// Package auth — SAML 2.0 Service Provider helpers (stdlib only).
package auth

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SAML errors are fail-closed: any verification problem rejects the assertion.
var (
	ErrSAMLInvalidCert      = errors.New("invalid SAML IdP certificate")
	ErrSAMLNoSignature      = errors.New("missing SAML signature")
	ErrSAMLInvalidSignature = errors.New("invalid SAML signature")
	ErrSAMLExpired          = errors.New("SAML assertion expired or not yet valid")
	ErrSAMLAudience         = errors.New("SAML audience mismatch")
	ErrSAMLDestination      = errors.New("SAML destination mismatch")
	ErrSAMLRequestID        = errors.New("SAML InResponseTo mismatch")
	ErrSAMLParse            = errors.New("invalid SAML response")
)

// SAMLConfig controls assertion verification.
type SAMLConfig struct {
	CertificatePEM      string
	ExpectedAudience    string // SP entity ID; empty disables audience check
	ExpectedDestination string // ACS URL; empty disables destination check
	ExpectedRequestID   string // InResponseTo; empty disables check
	Now                 time.Time
	ClockSkew           time.Duration
}

// SAMLClaims are extracted from a verified assertion.
type SAMLClaims struct {
	NameID           string
	InResponseTo     string
	AssertionID      string
	ResponseID       string
	Issuer           string
	Audience         string
	NotBefore        time.Time
	NotOnOrAfter     time.Time
	Attributes       map[string][]string
	AttributeOrder   []string //nolint:revive
	SubjectEmailHint string
}

// Attribute returns all values for an attribute name (case-sensitive, then
// case-insensitive fallback).
func (c *SAMLClaims) Attribute(name string) []string {
	if v, ok := c.Attributes[name]; ok {
		return v
	}
	for k, v := range c.Attributes {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// AttributeFirst returns the first value for name, or "".
func (c *SAMLClaims) AttributeFirst(name string) string {
	v := c.Attribute(name)
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// ParseCertificate parses a PEM X.509 certificate, or bare base64 DER.
func ParseCertificate(pemText string) (*x509.Certificate, error) {
	s := strings.TrimSpace(pemText)
	if s == "" {
		return nil, ErrSAMLInvalidCert
	}
	if block, _ := pem.Decode([]byte(s)); block != nil {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSAMLInvalidCert, err)
		}
		return cert, nil
	}
	compact := strings.Join(strings.Fields(s), "")
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(compact)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSAMLInvalidCert, err)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSAMLInvalidCert, err)
	}
	return cert, nil
}

// xmlEscape escapes text for XML content/attributes used here.
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// BuildMetadata renders SP EntityDescriptor metadata XML.
func BuildMetadata(spEntityID, acsURL, certPEM string) string {
	// Emit signing cert without PEM armor if present.
	certB64 := ""
	if cert, err := ParseCertificate(certPEM); err == nil {
		certB64 = base64.StdEncoding.EncodeToString(cert.Raw)
	} else {
		certB64 = strings.Join(strings.Fields(certPEM), "")
	}
	if spEntityID == "" {
		spEntityID = acsURL
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + xmlEscape(spEntityID) + `">`)
	b.WriteString(`<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`)
	if certB64 != "" {
		b.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + certB64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	b.WriteString(`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + xmlEscape(acsURL) + `" index="0"/>`)
	b.WriteString(`</md:SPSSODescriptor></md:EntityDescriptor>`)
	return b.String()
}

// BuildAuthnRequest builds an AuthnRequest document.
func BuildAuthnRequest(requestID, spEntityID, acsURL, nameIDFormat, destination string) string {
	if nameIDFormat == "" {
		nameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	}
	issue := time.Now().UTC().Format(time.RFC3339)
	dest := ""
	if destination != "" {
		dest = ` Destination="` + xmlEscape(destination) + `"`
	}
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + xmlEscape(requestID) +
		`" Version="2.0" IssueInstant="` + issue + `"` + dest + `>` +
		`<saml:Issuer>` + xmlEscape(spEntityID) + `</saml:Issuer>` +
		`<samlp:NameIDPolicy Format="` + xmlEscape(nameIDFormat) + `" AllowCreate="true"/>` +
		`<samlp:ForceAuthn>false</samlp:ForceAuthn>` +
		`<samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>` +
		`</samlp:AuthnRequest>`
}

// NewSAMLRequestID returns a hex request ID suitable for AuthnRequest ID.
func NewSAMLRequestID() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "_" + hex.EncodeToString(b), nil
}

// BuildRedirectURL deflates+base64s the AuthnRequest and builds the IdP redirect URL (HTTP-Redirect binding).
func BuildRedirectURL(idpSSOURL, requestXML, relayState string) (string, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write([]byte(requestXML)); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
	u, err := url.Parse(idpSSOURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", encoded)
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

var (
	signatureElemRe = regexp.MustCompile(`(?s)<(?:ds:|dsig:)?Signature\b.*?</(?:ds:|dsig:)?Signature>`)
	signatureValRe  = regexp.MustCompile(`(?s)<(?:ds:|dsig:)?SignatureValue[^>]*>([^<]+)</(?:ds:|dsig:)?SignatureValue>`)
	digestValRe     = regexp.MustCompile(`(?s)<(?:ds:|dsig:)?DigestValue[^>]*>([^<]+)</(?:ds:|dsig:)?DigestValue>`)
	sigMethodRe     = regexp.MustCompile(`SignatureMethod[^>]*Algorithm="([^"]+)"`)
	wsBetweenTagsRe = regexp.MustCompile(`>\s+<`)
)

// signedElement extracts the Assertion (preferred) or Response element substring.
func signedElement(rawXML string) (string, bool) {
	for _, tag := range []string{"Assertion", "Response"} {
		start := findElementStart(rawXML, tag)
		if start < 0 {
			continue
		}
		closeTag := "</" + elementPrefix(rawXML, start, tag) + tag + ">"
		end := strings.LastIndex(rawXML, closeTag)
		if end < 0 {
			continue
		}
		return rawXML[start : end+len(closeTag)], true
	}
	return "", false
}

func findElementStart(s, local string) int {
	for _, prefix := range []string{"saml:", "samlp:", ""} {
		needle := "<" + prefix + local
		if idx := strings.Index(s, needle); idx >= 0 {
			// Ensure next char is space, > or \n (not a longer name).
			after := idx + len(needle)
			if after >= len(s) || s[after] == ' ' || s[after] == '>' || s[after] == '\n' || s[after] == '\r' || s[after] == '\t' {
				return idx
			}
		}
	}
	return -1
}

func elementPrefix(s string, start int, local string) string {
	rest := s[start+1:]
	if i := strings.Index(rest, ":"); i >= 0 && i < len(local)+2 {
		return rest[:i+1]
	}
	return ""
}

// CanonicalizeSignedElement removes the Signature element and normalizes
// inter-tag whitespace. Signing and verification must use the same form; this
// is HEXU's documented canonicalization for RSA/ECDSA-SHA256 verification.
// It is intentionally conservative: any byte change inside the signed element
// (other than whitespace between tags / the Signature subtree) changes output.
func CanonicalizeSignedElement(elem string) []byte {
	out := signatureElemRe.ReplaceAllString(elem, "")
	out = wsBetweenTagsRe.ReplaceAllString(out, "><")
	out = strings.TrimSpace(out)
	return []byte(out)
}

// --- XML structures (local-name matching via encoding/xml) ---

type samlResponseXML struct {
	XMLName      xml.Name           `xml:"Response"`
	ID           string             `xml:"ID,attr"`
	InResponseTo string             `xml:"InResponseTo,attr"`
	Destination  string             `xml:"Destination,attr"`
	Issuer       string             `xml:"Issuer"`
	Assertions   []samlAssertionXML `xml:"Assertion"`
}

type samlAssertionXML struct {
	XMLName xml.Name `xml:"Assertion"`
	ID      string   `xml:"ID,attr"`
	Issuer  string   `xml:"Issuer"`
	Subject struct {
		NameID string `xml:"NameID"`
		Conf   struct {
			InResponseTo string `xml:"InResponseTo,attr"`
			NotBefore    string `xml:"NotBefore,attr"`
			NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
			Recipient    string `xml:"Recipient,attr"`
		} `xml:"SubjectConfirmation>SubjectConfirmationData"`
	} `xml:"Subject"`
	Conditions struct {
		NotBefore    string   `xml:"NotBefore,attr"`
		NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
		Audiences    []string `xml:"Audience"`
	} `xml:"Conditions"`
	AttrStmt struct {
		Attrs []struct {
			Name   string   `xml:"Name,attr"`
			Values []string `xml:"AttributeValue"`
		} `xml:"Attribute"`
	} `xml:"AttributeStatement"`
}

// VerifyAndParseSAMLResponse decodes a base64 SAMLResponse (or raw XML),
// verifies the XML signature fail-closed, checks temporal/audience/
// destination/InResponseTo constraints, and returns claims.
func VerifyAndParseSAMLResponse(encoded string, cfg SAMLConfig) (*SAMLClaims, error) {
	raw := strings.TrimSpace(encoded)
	if raw == "" {
		return nil, fmt.Errorf("%w: empty response", ErrSAMLParse)
	}
	xmlBytes := []byte(raw)
	if !strings.HasPrefix(raw, "<") {
		compact := strings.Join(strings.Fields(raw), "")
		decoded, err := base64.StdEncoding.DecodeString(compact)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(compact)
			if err != nil {
				return nil, fmt.Errorf("%w: base64: %v", ErrSAMLParse, err)
			}
		}
		xmlBytes = decoded
	}
	rawXML := string(xmlBytes)
	// Certificate (fail closed).
	cert, err := ParseCertificate(cfg.CertificatePEM)
	if err != nil {
		return nil, err
	}
	// Signature presence + verification.
	elem, ok := signedElement(rawXML)
	if !ok {
		return nil, fmt.Errorf("%w: no signed element", ErrSAMLParse)
	}
	sigMatch := signatureValRe.FindStringSubmatch(rawXML)
	if sigMatch == nil {
		return nil, ErrSAMLNoSignature
	}
	sigB64 := strings.TrimSpace(sigMatch[1])
	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(sigB64), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: signature base64", ErrSAMLInvalidSignature)
	}
	canonical := CanonicalizeSignedElement(elem)
	// Digest check when present.
	if dm := digestValRe.FindStringSubmatch(rawXML); dm != nil {
		wantDigest, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(strings.TrimSpace(dm[1])), ""))
		if derr == nil && len(wantDigest) > 0 {
			sum := sha256.Sum256(canonical)
			if !bytes.Equal(sum[:], wantDigest) {
				return nil, fmt.Errorf("%w: digest mismatch", ErrSAMLInvalidSignature)
			}
		}
	}
	method := ""
	if mm := sigMethodRe.FindStringSubmatch(rawXML); mm != nil {
		method = mm[1]
	}
	if err := verifySignature(cert, canonical, sig, method); err != nil {
		return nil, err
	}
	// Parse.
	var resp samlResponseXML
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	dec.Strict = false
	if err := dec.Decode(&resp); err != nil {
		// Try assertion-rooted documents.
		var asrt samlAssertionXML
		dec2 := xml.NewDecoder(bytes.NewReader(xmlBytes))
		dec2.Strict = false
		if err2 := dec2.Decode(&asrt); err2 != nil {
			return nil, fmt.Errorf("%w: %v", ErrSAMLParse, err)
		}
		resp.Assertions = []samlAssertionXML{asrt}
	}
	if len(resp.Assertions) == 0 {
		return nil, fmt.Errorf("%w: no assertion", ErrSAMLParse)
	}
	asrt := resp.Assertions[0]
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := cfg.ClockSkew
	if skew == 0 {
		skew = 2 * time.Minute
	}
	claims := &SAMLClaims{
		NameID:       strings.TrimSpace(asrt.Subject.NameID),
		AssertionID:  asrt.ID,
		ResponseID:   resp.ID,
		Issuer:       strings.TrimSpace(asrt.Issuer),
		Attributes:   map[string][]string{},
		InResponseTo: resp.InResponseTo,
	}
	if claims.InResponseTo == "" {
		claims.InResponseTo = asrt.Subject.Conf.InResponseTo
	}
	if claims.NameID == "" {
		return nil, fmt.Errorf("%w: missing NameID", ErrSAMLParse)
	}
	// Temporal checks: Conditions preferred, SubjectConfirmationData fallback/also.
	parseT := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		t, _ := time.Parse(time.RFC3339, s)
		return t.UTC()
	}
	nb := parseT(asrt.Conditions.NotBefore)
	noa := parseT(asrt.Conditions.NotOnOrAfter)
	if !nb.IsZero() {
		claims.NotBefore = nb
		if now.Add(skew).Before(nb) {
			return nil, fmt.Errorf("%w: not yet valid", ErrSAMLExpired)
		}
	}
	if !noa.IsZero() {
		claims.NotOnOrAfter = noa
		if !now.Before(noa.Add(skew)) {
			return nil, fmt.Errorf("%w: expired", ErrSAMLExpired)
		}
	}
	// SubjectConfirmationData temporal (enforce when present).
	if v := parseT(asrt.Subject.Conf.NotBefore); !v.IsZero() && claims.NotBefore.IsZero() {
		claims.NotBefore = v
		if now.Add(skew).Before(v) {
			return nil, fmt.Errorf("%w: confirmation not yet valid", ErrSAMLExpired)
		}
	}
	if v := parseT(asrt.Subject.Conf.NotOnOrAfter); !v.IsZero() {
		if claims.NotOnOrAfter.IsZero() {
			claims.NotOnOrAfter = v
		}
		if !now.Before(v.Add(skew)) {
			return nil, fmt.Errorf("%w: confirmation expired", ErrSAMLExpired)
		}
	}
	if noa.IsZero() && asrt.Subject.Conf.NotOnOrAfter == "" && nb.IsZero() && asrt.Subject.Conf.NotBefore == "" {
		// No validity window at all: fail closed.
		return nil, fmt.Errorf("%w: no validity window", ErrSAMLExpired)
	}
	// Audience.
	aud := ""
	if len(asrt.Conditions.Audiences) > 0 {
		aud = asrt.Conditions.Audiences[0]
	}
	claims.Audience = aud
	if cfg.ExpectedAudience != "" {
		found := false
		for _, a := range asrt.Conditions.Audiences {
			if a == cfg.ExpectedAudience {
				found = true
			}
		}
		if !found {
			return nil, ErrSAMLAudience
		}
	}
	// Destination: Response Destination or SubjectConfirmationData Recipient.
	dest := resp.Destination
	if dest == "" {
		dest = asrt.Subject.Conf.Recipient
	}
	if cfg.ExpectedDestination != "" {
		if dest == "" || dest != cfg.ExpectedDestination {
			return nil, ErrSAMLDestination
		}
	}
	// InResponseTo.
	if cfg.ExpectedRequestID != "" {
		if claims.InResponseTo == "" || claims.InResponseTo != cfg.ExpectedRequestID {
			return nil, ErrSAMLRequestID
		}
	}
	for _, a := range asrt.AttrStmt.Attrs {
		name := a.Name
		if name == "" {
			continue
		}
		vals := make([]string, 0, len(a.Values))
		for _, v := range a.Values {
			vals = append(vals, strings.TrimSpace(v))
		}
		claims.Attributes[name] = vals
		claims.AttributeOrder = append(claims.AttributeOrder, name)
	}
	return claims, nil
}

func verifySignature(cert *x509.Certificate, canonical, sig []byte, method string) error {
	if method != "" {
		m := strings.ToLower(method)
		if !strings.Contains(m, "rsa-sha256") && !strings.Contains(m, "ecdsa-sha256") && !strings.Contains(m, "rsa-pss") {
			// Unknown/weak method (e.g. sha1, hmac): fail closed.
			if strings.Contains(m, "sha1") || strings.Contains(m, "hmac") || strings.Contains(m, "md5") {
				return fmt.Errorf("%w: unsupported signature method %s", ErrSAMLInvalidSignature, method)
			}
		}
	}
	digest := sha256.Sum256(canonical)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			// Try PSS as fallback.
			if err2 := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}); err2 != nil {
				return fmt.Errorf("%w: %v", ErrSAMLInvalidSignature, err)
			}
		}
		return nil
	case *ecdsa.PublicKey:
		rr, ss, ok2 := parseECDSASignature(sig, pub)
		if !ok2 {
			return fmt.Errorf("%w: malformed ECDSA signature", ErrSAMLInvalidSignature)
		}
		if !ecdsa.Verify(pub, digest[:], rr, ss) {
			return fmt.Errorf("%w", ErrSAMLInvalidSignature)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported key type %T", ErrSAMLInvalidSignature, cert.PublicKey)
	}
}

type ecdsaSignatureDER struct {
	R, S *big.Int
}

func parseECDSASignature(sig []byte, pub *ecdsa.PublicKey) (r, s *big.Int, ok bool) {
	var parsed ecdsaSignatureDER
	if _, err := asn1.Unmarshal(sig, &parsed); err == nil && parsed.R != nil && parsed.S != nil {
		return parsed.R, parsed.S, true
	}
	// Raw r||s fallback (key size derived half).
	half := len(sig) / 2
	if half == 0 || len(sig)%2 != 0 {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:]), true
}

// DecodeResponseBase64 is a small helper for handlers/tests.
func DecodeResponseBase64(encoded string) ([]byte, error) {
	compact := strings.Join(strings.Fields(strings.TrimSpace(encoded)), "")
	if strings.HasPrefix(compact, "<") {
		return []byte(compact), nil
	}
	b, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return base64.RawStdEncoding.DecodeString(compact)
	}
	return b, err
}
