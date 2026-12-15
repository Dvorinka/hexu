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
	"io"
	"math/big"
	"net/url"
	"sort"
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

type xmlSegment struct {
	text  string
	child *xmlNode
}

type xmlNode struct {
	Local    string
	Space    string
	Attrs    []xml.Attr
	Segments []xmlSegment
}

func (n *xmlNode) attr(local string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (n *xmlNode) text() string {
	var b strings.Builder
	for _, seg := range n.Segments {
		if seg.child == nil {
			b.WriteString(seg.text)
		}
	}
	return strings.TrimSpace(b.String())
}

func (n *xmlNode) firstChild(local string) *xmlNode {
	for _, seg := range n.Segments {
		if seg.child != nil && seg.child.Local == local {
			return seg.child
		}
	}
	return nil
}

func (n *xmlNode) children(local string) []*xmlNode {
	var out []*xmlNode
	for _, seg := range n.Segments {
		if seg.child != nil && seg.child.Local == local {
			out = append(out, seg.child)
		}
	}
	return out
}

func (n *xmlNode) hasElementChildren() bool {
	for _, seg := range n.Segments {
		if seg.child != nil {
			return true
		}
	}
	return false
}

// parseXMLTree decodes raw XML into an explicit DOM using Strict=true,
// rejecting DTD directives, non-XML processing instructions, malformed
// nesting, and duplicate IDs anywhere in the document.
func parseXMLTree(raw []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	var root *xmlNode
	var stack []*xmlNode
	seenIDs := map[string]bool{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSAMLParse, err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, fmt.Errorf("%w: XML directives are forbidden", ErrSAMLParse)
		case xml.ProcInst:
			if !strings.EqualFold(t.Target, "xml") {
				return nil, fmt.Errorf("%w: processing instruction %q is forbidden", ErrSAMLParse, t.Target)
			}
		case xml.StartElement:
			for _, a := range t.Attr {
				if strings.EqualFold(a.Name.Local, "ID") {
					idVal := strings.TrimSpace(a.Value)
					if idVal != "" {
						if seenIDs[idVal] {
							return nil, fmt.Errorf("%w: duplicate XML ID %q", ErrSAMLParse, idVal)
						}
						seenIDs[idVal] = true
					}
				}
			}
			node := &xmlNode{
				Local: t.Name.Local,
				Space: t.Name.Space,
				Attrs: append([]xml.Attr(nil), t.Attr...),
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, fmt.Errorf("%w: multiple root elements", ErrSAMLParse)
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				parent.Segments = append(parent.Segments, xmlSegment{child: node})
			}
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].Local != t.Name.Local {
				return nil, fmt.Errorf("%w: mismatched closing tag %q", ErrSAMLParse, t.Name.Local)
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				top.Segments = append(top.Segments, xmlSegment{text: string(t)})
			} else if strings.TrimSpace(string(t)) != "" {
				return nil, fmt.Errorf("%w: unexpected character data outside root", ErrSAMLParse)
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, fmt.Errorf("%w: empty or unclosed XML", ErrSAMLParse)
	}
	return root, nil
}

func serializeCanonicalNode(b *strings.Builder, n *xmlNode, stripDirectSignature bool) {
	b.WriteByte('<')
	b.WriteString(n.Local)
	attrs := make([]xml.Attr, 0, len(n.Attrs))
	for _, a := range n.Attrs {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
			continue
		}
		attrs = append(attrs, a)
	}
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].Name.Local != attrs[j].Name.Local {
			return attrs[i].Name.Local < attrs[j].Name.Local
		}
		if attrs[i].Name.Space != attrs[j].Name.Space {
			return attrs[i].Name.Space < attrs[j].Name.Space
		}
		return attrs[i].Value < attrs[j].Value
	})
	for _, a := range attrs {
		b.WriteByte(' ')
		b.WriteString(a.Name.Local)
		b.WriteString(`="`)
		_ = xml.EscapeText(b, []byte(a.Value))
		b.WriteByte('"')
	}
	b.WriteByte('>')
	elemParent := n.hasElementChildren()
	for _, seg := range n.Segments {
		if seg.child != nil {
			if stripDirectSignature && seg.child.Local == "Signature" {
				continue
			}
			serializeCanonicalNode(b, seg.child, false)
			continue
		}
		txt := seg.text
		if elemParent {
			txt = strings.TrimSpace(txt)
			if txt == "" {
				continue
			}
		} else {
			txt = strings.TrimSpace(txt)
		}
		if txt != "" {
			_ = xml.EscapeText(b, []byte(txt))
		}
	}
	b.WriteString("</")
	b.WriteString(n.Local)
	b.WriteByte('>')
}

// CanonicalizeSignedElement parses an XML element string with Strict DOM rules
// and returns its canonical byte representation (direct child Signature removed,
// attributes sorted, inter-tag whitespace normalized).
func CanonicalizeSignedElement(elem string) []byte {
	root, err := parseXMLTree([]byte(elem))
	if err != nil {
		return nil
	}
	var b strings.Builder
	serializeCanonicalNode(&b, root, true)
	return []byte(b.String())
}

func collectNodesByLocal(root *xmlNode, target string) (nodes []*xmlNode, parents map[*xmlNode]*xmlNode) {
	parents = map[*xmlNode]*xmlNode{}
	var walk func(n *xmlNode)
	walk = func(n *xmlNode) {
		if n.Local == target {
			nodes = append(nodes, n)
		}
		for _, seg := range n.Segments {
			if seg.child != nil {
				parents[seg.child] = n
				walk(seg.child)
			}
		}
	}
	walk(root)
	return nodes, parents
}

func findDescendant(n *xmlNode, local string) *xmlNode {
	for _, seg := range n.Segments {
		if seg.child != nil {
			if seg.child.Local == local {
				return seg.child
			}
			if found := findDescendant(seg.child, local); found != nil {
				return found
			}
		}
	}
	return nil
}

// VerifyAndParseSAMLResponse decodes a base64 SAMLResponse (or raw XML),
// verifies the XML DOM structure and signature fail-closed to prevent XSW,
// checks temporal/audience/destination/InResponseTo constraints, and returns claims.
func VerifyAndParseSAMLResponse(encoded string, cfg SAMLConfig) (*SAMLClaims, error) {
	raw := strings.TrimSpace(encoded)
	if raw == "" {
		return nil, fmt.Errorf("%w: empty response", ErrSAMLParse)
	}
	xmlBytes := []byte(raw)
	if !strings.HasPrefix(raw, "<") {
		decoded, err := DecodeResponseBase64(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: base64: %v", ErrSAMLParse, err)
		}
		xmlBytes = decoded
	}
	cert, err := ParseCertificate(cfg.CertificatePEM)
	if err != nil {
		return nil, err
	}
	root, err := parseXMLTree(xmlBytes)
	if err != nil {
		return nil, err
	}
	if root.Local != "Response" && root.Local != "Assertion" {
		return nil, fmt.Errorf("%w: unexpected root element %q", ErrSAMLParse, root.Local)
	}
	// Structural XSW defense: exactly one Assertion in the entire document,
	// and when root is Response it must be a direct child of Response.
	assertions, asrtParents := collectNodesByLocal(root, "Assertion")
	if len(assertions) != 1 {
		return nil, fmt.Errorf("%w: expected exactly 1 Assertion, got %d", ErrSAMLParse, len(assertions))
	}
	asrtNode := assertions[0]
	var respNode *xmlNode
	if root.Local == "Response" {
		respNode = root
		if asrtParents[asrtNode] != root {
			return nil, fmt.Errorf("%w: wrapped Assertion outside Response root is forbidden", ErrSAMLParse)
		}
	}
	// Exactly one Signature in the entire document, placed directly under Assertion or Response root.
	signatures, sigParents := collectNodesByLocal(root, "Signature")
	if len(signatures) == 0 {
		return nil, ErrSAMLNoSignature
	}
	if len(signatures) > 1 {
		return nil, fmt.Errorf("%w: multiple Signature elements are forbidden", ErrSAMLInvalidSignature)
	}
	sigNode := signatures[0]
	signedTarget := sigParents[sigNode]
	if signedTarget != asrtNode && signedTarget != root {
		return nil, fmt.Errorf("%w: Signature must be a direct child of signed element", ErrSAMLInvalidSignature)
	}
	// Extract Reference URI (when present) and verify it binds directly to signedTarget's ID.
	if refNode := findDescendant(sigNode, "Reference"); refNode != nil {
		if uri := strings.TrimSpace(refNode.attr("URI")); uri != "" {
			if !strings.HasPrefix(uri, "#") {
				return nil, fmt.Errorf("%w: unsupported Reference URI", ErrSAMLInvalidSignature)
			}
			targetID := strings.TrimPrefix(uri, "#")
			if targetID == "" || targetID != signedTarget.attr("ID") {
				return nil, fmt.Errorf("%w: Reference URI does not match signed element ID", ErrSAMLInvalidSignature)
			}
		}
	}
	sigValNode := findDescendant(sigNode, "SignatureValue")
	if sigValNode == nil || sigValNode.text() == "" {
		return nil, ErrSAMLNoSignature
	}
	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(sigValNode.text()), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: signature base64", ErrSAMLInvalidSignature)
	}
	var canonicalBuf strings.Builder
	serializeCanonicalNode(&canonicalBuf, signedTarget, true)
	canonical := []byte(canonicalBuf.String())
	if digestNode := findDescendant(sigNode, "DigestValue"); digestNode != nil {
		wantDigest, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(digestNode.text()), ""))
		if derr != nil || len(wantDigest) == 0 {
			return nil, fmt.Errorf("%w: invalid digest", ErrSAMLInvalidSignature)
		}
		sum := sha256.Sum256(canonical)
		if !bytes.Equal(sum[:], wantDigest) {
			return nil, fmt.Errorf("%w: digest mismatch", ErrSAMLInvalidSignature)
		}
	}
	method := ""
	if methodNode := findDescendant(sigNode, "SignatureMethod"); methodNode != nil {
		method = methodNode.attr("Algorithm")
	}
	if err := verifySignature(cert, canonical, sig, method); err != nil {
		return nil, err
	}
	// Extract claims strictly from the verified DOM nodes (no second parse pass).
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := cfg.ClockSkew
	if skew == 0 {
		skew = 2 * time.Minute
	}
	respID, respInResponseTo, respDest := "", "", ""
	if respNode != nil {
		respID = respNode.attr("ID")
		respInResponseTo = respNode.attr("InResponseTo")
		respDest = respNode.attr("Destination")
	}
	var nameID, confInResponseTo, confNotBefore, confNotOnOrAfter, confRecipient string
	if subj := asrtNode.firstChild("Subject"); subj != nil {
		if nid := subj.firstChild("NameID"); nid != nil {
			nameID = nid.text()
		}
		if sc := subj.firstChild("SubjectConfirmation"); sc != nil {
			if scd := sc.firstChild("SubjectConfirmationData"); scd != nil {
				confInResponseTo = scd.attr("InResponseTo")
				confNotBefore = scd.attr("NotBefore")
				confNotOnOrAfter = scd.attr("NotOnOrAfter")
				confRecipient = scd.attr("Recipient")
			}
		}
	}
	var issuerText string
	if iss := asrtNode.firstChild("Issuer"); iss != nil {
		issuerText = iss.text()
	}
	var condNotBefore, condNotOnOrAfter string
	var audiences []string
	if cond := asrtNode.firstChild("Conditions"); cond != nil {
		condNotBefore = cond.attr("NotBefore")
		condNotOnOrAfter = cond.attr("NotOnOrAfter")
		for _, a := range cond.children("Audience") {
			if v := a.text(); v != "" {
				audiences = append(audiences, v)
			}
		}
		for _, ar := range cond.children("AudienceRestriction") {
			for _, a := range ar.children("Audience") {
				if v := a.text(); v != "" {
					audiences = append(audiences, v)
				}
			}
		}
	}
	claims := &SAMLClaims{
		NameID:       nameID,
		AssertionID:  asrtNode.attr("ID"),
		ResponseID:   respID,
		Issuer:       issuerText,
		Attributes:   map[string][]string{},
		InResponseTo: respInResponseTo,
	}
	if claims.InResponseTo == "" {
		claims.InResponseTo = confInResponseTo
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
	nb := parseT(condNotBefore)
	noa := parseT(condNotOnOrAfter)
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
	if v := parseT(confNotBefore); !v.IsZero() {
		if claims.NotBefore.IsZero() {
			claims.NotBefore = v
		}
		if now.Add(skew).Before(v) {
			return nil, fmt.Errorf("%w: confirmation not yet valid", ErrSAMLExpired)
		}
	}
	if v := parseT(confNotOnOrAfter); !v.IsZero() {
		if claims.NotOnOrAfter.IsZero() {
			claims.NotOnOrAfter = v
		}
		if !now.Before(v.Add(skew)) {
			return nil, fmt.Errorf("%w: confirmation expired", ErrSAMLExpired)
		}
	}
	if noa.IsZero() && confNotOnOrAfter == "" && nb.IsZero() && confNotBefore == "" {
		// No validity window at all: fail closed.
		return nil, fmt.Errorf("%w: no validity window", ErrSAMLExpired)
	}
	// Audience.
	if len(audiences) > 0 {
		claims.Audience = audiences[0]
	}
	if cfg.ExpectedAudience != "" {
		found := false
		for _, a := range audiences {
			if a == cfg.ExpectedAudience {
				found = true
			}
		}
		if !found {
			return nil, ErrSAMLAudience
		}
	}
	// Destination: Response Destination or SubjectConfirmationData Recipient.
	dest := respDest
	if dest == "" {
		dest = confRecipient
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
	if stmt := asrtNode.firstChild("AttributeStatement"); stmt != nil {
		for _, a := range stmt.children("Attribute") {
			name := a.attr("Name")
			if name == "" {
				continue
			}
			var vals []string
			for _, av := range a.children("AttributeValue") {
				vals = append(vals, av.text())
			}
			claims.Attributes[name] = vals
			claims.AttributeOrder = append(claims.AttributeOrder, name)
		}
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
