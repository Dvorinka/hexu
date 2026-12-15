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
	"crypto/sha512"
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
	Prefix   string // raw qname prefix from the source document ("" if unprefixed)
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
// nesting, and duplicate IDs anywhere in the document. RawToken preserves
// source qname prefixes, which spec canonicalization requires.
func parseXMLTree(raw []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	var root *xmlNode
	var stack []*xmlNode
	seenIDs := map[string]bool{}
	for {
		tok, err := dec.RawToken()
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
				Local:  t.Name.Local,
				Prefix: t.Name.Space,
				Attrs:  append([]xml.Attr(nil), t.Attr...),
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
			if len(stack) == 0 || stack[len(stack)-1].Local != t.Name.Local || stack[len(stack)-1].Prefix != t.Name.Space {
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

const (
	xmlNamespaceURI          = "http://www.w3.org/XML/1998/namespace"
	excC14NMethod            = "http://www.w3.org/2001/10/xml-exc-c14n#"
	inclusiveC14NMethod      = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	c14n11Method             = "http://www.w3.org/2006/12/xml-c14n11"
	envelopedSignatureMethod = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

type c14nOptions struct {
	exclusive      bool
	inclusive      map[string]bool // Exclusive C14N InclusiveNamespaces prefixes; "" = default ns
	stripSignature bool            // enveloped-signature transform at the apex element
}

// c14nOptionsForMethod maps a declared canonicalization method URI to
// options. WithComments variants are rejected: the parser drops comments,
// so they cannot be reproduced faithfully (SAML mandates the
// without-comments forms for signed elements).
func c14nOptionsForMethod(method string, inclusive map[string]bool, strip bool) (c14nOptions, error) {
	switch method {
	case excC14NMethod:
		return c14nOptions{exclusive: true, inclusive: inclusive, stripSignature: strip}, nil
	case inclusiveC14NMethod, c14n11Method:
		return c14nOptions{exclusive: false, stripSignature: strip}, nil
	}
	return c14nOptions{}, fmt.Errorf("%w: unsupported canonicalization method %q", ErrSAMLInvalidSignature, method)
}

func escapeC14NText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeC14NAttr(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isNamespaceDecl(a xml.Attr) bool {
	return a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns")
}

func applyNamespaceDecls(scope map[string]string, n *xmlNode) {
	for _, a := range n.Attrs {
		if a.Name.Space == "xmlns" {
			scope[a.Name.Local] = a.Value
		} else if a.Name.Space == "" && a.Name.Local == "xmlns" {
			scope[""] = a.Value
		}
	}
}

// canonicalizeElement renders target (a subtree of docRoot) per RFC 3741
// exclusive C14N or Canonical XML 1.0/1.1 inclusive C14N (without
// comments). Ancestor namespace scope is accumulated from docRoot so
// apex rendering matches XMLDSig subtree canonicalization.
func canonicalizeElement(docRoot, target *xmlNode, opts c14nOptions) ([]byte, error) {
	parents := map[*xmlNode]*xmlNode{}
	var build func(n *xmlNode)
	build = func(n *xmlNode) {
		for _, seg := range n.Segments {
			if seg.child != nil {
				parents[seg.child] = n
				build(seg.child)
			}
		}
	}
	build(docRoot)
	var path []*xmlNode
	for cur := target; cur != nil; cur = parents[cur] {
		path = append([]*xmlNode{cur}, path...)
	}
	if len(path) == 0 || path[0] != docRoot {
		return nil, fmt.Errorf("%w: canonicalization target outside document", ErrSAMLParse)
	}
	scope := map[string]string{"xml": xmlNamespaceURI}
	for _, anc := range path[:len(path)-1] {
		applyNamespaceDecls(scope, anc)
	}
	var b strings.Builder
	if err := serializeCanonicalElement(&b, target, scope, map[string]string{}, opts, true); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func serializeCanonicalElement(b *strings.Builder, n *xmlNode, parentScope, rendered map[string]string, opts c14nOptions, apex bool) error {
	scope := make(map[string]string, len(parentScope)+2)
	for k, v := range parentScope {
		scope[k] = v
	}
	applyNamespaceDecls(scope, n)

	utilized := map[string]bool{}
	candidates := map[string]bool{}
	if opts.exclusive {
		utilized[n.Prefix] = true
		candidates[n.Prefix] = true
		for _, a := range n.Attrs {
			if isNamespaceDecl(a) || a.Name.Space == "" || a.Name.Space == "xml" {
				continue
			}
			utilized[a.Name.Space] = true
			candidates[a.Name.Space] = true
		}
		for p := range opts.inclusive {
			candidates[p] = true
		}
	} else {
		for p := range scope {
			candidates[p] = true
		}
		if _, ok := rendered[""]; ok {
			candidates[""] = true
		}
	}
	renders := map[string]string{}
	for p := range candidates {
		if p == "xml" {
			continue
		}
		uri, declared := scope[p]
		if !declared {
			if p != "" && utilized[p] {
				return fmt.Errorf("%w: undeclared namespace prefix %q", ErrSAMLParse, p)
			}
			if p == "" {
				if rv, okr := rendered[""]; okr && rv != "" {
					renders[""] = ""
				}
			}
			continue
		}
		if rv, okr := rendered[p]; okr && rv == uri {
			continue
		}
		if p == "" && uri == "" {
			if rv, okr := rendered[""]; !okr || rv == "" {
				continue
			}
		}
		renders[p] = uri
	}
	prefixes := make([]string, 0, len(renders))
	for p := range renders {
		prefixes = append(prefixes, p)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i] == "" {
			return true
		}
		if prefixes[j] == "" {
			return false
		}
		return prefixes[i] < prefixes[j]
	})

	qname := n.Local
	if n.Prefix != "" {
		qname = n.Prefix + ":" + n.Local
	}
	b.WriteByte('<')
	b.WriteString(qname)
	for _, p := range prefixes {
		b.WriteByte(' ')
		if p == "" {
			b.WriteString("xmlns")
		} else {
			b.WriteString("xmlns:")
			b.WriteString(p)
		}
		b.WriteString(`="`)
		b.WriteString(escapeC14NAttr(renders[p]))
		b.WriteByte('"')
	}

	type c14nAttr struct{ uri, prefix, local, value string }
	var attrs []c14nAttr
	for _, a := range n.Attrs {
		if isNamespaceDecl(a) {
			continue
		}
		uri := ""
		if a.Name.Space != "" {
			if a.Name.Space == "xml" {
				uri = xmlNamespaceURI
			} else {
				u, ok := scope[a.Name.Space]
				if !ok {
					return fmt.Errorf("%w: undeclared attribute namespace prefix %q", ErrSAMLParse, a.Name.Space)
				}
				uri = u
			}
		}
		attrs = append(attrs, c14nAttr{uri, a.Name.Space, a.Name.Local, a.Value})
	}
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].uri != attrs[j].uri {
			return attrs[i].uri < attrs[j].uri
		}
		return attrs[i].local < attrs[j].local
	})
	for _, a := range attrs {
		b.WriteByte(' ')
		if a.prefix != "" {
			b.WriteString(a.prefix)
			b.WriteByte(':')
		}
		b.WriteString(a.local)
		b.WriteString(`="`)
		b.WriteString(escapeC14NAttr(a.value))
		b.WriteByte('"')
	}
	b.WriteByte('>')

	childRendered := make(map[string]string, len(rendered)+len(renders))
	for k, v := range rendered {
		childRendered[k] = v
	}
	for k, v := range renders {
		childRendered[k] = v
	}
	for _, seg := range n.Segments {
		if seg.child == nil {
			b.WriteString(escapeC14NText(seg.text))
			continue
		}
		if apex && opts.stripSignature && seg.child.Local == "Signature" {
			continue
		}
		if err := serializeCanonicalElement(b, seg.child, scope, childRendered, opts, false); err != nil {
			return err
		}
	}
	b.WriteString("</")
	b.WriteString(qname)
	b.WriteByte('>')
	return nil
}

// CanonicalizeSignedElement parses an XML element string with Strict DOM
// rules and returns its Exclusive C14N (without comments) byte
// representation with any direct-child Signature removed (enveloped
// transform). Returns nil on parse or canonicalization failure.
func CanonicalizeSignedElement(elem string) []byte {
	root, err := parseXMLTree([]byte(elem))
	if err != nil {
		return nil
	}
	out, err := canonicalizeElement(root, root, c14nOptions{exclusive: true, stripSignature: true})
	if err != nil {
		return nil
	}
	return out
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
	// XMLDSig verification: digest over the enveloped-transformed signed
	// element, signature over the canonicalized SignedInfo.
	siNode := findDescendant(sigNode, "SignedInfo")
	if siNode == nil {
		return nil, fmt.Errorf("%w: missing SignedInfo", ErrSAMLInvalidSignature)
	}
	refNode := findDescendant(siNode, "Reference")
	if refNode == nil {
		return nil, fmt.Errorf("%w: missing Reference", ErrSAMLInvalidSignature)
	}
	digestC14NMethod := excC14NMethod
	var digestInclusive map[string]bool
	if transformsNode := findDescendant(refNode, "Transforms"); transformsNode != nil {
		for _, seg := range transformsNode.Segments {
			t := seg.child
			if t == nil || t.Local != "Transform" {
				continue
			}
			switch alg := t.attr("Algorithm"); alg {
			case envelopedSignatureMethod:
				// Stripping the direct-child Signature is structural:
				// sigNode is a direct child of signedTarget (checked
				// above), and the digest comparison enforces the rest.
			case excC14NMethod, inclusiveC14NMethod, c14n11Method:
				digestC14NMethod = alg
				digestInclusive = inclusiveNamespacesOf(t)
			default:
				return nil, fmt.Errorf("%w: unsupported transform %q", ErrSAMLInvalidSignature, alg)
			}
		}
	}
	digestOpts, err := c14nOptionsForMethod(digestC14NMethod, digestInclusive, true)
	if err != nil {
		return nil, err
	}
	canonical, err := canonicalizeElement(root, signedTarget, digestOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSAMLInvalidSignature, err)
	}
	digestNode := findDescendant(refNode, "DigestValue")
	if digestNode == nil {
		return nil, fmt.Errorf("%w: missing DigestValue", ErrSAMLInvalidSignature)
	}
	wantDigest, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(digestNode.text()), ""))
	if derr != nil || len(wantDigest) == 0 {
		return nil, fmt.Errorf("%w: invalid digest", ErrSAMLInvalidSignature)
	}
	digestAlg := ""
	if dm := findDescendant(refNode, "DigestMethod"); dm != nil {
		digestAlg = dm.attr("Algorithm")
	}
	gotDigest, err := digestForMethod(digestAlg, canonical)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(gotDigest, wantDigest) {
		return nil, fmt.Errorf("%w: digest mismatch", ErrSAMLInvalidSignature)
	}
	siC14NMethod := excC14NMethod
	var siInclusive map[string]bool
	if cm := findDescendant(siNode, "CanonicalizationMethod"); cm != nil {
		siC14NMethod = cm.attr("Algorithm")
		siInclusive = inclusiveNamespacesOf(cm)
	}
	siOpts, err := c14nOptionsForMethod(siC14NMethod, siInclusive, false)
	if err != nil {
		return nil, err
	}
	siCanonical, err := canonicalizeElement(root, siNode, siOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSAMLInvalidSignature, err)
	}
	method := ""
	if methodNode := findDescendant(siNode, "SignatureMethod"); methodNode != nil {
		method = methodNode.attr("Algorithm")
	}
	if err := verifySignature(cert, siCanonical, sig, method); err != nil {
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

// inclusiveNamespacesOf extracts the PrefixList from an
// InclusiveNamespaces child of a Transform or CanonicalizationMethod
// element. "#default" maps to the empty prefix.
func inclusiveNamespacesOf(parent *xmlNode) map[string]bool {
	for _, seg := range parent.Segments {
		if seg.child == nil || seg.child.Local != "InclusiveNamespaces" {
			continue
		}
		out := map[string]bool{}
		for _, f := range strings.Fields(seg.child.attr("PrefixList")) {
			if f == "#default" {
				out[""] = true
			} else {
				out[f] = true
			}
		}
		return out
	}
	return nil
}

// hashAlgForMethod selects the digest/signature hash from an XMLDSig
// method URI. SHA1/MD5/HMAC and unknown algorithms fail closed; an empty
// method defaults to SHA-256.
func hashAlgForMethod(method string) (crypto.Hash, error) {
	m := strings.ToLower(method)
	switch {
	case strings.Contains(m, "sha512"):
		return crypto.SHA512, nil
	case strings.Contains(m, "sha384"):
		return crypto.SHA384, nil
	case strings.Contains(m, "sha256") || method == "":
		return crypto.SHA256, nil
	}
	return 0, fmt.Errorf("%w: unsupported hash in method %q", ErrSAMLInvalidSignature, method)
}

func hashWith(alg crypto.Hash, data []byte) []byte {
	switch alg {
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	default:
		s := sha256.Sum256(data)
		return s[:]
	}
}

func digestForMethod(method string, data []byte) ([]byte, error) {
	alg, err := hashAlgForMethod(method)
	if err != nil {
		return nil, err
	}
	return hashWith(alg, data), nil
}

func verifySignature(cert *x509.Certificate, canonical, sig []byte, method string) error {
	m := strings.ToLower(method)
	if strings.Contains(m, "sha1") || strings.Contains(m, "hmac") || strings.Contains(m, "md5") {
		return fmt.Errorf("%w: unsupported signature method %q", ErrSAMLInvalidSignature, method)
	}
	hashAlg, err := hashAlgForMethod(method)
	if err != nil {
		return err
	}
	digest := hashWith(hashAlg, canonical)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if strings.Contains(m, "pss") {
			if err := rsa.VerifyPSS(pub, hashAlg, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hashAlg}); err != nil {
				return fmt.Errorf("%w: %v", ErrSAMLInvalidSignature, err)
			}
			return nil
		}
		if err := rsa.VerifyPKCS1v15(pub, hashAlg, digest, sig); err != nil {
			return fmt.Errorf("%w: %v", ErrSAMLInvalidSignature, err)
		}
		return nil
	case *ecdsa.PublicKey:
		rr, ss, ok2 := parseECDSASignature(sig, pub)
		if !ok2 {
			return fmt.Errorf("%w: malformed ECDSA signature", ErrSAMLInvalidSignature)
		}
		if !ecdsa.Verify(pub, digest, rr, ss) {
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
