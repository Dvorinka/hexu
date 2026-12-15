//go:build dbtest

package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
)

func wave8aCertPEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func wave8aSignedResponse(t *testing.T, key *rsa.PrivateKey, spEntity, acsURL, requestID, email string) string {
	t.Helper()
	nb := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	noa := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	assertion := fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_a1"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID><saml:SubjectConfirmation><saml:SubjectConfirmationData InResponseTo="%s" NotBefore="%s" NotOnOrAfter="%s" Recipient="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:Audience>%s</saml:Audience></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute><saml:Attribute Name="name"><saml:AttributeValue>Wave User</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>appsec</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		email, requestID, nb, noa, acsURL, nb, noa, spEntity, email)
	// Spec-style XMLDSig: digest over the enveloped Exclusive-C14N
	// assertion; signature over the canonicalized SignedInfo.
	digest := sha256.Sum256(auth.CanonicalizeSignedElement(assertion))
	signedInfo := `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_a1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	siDigest := sha256.Sum256(auth.CanonicalizeSignedElement(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	sigElem := `<ds:Signature>` + signedInfo + `<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></ds:Signature>`
	signedAssertion := strings.Replace(assertion, `ID="_a1">`, `ID="_a1">`+sigElem, 1)
	resp := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1" InResponseTo="%s" Destination="%s"><saml:Issuer>https://idp.example.com</saml:Issuer>%s</samlp:Response>`, requestID, acsURL, signedAssertion)
	return base64.StdEncoding.EncodeToString([]byte(resp))
}

func TestWave8ASAMLSCIMSIEMDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// --- SAML ---
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := wave8aCertPEM(t, key)
	slug := "corp-" + uuid.NewString()[:6]
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/sso/saml/providers", map[string]any{
		"slug": slug, "display_name": "Corp SAML", "idp_entity_id": "https://idp.example.com",
		"idp_sso_url": "https://idp.example.invalid/sso", "idp_certificate_pem": certPEM,
		"jit_enabled": true, "default_role": "member", "enabled": true,
	}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create saml provider = %d: %s", rec.Code, rec.Body.String())
	}
	// Metadata.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/saml/"+slug+"/metadata", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/samlmetadata+xml") {
		t.Fatalf("metadata content-type %q", ct)
	}
	// Start -> redirect to IdP with request ID in RelayState and bound HttpOnly state cookie.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/saml/"+slug+"/start?redirect_to=/dashboard", nil, nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("saml start = %d: %s", rec.Code, rec.Body.String())
	}
	var samlStateCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "hexu_saml_state" && c.Value != "" {
			samlStateCookie = c
		}
	}
	if samlStateCookie == nil {
		t.Fatal("saml start must set hexu_saml_state cookie")
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	requestID := loc.Query().Get("RelayState")
	if requestID == "" || loc.Query().Get("SAMLRequest") == "" {
		t.Fatalf("start redirect missing SAMLRequest/RelayState: %s", rec.Header().Get("Location"))
	}
	if samlStateCookie.Value != requestID {
		t.Fatalf("state cookie %q != RelayState %q", samlStateCookie.Value, requestID)
	}
	acsURL := cfg.PublicBaseURL + "/api/v1/auth/saml/" + slug + "/acs"
	spEntity := cfg.PublicBaseURL + "/api/v1/auth/saml/" + slug
	email := "wave8a-" + uuid.NewString()[:6] + "@example.invalid"
	samlResp := wave8aSignedResponse(t, key, spEntity, acsURL, requestID, email)
	form := url.Values{"SAMLResponse": {samlResp}, "RelayState": {requestID}}
	// Posting a valid signed SAMLResponse WITHOUT the bound state cookie must fail and must NOT consume state.
	reqNoCookie := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+slug+"/acs", strings.NewReader(form.Encode()))
	reqNoCookie.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recNoCookie := httptest.NewRecorder()
	srv.Engine.ServeHTTP(recNoCookie, reqNoCookie)
	if recNoCookie.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing state cookie, got %d: %s", recNoCookie.Code, recNoCookie.Body.String())
	}
	// Mismatched state cookie must also be rejected (consumed only if cookie matches, never forging across sessions).
	reqWrongCookie := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+slug+"/acs", strings.NewReader(form.Encode()))
	reqWrongCookie.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWrongCookie.AddCookie(&http.Cookie{Name: "hexu_saml_state", Value: "_wrong_state"})
	recWrongCookie := httptest.NewRecorder()
	srv.Engine.ServeHTTP(recWrongCookie, reqWrongCookie)
	if recWrongCookie.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 mismatched state cookie, got %d: %s", recWrongCookie.Code, recWrongCookie.Body.String())
	}
	// Valid ACS with matching state cookie succeeds.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+slug+"/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "dbtest-agent")
	req.AddCookie(samlStateCookie)
	rec2 := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusFound || rec2.Header().Get("Location") != "/dashboard" {
		t.Fatalf("acs = %d loc=%q body=%s", rec2.Code, rec2.Header().Get("Location"), rec2.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec2.Result().Cookies() {
		if c.Name == auth.SessionCookie && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("acs must set session cookie")
	}
	// Replay with old cookie must fail (state consumed).
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/saml/"+slug+"/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(samlStateCookie)
	rec3 := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec3, req)
	if rec3.Code == http.StatusFound {
		t.Fatal("SAML replay must not succeed")
	}

	// --- SCIM tokens + API ---
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "provisioner"}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scim token = %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)
	if !strings.HasPrefix(tokResp.Token, "hexu_scim_") {
		t.Fatalf("token prefix: %s", rec.Body.String())
	}
	authHdr := map[string]string{"Authorization": "Bearer " + tokResp.Token}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scim/v2/ServiceProviderConfig", nil, authHdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ServiceProviderConfig") {
		t.Fatalf("sp config = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/scim+json") {
		t.Fatalf("scim content-type %q", ct)
	}
	scimEmail := "scim-" + uuid.NewString()[:6] + "@example.invalid"
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/scim/v2/Users", map[string]any{
		"userName": scimEmail, "displayName": "SCIM Person", "active": true,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("scim create user = %d: %s", rec.Code, rec.Body.String())
	}
	var createdUser struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdUser)
	if createdUser.ID == "" {
		t.Fatalf("created user: %s", rec.Body.String())
	}
	// Filter list.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scim/v2/Users?filter="+url.QueryEscape(`userName eq "`+scimEmail+`"`), nil, authHdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), scimEmail) {
		t.Fatalf("scim list filter = %d: %s", rec.Code, rec.Body.String())
	}
	// PATCH active=false.
	rec = doJSONRequest(srv, http.MethodPatch, "/api/v1/scim/v2/Users/"+createdUser.ID, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	}, authHdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active":false`) {
		t.Fatalf("scim patch = %d: %s", rec.Code, rec.Body.String())
	}
	// Groups.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/scim/v2/Groups", map[string]any{
		"displayName": "SCIM Group " + uuid.NewString()[:6],
		"members":     []map[string]any{{"value": createdUser.ID}},
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("scim create group = %d: %s", rec.Code, rec.Body.String())
	}
	// Unauthenticated SCIM must fail.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scim/v2/Users", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("scim unauth = %d", rec.Code)
	}
	// DELETE user (removes membership).
	rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/scim/v2/Users/"+createdUser.ID, nil, authHdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("scim delete user = %d: %s", rec.Code, rec.Body.String())
	}
	// Revoke token -> no longer works.
	var tokList struct {
		Tokens []struct {
			ID string `json:"id"`
		} `json:"tokens"`
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scim/tokens", nil, nil, ownerCookie)
	_ = json.Unmarshal(rec.Body.Bytes(), &tokList)
	if len(tokList.Tokens) > 0 {
		rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/scim/tokens/"+tokList.Tokens[0].ID, nil, nil, ownerCookie)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("revoke scim token = %d: %s", rec.Code, rec.Body.String())
		}
		rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scim/v2/Users", nil, authHdr)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("revoked scim token must fail, got %d", rec.Code)
		}
	}

	// --- SIEM ---
	var siemBodies [][]byte
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		siemBodies = append(siemBodies, b)
		if r.Header.Get("X-Hexu-Signature-256") == "" {
			t.Errorf("missing SIEM signature header")
		}
		w.WriteHeader(204)
	}))
	defer siemSrv.Close()
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/siem/sinks", map[string]any{
		"name": "test-wh", "mode": "webhook", "endpoint": siemSrv.URL, "secret": "siem-secret-value", "enabled": true,
	}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create siem sink = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "siem-secret-value") {
		t.Fatal("SIEM sink response leaked secret")
	}
	var sinkResp struct {
		Sink struct {
			ID string `json:"id"`
		} `json:"sink"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sinkResp)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/siem/sinks/"+sinkResp.Sink.ID+"/flush", map[string]any{}, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("siem flush = %d: %s", rec.Code, rec.Body.String())
	}
	if len(siemBodies) == 0 || !strings.Contains(string(siemBodies[0]), `"source":"hexu"`) {
		t.Fatalf("siem deliveries=%d", len(siemBodies))
	}
	// Second flush: cursor advanced, nothing new except the flush audit event itself may appear once.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/siem/sinks/"+sinkResp.Sink.ID+"/flush", map[string]any{}, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("siem flush2 = %d: %s", rec.Code, rec.Body.String())
	}
	// SSRF endpoint rejected at create.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/siem/sinks", map[string]any{
		"name": "bad", "mode": "webhook", "endpoint": "https://169.254.169.254/hook",
	}, nil, ownerCookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("ssrf sink must be rejected = %d: %s", rec.Code, rec.Body.String())
	}
	_ = ctx
}
