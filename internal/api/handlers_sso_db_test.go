//go:build dbtest

package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

type apiMockIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	nonce  string
}

func (m *apiMockIdP) sign(issuer, aud, nonce, email string) string {
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": m.kid})
	p, _ := json.Marshal(map[string]any{
		"iss": issuer, "aud": aud, "sub": "subj-" + email, "email": email, "name": "SSO User",
		"nonce": nonce, "groups": []string{"devs"}, "exp": time.Now().Add(time.Hour).Unix(),
	})
	input := enc(h) + "." + enc(p)
	d := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, d[:])
	return input + "." + enc(sig)
}

func newAPIMockIdP(t *testing.T) *apiMockIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &apiMockIdP{key: key, kid: "k1"}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := m.key.Public().(*rsa.PublicKey)
		e := []byte{byte(pub.E >> 16), byte(pub.E >> 8), byte(pub.E)}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": m.kid, "n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e)}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "good-code" {
			http.Error(w, "bad code", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": m.sign(srv.URL, "api-client", m.nonce, mEmailForNonce(m))})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	m.server = srv
	return m
}

func mEmailForNonce(m *apiMockIdP) string { return "ssouser-" + m.nonce[:6] + "@example.invalid" }

func TestSSOPoliciesFleetAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	mock := newAPIMockIdP(t)
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	slug := "corp-" + uuid.NewString()[:6]
	// Admin creates SSO provider.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/sso/providers", map[string]any{
		"slug": slug, "display_name": "Corp SSO", "issuer_url": mock.server.URL, "client_id": "api-client",
		"client_secret": "s3cr3t-value", "scopes": []string{"openid", "profile", "email"},
		"jit_enabled": true, "default_role": "member", "group_claim": "groups", "enabled": true,
	}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create provider = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cr3t-value") {
		t.Fatal("provider response leaked client secret")
	}
	var provResp struct {
		Provider struct {
			ID string `json:"id"`
		} `json:"provider"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &provResp)

	// Public list (no auth) shows org_slug, no secrets.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/oidc/providers", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), slug) || strings.Contains(rec.Body.String(), "s3cr3t") {
		t.Fatalf("public providers = %d: %s", rec.Code, rec.Body.String())
	}
	// Admin list.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/sso/providers", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list = %d: %s", rec.Code, rec.Body.String())
	}

	// Start flow.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/oidc/"+slug+"/start", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body.String())
	}
	var startResp struct {
		AuthorizationURL string `json:"authorization_url"`
		State            string `json:"state"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	escaped, err := url.Parse(startResp.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	mock.nonce = escaped.Query().Get("nonce")
	// e-mail inside token is derived from nonce; capture expected via mock helper used at sign time (same nonce).
	// Callback.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/"+slug+"/callback?code=good-code&state="+startResp.State, nil)
	req.Header.Set("User-Agent", "dbtest-agent")
	rec2 := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusFound {
		t.Fatalf("callback = %d: %s", rec2.Code, rec2.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec2.Result().Cookies() {
		if c.Name == auth.SessionCookie && c.Value != "" {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("callback must set HttpOnly session cookie: %v", rec2.Result().Cookies())
	}
	// Session inventory with SSO cookie.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/auth/sessions", nil, nil, sessCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions = %d: %s", rec.Code, rec.Body.String())
	}
	var sessResp struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessResp)
	if len(sessResp.Sessions) == 0 || !sessResp.Sessions[0].Current {
		t.Fatalf("sessions=%s", rec.Body.String())
	}
	// Revoke-all except current keeps current.
	rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/auth/sessions", nil, nil, sessCookie)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("revoke all = %d: %s", rec.Code, rec.Body.String())
	}
	// Policy CRUD.
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/org/policy", map[string]any{
		"denied_licenses": []string{"GPL-3.0"}, "block_malicious": true, "fail_on_severity": "high",
		"sla_days": map[string]int{"critical": 7},
	}, nil, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("put policy = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/org/policy", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GPL-3.0") {
		t.Fatalf("get policy = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/org/policy", map[string]any{"denied_licenses": []string{"GPL-3.0"}}, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"revision":2`) {
		t.Fatalf("put policy2 = %d: %s", rec.Code, rec.Body.String())
	}
	// Fleet status includes update/agent workers.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/fleet/status", nil, nil, ownerCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"update_workers"`) || !strings.Contains(rec.Body.String(), `"agent_workers"`) {
		t.Fatalf("fleet = %d: %s", rec.Code, rec.Body.String())
	}
	// Delete provider.
	rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/auth/sso/providers/"+provResp.Provider.ID, nil, nil, ownerCookie)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete provider = %d: %s", rec.Code, rec.Body.String())
	}
	_ = ctx
	_ = context.Background
}
