package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	nonce  string
	code   string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (m *mockIdP) signIDToken(issuer, audience, nonce string) string {
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": m.kid}
	claims := map[string]any{
		"iss": issuer, "aud": audience, "sub": "subject-123", "email": "alice@example.com", "name": "Alice",
		"nonce": nonce, "groups": []string{"devs"},
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(p)
	digest := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	return input + "." + b64(sig)
}

func newMockIdP(t *testing.T) *mockIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIdP{key: key, kid: "test-key-1", nonce: "", code: "authcode-1"}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := m.key.Public().(*rsa.PublicKey)
		n := pub.N.Bytes()
		e := []byte{byte(pub.E >> 16), byte(pub.E >> 8), byte(pub.E)}
		for len(e) > 0 && e[0] == 0 {
			e = e[1:]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": m.kid, "use": "sig", "alg": "RS256", "n": b64(n), "e": b64(e),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if r.Form.Get("code") != m.code {
			http.Error(w, "bad code", 400)
			return
		}
		// verifier check is exercised by client test via PKCE challenge not here; accept.
		nonce := r.Form.Get("nonce")
		_ = nonce
		// Client does not send nonce at token endpoint; mock returns token with m.nonce captured from authorize.
		tok := m.signIDToken(srv.URL, "test-client", m.nonce)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": tok, "access_token": "at", "token_type": "Bearer"})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		m.nonce = r.URL.Query().Get("nonce")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	m.server = srv
	return m
}

func TestOIDCFlowRS256PKCE(t *testing.T) {
	m := newMockIdP(t)
	cfg := OIDCConfig{IssuerURL: m.server.URL, ClientID: "test-client", RedirectURI: m.server.URL + "/callback"}
	client, err := NewOIDCClient(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	disc, err := client.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewPKCEVerifier()
	if err != nil {
		t.Fatal(err)
	}
	challenge := PKCEChallenge(verifier)
	if challenge == verifier || challenge == "" {
		t.Fatalf("challenge must differ from verifier")
	}
	state, nonce, err := NewStateNonce()
	if err != nil {
		t.Fatal(err)
	}
	authURL := client.AuthorizationURL(disc, state, nonce, challenge)
	if !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "state="+state) {
		t.Fatalf("auth url missing params: %s", authURL)
	}
	// Simulate authorize to capture nonce in mock.
	resp, err := http.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	idToken, err := client.ExchangeCode(context.Background(), disc, m.code, verifier)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.VerifyIDToken(context.Background(), disc, idToken, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "subject-123" || claims.Email != "alice@example.com" {
		t.Fatalf("claims=%+v", claims)
	}
	if len(claims.Groups) != 1 || claims.Groups[0] != "devs" {
		t.Fatalf("groups=%v", claims.Groups)
	}
	// Tampered token must fail.
	parts := strings.Split(idToken, ".")
	parts[2] = b64([]byte("bad-signature-padding-padding"))
	if _, err := client.VerifyIDToken(context.Background(), disc, strings.Join(parts, "."), nonce); err == nil {
		t.Fatal("expected tampered token rejection")
	}
	// Wrong nonce must fail.
	if _, err := client.VerifyIDToken(context.Background(), disc, idToken, "wrong"); err == nil {
		t.Fatal("expected nonce rejection")
	}
}

func TestOIDCFlowES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var srv *httptest.Server
	sign := func(issuer, nonce string) string {
		h, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": "ec1"})
		p, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "test-client", "sub": "ec-sub", "email": "ec@example.com", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix()})
		input := b64(h) + "." + b64(p)
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return input + "." + b64(sig)
	}
	// Need big.Int FillBytes (Go 1.15+).
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pubBytes, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		xb := pubBytes[1:33]
		yb := pubBytes[33:65]
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "EC", "kid": "ec1", "crv": "P-256", "x": b64(xb), "y": b64(yb)}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": sign(srv.URL, "nonce-ec")})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	client, err := NewOIDCClient(OIDCConfig{IssuerURL: srv.URL, ClientID: "test-client", RedirectURI: srv.URL + "/cb"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	disc, err := client.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := client.ExchangeCode(context.Background(), disc, "code", "verifier")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.VerifyIDToken(context.Background(), disc, tok, "nonce-ec")
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "ec-sub" {
		t.Fatalf("claims=%+v", claims)
	}
}

func TestOIDCRejectsNonHTTPS(t *testing.T) {
	if _, err := NewOIDCClient(OIDCConfig{IssuerURL: "http://example.com", ClientID: "x", RedirectURI: "https://example.com/cb"}, nil); err == nil {
		t.Fatal("expected https requirement for non-loopback")
	}
	if _, err := NewOIDCClient(OIDCConfig{IssuerURL: "https://169.254.169.254", ClientID: "x", RedirectURI: "https://example.com/cb"}, nil); err == nil {
		t.Fatal("expected metadata IP rejection")
	}
}
