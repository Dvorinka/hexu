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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OIDCConfig configures one provider. ClientSecret may be empty (public client with PKCE).
type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
}

// Discovery is the parsed .well-known/openid-configuration document.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	SubjectTypesSupported []string `json:"subject_types_supported"`
}

// Claims is a verified ID token.
type Claims struct {
	Subject   string         `json:"sub"`
	Email     string         `json:"email"`
	Name      string         `json:"name"`
	Issuer    string         `json:"iss"`
	Audience  []string       `json:"-"`
	ExpiresAt time.Time      `json:"-"`
	Groups    []string       `json:"-"`
	Raw       map[string]any `json:"-"`
}

// Client is a stdlib-only OIDC relying-party client.
type Client struct {
	cfg  OIDCConfig
	http *http.Client
}

func NewOIDCClient(cfg OIDCConfig, hc *http.Client) (*Client, error) {
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.RedirectURI = strings.TrimSpace(cfg.RedirectURI)
	if cfg.IssuerURL == "" || cfg.ClientID == "" || cfg.RedirectURI == "" {
		return nil, errors.New("issuer URL, client ID and redirect URI are required")
	}
	if err := validateOIDCURL(cfg.IssuerURL); err != nil {
		return nil, err
	}
	if err := validateOIDCURL(cfg.RedirectURI); err != nil {
		return nil, err
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, http: hc}, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateOIDCURL(raw string) error {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return errors.New("url contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("url %q must have a host and no userinfo or fragment", raw)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && (ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		return fmt.Errorf("url %q host is not allowed", raw)
	}
	if strings.EqualFold(host, "metadata.google.internal") {
		return fmt.Errorf("url %q host is not allowed", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && isLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("url %q must use https (http is allowed only for loopback)", raw)
}

func (c *Client) getJSON(ctx context.Context, rawURL string, out any) error {
	if err := validateOIDCURL(rawURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc endpoint returned status %d", resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}

// Discover fetches and validates issuer discovery.
func (c *Client) Discover(ctx context.Context) (Discovery, error) {
	var d Discovery
	if err := c.getJSON(ctx, c.cfg.IssuerURL+"/.well-known/openid-configuration", &d); err != nil {
		return Discovery{}, fmt.Errorf("discover: %w", err)
	}
	for _, endpoint := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		if err := validateOIDCURL(endpoint); err != nil {
			return Discovery{}, fmt.Errorf("discovery endpoint: %w", err)
		}
	}
	if d.Issuer == "" || d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return Discovery{}, errors.New("discovery document missing required endpoints")
	}
	if strings.TrimRight(d.Issuer, "/") != c.cfg.IssuerURL {
		return Discovery{}, errors.New("discovered issuer does not match configured issuer")
	}
	return d, nil
}

// NewPKCEVerifier returns a high-entropy verifier.
func NewPKCEVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// PKCEChallenge returns the S256 challenge for verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewStateNonce returns random state and nonce values.
func NewStateNonce() (state, nonce string, err error) {
	mk := func() (string, error) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(b), nil
	}
	state, err = mk()
	if err != nil {
		return "", "", err
	}
	nonce, err = mk()
	return state, nonce, err
}

// AuthorizationURL builds the PKCE authorization URL.
func (c *Client) AuthorizationURL(d Discovery, state, nonce, challenge string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	return d.AuthorizationEndpoint + "?" + q.Encode()
}

// ExchangeCode swaps an authorization code for tokens and returns the ID token.
func (c *Client) ExchangeCode(ctx context.Context, d Discovery, code, verifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("code_verifier", verifier)
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	if tok.IDToken == "" {
		return "", errors.New("token response missing id_token")
	}
	return tok.IDToken, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

func decodeB64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func padLeft(b []byte, size int) []byte {
	if len(b) >= size {
		return b[len(b)-size:]
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func (k jwk) rsaPub() (*rsa.PublicKey, error) {
	nBytes, err := decodeB64(k.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := decodeB64(k.E)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Int64() > 1<<31-1 {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: n, E: int(eBig.Int64())}, nil
}

func (k jwk) ecPub() (*ecdsa.PublicKey, error) {
	if k.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
	}
	xBytes, err := decodeB64(k.X)
	if err != nil {
		return nil, err
	}
	yBytes, err := decodeB64(k.Y)
	if err != nil {
		return nil, err
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1:33], padLeft(xBytes, 32))
	copy(point[33:65], padLeft(yBytes, 32))
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

// VerifyIDToken verifies signature (RS256/ES256), iss, aud, exp and nonce.
func (c *Client) VerifyIDToken(ctx context.Context, d Discovery, raw string, expectedNonce string) (*Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed ID token")
	}
	headerBytes, err := decodeB64(parts[0])
	if err != nil {
		return nil, err
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, err
	}
	alg, _ := header["alg"].(string)
	kid, _ := header["kid"].(string)
	if alg != "RS256" && alg != "ES256" {
		return nil, fmt.Errorf("unsupported ID token alg %q", alg)
	}
	if kid == "" {
		return nil, errors.New("ID token missing kid")
	}
	var doc jwksDoc
	if err := c.getJSON(ctx, d.JWKSURI, &doc); err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	var key *jwk
	for i := range doc.Keys {
		if doc.Keys[i].Kid == kid {
			key = &doc.Keys[i]
			break
		}
	}
	if key == nil {
		return nil, errors.New("ID token signing key not found in JWKS")
	}
	sig, err := decodeB64(parts[2])
	if err != nil {
		return nil, err
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	switch alg {
	case "RS256":
		if key.Kty != "RSA" {
			return nil, errors.New("key type does not match RS256")
		}
		pub, err := key.rsaPub()
		if err != nil {
			return nil, err
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return nil, fmt.Errorf("ID token signature: %w", err)
		}
	case "ES256":
		if key.Kty != "EC" {
			return nil, errors.New("key type does not match ES256")
		}
		pub, err := key.ecPub()
		if err != nil {
			return nil, err
		}
		if len(sig) != 64 {
			return nil, errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return nil, errors.New("ID token signature verification failed")
		}
	}
	payloadBytes, err := decodeB64(parts[1])
	if err != nil {
		return nil, err
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return nil, err
	}
	claims := &Claims{Raw: rawClaims}
	claims.Subject, _ = rawClaims["sub"].(string)
	claims.Email, _ = rawClaims["email"].(string)
	claims.Name, _ = rawClaims["name"].(string)
	claims.Issuer, _ = rawClaims["iss"].(string)
	if expF, ok := rawClaims["exp"].(float64); ok {
		claims.ExpiresAt = time.Unix(int64(expF), 0).UTC()
	}
	switch aud := rawClaims["aud"].(type) {
	case string:
		claims.Audience = []string{aud}
	case []any:
		for _, v := range aud {
			if s, ok := v.(string); ok {
				claims.Audience = append(claims.Audience, s)
			}
		}
	}
	if g, ok := rawClaims["groups"].([]any); ok {
		for _, v := range g {
			if s, ok := v.(string); ok {
				claims.Groups = append(claims.Groups, s)
			}
		}
	}
	if strings.TrimRight(claims.Issuer, "/") != strings.TrimRight(d.Issuer, "/") {
		return nil, errors.New("ID token issuer mismatch")
	}
	audOK := false
	for _, a := range claims.Audience {
		if a == c.cfg.ClientID {
			audOK = true
		}
	}
	if !audOK {
		return nil, errors.New("ID token audience mismatch")
	}
	if claims.ExpiresAt.IsZero() || !claims.ExpiresAt.After(time.Now().UTC().Add(-time.Minute)) {
		return nil, errors.New("ID token expired")
	}
	if expectedNonce != "" {
		nonce, _ := rawClaims["nonce"].(string)
		if nonce != expectedNonce {
			return nil, errors.New("ID token nonce mismatch")
		}
	}
	if claims.Subject == "" {
		return nil, errors.New("ID token missing sub")
	}
	return claims, nil
}

// GroupClaim extracts a groups-like claim by name from raw claims (for providers
// using a non-default group claim configured on the provider record).
func GroupsFromClaims(raw map[string]any, claim string) []string {
	if claim == "" {
		claim = "groups"
	}
	v, ok := raw[claim]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case []any:
		out := []string{}
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{t}
	}
	return nil
}
