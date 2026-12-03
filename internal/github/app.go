package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// App authenticates as a GitHub App and mints installation tokens.
type App struct {
	id   string
	key  *rsa.PrivateKey
	base string
	mu   sync.Mutex
	toks map[int64]installationToken
}

type installationToken struct {
	token   string
	expires time.Time
}

// NewApp parses a PEM RSA private key.
func NewApp(id, privateKeyPEM, apiBase string) (*App, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("github app private key is not PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse github app private key: %w", err)
		}
		var ok bool
		key, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("github app private key is not RSA")
		}
	}
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	return &App{id: id, key: key, base: strings.TrimRight(apiBase, "/"), toks: map[int64]installationToken{}}, nil
}

func (a *App) jwt() (string, error) {
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": a.id,
	})
	enc := base64.RawURLEncoding
	msg := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return msg + "." + enc.EncodeToString(sig), nil
}

func (a *App) do(ctx context.Context, method, path string, body, out any) error {
	jwt, err := a.jwt()
	if err != nil {
		return err
	}
	return New(a.base, jwt).do(ctx, method, path, body, out)
}

// InstallationToken mints or reuses an installation access token.
func (a *App) InstallationToken(ctx context.Context, installationID int64) (string, error) {
	a.mu.Lock()
	if tok, ok := a.toks[installationID]; ok && time.Until(tok.expires) > time.Minute {
		a.mu.Unlock()
		return tok.token, nil
	}
	a.mu.Unlock()
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", installationID)
	if err := a.do(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return "", err
	}
	a.mu.Lock()
	a.toks[installationID] = installationToken{token: out.Token, expires: out.ExpiresAt}
	a.mu.Unlock()
	return out.Token, nil
}

// InstallationClient returns an installation-token client.
func (a *App) InstallationClient(ctx context.Context, installationID int64) (*Client, error) {
	tok, err := a.InstallationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	return New(a.base, tok), nil
}
