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

// ScopedInstallationToken is a single-repository, narrowly scoped GitHub App token.
type ScopedInstallationToken struct {
	Token        string            `json:"token"`
	ExpiresAt    time.Time         `json:"expires_at"`
	Permissions  map[string]string `json:"permissions"`
	Repositories []string          `json:"repositories"`
}

var forbiddenTokenPermissions = map[string]bool{
	"workflows":            true,
	"actions":              true,
	"administration":       true,
	"secrets":              true,
	"organization_secrets": true,
	"environments":         true,
}

// CreateScopedInstallationToken mints an uncached single-repository GitHub App
// installation token with least-privilege permissions and rejects workflow/admin
// scopes fail-closed before calling GitHub.
func (a *App) CreateScopedInstallationToken(ctx context.Context, installationID int64, repoName string, permissions map[string]string) (ScopedInstallationToken, error) {
	repoName = strings.TrimSpace(repoName)
	if repoName == "" || len(repoName) > 128 || repoName == "." || repoName == ".." || strings.ContainsAny(repoName, "/ \t\r\n\x00") {
		return ScopedInstallationToken{}, fmt.Errorf("scoped installation token requires a single valid repository name")
	}
	if len(permissions) == 0 {
		return ScopedInstallationToken{}, fmt.Errorf("scoped installation token requires explicit permissions")
	}
	cloned := make(map[string]string, len(permissions))
	for rawKey, rawVal := range permissions {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		val := strings.ToLower(strings.TrimSpace(rawVal))
		if key == "" || val == "" || strings.ContainsAny(key+val, "\x00\r\n") {
			return ScopedInstallationToken{}, fmt.Errorf("scoped installation token contains invalid permission entry")
		}
		if forbiddenTokenPermissions[key] {
			return ScopedInstallationToken{}, fmt.Errorf("scoped installation token forbids privilege %q", key)
		}
		cloned[key] = val
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := fmt.Sprintf("/app/installations/%d/access_tokens", installationID)
	reqBody := map[string]any{
		"repositories": []string{repoName},
		"permissions":  cloned,
	}
	if err := a.do(ctx, http.MethodPost, path, reqBody, &out); err != nil {
		return ScopedInstallationToken{}, err
	}
	if strings.TrimSpace(out.Token) == "" || out.ExpiresAt.IsZero() {
		return ScopedInstallationToken{}, fmt.Errorf("github installation token response missing token or expires_at")
	}
	return ScopedInstallationToken{
		Token:        out.Token,
		ExpiresAt:    out.ExpiresAt,
		Permissions:  cloned,
		Repositories: []string{repoName},
	}, nil
}

// RevokeInstallationToken revokes an active GitHub App installation token using
// DELETE /installation/token authenticated with that token itself.
func RevokeInstallationToken(ctx context.Context, apiBase, token string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("installation token is required for revocation")
	}
	return New(apiBase, token).do(ctx, http.MethodDelete, "/installation/token", nil, nil)
}

// InstallationClient returns an installation-token client.
func (a *App) InstallationClient(ctx context.Context, installationID int64) (*Client, error) {
	tok, err := a.InstallationToken(ctx, installationID)
	if err != nil {
		return nil, err
	}
	return New(a.base, tok), nil
}

// AppMetadata describes a registered GitHub App fetched via GET /app.
type AppMetadata struct {
	ID                 int64             `json:"id"`
	Slug               string            `json:"slug"`
	Name               string            `json:"name"`
	Description        string            `json:"description"`
	HTMLURL            string            `json:"html_url"`
	ExternalURL        string            `json:"external_url"`
	Permissions        map[string]string `json:"permissions"`
	Events             []string          `json:"events"`
	InstallationsCount int               `json:"installations_count"`
}

// AppInstallation describes one GitHub App installation returned by GET /app/installations.
type AppInstallation struct {
	ID                  int64             `json:"id"`
	RepositorySelection string            `json:"repository_selection"`
	Permissions         map[string]string `json:"permissions"`
	Events              []string          `json:"events"`
	SuspendedAt         *time.Time        `json:"suspended_at"`
	HTMLURL             string            `json:"html_url"`
	Account             struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
}

// GetMetadata verifies App JWT authentication and retrieves live GitHub App metadata.
func (a *App) GetMetadata(ctx context.Context) (AppMetadata, error) {
	var out AppMetadata
	err := a.do(ctx, http.MethodGet, "/app", nil, &out)
	return out, err
}

// GetInstallation loads one live installation via GET /app/installations/{installation_id}.
func (a *App) GetInstallation(ctx context.Context, installationID int64) (AppInstallation, error) {
	var out AppInstallation
	path := fmt.Sprintf("/app/installations/%d", installationID)
	err := a.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// ListInstallations lists all installations of this GitHub App via GET /app/installations.
func (a *App) ListInstallations(ctx context.Context) ([]AppInstallation, error) {
	out := []AppInstallation{}
	for page := 1; page <= 20; page++ {
		var pageRows []AppInstallation
		path := fmt.Sprintf("/app/installations?per_page=100&page=%d", page)
		if err := a.do(ctx, http.MethodGet, path, nil, &pageRows); err != nil {
			return nil, err
		}
		out = append(out, pageRows...)
		if len(pageRows) < 100 {
			return out, nil
		}
	}
	return out, fmt.Errorf("app installation pagination exceeded 20 pages")
}
