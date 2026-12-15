// Package provider implements SSRF-guarded repository adapters, OAuth2 helpers,
// and webhook verifiers for GitLab, Gitea, and Forgejo alongside GitHub.
package provider

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/notifications"
)

const (
	ProviderGitHub      = "github"
	ProviderGitHubPAT   = "github-pat"
	ProviderGitLab      = "gitlab"
	ProviderGitea       = "gitea"
	ProviderForgejo     = "forgejo"
	ProviderBitbucket   = "bitbucket"
	ProviderAzureDevOps = "azuredevops"
	ProviderGit         = "git"
)

// RepoClient is the read-only repository API surface required by connection sync,
// recursive tree inventory, manifest blob ingestion, and full-repo archive scans.
type RepoClient interface {
	ListInstallationRepositories(ctx context.Context) ([]github.Repository, error)
	GetRepository(ctx context.Context, owner, repo string) (github.Repository, error)
	GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error)
	GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error)
	GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error)
	GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error)
	DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error)
}

// Identity describes the verified upstream account or namespace for a token.
type Identity struct {
	Login       string
	AccountType string
}

// OAuthConfig describes an admin-configured OAuth2 provider client.
type OAuthConfig struct {
	Provider     string
	BaseURL      string
	ClientID     string
	ClientSecret string
	RedirectURI  string
}

type httpStatusError struct {
	Provider string
	Method   string
	Path     string
	Status   int
	Body     string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("%s %s %s: %d %s", e.Provider, e.Method, e.Path, e.Status, e.Body)
}

// ValidTokenProvider reports whether p is a token/OAuth repository provider.
func ValidTokenProvider(p string) bool {
	switch p {
	case ProviderGitHubPAT, ProviderGitLab, ProviderGitea, ProviderForgejo,
		ProviderBitbucket, ProviderAzureDevOps, ProviderGit:
		return true
	default:
		return false
	}
}

// WriteSupportedProvider reports whether p can receive forge writes
// (change requests, issues, commit statuses) through HEXU automation.
func WriteSupportedProvider(p string) bool {
	switch p {
	case ProviderGitHub, ProviderGitHubPAT, ProviderGitLab, ProviderGitea, ProviderForgejo:
		return true
	default:
		return false
	}
}

// IsHTTPStatus reports whether err is a provider HTTP error with code.
func IsHTTPStatus(err error, code int) bool {
	var statusErr *httpStatusError
	return errors.As(err, &statusErr) && statusErr.Status == code
}

// HTTPStatusCode returns the provider HTTP status carried by err, or 0.
func HTTPStatusCode(err error) int {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.Status
	}
	return 0
}

// SupportedProvider reports whether p is any supported repository forge.
func SupportedProvider(p string) bool {
	return p == ProviderGitHub || ValidTokenProvider(p)
}

// DefaultBaseURL returns the canonical public base URL for p if one exists.
func DefaultBaseURL(p string) string {
	switch p {
	case ProviderGitHub, ProviderGitHubPAT:
		return "https://api.github.com"
	case ProviderGitLab:
		return "https://gitlab.com"
	case ProviderBitbucket:
		return "https://api.bitbucket.org/2.0"
	case ProviderAzureDevOps:
		return "https://dev.azure.com"
	default:
		return ""
	}
}

// NormalizeBaseURL validates raw against HEXU's SSRF policy and returns a clean base URL.
func NormalizeBaseURL(providerName, raw string) (string, bool, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		trimmed = DefaultBaseURL(providerName)
	}
	if trimmed == "" {
		return "", false, fmt.Errorf("base_url is required for provider %q", providerName)
	}
	u, allowPrivate, err := notifications.ValidateWebhookURL(trimmed)
	if err != nil {
		return "", false, err
	}
	if u.RawQuery != "" {
		return "", false, fmt.Errorf("base_url must not contain query parameters")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), allowPrivate, nil
}

// SplitRepoFullName separates a namespace/owner path (including GitLab subgroups)
// from the trailing repository name.
func SplitRepoFullName(fullName string) (owner, repo string, ok bool) {
	fullName = strings.Trim(strings.TrimSpace(fullName), "/")
	idx := strings.LastIndex(fullName, "/")
	if idx <= 0 || idx >= len(fullName)-1 {
		return "", "", false
	}
	owner = strings.TrimSpace(fullName[:idx])
	repo = strings.TrimSpace(fullName[idx+1:])
	if owner == "" || repo == "" {
		return "", "", false
	}
	return owner, repo, true
}

// NewWebhookSecret generates a high-entropy 24-byte hex webhook secret.
func NewWebhookSecret() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// ValidGitLabToken verifies an incoming X-Gitlab-Token header in constant time.
func ValidGitLabToken(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// ValidGiteaSignature verifies X-Gitea-Signature / X-Forgejo-Signature hex HMAC-SHA256
// headers (or sha256=-prefixed X-Hub-Signature-256 headers).
func ValidGiteaSignature(secret string, body []byte, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	sigHex := strings.TrimPrefix(strings.TrimSpace(signature), "sha256=")
	got, err := hex.DecodeString(sigHex)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// ValidBitbucketSignature verifies Bitbucket webhook HMAC headers
// (X-Hub-Signature-256, sha256=<hex>) as delivered by Cloud and
// Data Center, accepting a bare hex digest as well.
func ValidBitbucketSignature(secret string, body []byte, signature string) bool {
	return ValidGiteaSignature(secret, body, signature)
}

// ValidAzureWebhookSecret verifies an Azure DevOps webhook shared secret sent
// either as a plain header value or HTTP Basic credentials whose password is
// the shared secret (Basic base64(":<secret>")).
func ValidAzureWebhookSecret(secret, provided string) bool {
	if secret == "" || provided == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(provided)) == 1 {
		return true
	}
	if strings.HasPrefix(provided, "Basic ") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(provided, "Basic ")))
		if err == nil {
			if _, password, ok := strings.Cut(string(decoded), ":"); ok {
				return subtle.ConstantTimeCompare([]byte(secret), []byte(password)) == 1
			}
		}
	}
	return false
}

// SignOAuthState mints an authenticated short-lived OAuth state token bound to org and provider.
func SignOAuthState(secret []byte, orgID uuid.UUID, providerName string, now time.Time) string {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	payload := fmt.Sprintf("%s|%s|%d|%s", orgID.String(), providerName, now.UTC().Unix(), hex.EncodeToString(nonce))
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig
}

// VerifyOAuthState validates an OAuth state token and enforces maxAge.
func VerifyOAuthState(secret []byte, state string, now time.Time, maxAge time.Duration) (uuid.UUID, string, error) {
	encoded, sigText, ok := strings.Cut(state, ".")
	if !ok || encoded == "" || sigText == "" {
		return uuid.Nil, "", errors.New("invalid oauth state format")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return uuid.Nil, "", errors.New("invalid oauth state signature encoding")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(encoded))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return uuid.Nil, "", errors.New("oauth state signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return uuid.Nil, "", errors.New("invalid oauth state payload")
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 4 {
		return uuid.Nil, "", errors.New("malformed oauth state payload")
	}
	orgID, err := uuid.Parse(parts[0])
	if err != nil || !ValidTokenProvider(parts[1]) {
		return uuid.Nil, "", errors.New("oauth state carries invalid organization or provider")
	}
	issuedAtUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return uuid.Nil, "", errors.New("oauth state timestamp is invalid")
	}
	issuedAt := time.Unix(issuedAtUnix, 0).UTC()
	if now.UTC().Sub(issuedAt) > maxAge || issuedAt.After(now.UTC().Add(time.Minute)) {
		return uuid.Nil, "", errors.New("oauth state expired")
	}
	return orgID, parts[1], nil
}

// OAuthAuthorizeURL builds the external provider authorization URL.
func OAuthAuthorizeURL(cfg OAuthConfig, state string) (string, error) {
	base, _, err := NormalizeBaseURL(cfg.Provider, cfg.BaseURL)
	if err != nil {
		return "", err
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return "", fmt.Errorf("oauth is not configured for %s", cfg.Provider)
	}
	endpoint := base + "/login/oauth/authorize"
	scope := "read:repository read:user read:organization"
	if cfg.Provider == ProviderGitLab {
		endpoint = base + "/oauth/authorize"
		scope = "read_api"
	}
	q := url.Values{
		"client_id":     {cfg.ClientID},
		"redirect_uri":  {cfg.RedirectURI},
		"response_type": {"code"},
		"scope":         {scope},
		"state":         {state},
	}
	return endpoint + "?" + q.Encode(), nil
}

// ExchangeOAuthCode trades an authorization code for a provider access token.
func ExchangeOAuthCode(ctx context.Context, cfg OAuthConfig, code string) (string, error) {
	base, allowPrivate, err := NormalizeBaseURL(cfg.Provider, cfg.BaseURL)
	if err != nil {
		return "", err
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return "", fmt.Errorf("oauth is not configured for %s", cfg.Provider)
	}
	if strings.TrimSpace(code) == "" {
		return "", errors.New("oauth authorization code is required")
	}
	tokenURL := base + "/login/oauth/access_token"
	if cfg.Provider == ProviderGitLab {
		tokenURL = base + "/oauth/token"
	}
	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code":          {code},
		"grant_type":    {"authorization_code"},
		"redirect_uri":  {cfg.RedirectURI},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := doJSON(notifications.HTTPClient(15*time.Second, allowPrivate), cfg.Provider, "/oauth/token", req, &out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return "", fmt.Errorf("%s oauth error: %s %s", cfg.Provider, out.Error, out.ErrorDesc)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", fmt.Errorf("%s oauth token response was empty", cfg.Provider)
	}
	return out.AccessToken, nil
}

// VerifyCredentials creates a client for (provider, baseURL, token, namespace) and validates identity.
func VerifyCredentials(ctx context.Context, providerName, baseURL, token, namespace string, oauthMode bool) (Identity, RepoClient, error) {
	return VerifyCredentialsWithUsername(ctx, providerName, baseURL, token, "", namespace, oauthMode)
}

// VerifyCredentialsWithUsername is VerifyCredentials for connections that also
// carry a username (generic-git HTTPS credentials).
func VerifyCredentialsWithUsername(ctx context.Context, providerName, baseURL, token, username, namespace string, oauthMode bool) (Identity, RepoClient, error) {
	client, err := NewClientForConnectionWithUsername(providerName, baseURL, token, username, namespace, oauthMode)
	if err != nil {
		return Identity{}, nil, err
	}
	switch typed := client.(type) {
	case *GitLabClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	case *GiteaClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	case *GitHubPATClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	case *BitbucketClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	case *AzureDevOpsClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	case *GenericGitClient:
		id, err := typed.VerifyIdentity(ctx)
		return id, client, err
	default:
		return Identity{}, nil, fmt.Errorf("unsupported provider %q", providerName)
	}
}

// NewClientForConnection builds a RepoClient for a token-based connection.
func NewClientForConnection(providerName, baseURL, token, namespace string, oauthMode bool) (RepoClient, error) {
	return NewClientForConnectionWithUsername(providerName, baseURL, token, "", namespace, oauthMode)
}

// NewClientForConnectionWithUsername builds a RepoClient, honoring the optional
// username stored for generic-git HTTPS credentials.
func NewClientForConnectionWithUsername(providerName, baseURL, token, username, namespace string, oauthMode bool) (RepoClient, error) {
	switch providerName {
	case ProviderGitHubPAT:
		return NewGitHubPATClient(baseURL, token, namespace)
	case ProviderGitLab:
		return NewGitLabClient(baseURL, token, namespace)
	case ProviderGitea, ProviderForgejo:
		return NewGiteaClient(providerName, baseURL, token, namespace, oauthMode)
	case ProviderBitbucket:
		return NewBitbucketClient(baseURL, token, namespace)
	case ProviderAzureDevOps:
		return NewAzureDevOpsClient(baseURL, token, namespace)
	case ProviderGit:
		return NewGenericGitClient(baseURL, token, username, namespace)
	default:
		return nil, fmt.Errorf("unsupported repository provider %q", providerName)
	}
}

func doJSON(client *http.Client, providerName, pathLabel string, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &httpStatusError{
			Provider: providerName,
			Method:   req.Method,
			Path:     pathLabel,
			Status:   resp.StatusCode,
			Body:     strings.TrimSpace(string(bytes.TrimSpace(data))),
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", providerName, pathLabel, err)
		}
	}
	return nil
}

func downloadArchive(ctx context.Context, baseClient *http.Client, baseURL, reqURL, authHeader, providerName, repoLabel, commitSHA string, maxBytes int64) ([]byte, error) {
	if !isLowerHexSHA(commitSHA) {
		return nil, fmt.Errorf("commit sha must be 40 or 64 lowercase hex characters")
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	parsedBase, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	archiveHTTP := &http.Client{
		Timeout:   60 * time.Second,
		Transport: baseClient.Transport,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects downloading %s repository archive", providerName)
			}
			if _, _, err := notifications.ValidateWebhookURL(nextReq.URL.String()); err != nil {
				return fmt.Errorf("refusing redirect to disallowed target: %w", err)
			}
			if !strings.EqualFold(nextReq.URL.Scheme, "https") && !strings.EqualFold(parsedBase.Scheme, "http") {
				return fmt.Errorf("refusing non-https redirect to %q", nextReq.URL.Redacted())
			}
			if !strings.EqualFold(nextReq.URL.Host, parsedBase.Host) {
				nextReq.Header.Del("Authorization")
				nextReq.Header.Del("Cookie")
			}
			return nil
		},
	}
	resp, err := archiveHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%s archive %s@%s: %d %s", providerName, repoLabel, commitSHA, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, github.ErrTarballTooLarge
	}
	return data, nil
}

func isLowerHexSHA(v string) bool {
	if len(v) != 40 && len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
