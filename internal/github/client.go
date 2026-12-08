// Package github implements the narrow GitHub API surface HEXU needs.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrTarballTooLarge marks a downloaded repository tarball that exceeds the caller's byte bound.
var ErrTarballTooLarge = errors.New("github repository tarball exceeds maximum size")

// Client is a token-authenticated GitHub API client.
type Client struct {
	base  string
	token string
	http  *http.Client
}

var sharedTransport = newSharedTransport()

func newSharedTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := base.Clone()
		tr.MaxIdleConns = 64
		tr.MaxIdleConnsPerHost = 16
		tr.IdleConnTimeout = 90 * time.Second
		return tr
	}
	return &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
}

// New constructs a client. Empty base uses github.com.
func New(base, token string) *Client {
	if base == "" {
		base = "https://api.github.com"
	}
	return &Client{
		base:  strings.TrimRight(base, "/"),
		token: token,
		http:  &http.Client{Timeout: 20 * time.Second, Transport: sharedTransport},
	}
}

// APIError captures a non-2xx HTTP response returned by the GitHub REST API.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github %s %s: %d %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// IsHTTPStatus reports whether err represents a GitHub API response with code.
func IsHTTPStatus(err error, code int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return &APIError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(data)),
		}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// ManifestConversion is the credential bundle returned by the manifest flow.
type ManifestConversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	PEM           string `json:"pem"`
	WebhookSecret string `json:"webhook_secret"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	HTMLURL       string `json:"html_url"`
}

// ConvertManifestCode exchanges GitHub's one-time manifest code for app credentials.
func (c *Client) ConvertManifestCode(ctx context.Context, code string) (ManifestConversion, error) {
	var out ManifestConversion
	err := c.do(ctx, http.MethodPost, "/app-manifests/"+url.PathEscape(code)+"/conversions", map[string]any{}, &out)
	return out, err
}

// Repository is the repository subset HEXU stores.
type Repository struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// ListInstallationRepositories lists every repository visible to an installation token.
func (c *Client) ListInstallationRepositories(ctx context.Context) ([]Repository, error) {
	out := []Repository{}
	for page := 1; page <= 20; page++ {
		var res struct {
			Repositories []Repository `json:"repositories"`
			TotalCount   int          `json:"total_count"`
		}
		path := fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page)
		if err := c.do(ctx, http.MethodGet, path, nil, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Repositories...)
		if len(out) >= res.TotalCount || len(res.Repositories) == 0 {
			return out, nil
		}
	}
	return out, fmt.Errorf("installation repository pagination exceeded 20 pages")
}

// GetRepository loads repository metadata needed for inventory resolution.
func (c *Client) GetRepository(ctx context.Context, owner, repo string) (Repository, error) {
	var out Repository
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// BranchCommit is the commit object subset exposed by GitHub's branch endpoint.
type BranchCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	} `json:"commit"`
}

// Branch is the branch subset needed to resolve a commit and root tree.
type Branch struct {
	Name   string       `json:"name"`
	Commit BranchCommit `json:"commit"`
}

// GetBranch resolves a branch to its head commit and root tree.
func (c *Client) GetBranch(ctx context.Context, owner, repo, branch string) (Branch, error) {
	var out Branch
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/branches/" + url.PathEscape(branch)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// GitCommit is the commit object subset exposed by GitHub's git-commit endpoint.
type GitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

// GetGitCommit resolves one immutable commit object and its root tree.
func (c *Client) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (GitCommit, error) {
	var out GitCommit
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/commits/" + url.PathEscape(commitSHA)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// GitTreeEntry is one recursive git tree entry.
type GitTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int64 `json:"size"`
}

// GitTree is GitHub's recursive tree response. Truncated means GitHub omitted
// entries and callers must not treat the inventory as complete.
type GitTree struct {
	SHA       string         `json:"sha"`
	Entries   []GitTreeEntry `json:"tree"`
	Truncated bool           `json:"truncated"`
}

// GetRecursiveTree fetches a recursive git tree by tree SHA.
func (c *Client) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (GitTree, error) {
	var out GitTree
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/trees/" + url.PathEscape(treeSHA) + "?recursive=1"
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// GitBlob is one git blob payload. Content remains encoded exactly as returned
// by GitHub; inventory code validates and decodes it before persistence.
type GitBlob struct {
	SHA      string `json:"sha"`
	Size     int64  `json:"size"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

// GetBlob fetches one git blob by SHA. Callers must apply their own size cap
// before trusting or storing the decoded content.
func (c *Client) GetBlob(ctx context.Context, owner, repo, blobSHA string) (GitBlob, error) {
	var out GitBlob
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/blobs/" + url.PathEscape(blobSHA)
	err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// DownloadTarball downloads an immutable commit archive via GitHub's tarball API,
// stripping Authorization headers across host redirects (e.g., to codeload) and
// failing closed if the compressed payload exceeds maxBytes.
func (c *Client) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("owner and repo are required")
	}
	if !isLowerHex40(commitSHA) {
		return nil, fmt.Errorf("commit sha must be 40 lowercase hex characters")
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	baseURL, err := url.Parse(c.base)
	if err != nil {
		return nil, fmt.Errorf("invalid github base url: %w", err)
	}
	reqURL := c.base + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/tarball/" + url.PathEscape(commitSHA)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	archiveHTTP := &http.Client{
		Timeout:   60 * time.Second,
		Transport: c.http.Transport,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects downloading repository tarball")
			}
			if !strings.EqualFold(nextReq.URL.Scheme, "https") && !strings.EqualFold(baseURL.Scheme, "http") {
				return fmt.Errorf("refusing non-https redirect to %q", nextReq.URL.Redacted())
			}
			if !strings.EqualFold(nextReq.URL.Host, baseURL.Host) {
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
		return nil, fmt.Errorf("github tarball %s/%s@%s: %d %s", owner, repo, commitSHA, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTarballTooLarge
	}
	return data, nil
}

func isLowerHex40(v string) bool {
	if len(v) != 40 {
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
