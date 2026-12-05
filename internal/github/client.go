// Package github implements the narrow GitHub API surface HEXU needs.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is a token-authenticated GitHub API client.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New constructs a client. Empty base uses github.com.
func New(base, token string) *Client {
	if base == "" {
		base = "https://api.github.com"
	}
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Timeout: 20 * time.Second}}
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
		return fmt.Errorf("github %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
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
