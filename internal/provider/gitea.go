package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/notifications"
)

// GiteaClient accesses Gitea and Forgejo REST API v1 repositories, trees, blobs, and archives.
type GiteaClient struct {
	provider  string
	base      string
	token     string
	namespace string
	oauthMode bool
	http      *http.Client
}

// NewGiteaClient builds an SSRF-checked Gitea or Forgejo API client.
func NewGiteaClient(providerName, baseURL, token, namespace string, oauthMode bool) (*GiteaClient, error) {
	if providerName != ProviderGitea && providerName != ProviderForgejo {
		return nil, fmt.Errorf("invalid gitea-family provider %q", providerName)
	}
	base, allowPrivate, err := NormalizeBaseURL(providerName, baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("%s access token is required", providerName)
	}
	return &GiteaClient{
		provider:  providerName,
		base:      base,
		token:     strings.TrimSpace(token),
		namespace: strings.Trim(strings.TrimSpace(namespace), "/"),
		oauthMode: oauthMode,
		http:      notifications.HTTPClient(20*time.Second, allowPrivate),
	}, nil
}

func (c *GiteaClient) authHeader() string {
	if c.oauthMode {
		return "Bearer " + c.token
	}
	return "token " + c.token
}

func (c *GiteaClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	return doJSON(c.http, c.provider, path, req, out)
}

func doDecodeBody(body io.Reader, out any) error {
	if out == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(body, 16<<20))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// VerifyIdentity checks credentials against /api/v1/user (and optional org/user namespace).
func (c *GiteaClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	var user struct {
		Login    string `json:"login"`
		Username string `json:"username"`
	}
	if err := c.get(ctx, "/user", &user); err != nil {
		return Identity{}, err
	}
	login := user.Login
	if login == "" {
		login = user.Username
	}
	if login == "" {
		return Identity{}, fmt.Errorf("%s /user response omitted login", c.provider)
	}
	if c.namespace != "" {
		return Identity{Login: c.namespace, AccountType: "Organization"}, nil
	}
	return Identity{Login: login, AccountType: "User"}, nil
}

// ListInstallationRepositories lists repositories visible to the authenticated account or namespace.
func (c *GiteaClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	if c.namespace != "" {
		repos, err := c.listPaginatedRepos(ctx, "/orgs/"+url.PathEscape(c.namespace)+"/repos")
		if err != nil {
			var statusErr *httpStatusError
			if errors.As(err, &statusErr) && statusErr.Status == http.StatusNotFound {
				return c.listPaginatedRepos(ctx, "/users/"+url.PathEscape(c.namespace)+"/repos")
			}
			return nil, err
		}
		return repos, nil
	}
	return c.listPaginatedRepos(ctx, "/user/repos")
}

func (c *GiteaClient) listPaginatedRepos(ctx context.Context, basePath string) ([]github.Repository, error) {
	out := []github.Repository{}
	for page := 1; page <= 40; page++ {
		var rows []github.Repository
		if err := c.get(ctx, fmt.Sprintf("%s?limit=50&page=%d", basePath, page), &rows); err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < 50 {
			return out, nil
		}
	}
	return out, fmt.Errorf("%s repository pagination exceeded 40 pages", c.provider)
}

// GetRepository loads repository metadata for owner/repo.
func (c *GiteaClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	var out github.Repository
	path := fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	err := c.get(ctx, path, &out)
	return out, err
}

// GetBranch resolves a branch to its commit SHA and root tree SHA.
func (c *GiteaClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	var b struct {
		Name   string `json:"name"`
		Commit struct {
			ID     string `json:"id"`
			SHA    string `json:"sha"`
			Commit struct {
				Tree struct {
					SHA string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"commit"`
	}
	path := fmt.Sprintf("/repos/%s/%s/branches/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(branch))
	if err := c.get(ctx, path, &b); err != nil {
		return github.Branch{}, err
	}
	commitSHA := b.Commit.SHA
	if commitSHA == "" {
		commitSHA = b.Commit.ID
	}
	treeSHA := b.Commit.Commit.Tree.SHA
	if treeSHA == "" {
		treeSHA = commitSHA
	}
	out := github.Branch{Name: b.Name}
	out.Commit.SHA = commitSHA
	out.Commit.Commit.Tree.SHA = treeSHA
	return out, nil
}

// GetGitCommit resolves one commit and its tree SHA.
func (c *GiteaClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	var gc struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
		Commit struct {
			Tree struct {
				SHA string `json:"sha"`
			} `json:"tree"`
		} `json:"commit"`
	}
	path := fmt.Sprintf("/repos/%s/%s/git/commits/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(commitSHA))
	if err := c.get(ctx, path, &gc); err != nil {
		return github.GitCommit{}, err
	}
	treeSHA := gc.Tree.SHA
	if treeSHA == "" {
		treeSHA = gc.Commit.Tree.SHA
	}
	if treeSHA == "" {
		treeSHA = gc.SHA
	}
	out := github.GitCommit{SHA: gc.SHA}
	out.Tree.SHA = treeSHA
	return out, nil
}

// GetRecursiveTree fetches a recursive git tree by tree or commit SHA.
func (c *GiteaClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	var res struct {
		SHA        string                `json:"sha"`
		Entries    []github.GitTreeEntry `json:"tree"`
		Truncated  bool                  `json:"truncated"`
		TotalCount int                   `json:"total_count"`
	}
	path := fmt.Sprintf("/repos/%s/%s/git/trees/%s?recursive=1&per_page=1000&page=1",
		url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(treeSHA))
	if err := c.get(ctx, path, &res); err != nil {
		return github.GitTree{}, err
	}
	out := github.GitTree{SHA: res.SHA, Entries: res.Entries, Truncated: res.Truncated}
	if !out.Truncated && res.TotalCount > len(out.Entries) && len(res.Entries) > 0 {
		for page := 2; page <= 20; page++ {
			var nextRes struct {
				Entries   []github.GitTreeEntry `json:"tree"`
				Truncated bool                  `json:"truncated"`
			}
			nextPath := fmt.Sprintf("/repos/%s/%s/git/trees/%s?recursive=1&per_page=1000&page=%d",
				url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(treeSHA), page)
			if err := c.get(ctx, nextPath, &nextRes); err != nil {
				return github.GitTree{}, err
			}
			out.Entries = append(out.Entries, nextRes.Entries...)
			if nextRes.Truncated {
				out.Truncated = true
				break
			}
			if len(out.Entries) >= res.TotalCount || len(nextRes.Entries) == 0 {
				break
			}
			if page == 20 && len(out.Entries) < res.TotalCount {
				out.Truncated = true
			}
		}
	}
	return out, nil
}

// GetBlob fetches one base64-encoded git blob by SHA.
func (c *GiteaClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	var blob github.GitBlob
	path := fmt.Sprintf("/repos/%s/%s/git/blobs/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(blobSHA))
	err := c.get(ctx, path, &blob)
	return blob, err
}

// DownloadTarball downloads an immutable .tar.gz archive for commitSHA from Gitea or Forgejo.
func (c *GiteaClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/archive/%s.tar.gz",
		c.base, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(commitSHA))
	return downloadArchive(ctx, c.http, c.base, reqURL, c.authHeader(), c.provider, owner+"/"+repo, commitSHA, maxBytes)
}
