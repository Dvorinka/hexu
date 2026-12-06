package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/notifications"
)

// GitLabClient accesses GitLab REST API v4 repositories, trees, blobs, and archives.
type GitLabClient struct {
	base         string
	token        string
	namespace    string
	allowPrivate bool
	http         *http.Client
}

// NewGitLabClient builds an SSRF-checked GitLab v4 API client.
func NewGitLabClient(baseURL, token, namespace string) (*GitLabClient, error) {
	base, allowPrivate, err := NormalizeBaseURL(ProviderGitLab, baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("gitlab access token is required")
	}
	return &GitLabClient{
		base:         base,
		token:        strings.TrimSpace(token),
		namespace:    strings.Trim(strings.TrimSpace(namespace), "/"),
		allowPrivate: allowPrivate,
		http:         notifications.HTTPClient(20*time.Second, allowPrivate),
	}, nil
}

func (c *GitLabClient) get(ctx context.Context, path string, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v4"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var header = resp.Header.Clone()
	var bodyErr *httpStatusError
	if resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		bodyErr = &httpStatusError{
			Provider: ProviderGitLab,
			Method:   http.MethodGet,
			Path:     path,
			Status:   resp.StatusCode,
			Body:     strings.TrimSpace(string(errBody)),
		}
		return header, bodyErr
	}
	if err := doDecodeBody(resp.Body, out); err != nil {
		return header, fmt.Errorf("decode gitlab %s: %w", path, err)
	}
	return header, nil
}

type gitlabProject struct {
	ID                int64  `json:"id"`
	Path              string `json:"path"`
	PathWithNamespace string `json:"path_with_namespace"`
	WebURL            string `json:"web_url"`
	DefaultBranch     string `json:"default_branch"`
	Visibility        string `json:"visibility"`
	Archived          bool   `json:"archived"`
}

func (p gitlabProject) toRepo() github.Repository {
	name := p.Path
	if name == "" {
		_, repo, ok := SplitRepoFullName(p.PathWithNamespace)
		if ok {
			name = repo
		}
	}
	return github.Repository{
		ID:            p.ID,
		Name:          name,
		FullName:      p.PathWithNamespace,
		HTMLURL:       p.WebURL,
		DefaultBranch: p.DefaultBranch,
		Private:       p.Visibility != "public",
		Archived:      p.Archived,
	}
}

// VerifyIdentity checks the token against /user or the configured group/user namespace.
func (c *GitLabClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	var user struct {
		Username string `json:"username"`
		Name     string `json:"name"`
	}
	_, err := c.get(ctx, "/user", &user)
	if err == nil && user.Username != "" {
		if c.namespace != "" {
			return Identity{Login: c.namespace, AccountType: "Group"}, nil
		}
		return Identity{Login: user.Username, AccountType: "User"}, nil
	}
	if c.namespace != "" {
		var grp struct {
			FullPath string `json:"full_path"`
			Path     string `json:"path"`
		}
		if _, gErr := c.get(ctx, "/groups/"+url.PathEscape(c.namespace), &grp); gErr == nil {
			login := grp.FullPath
			if login == "" {
				login = c.namespace
			}
			return Identity{Login: login, AccountType: "Group"}, nil
		}
	}
	return Identity{}, err
}

// ListInstallationRepositories lists GitLab projects visible to this connection.
func (c *GitLabClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	if c.namespace != "" {
		repos, err := c.listPaginatedProjects(ctx, fmt.Sprintf("/groups/%s/projects?include_subgroups=true&with_shared=false&simple=true", url.PathEscape(c.namespace)))
		if err != nil {
			var statusErr *httpStatusError
			if errors.As(err, &statusErr) && statusErr.Status == http.StatusNotFound {
				return c.listPaginatedProjects(ctx, fmt.Sprintf("/users/%s/projects?simple=true", url.PathEscape(c.namespace)))
			}
			return nil, err
		}
		return repos, nil
	}
	return c.listPaginatedProjects(ctx, "/projects?membership=true&simple=true")
}

func (c *GitLabClient) listPaginatedProjects(ctx context.Context, basePath string) ([]github.Repository, error) {
	out := []github.Repository{}
	sep := "?"
	if strings.Contains(basePath, "?") {
		sep = "&"
	}
	for page := 1; page <= 20; page++ {
		var rows []gitlabProject
		hdr, err := c.get(ctx, fmt.Sprintf("%s%sper_page=100&page=%d", basePath, sep, page), &rows)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, r.toRepo())
		}
		nextPage := strings.TrimSpace(hdr.Get("X-Next-Page"))
		if nextPage == "" && len(rows) < 100 {
			return out, nil
		}
		if len(rows) == 0 {
			return out, nil
		}
	}
	return out, fmt.Errorf("gitlab project pagination exceeded 20 pages")
}

func gitlabProjectEscape(owner, repo string) string {
	full := strings.Trim(strings.Trim(owner, "/")+"/"+strings.Trim(repo, "/"), "/")
	return url.PathEscape(full)
}

// GetRepository loads repository metadata for owner/repo (including nested GitLab groups).
func (c *GitLabClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	var p gitlabProject
	if _, err := c.get(ctx, "/projects/"+gitlabProjectEscape(owner, repo), &p); err != nil {
		return github.Repository{}, err
	}
	return p.toRepo(), nil
}

// GetBranch resolves a branch to its head commit SHA.
func (c *GitLabClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	var b struct {
		Name   string `json:"name"`
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	path := fmt.Sprintf("/projects/%s/repository/branches/%s", gitlabProjectEscape(owner, repo), url.PathEscape(branch))
	if _, err := c.get(ctx, path, &b); err != nil {
		return github.Branch{}, err
	}
	out := github.Branch{Name: b.Name}
	out.Commit.SHA = b.Commit.ID
	out.Commit.Commit.Tree.SHA = b.Commit.ID
	return out, nil
}

// GetGitCommit verifies an immutable commit SHA.
func (c *GitLabClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	var gc struct {
		ID string `json:"id"`
	}
	path := fmt.Sprintf("/projects/%s/repository/commits/%s", gitlabProjectEscape(owner, repo), url.PathEscape(commitSHA))
	if _, err := c.get(ctx, path, &gc); err != nil {
		return github.GitCommit{}, err
	}
	out := github.GitCommit{SHA: gc.ID}
	out.Tree.SHA = gc.ID
	return out, nil
}

// GetRecursiveTree fetches all recursive git tree entries at commitSHA via paginated GitLab tree requests.
func (c *GitLabClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	out := github.GitTree{SHA: treeSHA, Entries: []github.GitTreeEntry{}}
	escaped := gitlabProjectEscape(owner, repo)
	const maxPages = 50
	for page := 1; page <= maxPages; page++ {
		var items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Type string `json:"type"`
			Path string `json:"path"`
			Mode string `json:"mode"`
		}
		path := fmt.Sprintf("/projects/%s/repository/tree?ref=%s&recursive=true&per_page=100&page=%d",
			escaped, url.QueryEscape(treeSHA), page)
		hdr, err := c.get(ctx, path, &items)
		if err != nil {
			return github.GitTree{}, err
		}
		for _, item := range items {
			out.Entries = append(out.Entries, github.GitTreeEntry{
				Path: item.Path,
				Mode: item.Mode,
				Type: item.Type,
				SHA:  item.ID,
			})
		}
		next := strings.TrimSpace(hdr.Get("X-Next-Page"))
		if next == "" {
			if len(items) < 100 {
				return out, nil
			}
			// If header omitted in mock, probe next only when full page returned.
		} else if n, convErr := strconv.Atoi(next); convErr != nil || n <= page {
			return out, nil
		}
		if len(items) == 0 {
			return out, nil
		}
		if page == maxPages {
			out.Truncated = true
		}
	}
	return out, nil
}

// GetBlob fetches one base64-encoded git blob by SHA.
func (c *GitLabClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	var blob github.GitBlob
	path := fmt.Sprintf("/projects/%s/repository/blobs/%s", gitlabProjectEscape(owner, repo), url.PathEscape(blobSHA))
	if _, err := c.get(ctx, path, &blob); err != nil {
		return github.GitBlob{}, err
	}
	return blob, nil
}

// DownloadTarball fetches the immutable .tar.gz archive for commitSHA from GitLab.
func (c *GitLabClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/api/v4/projects/%s/repository/archive.tar.gz?sha=%s",
		c.base, gitlabProjectEscape(owner, repo), url.QueryEscape(commitSHA))
	return downloadArchive(ctx, c.http, c.base, reqURL, "Bearer "+c.token, ProviderGitLab, owner+"/"+repo, commitSHA, maxBytes)
}
