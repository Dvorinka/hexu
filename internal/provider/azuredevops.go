package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/github"
)

const azureAPIVersion = "7.1-preview.1"

// AzureDevOpsClient reads Azure DevOps Services and Server Git repositories
// with a PAT (Basic :<pat>). The base URL is https://dev.azure.com/{org} (or a
// self-hosted collection host ending in /{org}); namespace may be "{org}" or
// "{org}/{project}" and takes precedence for components missing from the URL.
type AzureDevOpsClient struct {
	base      string // e.g. https://dev.azure.com/acme (org may be empty)
	token     string
	namespace string
	org       string
	project   string
	http      *http.Client
}

// NewAzureDevOpsClient builds an SSRF-checked Azure DevOps client.
func NewAzureDevOpsClient(baseURL, token, namespace string) (*AzureDevOpsClient, error) {
	base, allowPrivate, err := NormalizeBaseURL(ProviderAzureDevOps, baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("azuredevops personal access token is required")
	}
	c := &AzureDevOpsClient{
		base:      base,
		token:     strings.TrimSpace(token),
		namespace: strings.Trim(strings.TrimSpace(namespace), "/"),
		http:      sharedProviderHTTPClient(20*time.Second, allowPrivate),
	}
	// Org from the last base path segment when the host is dev.azure.com or
	// the path looks like a single org segment.
	if u, err := url.Parse(base); err == nil {
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) > 0 && segs[len(segs)-1] != "" {
			c.org = segs[len(segs)-1]
			// Strip the org segment so repo URLs append it exactly once;
			// keep root when the path was only the org.
			u.Path = strings.TrimSuffix(u.Path, "/"+c.org)
			c.base = strings.TrimRight(u.String(), "/")
		}
	}
	if c.namespace != "" {
		parts := strings.SplitN(c.namespace, "/", 2)
		if parts[0] != "" {
			c.org = parts[0]
		}
		if len(parts) == 2 && parts[1] != "" {
			c.project = parts[1]
		}
	}
	if c.org == "" {
		return nil, fmt.Errorf("azuredevops organization is required in base_url or external_namespace")
	}
	return c, nil
}

func (c *AzureDevOpsClient) authHeader() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+c.token))
}

func (c *AzureDevOpsClient) orgBase() string {
	return c.base + "/" + url.PathEscape(c.org)
}

func (c *AzureDevOpsClient) get(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	return doJSON(c.http, ProviderAzureDevOps, redactedPath(rawURL), req, out)
}

func (c *AzureDevOpsClient) withVersion(u string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + "api-version=" + azureAPIVersion
}

// VerifyIdentity checks the PAT against the organization projects endpoint.
func (c *AzureDevOpsClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	var res struct {
		Count int `json:"count"`
	}
	if err := c.get(ctx, c.withVersion(c.orgBase()+"/_apis/projects"), &res); err != nil {
		return Identity{}, fmt.Errorf("azuredevops token verification failed: %w", err)
	}
	login := c.org
	if c.project != "" {
		login = c.org + "/" + c.project
	}
	return Identity{Login: login, AccountType: "Organization"}, nil
}

type azureRepo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DefaultBranch string `json:"defaultBranch"`
	RemoteURL     string `json:"remoteUrl"`
	Project       struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"project"`
}

func (c *AzureDevOpsClient) toRepo(r azureRepo) github.Repository {
	branch := strings.TrimPrefix(r.DefaultBranch, "refs/heads/")
	if branch == "" {
		branch = "main"
	}
	proj := r.Project.Name
	if proj == "" {
		proj = c.project
	}
	full := r.Name
	if proj != "" {
		full = proj + "/" + r.Name
	}
	return github.Repository{
		Name: r.Name, FullName: full, HTMLURL: r.RemoteURL, DefaultBranch: branch,
	}
}

func (c *AzureDevOpsClient) repoURL(project, repo string) string {
	return c.orgBase() + "/" + url.PathEscape(project) + "/_apis/git/repositories/" + url.PathEscape(repo)
}

// ListInstallationRepositories lists projects' repositories. owner in project
// RepoFullName is the Azure project name.
func (c *AzureDevOpsClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	projects := []string{}
	if c.project != "" {
		projects = []string{c.project}
	} else {
		var res struct {
			Value []struct {
				Name string `json:"name"`
			} `json:"value"`
		}
		if err := c.get(ctx, c.withVersion(c.orgBase()+"/_apis/projects"), &res); err != nil {
			return nil, err
		}
		for _, p := range res.Value {
			projects = append(projects, p.Name)
		}
	}
	out := []github.Repository{}
	for _, proj := range projects {
		var res struct {
			Value []azureRepo `json:"value"`
		}
		u := c.withVersion(c.orgBase() + "/" + url.PathEscape(proj) + "/_apis/git/repositories")
		if err := c.get(ctx, u, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Value {
			out = append(out, c.toRepo(r))
		}
	}
	return out, nil
}

// GetRepository loads one repository.
func (c *AzureDevOpsClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	var r azureRepo
	if err := c.get(ctx, c.withVersion(c.repoURL(owner, repo)), &r); err != nil {
		return github.Repository{}, err
	}
	out := c.toRepo(r)
	if out.FullName == repo {
		out.FullName = owner + "/" + repo
	}
	return out, nil
}

// GetBranch resolves a branch ref to its commit object id.
func (c *AzureDevOpsClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	var res struct {
		Value []struct {
			Name     string `json:"name"`
			ObjectID string `json:"objectId"`
		} `json:"value"`
	}
	u := c.repoURL(owner, repo) + "/refs?filter=" + url.QueryEscape("heads/"+branch)
	if err := c.get(ctx, c.withVersion(u), &res); err != nil {
		return github.Branch{}, err
	}
	if len(res.Value) == 0 {
		return github.Branch{}, fmt.Errorf("azuredevops branch %q not found", branch)
	}
	out := github.Branch{Name: branch}
	out.Commit.SHA = res.Value[0].ObjectID
	out.Commit.Commit.Tree.SHA = res.Value[0].ObjectID
	return out, nil
}

// GetGitCommit resolves one commit.
func (c *AzureDevOpsClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	var gc struct {
		CommitID string `json:"commitId"`
	}
	u := c.repoURL(owner, repo) + "/commits/" + url.PathEscape(commitSHA)
	if err := c.get(ctx, c.withVersion(u), &gc); err != nil {
		return github.GitCommit{}, err
	}
	out := github.GitCommit{SHA: gc.CommitID}
	out.Tree.SHA = gc.CommitID
	return out, nil
}

// GetRecursiveTree lists all items under treeSHA (used as the ref).
func (c *AzureDevOpsClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	var res struct {
		Value []struct {
			Path       string `json:"path"`
			ObjectID   string `json:"objectId"`
			ObjectType string `json:"objectType"` // blob or tree
			IsFolder   bool   `json:"isFolder"`
			Mode       string `json:"mode"`
		} `json:"value"`
	}
	u := c.repoURL(owner, repo) + "/items?path=" + url.QueryEscape("/") + "&recursionLevel=full&includeContent=false&version=" + url.QueryEscape(treeSHA) + "&versionType=commit"
	if err := c.get(ctx, c.withVersion(u), &res); err != nil {
		return github.GitTree{}, err
	}
	out := github.GitTree{SHA: treeSHA, Entries: []github.GitTreeEntry{}}
	for _, item := range res.Value {
		p := strings.TrimPrefix(item.Path, "/")
		if p == "" {
			continue
		}
		typ := item.ObjectType
		if typ == "" {
			if item.IsFolder {
				typ = "tree"
			} else {
				typ = "blob"
			}
		}
		mode := item.Mode
		if mode == "" {
			if typ == "tree" {
				mode = "040000"
			} else {
				mode = "100644"
			}
		}
		out.Entries = append(out.Entries, github.GitTreeEntry{Path: p, Mode: mode, Type: typ, SHA: item.ObjectID})
	}
	return out, nil
}

// GetBlob fetches one blob by object id. Azure's blobs endpoint returns JSON
// with base64 content when available.
func (c *AzureDevOpsClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	var blob struct {
		Content         string `json:"content"`
		ContentEncoding string `json:"contentEncoding"`
		FileSize        int    `json:"fileSize"`
		RawContent      string
	}
	u := c.repoURL(owner, repo) + "/blobs/" + url.PathEscape(blobSHA)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.withVersion(u), nil)
	if err != nil {
		return github.GitBlob{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err != nil {
		return github.GitBlob{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return github.GitBlob{}, err
	}
	if resp.StatusCode >= 300 {
		return github.GitBlob{}, &httpStatusError{Provider: ProviderAzureDevOps, Method: http.MethodGet, Path: "/blobs/" + blobSHA, Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	// Try JSON form {content: "<base64 or utf8>"}; mocks may return raw bytes.
	if err := json.Unmarshal(data, &blob); err == nil && blob.Content != "" {
		content := blob.Content
		enc := blob.ContentEncoding
		decodedSize := int64(len(content))
		if enc == "" {
			enc = "base64"
			if raw, derr := base64.StdEncoding.DecodeString(content); derr == nil {
				decodedSize = int64(len(raw))
			} else {
				enc = "utf-8"
				content = base64.StdEncoding.EncodeToString([]byte(content))
				decodedSize = int64(len(content))
			}
		} else if strings.EqualFold(enc, "base64") {
			if raw, derr := base64.StdEncoding.DecodeString(content); derr == nil {
				decodedSize = int64(len(raw))
			}
		}
		return github.GitBlob{SHA: blobSHA, Size: decodedSize, Encoding: enc, Content: content}, nil
	}
	return github.GitBlob{SHA: blobSHA, Size: int64(len(data)), Encoding: "base64", Content: base64.StdEncoding.EncodeToString(data)}, nil
}

// DownloadTarball downloads a zip archive of commitSHA (Azure serves zip).
func (c *AzureDevOpsClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	reqURL := c.repoURL(owner, repo) + "/archives?format=zip&version=" + url.QueryEscape(commitSHA) + "&versionType=commit"
	return downloadArchive(ctx, c.http, c.base, reqURL, c.authHeader(), ProviderAzureDevOps, owner+"/"+repo, commitSHA, maxBytes)
}
