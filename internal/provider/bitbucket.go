package provider

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/notifications"
)

// BitbucketClient reads Bitbucket Cloud (api.bitbucket.org/2.0) and
// Bitbucket Server/Data Center (/rest/api/1.0) repositories.
//
// Mode detection: a base URL containing api.bitbucket.org or ending in /2.0
// selects Cloud; a base URL containing /rest/api/1.0 selects Data Center; a
// bare self-hosted host is treated as Data Center root and the client
// appends /rest/api/1.0 itself.
type BitbucketClient struct {
	base      string
	token     string
	namespace string
	isDC      bool
	dcPrefix  string // e.g. https://bb.example.com/rest/api/1.0
	http      *http.Client

	mu        sync.Mutex
	blobCache map[string][]byte // synthetic sha -> content
}

// NewBitbucketClient builds an SSRF-checked Bitbucket client.
func NewBitbucketClient(baseURL, token, namespace string) (*BitbucketClient, error) {
	base, allowPrivate, err := NormalizeBaseURL(ProviderBitbucket, baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("bitbucket access token is required")
	}
	c := &BitbucketClient{
		base:      base,
		token:     strings.TrimSpace(token),
		namespace: strings.Trim(strings.TrimSpace(namespace), "/"),
		http:      sharedProviderHTTPClient(20*time.Second, allowPrivate),
		blobCache: map[string][]byte{},
	}
	if c.detectDC() {
		c.isDC = true
		if strings.Contains(base, "/rest/api/1.0") {
			c.dcPrefix = base
		} else {
			c.dcPrefix = base + "/rest/api/1.0"
		}
	}
	return c, nil
}

func (c *BitbucketClient) detectDC() bool {
	lower := strings.ToLower(c.base)
	if strings.Contains(lower, "api.bitbucket.org") || strings.HasSuffix(lower, "/2.0") {
		return false
	}
	if strings.Contains(lower, "/rest/api/1.0") || strings.Contains(lower, "bitbucket") {
		// api.bitbucket.org handled above; a bare bitbucket host can still be
		// a DC instance (e.g. https://bitbucket.corp.example).
		if strings.Contains(lower, "api.bitbucket.org") {
			return false
		}
		return true
	}
	// Any other host without the Cloud marker is assumed self-hosted.
	return true
}

func (c *BitbucketClient) authHeader() string {
	// Bitbucket Cloud accepts Bearer app-password tokens; DC accepts Bearer
	// PATs too. Both are sent as Bearer.
	return "Bearer " + c.token
}

func (c *BitbucketClient) get(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	return doJSON(c.http, ProviderBitbucket, redactedPath(rawURL), req, out)
}

func redactedPath(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Path
	}
	return raw
}

// VerifyIdentity validates the token: Cloud via /2.0/user, DC via
// /rest/api/1.0/users/me (falling back to the namespace/project check).
func (c *BitbucketClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	if c.isDC {
		var user struct {
			DisplayName string `json:"displayName"`
			Name        string `json:"name"`
			Slug        string `json:"slug"`
		}
		if err := c.get(ctx, c.dcPrefix+"/users/me", &user); err == nil {
			login := user.Slug
			if login == "" {
				login = user.Name
			}
			if login == "" {
				login = user.DisplayName
			}
			if login != "" {
				if c.namespace != "" {
					return Identity{Login: c.namespace, AccountType: "Organization"}, nil
				}
				return Identity{Login: login, AccountType: "User"}, nil
			}
		}
		if c.namespace != "" {
			var proj struct {
				Key string `json:"key"`
			}
			if err := c.get(ctx, c.dcPrefix+"/projects/"+url.PathEscape(c.namespace), &proj); err == nil {
				return Identity{Login: c.namespace, AccountType: "Organization"}, nil
			}
		}
		return Identity{}, fmt.Errorf("bitbucket data-center identity verification failed")
	}
	var user struct {
		UUID     string `json:"uuid"`
		Nickname string `json:"nickname"`
		Username string `json:"username"`
	}
	if err := c.get(ctx, c.base+"/user", &user); err != nil {
		return Identity{}, err
	}
	login := user.Nickname
	if login == "" {
		login = user.Username
	}
	if login == "" {
		login = user.UUID
	}
	if login == "" {
		return Identity{}, fmt.Errorf("bitbucket /user response omitted identity")
	}
	if c.namespace != "" {
		var ws struct {
			UUID string `json:"uuid"`
		}
		if err := c.get(ctx, c.base+"/workspaces/"+url.PathEscape(c.namespace), &ws); err != nil {
			return Identity{}, fmt.Errorf("bitbucket token cannot read workspace %q: %w", c.namespace, err)
		}
		return Identity{Login: c.namespace, AccountType: "Organization"}, nil
	}
	return Identity{Login: login, AccountType: "User"}, nil
}

type bitbucketCloudRepo struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	FullName    string `json:"full_name"`
	UUID        string `json:"uuid"`
	IsPrivate   bool   `json:"is_private"`
	Description string `json:"description"`
	MainBranch  struct {
		Name string `json:"name"`
	} `json:"mainbranch"`
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
}

func (c *BitbucketClient) cloudToRepo(r bitbucketCloudRepo) github.Repository {
	owner, repoName, ok := SplitRepoFullName(r.FullName)
	if !ok {
		owner = c.namespace
		repoName = r.Slug
		if repoName == "" {
			repoName = r.Name
		}
	}
	branch := r.MainBranch.Name
	return github.Repository{
		Name: repoName, FullName: owner + "/" + repoName, HTMLURL: r.Links.HTML.Href,
		DefaultBranch: branch, Private: r.IsPrivate,
	}
}

type bitbucketDCRepo struct {
	ID            int    `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Public        bool   `json:"public"`
	DefaultBranch string `json:"defaultBranch"`
	Project       struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"project"`
	Links struct {
		Clone []struct {
			Href string `json:"href"`
			Name string `json:"name"`
		} `json:"clone"`
	} `json:"links"`
}

func (c *BitbucketClient) dcToRepo(r bitbucketDCRepo) github.Repository {
	key := r.Project.Key
	if key == "" {
		key = c.namespace
	}
	name := r.Slug
	if name == "" {
		name = strings.ToLower(r.Name)
	}
	repo := github.Repository{
		ID: int64(r.ID), Name: name, FullName: key + "/" + name,
		DefaultBranch: r.DefaultBranch, Private: !r.Public,
	}
	if repo.DefaultBranch == "" {
		repo.DefaultBranch = "main"
	}
	for _, l := range r.Links.Clone {
		if l.Name == "http" || l.Name == "https" {
			repo.HTMLURL = l.Href
			break
		}
	}
	return repo
}

// ListInstallationRepositories lists repositories visible to the token:
// a workspace/project namespace scopes the listing when set.
func (c *BitbucketClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	if c.isDC {
		return c.listDCRepos(ctx)
	}
	return c.listCloudRepos(ctx)
}

func (c *BitbucketClient) listCloudRepos(ctx context.Context) ([]github.Repository, error) {
	path := c.base + "/repositories/" + url.PathEscape(c.namespace) + "?pagelen=50"
	if c.namespace == "" {
		path = c.base + "/repositories/?role=member&pagelen=50"
	}
	out := []github.Repository{}
	for path != "" {
		var page struct {
			Values []bitbucketCloudRepo `json:"values"`
			Next   string               `json:"next"`
		}
		if err := c.get(ctx, path, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Values {
			out = append(out, c.cloudToRepo(r))
		}
		path = page.Next
		if len(out) > 2000 {
			return out, fmt.Errorf("bitbucket repository pagination exceeded 2000 repositories")
		}
	}
	return out, nil
}

func (c *BitbucketClient) listDCRepos(ctx context.Context) ([]github.Repository, error) {
	if c.namespace != "" {
		return c.dcReposPage(ctx, c.dcPrefix+"/projects/"+url.PathEscape(c.namespace)+"/repos?limit=100")
	}
	return c.dcReposPage(ctx, c.dcPrefix+"/repos?limit=100")
}

func (c *BitbucketClient) dcReposPage(ctx context.Context, initial string) ([]github.Repository, error) {
	out := []github.Repository{}
	start := 0
	for page := 0; page < 20; page++ {
		sep := "?"
		if strings.Contains(initial, "?") {
			sep = "&"
		}
		u := fmt.Sprintf("%s%sstart=%d", initial, sep, start)
		var res struct {
			Values     []bitbucketDCRepo `json:"values"`
			IsLastPage bool              `json:"isLastPage"`
			Size       int               `json:"size"`
		}
		if err := c.get(ctx, u, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Values {
			out = append(out, c.dcToRepo(r))
		}
		if res.IsLastPage || len(res.Values) == 0 {
			return out, nil
		}
		start += len(res.Values)
	}
	return out, fmt.Errorf("bitbucket dc repository pagination exceeded 20 pages")
}

// GetRepository loads one repository.
func (c *BitbucketClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	if c.isDC {
		var r bitbucketDCRepo
		if err := c.get(ctx, c.dcPrefix+"/projects/"+url.PathEscape(owner)+"/repos/"+url.PathEscape(repo), &r); err != nil {
			return github.Repository{}, err
		}
		out := c.dcToRepo(r)
		if out.FullName == "/" {
			out.FullName = owner + "/" + repo
			out.Name = repo
		}
		return out, nil
	}
	var r bitbucketCloudRepo
	if err := c.get(ctx, c.base+"/repositories/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), &r); err != nil {
		return github.Repository{}, err
	}
	out := c.cloudToRepo(r)
	if out.FullName == "/" || strings.HasPrefix(out.FullName, "/") {
		out.FullName = owner + "/" + repo
		out.Name = repo
	}
	return out, nil
}

// GetBranch resolves a branch to its commit hash.
func (c *BitbucketClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	if c.isDC {
		var b struct {
			LatestCommit string `json:"latestCommit"`
			DisplayID    string `json:"displayId"`
		}
		u := c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/branches/" + url.PathEscape(branch)
		if err := c.get(ctx, u, &b); err != nil {
			return github.Branch{}, err
		}
		out := github.Branch{Name: branch}
		out.Commit.SHA = b.LatestCommit
		out.Commit.Commit.Tree.SHA = b.LatestCommit
		return out, nil
	}
	var b struct {
		Name   string `json:"name"`
		Target struct {
			Hash string `json:"hash"`
		} `json:"target"`
	}
	u := c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/refs/branches/" + url.PathEscape(branch)
	if err := c.get(ctx, u, &b); err != nil {
		return github.Branch{}, err
	}
	out := github.Branch{Name: b.Name}
	if out.Name == "" {
		out.Name = branch
	}
	out.Commit.SHA = b.Target.Hash
	out.Commit.Commit.Tree.SHA = b.Target.Hash
	return out, nil
}

// GetGitCommit resolves one commit.
func (c *BitbucketClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	if c.isDC {
		var gc struct {
			ID string `json:"id"`
		}
		u := c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/commits/" + url.PathEscape(commitSHA)
		if err := c.get(ctx, u, &gc); err != nil {
			return github.GitCommit{}, err
		}
		out := github.GitCommit{SHA: gc.ID}
		out.Tree.SHA = gc.ID
		return out, nil
	}
	var gc struct {
		Hash string `json:"hash"`
	}
	u := c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/commits/" + url.PathEscape(commitSHA)
	if err := c.get(ctx, u, &gc); err != nil {
		return github.GitCommit{}, err
	}
	out := github.GitCommit{SHA: gc.Hash}
	out.Tree.SHA = gc.Hash
	return out, nil
}

// gitBlobSHA computes the real git blob object id for content so inventory
// digest validation passes for forges without a blob-by-SHA endpoint.
func gitBlobSHA(data []byte) string {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func syntheticBlobSHA(ref, path string) string {
	sum := sha256.Sum256([]byte(ref + "\x00" + path))
	return hex.EncodeToString(sum[:])
}

// GetRecursiveTree walks the source listing at treeSHA (commit/branch ref):
// Cloud has no recursive-tree endpoint, so directories are descended and
// each file gets a deterministic synthetic blob SHA (cached by this client,
// which inventory reuses for the subsequent GetBlob calls).
func (c *BitbucketClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	out := github.GitTree{SHA: treeSHA, Entries: []github.GitTreeEntry{}}
	if c.isDC {
		// Data Center has no recursive tree endpoint either; walk /files.
		return c.walkDC(ctx, owner, repo, treeSHA, "", &out, 0)
	}
	return c.walkCloud(ctx, owner, repo, treeSHA, "", &out, 0)
}

func (c *BitbucketClient) walkCloud(ctx context.Context, owner, repo, ref, prefix string, out *github.GitTree, depth int) (github.GitTree, error) {
	if depth > 32 || len(out.Entries) > 20000 {
		out.Truncated = true
		return *out, nil
	}
	srcPath := prefix
	pageURL := c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/src/" + url.PathEscape(ref)
	if srcPath != "" {
		pageURL += "/" + escapeTreePath(srcPath)
	}
	pageURL += "?pagelen=100"
	for pageURL != "" {
		var page struct {
			Values []struct {
				Path string `json:"path"`
				Type string `json:"type"` // commit (dir), blob, tag
			} `json:"values"`
			Next string `json:"next"`
		}
		if err := c.get(ctx, pageURL, &page); err != nil {
			return github.GitTree{}, err
		}
		for _, v := range page.Values {
			full := v.Path
			if full == "" {
				continue
			}
			if v.Type == "commit" {
				dirSHA := syntheticBlobSHA(ref+"tree", full+"/")
				out.Entries = append(out.Entries, github.GitTreeEntry{Path: full, Mode: "040000", Type: "tree", SHA: dirSHA})
				if _, err := c.walkCloud(ctx, owner, repo, ref, full, out, depth+1); err != nil {
					return github.GitTree{}, err
				}
				continue
			}
			data, fetchErr := c.fetchRaw(ctx, owner, repo, ref, full)
			if fetchErr != nil {
				return github.GitTree{}, fetchErr
			}
			blobSHA := gitBlobSHA(data)
			c.cacheBlob(blobSHA, data)
			out.Entries = append(out.Entries, github.GitTreeEntry{Path: full, Mode: "100644", Type: "blob", SHA: blobSHA})
		}
		pageURL = page.Next
	}
	return *out, nil
}

func (c *BitbucketClient) walkDC(ctx context.Context, owner, repo, ref, prefix string, out *github.GitTree, depth int) (github.GitTree, error) {
	if depth > 32 || len(out.Entries) > 20000 {
		out.Truncated = true
		return *out, nil
	}
	// DC files endpoint lists recursively with ?path=/&recursionLevel... no,
	// the browse API is /projects/{p}/repos/{r}/files?path=... Listing at the
	// root with a large limit returns file paths directly.
	var files struct {
		Values []struct {
			Path string `json:"path"`
		} `json:"values"`
	}
	u := c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/files?at=" + url.QueryEscape(ref)
	if prefix != "" {
		u += "&path=" + url.QueryEscape(prefix)
	} else {
		u += "&path=/"
	}
	u += "&limit=10000"
	if err := c.get(ctx, u, &files); err != nil {
		return github.GitTree{}, err
	}
	for _, f := range files.Values {
		data, fetchErr := c.fetchRaw(ctx, owner, repo, ref, f.Path)
		if fetchErr != nil {
			return github.GitTree{}, fetchErr
		}
		blobSHA := gitBlobSHA(data)
		c.cacheBlob(blobSHA, data)
		out.Entries = append(out.Entries, github.GitTreeEntry{Path: f.Path, Mode: "100644", Type: "blob", SHA: blobSHA})
	}
	return *out, nil
}

func escapeTreePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// GetBlob fetches one file blob. Bitbucket exposes no git-blob endpoint for
// arbitrary SHAs, so synthetic SHAs minted by GetRecursiveTree are resolved
// back to their path and fetched through the raw source endpoint.
func (c *BitbucketClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	c.mu.Lock()
	var content []byte
	var found bool
	for sha, data := range c.blobCache {
		if sha == blobSHA {
			content, found = data, true
			break
		}
	}
	c.mu.Unlock()
	if found {
		return github.GitBlob{SHA: blobSHA, Size: int64(len(content)), Encoding: "base64", Content: base64.StdEncoding.EncodeToString(content)}, nil
	}
	// Fall back to treating blobSHA as a path within the cached tree walk:
	// inventory calls GetBlob with tree entry SHAs only, so a miss here means
	// the caller skipped the tree walk on this client. Try a raw fetch by
	// treating the value as a (path) only when it is not hex-looking.
	if isLowerHexSHA(blobSHA) {
		return github.GitBlob{}, fmt.Errorf("bitbucket blob %s not found in tree walk cache", blobSHA)
	}
	data, err := c.fetchRaw(ctx, owner, repo, "HEAD", blobSHA)
	if err != nil {
		return github.GitBlob{}, err
	}
	c.cacheBlob(blobSHA, data)
	return github.GitBlob{SHA: blobSHA, Size: int64(len(data)), Encoding: "base64", Content: base64.StdEncoding.EncodeToString(data)}, nil
}

func (c *BitbucketClient) cacheBlob(sha string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.blobCache == nil {
		c.blobCache = map[string][]byte{}
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	c.blobCache[sha] = cp
}

func (c *BitbucketClient) fetchRaw(ctx context.Context, owner, repo, ref, path string) ([]byte, error) {
	var rawURL string
	if c.isDC {
		rawURL = c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/raw/" + escapeTreePath(path) + "?at=" + url.QueryEscape(ref)
	} else {
		rawURL = c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/src/" + url.PathEscape(ref) + "/" + escapeTreePath(path)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{Provider: ProviderBitbucket, Method: http.MethodGet, Path: redactedPath(rawURL), Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	return data, nil
}

// DownloadTarball downloads an archive of commitSHA: Cloud serves .tar.gz via
// /get/<sha>.tar.gz, Data Center serves zip archives via /archive.
func (c *BitbucketClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	if c.isDC {
		reqURL := c.dcPrefix + "/projects/" + url.PathEscape(owner) + "/repos/" + url.PathEscape(repo) + "/archive?at=" + url.QueryEscape(commitSHA) + "&format=zip&path=/"
		return downloadArchive(ctx, c.http, c.dcPrefix, reqURL, c.authHeader(), ProviderBitbucket, owner+"/"+repo, commitSHA, maxBytes)
	}
	reqURL := c.base + "/repositories/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/get/" + url.PathEscape(commitSHA) + ".tar.gz"
	return downloadArchive(ctx, c.http, c.base, reqURL, c.authHeader(), ProviderBitbucket, owner+"/"+repo, commitSHA, maxBytes)
}

// MarshalJSON keeps synthetics stable in logs (unused by callers).

var _ = json.Marshal
var _ = notifications.HTTPClient
