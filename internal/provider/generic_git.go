package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/github"
)

// GitRunner executes one git invocation in dir and returns stdout. Tests
// inject a fake runner so clone semantics stay fast and hermetic.
type GitRunner interface {
	Run(ctx context.Context, dir string, args ...string) (string, error)
}

type execGitRunner struct{}

func (execGitRunner) Run(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	full := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	var errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if actuallyRun := cmd.Run(); actuallyRun != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("git %s: %w", argsVerb(args), ctx.Err())
		}
		return out.String(), fmt.Errorf("git %s: %w: %s", argsVerb(args), actuallyRun, strings.TrimSpace(errBuf.String()))
	}
	if out.Len() > 64<<20 {
		return "", fmt.Errorf("git %s output exceeds 64 MiB bound", argsVerb(args))
	}
	return out.String(), nil
}

func argsVerb(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

// GenericGitClient polls an arbitrary HTTPS git remote with the bounded
// shallow-clone workflow: every inspection clones --depth=1 into a fresh
// temp directory and removes it afterwards. No forge REST API is required.
type GenericGitClient struct {
	repoURL   string // full clone URL (base may itself be the repo URL)
	base      string
	token     string
	username  string
	namespace string
	runner    GitRunner
}

// NewGenericGitClient builds a generic-git client. baseURL is either the
// full repository URL or a host root with namespace "{owner}/{repo}".
func NewGenericGitClient(baseURL, token, username, namespace string) (*GenericGitClient, error) {
	base, _, err := NormalizeBaseURL(ProviderGit, baseURL)
	if err != nil {
		return nil, err
	}
	ns := strings.Trim(strings.TrimSpace(namespace), "/")
	repoURL := base
	if ns != "" && !strings.HasSuffix(strings.ToLower(base), ".git") && !looksLikeRepoPath(base, ns) {
		repoURL = strings.TrimRight(base, "/") + "/" + ns
	}
	return &GenericGitClient{
		repoURL: repoURL, base: base, token: strings.TrimSpace(token),
		username: strings.TrimSpace(username), namespace: ns, runner: execGitRunner{},
	}, nil
}

func looksLikeRepoPath(base, ns string) bool {
	owner, repo, ok := SplitRepoFullName(ns)
	if !ok {
		return false
	}
	want := "/" + owner + "/" + repo
	return strings.HasSuffix(strings.TrimRight(base, "/"), want) ||
		strings.HasSuffix(strings.TrimRight(base, "/"), want+".git")
}

// SetRunnerForTest replaces the git runner (unit tests only in spirit; kept
// exported so external tests can inject fakes without build tags).
func (c *GenericGitClient) SetRunnerForTest(r GitRunner) { c.runner = r }

func (c *GenericGitClient) cloneURL() string {
	if c.token == "" {
		return c.repoURL
	}
	u, err := url.Parse(c.repoURL)
	if err != nil {
		return c.repoURL
	}
	user := c.username
	if user == "" {
		user = "x-token"
	}
	u.User = url.UserPassword(user, c.token)
	return u.String()
}

func (c *GenericGitClient) ownerRepo() (string, string, error) {
	if c.namespace != "" {
		if owner, repo, ok := SplitRepoFullName(c.namespace); ok {
			return owner, repo, nil
		}
	}
	u, err := url.Parse(c.repoURL)
	if err != nil {
		return "", "", err
	}
	p := strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	owner, repo, ok := SplitRepoFullName(p)
	if !ok {
		return "", "", fmt.Errorf("generic git URL %q does not carry an owner/repository path", c.repoURL)
	}
	return owner, repo, nil
}

// withClone runs fn inside a fresh shallow clone, always removing the temp
// directory afterwards.
func (c *GenericGitClient) withClone(ctx context.Context, branch string, fn func(cloneDir string) error) error {
	dir, err := os.MkdirTemp("", "hexu-git-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cloneDir := path.Join(dir, "repo")
	args := []string{"clone", "--depth=1", "--single-branch"}
	if strings.TrimSpace(branch) != "" {
		args = append(args, "--branch", strings.TrimSpace(branch))
	}
	args = append(args, c.cloneURL(), cloneDir)
	if _, err := c.runner.Run(ctx, dir, args...); err != nil {
		return fmt.Errorf("git clone %s: %w", c.repoURL, err)
	}
	return fn(cloneDir)
}

func (c *GenericGitClient) gitOut(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := c.runner.Run(ctx, dir, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(out, "\n"), nil
}

// VerifyIdentity proves clone access and reports the repository identity
// (or the configured namespace) as the connection login.
func (c *GenericGitClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	owner, repo, err := c.ownerRepo()
	if err != nil {
		return Identity{}, err
	}
	var head string
	err = c.withClone(ctx, "", func(cloneDir string) error {
		var err error
		head, err = c.gitOut(ctx, cloneDir, "rev-parse", "HEAD")
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	if !isLowerHexSHA(head) {
		return Identity{}, fmt.Errorf("generic git HEAD %q is not a commit SHA", head)
	}
	login := owner + "/" + repo
	if c.namespace != "" {
		login = c.namespace
	}
	return Identity{Login: login, AccountType: "Repository"}, nil
}

// ListInstallationRepositories returns the single configured repository.
func (c *GenericGitClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	owner, repoName, err := c.ownerRepo()
	if err != nil {
		return nil, err
	}
	var branch string
	err = c.withClone(ctx, "", func(cloneDir string) error {
		out, err := c.gitOut(ctx, cloneDir, "symbolic-ref", "--short", "HEAD")
		if err == nil {
			branch = strings.TrimSpace(out)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if branch == "" {
		branch = "main"
	}
	return []github.Repository{{
		Name: repoName, FullName: owner + "/" + repoName, HTMLURL: c.repoURL,
		DefaultBranch: branch,
	}}, nil
}

// GetRepository confirms the requested owner/repo is the configured one.
func (c *GenericGitClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	wantOwner, wantRepo, err := c.ownerRepo()
	if err != nil {
		return github.Repository{}, err
	}
	if !strings.EqualFold(owner, wantOwner) || !strings.EqualFold(repo, wantRepo) {
		return github.Repository{}, &httpStatusError{Provider: ProviderGit, Method: "GET", Path: "/repos/" + owner + "/" + repo, Status: 404, Body: "repository not found"}
	}
	repos, err := c.ListInstallationRepositories(ctx)
	if err != nil {
		return github.Repository{}, err
	}
	return repos[0], nil
}

// GetBranch resolves branch HEAD in a shallow clone of that branch.
func (c *GenericGitClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	var sha string
	err := c.withClone(ctx, branch, func(cloneDir string) error {
		out, err := c.gitOut(ctx, cloneDir, "rev-parse", "HEAD")
		sha = out
		return err
	})
	if err != nil {
		return github.Branch{}, err
	}
	if !isLowerHexSHA(sha) {
		return github.Branch{}, fmt.Errorf("generic git branch HEAD %q is not a commit SHA", sha)
	}
	out := github.Branch{Name: branch}
	out.Commit.SHA = sha
	out.Commit.Commit.Tree.SHA = sha
	return out, nil
}

// GetGitCommit resolves commitSHA and its tree in a shallow clone.
func (c *GenericGitClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	var tree string
	err := c.withClone(ctx, "", func(cloneDir string) error {
		out, err := c.gitOut(ctx, cloneDir, "rev-parse", commitSHA+"^{tree}")
		tree = out
		return err
	})
	if err != nil {
		return github.GitCommit{}, err
	}
	out := github.GitCommit{SHA: commitSHA}
	out.Tree.SHA = tree
	return out, nil
}

// GetRecursiveTree runs ls-tree -r at treeSHA (commit or tree).
func (c *GenericGitClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	var raw string
	err := c.withClone(ctx, "", func(cloneDir string) error {
		out, err := c.gitOut(ctx, cloneDir, "ls-tree", "-r", "-z", treeSHA)
		raw = out
		return err
	})
	if err != nil {
		return github.GitTree{}, err
	}
	out := github.GitTree{SHA: treeSHA, Entries: []github.GitTreeEntry{}}
	for _, record := range strings.Split(raw, "\x00") {
		record = strings.TrimRight(record, "\n")
		if record == "" {
			continue
		}
		meta, pth, ok := strings.Cut(record, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			continue
		}
		out.Entries = append(out.Entries, github.GitTreeEntry{Path: pth, Mode: fields[0], Type: fields[1], SHA: fields[2]})
	}
	return out, nil
}

// GetBlob reads one blob's bytes via cat-file.
func (c *GenericGitClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	var content string
	err := c.withClone(ctx, "", func(cloneDir string) error {
		out, err := c.runner.Run(ctx, cloneDir, "cat-file", "blob", blobSHA)
		content = out
		return err
	})
	if err != nil {
		return github.GitBlob{}, err
	}
	data := []byte(content)
	return github.GitBlob{SHA: blobSHA, Size: int64(len(data)), Encoding: "base64", Content: base64.StdEncoding.EncodeToString(data)}, nil
}

// DownloadTarball produces a tar.gz archive of commitSHA via git archive.
func (c *GenericGitClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	var data []byte
	err := c.withClone(ctx, "", func(cloneDir string) error {
		out, err := c.runner.Run(ctx, cloneDir, "archive", "--format=tar.gz", commitSHA)
		if err != nil {
			return err
		}
		data = []byte(out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, github.ErrTarballTooLarge
	}
	return data, nil
}

var _ = io.Discard
