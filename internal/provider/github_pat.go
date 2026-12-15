package provider

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/dvorinka/hexu/internal/github"
)

// GitHubPATClient adapts a personal access token (classic or fine-grained)
// against github.com or a GHES API base URL onto the RepoClient and write
// surfaces. It delegates to internal/github with the decrypted PAT.
type GitHubPATClient struct {
	base      string
	token     string
	namespace string
	client    *github.Client
}

// NewGitHubPATClient builds an SSRF-checked GitHub PAT client.
func NewGitHubPATClient(baseURL, token, namespace string) (*GitHubPATClient, error) {
	base, _, err := NormalizeBaseURL(ProviderGitHubPAT, baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("github-pat access token is required")
	}
	return &GitHubPATClient{
		base:      base,
		token:     strings.TrimSpace(token),
		namespace: strings.Trim(strings.TrimSpace(namespace), "/"),
		client:    github.New(base, strings.TrimSpace(token)),
	}, nil
}

// Client exposes the underlying GitHub client for PAT-authenticated calls.
func (c *GitHubPATClient) Client() *github.Client { return c.client }

// VerifyIdentity checks the PAT against /user and, when a namespace is set,
// that the namespace's repositories are listable with it.
func (c *GitHubPATClient) VerifyIdentity(ctx context.Context) (Identity, error) {
	user, err := c.client.GetAuthenticatedUser(ctx)
	if err != nil {
		return Identity{}, err
	}
	if user.Login == "" {
		return Identity{}, fmt.Errorf("github-pat /user response omitted login")
	}
	if c.namespace != "" {
		if strings.EqualFold(c.namespace, user.Login) {
			return Identity{Login: c.namespace, AccountType: accountTypeOr(user.Type, "User")}, nil
		}
		if _, err := c.client.ListAuthenticatedUserRepositories(ctx, c.namespace); err != nil {
			return Identity{}, fmt.Errorf("github-pat token cannot read namespace %q: %w", c.namespace, err)
		}
		return Identity{Login: c.namespace, AccountType: "Organization"}, nil
	}
	return Identity{Login: user.Login, AccountType: accountTypeOr(user.Type, "User")}, nil
}

func accountTypeOr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

// ListInstallationRepositories lists PAT-visible repositories (owner repos,
// or the configured namespace's repositories).
func (c *GitHubPATClient) ListInstallationRepositories(ctx context.Context) ([]github.Repository, error) {
	return c.client.ListAuthenticatedUserRepositories(ctx, c.namespace)
}

// GetRepository loads repository metadata.
func (c *GitHubPATClient) GetRepository(ctx context.Context, owner, repo string) (github.Repository, error) {
	return c.client.GetRepository(ctx, owner, repo)
}

// GetBranch resolves a branch to its head commit.
func (c *GitHubPATClient) GetBranch(ctx context.Context, owner, repo, branch string) (github.Branch, error) {
	return c.client.GetBranch(ctx, owner, repo, branch)
}

// GetGitCommit resolves one immutable commit.
func (c *GitHubPATClient) GetGitCommit(ctx context.Context, owner, repo, commitSHA string) (github.GitCommit, error) {
	return c.client.GetGitCommit(ctx, owner, repo, commitSHA)
}

// GetRecursiveTree fetches a recursive tree.
func (c *GitHubPATClient) GetRecursiveTree(ctx context.Context, owner, repo, treeSHA string) (github.GitTree, error) {
	return c.client.GetRecursiveTree(ctx, owner, repo, treeSHA)
}

// GetBlob fetches one git blob.
func (c *GitHubPATClient) GetBlob(ctx context.Context, owner, repo, blobSHA string) (github.GitBlob, error) {
	return c.client.GetBlob(ctx, owner, repo, blobSHA)
}

// DownloadTarball downloads an immutable commit archive via the PAT.
func (c *GitHubPATClient) DownloadTarball(ctx context.Context, owner, repo, commitSHA string, maxBytes int64) ([]byte, error) {
	return c.client.DownloadTarball(ctx, owner, repo, commitSHA, maxBytes)
}

// GetFileContent loads one file's decoded text at a ref.
func (c *GitHubPATClient) GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error) {
	fc, err := c.client.GetFileContent(ctx, owner, repo, path, ref)
	if err != nil {
		return "", err
	}
	return fc.DecodedText, nil
}

var _ FileContentReader = (*GitHubPATClient)(nil)

// CreateOrUpdateChangeRequest commits file changes on Branch and opens or
// updates the pull request targeting BaseBranch.
func (c *GitHubPATClient) CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	baseRef, err := c.client.GetRef(ctx, in.Owner, in.Repo, "heads/"+in.BaseBranch)
	if err != nil {
		return ChangeRequest{}, false, err
	}
	baseCommit, err := c.client.GetGitCommit(ctx, in.Owner, in.Repo, baseRef.Object.SHA)
	if err != nil {
		return ChangeRequest{}, false, err
	}
	paths := make([]string, 0, len(in.Files))
	for p := range in.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	entries := make([]github.GitTreeUpdateEntry, 0, len(paths))
	for _, p := range paths {
		blobSHA, err := c.client.CreateBlob(ctx, in.Owner, in.Repo, in.Files[p])
		if err != nil {
			return ChangeRequest{}, false, err
		}
		entries = append(entries, github.GitTreeUpdateEntry{Path: p, Mode: "100644", Type: "blob", SHA: blobSHA})
	}
	treeSHA, err := c.client.CreateTree(ctx, in.Owner, in.Repo, baseCommit.Tree.SHA, entries)
	if err != nil {
		return ChangeRequest{}, false, err
	}
	msg := in.CommitMessage
	if msg == "" {
		msg = in.Title
	}
	newCommit, err := c.client.CreateCommit(ctx, in.Owner, in.Repo, msg, treeSHA, []string{baseRef.Object.SHA})
	if err != nil {
		return ChangeRequest{}, false, err
	}
	if _, err := c.client.GetRef(ctx, in.Owner, in.Repo, "heads/"+in.Branch); err == nil {
		if _, err := c.client.UpdateRef(ctx, in.Owner, in.Repo, "heads/"+in.Branch, newCommit, true); err != nil {
			return ChangeRequest{}, false, err
		}
	} else if github.IsHTTPStatus(err, http.StatusNotFound) {
		if _, err := c.client.CreateRef(ctx, in.Owner, in.Repo, "heads/"+in.Branch, newCommit); err != nil {
			return ChangeRequest{}, false, err
		}
	} else {
		return ChangeRequest{}, false, err
	}
	for _, label := range in.Labels {
		_ = c.client.EnsureLabel(ctx, in.Owner, in.Repo, label, "d73a4a", "")
	}
	existing, err := c.client.ListPullRequests(ctx, in.Owner, in.Repo, in.Owner+":"+in.Branch, "open")
	if err != nil {
		return ChangeRequest{}, false, err
	}
	var pr github.PullRequest
	updated := false
	if len(existing) > 0 {
		pr, err = c.client.UpdatePullRequest(ctx, in.Owner, in.Repo, existing[0].Number, in.Title, in.Body)
		updated = true
	} else {
		pr, err = c.client.CreatePullRequest(ctx, in.Owner, in.Repo, github.CreatePullRequestInput{
			Title: in.Title, Head: in.Branch, Base: in.BaseBranch, Body: in.Body,
		})
	}
	if err != nil {
		return ChangeRequest{}, false, err
	}
	if len(in.Labels) > 0 {
		_ = c.client.AddLabels(ctx, in.Owner, in.Repo, pr.Number, in.Labels)
	}
	return toChangeRequest(pr), updated, nil
}

func toChangeRequest(pr github.PullRequest) ChangeRequest {
	return ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged, HeadRef: pr.Head.Ref}
}

// ListIssues lists tracking issues.
func (c *GitHubPATClient) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	raw, err := c.client.ListIssues(ctx, owner, repo, label, state)
	if err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(raw))
	for _, it := range raw {
		out = append(out, toIssue(it))
	}
	return out, nil
}

// GetIssue loads one issue.
func (c *GitHubPATClient) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	it, err := c.client.GetIssue(ctx, owner, repo, number)
	return toIssue(it), err
}

// CreateIssue opens a tracking issue.
func (c *GitHubPATClient) CreateIssue(ctx context.Context, in IssueInput) (Issue, error) {
	it, err := c.client.CreateIssue(ctx, in.Owner, in.Repo, in.Title, in.Body, in.Labels)
	return toIssue(it), err
}

// UpdateIssue updates an issue's title/body/state.
func (c *GitHubPATClient) UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error) {
	it, err := c.client.UpdateIssue(ctx, in.Owner, in.Repo, in.Number, in.Title, in.Body, in.State)
	return toIssue(it), err
}

func toIssue(it github.Issue) Issue {
	return Issue{Number: it.Number, Title: it.Title, Body: it.Body, State: it.State, HTMLURL: it.HTMLURL}
}

// CreateCommitStatus publishes a commit status with the PAT.
func (c *GitHubPATClient) CreateCommitStatus(ctx context.Context, in CommitStatusInput) error {
	state, err := NormalizeCommitStatusState(in.State)
	if err != nil {
		return err
	}
	_, err = c.client.CreateCommitStatus(ctx, in.Owner, in.Repo, in.SHA, github.CommitStatusInput{
		State: state, TargetURL: in.TargetURL, Description: in.Description, Context: in.Context,
	})
	return err
}

// GetChangeRequest loads one pull request.
func (c *GitHubPATClient) GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	pr, err := c.client.GetPullRequest(ctx, owner, repo, number)
	return toChangeRequest(pr), err
}

// CloseChangeRequest closes a pull request.
func (c *GitHubPATClient) CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	pr, err := c.client.ClosePullRequest(ctx, owner, repo, number)
	return toChangeRequest(pr), err
}

// CreateChangeRequestComment comments on a pull request.
func (c *GitHubPATClient) CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.client.CreateIssueComment(ctx, owner, repo, number, body)
}

// CreateIssueComment comments on an issue.
func (c *GitHubPATClient) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.client.CreateIssueComment(ctx, owner, repo, number, body)
}

// DeleteBranch deletes a branch ref idempotently.
func (c *GitHubPATClient) DeleteBranch(ctx context.Context, owner, repo, branch string) error {
	return c.client.DeleteRef(ctx, owner, repo, "heads/"+branch)
}

var (
	_ RepoClient          = (*GitHubPATClient)(nil)
	_ ChangeRequestWriter = (*GitHubPATClient)(nil)
	_ IssueWriter         = (*GitHubPATClient)(nil)
	_ CommitStatusWriter  = (*GitHubPATClient)(nil)
	_ ChangeRequestReader = (*GitHubPATClient)(nil)
	_ FileContentReader   = (*GitHubPATClient)(nil)
)
