package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// FileContent represents a decoded repository file retrieved from GitHub's contents API.
type FileContent struct {
	Path        string `json:"path"`
	SHA         string `json:"sha"`
	Size        int64  `json:"size"`
	Encoding    string `json:"encoding"`
	RawContent  string `json:"content"`
	DecodedText string `json:"-"`
}

// GitRef models a Git reference object in GitHub's Git Data API.
type GitRef struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

// GitTreeUpdateEntry describes one blob change passed to CreateTree.
type GitTreeUpdateEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

// PullRequest captures the GitHub Pull Request metadata tracked by HEXU automation.
type PullRequest struct {
	Number  int    `json:"number"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Head    struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// CreatePullRequestInput defines fields for creating a GitHub pull request.
type CreatePullRequestInput struct {
	Title string `json:"title"`
	Head  string `json:"head"`
	Base  string `json:"base"`
	Body  string `json:"body"`
}

// Issue captures GitHub Issue metadata tracked by HEXU automation.
type Issue struct {
	Number      int    `json:"number"`
	State       string `json:"state"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
	PullRequest *struct {
		URL string `json:"url"`
	} `json:"pull_request,omitempty"`
}

func escapePathSegments(p string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func repoPrefix(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

// GetFileContent fetches and decodes a file at a given commit/branch ref.
func (c *Client) GetFileContent(ctx context.Context, owner, repo, filePath, ref string) (FileContent, error) {
	var out FileContent
	p := repoPrefix(owner, repo) + "/contents/" + escapePathSegments(filePath)
	if strings.TrimSpace(ref) != "" {
		p += "?ref=" + url.QueryEscape(strings.TrimSpace(ref))
	}
	if err := c.do(ctx, http.MethodGet, p, nil, &out); err != nil {
		return FileContent{}, err
	}
	if strings.EqualFold(out.Encoding, "base64") {
		clean := strings.NewReplacer("\n", "", "\r", "").Replace(out.RawContent)
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return FileContent{}, fmt.Errorf("decode github base64 file %q: %w", filePath, err)
		}
		out.DecodedText = string(decoded)
	} else {
		out.DecodedText = out.RawContent
	}
	return out, nil
}

// GetRef reads a Git reference (e.g., "heads/main").
func (c *Client) GetRef(ctx context.Context, owner, repo, ref string) (GitRef, error) {
	var out GitRef
	cleanRef := strings.TrimPrefix(strings.TrimSpace(ref), "refs/")
	err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/git/ref/"+escapePathSegments(cleanRef), nil, &out)
	return out, err
}

// CreateRef creates a new Git reference pointing to sha.
func (c *Client) CreateRef(ctx context.Context, owner, repo, ref, sha string) (GitRef, error) {
	fullRef := strings.TrimSpace(ref)
	if !strings.HasPrefix(fullRef, "refs/") {
		fullRef = "refs/" + strings.TrimPrefix(fullRef, "/")
	}
	var out GitRef
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/git/refs", map[string]string{
		"ref": fullRef,
		"sha": sha,
	}, &out)
	return out, err
}

// UpdateRef advances an existing Git reference to sha.
func (c *Client) UpdateRef(ctx context.Context, owner, repo, ref, sha string, force bool) (GitRef, error) {
	cleanRef := strings.TrimPrefix(strings.TrimSpace(ref), "refs/")
	var out GitRef
	err := c.do(ctx, http.MethodPatch, repoPrefix(owner, repo)+"/git/refs/"+escapePathSegments(cleanRef), map[string]any{
		"sha":   sha,
		"force": force,
	}, &out)
	return out, err
}

// CreateBlob stores UTF-8 file content as a Git blob object and returns its SHA.
func (c *Client) CreateBlob(ctx context.Context, owner, repo, content string) (string, error) {
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/git/blobs", map[string]string{
		"content":  content,
		"encoding": "utf-8",
	}, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// CreateTree creates a new Git tree layered on baseTreeSHA and returns its SHA.
func (c *Client) CreateTree(ctx context.Context, owner, repo, baseTreeSHA string, entries []GitTreeUpdateEntry) (string, error) {
	normalized := make([]GitTreeUpdateEntry, len(entries))
	for i, e := range entries {
		if e.Mode == "" {
			e.Mode = "100644"
		}
		if e.Type == "" {
			e.Type = "blob"
		}
		normalized[i] = e
	}
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/git/trees", map[string]any{
		"base_tree": baseTreeSHA,
		"tree":      normalized,
	}, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// CreateCommit creates a new Git commit object and returns its SHA.
func (c *Client) CreateCommit(ctx context.Context, owner, repo, message, treeSHA string, parentSHAs []string) (string, error) {
	var out struct {
		SHA string `json:"sha"`
	}
	if err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/git/commits", map[string]any{
		"message": message,
		"tree":    treeSHA,
		"parents": parentSHAs,
	}, &out); err != nil {
		return "", err
	}
	return out.SHA, nil
}

// EnsureLabel creates a repository label if it does not already exist.
func (c *Client) EnsureLabel(ctx context.Context, owner, repo, name, color, description string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/labels", map[string]string{
		"name":        trimmed,
		"color":       strings.TrimPrefix(strings.TrimSpace(color), "#"),
		"description": description,
	}, nil)
	if err != nil && IsHTTPStatus(err, http.StatusUnprocessableEntity) && strings.Contains(err.Error(), "already_exists") {
		return nil
	}
	return err
}

// ListPullRequests lists pull requests filtered by optional head ("owner:branch") and state.
func (c *Client) ListPullRequests(ctx context.Context, owner, repo, head, state string) ([]PullRequest, error) {
	q := url.Values{}
	q.Set("per_page", "30")
	if strings.TrimSpace(head) != "" {
		q.Set("head", strings.TrimSpace(head))
	}
	if strings.TrimSpace(state) != "" {
		q.Set("state", strings.TrimSpace(state))
	}
	var out []PullRequest
	err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/pulls?"+q.Encode(), nil, &out)
	return out, err
}

// CreatePullRequest opens a pull request in owner/repo.
func (c *Client) CreatePullRequest(ctx context.Context, owner, repo string, input CreatePullRequestInput) (PullRequest, error) {
	var out PullRequest
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/pulls", input, &out)
	return out, err
}

// UpdatePullRequest updates an existing pull request's title and body.
func (c *Client) UpdatePullRequest(ctx context.Context, owner, repo string, number int, title, body string) (PullRequest, error) {
	payload := map[string]string{}
	if strings.TrimSpace(title) != "" {
		payload["title"] = title
	}
	if body != "" {
		payload["body"] = body
	}
	var out PullRequest
	err := c.do(ctx, http.MethodPatch, repoPrefix(owner, repo)+"/pulls/"+strconv.Itoa(number), payload, &out)
	return out, err
}

// GetPullRequest loads one pull request including live merged state.
func (c *Client) GetPullRequest(ctx context.Context, owner, repo string, number int) (PullRequest, error) {
	var out PullRequest
	err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/pulls/"+strconv.Itoa(number), nil, &out)
	return out, err
}

// RepositoryRole returns username's effective role on the repository as a
// rank: 0 none, 1 read, 2 triage, 3 write, 4 maintain, 5 admin. Custom
// organization roles fall back to their base permission.
func (c *Client) RepositoryRole(ctx context.Context, owner, repo, username string) (int, error) {
	var out struct {
		Permission string `json:"permission"`
		RoleName   string `json:"role_name"`
	}
	if err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/collaborators/"+url.PathEscape(username)+"/permission", nil, &out); err != nil {
		return 0, err
	}
	ranks := map[string]int{"none": 0, "read": 1, "triage": 2, "write": 3, "maintain": 4, "admin": 5}
	if rank, ok := ranks[strings.ToLower(strings.TrimSpace(out.RoleName))]; ok {
		return rank, nil
	}
	return ranks[strings.ToLower(strings.TrimSpace(out.Permission))], nil
}

// ClosePullRequest closes an open pull request without merging.
func (c *Client) ClosePullRequest(ctx context.Context, owner, repo string, number int) (PullRequest, error) {
	var out PullRequest
	err := c.do(ctx, http.MethodPatch, repoPrefix(owner, repo)+"/pulls/"+strconv.Itoa(number), map[string]string{
		"state": "closed",
	}, &out)
	return out, err
}

// DeleteRef deletes a branch or tag reference (e.g., "heads/hexu/security/pkg").
// Already-deleted references (HTTP 404 or 422 "Reference does not exist") succeed idempotently.
func (c *Client) DeleteRef(ctx context.Context, owner, repo, ref string) error {
	cleanRef := strings.TrimPrefix(strings.TrimSpace(ref), "refs/")
	if cleanRef == "" {
		return nil
	}
	err := c.do(ctx, http.MethodDelete, repoPrefix(owner, repo)+"/git/refs/"+escapePathSegments(cleanRef), nil, nil)
	if err != nil && (IsHTTPStatus(err, http.StatusNotFound) ||
		(IsHTTPStatus(err, http.StatusUnprocessableEntity) && strings.Contains(err.Error(), "Reference does not exist"))) {
		return nil
	}
	return err
}

// ListIssues lists issues (excluding PRs) filtered by label and state.
func (c *Client) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	q := url.Values{}
	q.Set("per_page", "50")
	if strings.TrimSpace(label) != "" {
		q.Set("labels", strings.TrimSpace(label))
	}
	if strings.TrimSpace(state) != "" {
		q.Set("state", strings.TrimSpace(state))
	}
	var raw []Issue
	if err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/issues?"+q.Encode(), nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(raw))
	for _, it := range raw {
		if it.PullRequest != nil {
			continue
		}
		out = append(out, it)
	}
	return out, nil
}

// CreateIssue opens a new issue in owner/repo.
func (c *Client) CreateIssue(ctx context.Context, owner, repo, title, body string, labels []string) (Issue, error) {
	payload := map[string]any{
		"title": title,
		"body":  body,
	}
	if len(labels) > 0 {
		payload["labels"] = labels
	}
	var out Issue
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/issues", payload, &out)
	return out, err
}

// UpdateIssue updates an issue's title, body, and/or state ("open" or "closed").
func (c *Client) UpdateIssue(ctx context.Context, owner, repo string, number int, title, body, state string) (Issue, error) {
	payload := map[string]string{}
	if strings.TrimSpace(title) != "" {
		payload["title"] = title
	}
	if body != "" {
		payload["body"] = body
	}
	if strings.TrimSpace(state) != "" {
		payload["state"] = strings.TrimSpace(state)
	}
	var out Issue
	err := c.do(ctx, http.MethodPatch, repoPrefix(owner, repo)+"/issues/"+strconv.Itoa(number), payload, &out)
	return out, err
}

// CreateIssueComment appends a Markdown comment to an existing issue or PR.
func (c *Client) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/issues/"+strconv.Itoa(number)+"/comments", map[string]string{
		"body": body,
	}, nil)
}

// GetIssue loads one GitHub issue by number.
func (c *Client) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	var out Issue
	err := c.do(ctx, http.MethodGet, repoPrefix(owner, repo)+"/issues/"+strconv.Itoa(number), nil, &out)
	return out, err
}

// AddLabels adds labels to an existing issue or pull request.
func (c *Client) AddLabels(ctx context.Context, owner, repo string, number int, labels []string) error {
	if len(labels) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/issues/"+strconv.Itoa(number)+"/labels", map[string]any{
		"labels": labels,
	}, nil)
}

// CommitStatus is a repository commit status created through the Statuses API.
type CommitStatus struct {
	State       string `json:"state"`
	TargetURL   string `json:"target_url"`
	Description string `json:"description"`
	Context     string `json:"context"`
	SHA         string `json:"sha,omitempty"`
}

// CreateCommitStatus publishes a commit status (pending, success, error,
// failure) for commitSHA. Empty SHA targets the repository default HEAD
// when the caller cannot name a commit; HEXU automation always names one.
func (c *Client) CreateCommitStatus(ctx context.Context, owner, repo, commitSHA string, input CommitStatusInput) (CommitStatus, error) {
	var out CommitStatus
	payload := map[string]string{
		"state":       strings.TrimSpace(input.State),
		"target_url":  strings.TrimSpace(input.TargetURL),
		"description": strings.TrimSpace(input.Description),
		"context":     strings.TrimSpace(input.Context),
	}
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/statuses/"+url.PathEscape(strings.TrimSpace(commitSHA)), payload, &out)
	return out, err
}

// CommitStatusInput defines fields for CreateCommitStatus.
type CommitStatusInput struct {
	State       string
	TargetURL   string
	Description string
	Context     string
}

// CheckRunOutput is the title/summary/text payload of a check run.
type CheckRunOutput struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Text    string `json:"text"`
}

// CheckRunInput defines fields for CreateCheckRun. Status defaults to
// "completed" and Conclusion is one of success, action_required, or failure
// for a completed run.
type CheckRunInput struct {
	Name       string         `json:"name"`
	HeadSHA    string         `json:"head_sha"`
	Status     string         `json:"status"`
	Conclusion string         `json:"conclusion,omitempty"`
	Output     CheckRunOutput `json:"output"`
}

// CheckRun is a repository check run returned by the Checks API.
type CheckRun struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Conclusion string         `json:"conclusion"`
	HeadSHA    string         `json:"head_sha"`
	HTMLURL    string         `json:"html_url"`
	Output     CheckRunOutput `json:"output"`
}

// CreateCheckRun publishes a check run for commitSHA via
// POST /repos/{owner}/{repo}/check-runs.
func (c *Client) CreateCheckRun(ctx context.Context, owner, repo string, input CheckRunInput) (CheckRun, error) {
	var out CheckRun
	input.Name = strings.TrimSpace(input.Name)
	input.HeadSHA = strings.TrimSpace(input.HeadSHA)
	if strings.TrimSpace(input.Status) == "" {
		input.Status = "completed"
	}
	input.Conclusion = strings.ToLower(strings.TrimSpace(input.Conclusion))
	err := c.do(ctx, http.MethodPost, repoPrefix(owner, repo)+"/check-runs", input, &out)
	return out, err
}

// AuthenticatedUser is the identity subset returned by GET /user.
type AuthenticatedUser struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
	Type  string `json:"type"`
}

// GetAuthenticatedUser loads the PAT/JWT-authenticated account via /user.
func (c *Client) GetAuthenticatedUser(ctx context.Context) (AuthenticatedUser, error) {
	var out AuthenticatedUser
	err := c.do(ctx, http.MethodGet, "/user", nil, &out)
	return out, err
}

// ListAuthenticatedUserRepositories lists repositories visible to a PAT:
// /user/repos when namespace is empty, the namespace's repositories under
// /orgs/<namespace>/repos falling back to /users/<namespace>/repos otherwise.
func (c *Client) ListAuthenticatedUserRepositories(ctx context.Context, namespace string) ([]Repository, error) {
	namespace = strings.Trim(strings.TrimSpace(namespace), "/")
	if namespace == "" {
		return c.listRepositoriesPath(ctx, "/user/repos?per_page=100&type=owner")
	}
	repos, err := c.listRepositoriesPath(ctx, "/orgs/"+url.PathEscape(namespace)+"/repos?per_page=100&type=all")
	if err == nil {
		return repos, nil
	}
	if IsHTTPStatus(err, http.StatusNotFound) {
		return c.listRepositoriesPath(ctx, "/users/"+url.PathEscape(namespace)+"/repos?per_page=100&type=owner")
	}
	return nil, err
}

func (c *Client) listRepositoriesPath(ctx context.Context, basePath string) ([]Repository, error) {
	out := []Repository{}
	sep := "&"
	if !strings.Contains(basePath, "?") {
		sep = "?"
	}
	for page := 1; page <= 20; page++ {
		var rows []Repository
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s%spage=%d", basePath, sep, page), nil, &rows); err != nil {
			return nil, err
		}
		out = append(out, rows...)
		if len(rows) < 100 {
			return out, nil
		}
	}
	return out, fmt.Errorf("repository pagination exceeded 20 pages")
}

// RemoveLabel removes one label from an issue or pull request. A label that
// is not applied is not an error.
func (c *Client) RemoveLabel(ctx context.Context, owner, repo string, number int, label string) error {
	err := c.do(ctx, http.MethodDelete, repoPrefix(owner, repo)+"/issues/"+strconv.Itoa(number)+"/labels/"+url.PathEscape(label), nil, nil)
	if IsHTTPStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}
