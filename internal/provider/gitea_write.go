package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// sendJSON performs an authenticated Gitea/Forgejo API request.
func (c *GiteaClient) sendJSON(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api/v1"+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &httpStatusError{Provider: c.provider, Method: method, Path: path, Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s %s %s: %w", c.provider, method, path, err)
		}
	}
	return nil
}

func giteaRepoPath(owner, repo string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

type giteaContents struct {
	Path     string `json:"path"`
	SHA      string `json:"sha"`
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

// GetFileContent loads one file's decoded text at ref via the contents API.
func (c *GiteaClient) GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error) {
	var out giteaContents
	u := giteaRepoPath(owner, repo) + "/contents/" + escapeTreePath(path) + "?ref=" + url.QueryEscape(ref)
	if err := c.get(ctx, u, &out); err != nil {
		return "", err
	}
	if out.Encoding == "" || strings.EqualFold(out.Encoding, "base64") {
		clean := strings.NewReplacer("\n", "", "\r", "").Replace(out.Content)
		if clean == "" {
			return "", nil
		}
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return out.Content, nil
		}
		return string(decoded), nil
	}
	return out.Content, nil
}

// CreateOrUpdateChangeRequest ensures the branch, writes each file through
// the contents API, then opens or updates the pull request.
func (c *GiteaClient) CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	basePath := giteaRepoPath(in.Owner, in.Repo)
	// Ensure branch exists.
	branchURL := basePath + "/branches/" + url.PathEscape(in.Branch)
	var existingBranch struct {
		Name string `json:"name"`
	}
	if err := c.get(ctx, branchURL, &existingBranch); err != nil {
		if !IsHTTPStatus(err, http.StatusNotFound) {
			return ChangeRequest{}, false, err
		}
		var created struct {
			Name string `json:"name"`
		}
		if err := c.sendJSON(ctx, http.MethodPost, basePath+"/branches", map[string]any{
			"old_branch_name": in.BaseBranch, "new_branch_name": in.Branch,
		}, &created); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	paths := make([]string, 0, len(in.Files))
	for p := range in.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	msg := in.CommitMessage
	if msg == "" {
		msg = in.Title
	}
	for _, p := range paths {
		encoded := base64.StdEncoding.EncodeToString([]byte(in.Files[p]))
		var current giteaContents
		getURL := basePath + "/contents/" + escapeTreePath(p) + "?ref=" + url.QueryEscape(in.Branch)
		fileErr := c.get(ctx, getURL, &current)
		if fileErr != nil && !IsHTTPStatus(fileErr, http.StatusNotFound) {
			return ChangeRequest{}, false, fileErr
		}
		if fileErr == nil {
			payload := map[string]any{"message": msg, "content": encoded, "branch": in.Branch}
			if current.SHA != "" {
				payload["sha"] = current.SHA
			}
			if err := c.sendJSON(ctx, http.MethodPut, basePath+"/contents/"+escapeTreePath(p), payload, nil); err != nil {
				return ChangeRequest{}, false, err
			}
		} else {
			payload := map[string]any{"message": msg, "content": encoded, "branch": in.Branch}
			if err := c.sendJSON(ctx, http.MethodPost, basePath+"/contents/"+escapeTreePath(p), payload, nil); err != nil {
				return ChangeRequest{}, false, err
			}
		}
	}
	// Existing open PR from this head branch?
	var pulls []struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
		Head    struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	if err := c.get(ctx, basePath+"/pulls?state=open&limit=50", &pulls); err != nil {
		return ChangeRequest{}, false, err
	}
	var pr struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
	}
	updated := false
	for _, cand := range pulls {
		if cand.Head.Ref == in.Branch {
			if err := c.sendJSON(ctx, http.MethodPatch, basePath+"/pulls/"+strconv.Itoa(cand.Number), map[string]any{
				"title": in.Title, "body": in.Body,
			}, &pr); err != nil {
				return ChangeRequest{}, false, err
			}
			updated = true
			break
		}
	}
	if !updated {
		if err := c.sendJSON(ctx, http.MethodPost, basePath+"/pulls", map[string]any{
			"title": in.Title, "body": in.Body, "head": in.Branch, "base": in.BaseBranch,
		}, &pr); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	return ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: strings.ToLower(pr.State), HeadRef: in.Branch}, updated, nil
}

type giteaIssue struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

func toGiteaIssue(i giteaIssue) Issue {
	return Issue{Number: i.Number, Title: i.Title, Body: i.Body, State: strings.ToLower(i.State), HTMLURL: i.HTMLURL}
}

// ListIssues lists issues filtered by state (label names are client-side in
// Gitea's ID-based label model, so label filtering is skipped).
func (c *GiteaClient) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	q := url.Values{}
	q.Set("state", "all")
	q.Set("limit", "50")
	if state != "" {
		q.Set("state", state)
	}
	var rows []giteaIssue
	if err := c.get(ctx, giteaRepoPath(owner, repo)+"/issues?"+q.Encode(), &rows); err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(rows))
	for _, r := range rows {
		out = append(out, toGiteaIssue(r))
	}
	return out, nil
}

// GetIssue loads one issue.
func (c *GiteaClient) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	var it giteaIssue
	if err := c.get(ctx, giteaRepoPath(owner, repo)+"/issues/"+strconv.Itoa(number), &it); err != nil {
		return Issue{}, err
	}
	return toGiteaIssue(it), nil
}

// CreateIssue opens a tracking issue (label names map to IDs server-side;
// HEXU passes the human-readable labels through the title/body convention
// and relies on the marker for dedupe).
func (c *GiteaClient) CreateIssue(ctx context.Context, in IssueInput) (Issue, error) {
	var it giteaIssue
	if err := c.sendJSON(ctx, http.MethodPost, giteaRepoPath(in.Owner, in.Repo)+"/issues", map[string]any{
		"title": in.Title, "body": in.Body,
	}, &it); err != nil {
		return Issue{}, err
	}
	return toGiteaIssue(it), nil
}

// UpdateIssue updates an issue.
func (c *GiteaClient) UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error) {
	payload := map[string]any{}
	if in.Title != "" {
		payload["title"] = in.Title
	}
	if in.Body != "" {
		payload["body"] = in.Body
	}
	if in.State != "" {
		payload["state"] = strings.ToLower(in.State)
	}
	var it giteaIssue
	if err := c.sendJSON(ctx, http.MethodPatch, giteaRepoPath(in.Owner, in.Repo)+"/issues/"+strconv.Itoa(in.Number), payload, &it); err != nil {
		return Issue{}, err
	}
	return toGiteaIssue(it), nil
}

// CreateCommitStatus publishes a commit status.
func (c *GiteaClient) CreateCommitStatus(ctx context.Context, in CommitStatusInput) error {
	state, err := NormalizeCommitStatusState(in.State)
	if err != nil {
		return err
	}
	payload := map[string]any{"state": state}
	if in.TargetURL != "" {
		payload["target_url"] = in.TargetURL
	}
	if in.Description != "" {
		payload["description"] = in.Description
	}
	if in.Context != "" {
		payload["context"] = in.Context
	}
	return c.sendJSON(ctx, http.MethodPost, giteaRepoPath(in.Owner, in.Repo)+"/statuses/"+url.PathEscape(in.SHA), payload, nil)
}

// CreateOrUpdateCheckRun has no native Gitea/Forgejo equivalent, so it
// publishes the gate as a combined commit status (conclusion mapped via
// CheckRunConclusionCommitStatus, name as the status context).
func (c *GiteaClient) CreateOrUpdateCheckRun(ctx context.Context, in CheckRunInput) (CheckRunResult, error) {
	state, err := CheckRunConclusionCommitStatus(in.Conclusion)
	if err != nil {
		return CheckRunResult{}, err
	}
	conclusion, _ := NormalizeCheckRunConclusion(in.Conclusion)
	description := in.Summary
	if description == "" {
		description = in.Title
	}
	if err := c.CreateCommitStatus(ctx, CommitStatusInput{
		Owner: in.Owner, Repo: in.Repo, SHA: in.SHA, State: state,
		TargetURL: in.TargetURL, Description: description, Context: in.Name,
	}); err != nil {
		return CheckRunResult{}, err
	}
	return CheckRunResult{Status: "completed", Conclusion: conclusion}, nil
}

type giteaPull struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Head    struct {
		Ref string `json:"ref"`
	} `json:"head"`
}

// GetChangeRequest loads one pull request.
func (c *GiteaClient) GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var pr giteaPull
	if err := c.get(ctx, giteaRepoPath(owner, repo)+"/pulls/"+strconv.Itoa(number), &pr); err != nil {
		return ChangeRequest{}, err
	}
	return ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: strings.ToLower(pr.State), Merged: pr.Merged, HeadRef: pr.Head.Ref}, nil
}

// CloseChangeRequest closes a pull request.
func (c *GiteaClient) CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var pr giteaPull
	if err := c.sendJSON(ctx, http.MethodPatch, giteaRepoPath(owner, repo)+"/pulls/"+strconv.Itoa(number), map[string]any{"state": "closed"}, &pr); err != nil {
		return ChangeRequest{}, err
	}
	return ChangeRequest{Number: pr.Number, Title: pr.Title, HTMLURL: pr.HTMLURL, State: strings.ToLower(pr.State), HeadRef: pr.Head.Ref}, nil
}

// CreateChangeRequestComment comments on a pull request (as an issue comment).
func (c *GiteaClient) CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.sendJSON(ctx, http.MethodPost, giteaRepoPath(owner, repo)+"/issues/"+strconv.Itoa(number)+"/comments", map[string]any{"body": body}, nil)
}

// CreateIssueComment comments on an issue.
func (c *GiteaClient) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.sendJSON(ctx, http.MethodPost, giteaRepoPath(owner, repo)+"/issues/"+strconv.Itoa(number)+"/comments", map[string]any{"body": body}, nil)
}

// DeleteBranch deletes a branch idempotently.
func (c *GiteaClient) DeleteBranch(ctx context.Context, owner, repo, branch string) error {
	err := c.sendJSON(ctx, http.MethodDelete, giteaRepoPath(owner, repo)+"/branches/"+url.PathEscape(branch), nil, nil)
	if IsHTTPStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

var (
	_ ChangeRequestWriter = (*GiteaClient)(nil)
	_ IssueWriter         = (*GiteaClient)(nil)
	_ CommitStatusWriter  = (*GiteaClient)(nil)
	_ CheckRunWriter      = (*GiteaClient)(nil)
	_ ChangeRequestReader = (*GiteaClient)(nil)
	_ FileContentReader   = (*GiteaClient)(nil)
)
