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

// sendJSON performs an authenticated GitLab API request with a JSON body.
func (c *GitLabClient) sendJSON(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api/v4"+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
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
		return &httpStatusError{Provider: ProviderGitLab, Method: method, Path: path, Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode gitlab %s %s: %w", method, path, err)
		}
	}
	return nil
}

// GetFileContent loads one file's decoded text at ref via the repository files API.
func (c *GitLabClient) GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error) {
	var out struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	u := "/projects/" + gitlabProjectEscape(owner, repo) + "/repository/files/" + url.PathEscape(path) + "?ref=" + url.QueryEscape(ref)
	if _, err := c.get(ctx, u, &out); err != nil {
		return "", err
	}
	if strings.EqualFold(out.Encoding, "base64") {
		decoded, err := base64.StdEncoding.DecodeString(out.Content)
		if err != nil {
			return "", fmt.Errorf("decode gitlab file %q: %w", path, err)
		}
		return string(decoded), nil
	}
	return out.Content, nil
}

func gitlabProjectPath(owner, repo string) string {
	return "/projects/" + gitlabProjectEscape(owner, repo)
}

// CreateOrUpdateChangeRequest creates the branch if needed, commits file
// changes with the batch Commits API, then opens or updates the merge request.
func (c *GitLabClient) CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error) {
	base := gitlabProjectPath(in.Owner, in.Repo)
	var branch struct {
		Name string `json:"name"`
	}
	branchPath := base + "/repository/branches/" + url.PathEscape(in.Branch)
	if err := c.sendJSON(ctx, http.MethodGet, branchPath, nil, &branch); err != nil {
		if !IsHTTPStatus(err, http.StatusNotFound) {
			return ChangeRequest{}, false, err
		}
		var created struct {
			Name string `json:"name"`
		}
		if err := c.sendJSON(ctx, http.MethodPost, base+"/repository/branches", map[string]any{
			"branch": in.Branch, "ref": in.BaseBranch,
		}, &created); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	paths := make([]string, 0, len(in.Files))
	for p := range in.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	actions := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		actions = append(actions, map[string]any{"action": "update", "file_path": p, "content": in.Files[p]})
	}
	msg := in.CommitMessage
	if msg == "" {
		msg = in.Title
	}
	if len(actions) > 0 {
		var commits []any
		if err := c.sendJSON(ctx, http.MethodPost, base+"/repository/commits", map[string]any{
			"branch": in.Branch, "commit_message": msg, "actions": actions,
		}, &commits); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	var mrs []struct {
		IID          int    `json:"iid"`
		Title        string `json:"title"`
		WebURL       string `json:"web_url"`
		State        string `json:"state"`
		SourceBranch string `json:"source_branch"`
	}
	listPath := base + "/merge_requests?state=opened&source_branch=" + url.QueryEscape(in.Branch)
	if _, err := c.get(ctx, listPath, &mrs); err != nil {
		return ChangeRequest{}, false, err
	}
	var mr struct {
		IID    int    `json:"iid"`
		Title  string `json:"title"`
		WebURL string `json:"web_url"`
		State  string `json:"state"`
	}
	updated := false
	if len(mrs) > 0 {
		if err := c.sendJSON(ctx, http.MethodPut, base+"/merge_requests/"+strconv.Itoa(mrs[0].IID), map[string]any{
			"title": in.Title, "description": in.Body,
		}, &mr); err != nil {
			return ChangeRequest{}, false, err
		}
		updated = true
	} else {
		if err := c.sendJSON(ctx, http.MethodPost, base+"/merge_requests", map[string]any{
			"source_branch": in.Branch, "target_branch": in.BaseBranch, "title": in.Title, "description": in.Body,
		}, &mr); err != nil {
			return ChangeRequest{}, false, err
		}
	}
	return ChangeRequest{Number: mr.IID, Title: mr.Title, HTMLURL: mr.WebURL, State: strings.ToLower(mr.State), HeadRef: in.Branch}, updated, nil
}

type gitlabIssue struct {
	IID         int      `json:"iid"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	State       string   `json:"state"`
	WebURL      string   `json:"web_url"`
	Labels      []string `json:"labels"`
}

func toGitLabIssue(i gitlabIssue) Issue {
	return Issue{Number: i.IID, Title: i.Title, Body: i.Description, State: strings.ToLower(i.State), HTMLURL: i.WebURL}
}

// ListIssues lists issues filtered by label/state (opened/closed mapping).
func (c *GitLabClient) ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error) {
	q := url.Values{}
	q.Set("per_page", "50")
	if label != "" {
		q.Set("labels", label)
	}
	switch strings.ToLower(state) {
	case "open":
		q.Set("state", "opened")
	case "closed":
		q.Set("state", "closed")
	}
	var rows []gitlabIssue
	if _, err := c.get(ctx, gitlabProjectPath(owner, repo)+"/issues?"+q.Encode(), &rows); err != nil {
		return nil, err
	}
	out := make([]Issue, 0, len(rows))
	for _, r := range rows {
		out = append(out, toGitLabIssue(r))
	}
	return out, nil
}

// GetIssue loads one issue.
func (c *GitLabClient) GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error) {
	var it gitlabIssue
	if _, err := c.get(ctx, gitlabProjectPath(owner, repo)+"/issues/"+strconv.Itoa(number), &it); err != nil {
		return Issue{}, err
	}
	return toGitLabIssue(it), nil
}

// CreateIssue opens a tracking issue.
func (c *GitLabClient) CreateIssue(ctx context.Context, in IssueInput) (Issue, error) {
	payload := map[string]any{"title": in.Title, "description": in.Body}
	if len(in.Labels) > 0 {
		payload["labels"] = strings.Join(in.Labels, ",")
	}
	var it gitlabIssue
	if err := c.sendJSON(ctx, http.MethodPost, gitlabProjectPath(in.Owner, in.Repo)+"/issues", payload, &it); err != nil {
		return Issue{}, err
	}
	return toGitLabIssue(it), nil
}

// UpdateIssue updates an issue; state "open" reopens, "closed" closes.
func (c *GitLabClient) UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error) {
	payload := map[string]any{}
	if in.Title != "" {
		payload["title"] = in.Title
	}
	if in.Body != "" {
		payload["description"] = in.Body
	}
	switch strings.ToLower(in.State) {
	case "closed":
		payload["state_event"] = "close"
	case "open":
		payload["state_event"] = "reopen"
	}
	if len(in.Labels) > 0 {
		payload["labels"] = strings.Join(in.Labels, ",")
	}
	var it gitlabIssue
	if err := c.sendJSON(ctx, http.MethodPut, gitlabProjectPath(in.Owner, in.Repo)+"/issues/"+strconv.Itoa(in.Number), payload, &it); err != nil {
		return Issue{}, err
	}
	return toGitLabIssue(it), nil
}

// CreateCommitStatus publishes an external status check for a commit.
func (c *GitLabClient) CreateCommitStatus(ctx context.Context, in CommitStatusInput) error {
	state, err := NormalizeCommitStatusState(in.State)
	if err != nil {
		return err
	}
	switch state {
	case "failure", "error":
		state = "failed"
	}
	payload := map[string]any{"state": state}
	if in.Context != "" {
		payload["context"] = in.Context
	}
	if in.TargetURL != "" {
		payload["target_url"] = in.TargetURL
	}
	if in.Description != "" {
		payload["description"] = in.Description
	}
	path := gitlabProjectPath(in.Owner, in.Repo) + "/statuses/" + url.PathEscape(in.SHA)
	return c.sendJSON(ctx, http.MethodPost, path, payload, nil)
}

// CreateOrUpdateCheckRun has no native GitLab equivalent, so it publishes
// the gate as an external commit status (conclusion mapped via
// CheckRunConclusionCommitStatus, name as the status context).
func (c *GitLabClient) CreateOrUpdateCheckRun(ctx context.Context, in CheckRunInput) (CheckRunResult, error) {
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

// GetChangeRequest loads one merge request.
func (c *GitLabClient) GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var mr struct {
		IID          int    `json:"iid"`
		Title        string `json:"title"`
		WebURL       string `json:"web_url"`
		State        string `json:"state"`
		MergeStatus  string `json:"merge_status"`
		SourceBranch string `json:"source_branch"`
		MergedAt     string `json:"merged_at"`
	}
	if _, err := c.get(ctx, gitlabProjectPath(owner, repo)+"/merge_requests/"+strconv.Itoa(number), &mr); err != nil {
		return ChangeRequest{}, err
	}
	return ChangeRequest{
		Number: mr.IID, Title: mr.Title, HTMLURL: mr.WebURL,
		State: strings.ToLower(mr.State), Merged: mr.MergedAt != "" || strings.EqualFold(mr.State, "merged"),
		HeadRef: mr.SourceBranch,
	}, nil
}

// CloseChangeRequest closes a merge request.
func (c *GitLabClient) CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error) {
	var mr gitlabIssue
	// Reuse the issue shape is wrong; decode MR fields directly.
	var out struct {
		IID    int    `json:"iid"`
		Title  string `json:"title"`
		WebURL string `json:"web_url"`
		State  string `json:"state"`
	}
	_ = mr
	if err := c.sendJSON(ctx, http.MethodPut, gitlabProjectPath(owner, repo)+"/merge_requests/"+strconv.Itoa(number), map[string]any{"state_event": "close"}, &out); err != nil {
		return ChangeRequest{}, err
	}
	return ChangeRequest{Number: out.IID, Title: out.Title, HTMLURL: out.WebURL, State: strings.ToLower(out.State)}, nil
}

// CreateChangeRequestComment adds a note on a merge request.
func (c *GitLabClient) CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.sendJSON(ctx, http.MethodPost, gitlabProjectPath(owner, repo)+"/merge_requests/"+strconv.Itoa(number)+"/notes", map[string]any{"body": body}, nil)
}

// CreateIssueComment adds a note on an issue.
func (c *GitLabClient) CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error {
	return c.sendJSON(ctx, http.MethodPost, gitlabProjectPath(owner, repo)+"/issues/"+strconv.Itoa(number)+"/notes", map[string]any{"body": body}, nil)
}

// DeleteBranch deletes a branch idempotently (404 is success).
func (c *GitLabClient) DeleteBranch(ctx context.Context, owner, repo, branch string) error {
	err := c.sendJSON(ctx, http.MethodDelete, gitlabProjectPath(owner, repo)+"/repository/branches/"+url.PathEscape(branch), nil, nil)
	if IsHTTPStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

var (
	_ ChangeRequestWriter = (*GitLabClient)(nil)
	_ IssueWriter         = (*GitLabClient)(nil)
	_ CommitStatusWriter  = (*GitLabClient)(nil)
	_ CheckRunWriter      = (*GitLabClient)(nil)
	_ ChangeRequestReader = (*GitLabClient)(nil)
	_ FileContentReader   = (*GitLabClient)(nil)
)
