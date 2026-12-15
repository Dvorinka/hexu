package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrWriteUnsupported is returned by read-only providers (Bitbucket, Azure
// DevOps, generic git) when automation asks them to write. API handlers map
// it to a typed 409 provider_write_unsupported response.
var ErrWriteUnsupported = errors.New("provider_write_unsupported")

// IsWriteUnsupported reports whether err carries ErrWriteUnsupported.
func IsWriteUnsupported(err error) bool {
	return errors.Is(err, ErrWriteUnsupported)
}

// FileChange is one file written on a security branch.
type FileChange struct {
	Path    string
	Content string
}

// ChangeRequestInput describes a security fix branch plus its pull/merge request.
type ChangeRequestInput struct {
	Owner         string
	Repo          string
	BaseBranch    string
	Branch        string
	Title         string
	Body          string
	CommitMessage string
	Files         map[string]string
	Labels        []string
}

// ChangeRequest is the unified pull/merge request result across forges.
type ChangeRequest struct {
	Number  int
	Title   string
	HTMLURL string
	State   string
	Merged  bool
	HeadRef string
}

// IssueInput describes a tracking issue to create.
type IssueInput struct {
	Owner  string
	Repo   string
	Title  string
	Body   string
	Labels []string
}

// IssueUpdateInput describes an issue update; empty fields are left alone
// except Body, which callers pass explicitly when replacing content.
type IssueUpdateInput struct {
	Owner  string
	Repo   string
	Number int
	Title  string
	Body   string
	State  string // open, closed, or empty
	Labels []string
}

// Issue is the unified tracking-issue result across forges.
type Issue struct {
	Number  int
	Title   string
	Body    string
	State   string
	HTMLURL string
}

// CommitStatusInput describes one external commit status check.
type CommitStatusInput struct {
	Owner       string
	Repo        string
	SHA         string
	State       string // pending, success, failure, error
	TargetURL   string
	Description string
	Context     string
}

// NormalizeCommitStatusState validates and lower-cases a commit status state.
func NormalizeCommitStatusState(state string) (string, error) {
	switch s := strings.ToLower(strings.TrimSpace(state)); s {
	case "pending", "success", "failure", "error":
		return s, nil
	default:
		return "", fmt.Errorf("commit status state must be pending, success, failure, or error")
	}
}

// ChangeRequestWriter creates or updates a branch with file changes and the
// associated pull/merge request.
type ChangeRequestWriter interface {
	CreateOrUpdateChangeRequest(ctx context.Context, in ChangeRequestInput) (ChangeRequest, bool, error)
}

// IssueWriter creates, updates, lists, and reads tracking issues.
type IssueWriter interface {
	ListIssues(ctx context.Context, owner, repo, label, state string) ([]Issue, error)
	GetIssue(ctx context.Context, owner, repo string, number int) (Issue, error)
	CreateIssue(ctx context.Context, in IssueInput) (Issue, error)
	UpdateIssue(ctx context.Context, in IssueUpdateInput) (Issue, error)
}

// CommitStatusWriter publishes an external commit status check.
type CommitStatusWriter interface {
	CreateCommitStatus(ctx context.Context, in CommitStatusInput) error
}

// CheckRunInput describes one completed native check run (GitHub Check Runs
// API shape). Conclusion is one of success, action_required, or failure.
type CheckRunInput struct {
	Owner      string
	Repo       string
	Name       string
	SHA        string
	Conclusion string
	Title      string
	Summary    string
	Text       string
	TargetURL  string
}

// CheckRunResult is the unified check-run result across forges. Forges
// without a native check-runs API (GitLab, Gitea/Forgejo) translate the gate
// to an external commit status, so ID/HTMLURL may be empty there.
type CheckRunResult struct {
	ID         int64
	HTMLURL    string
	Status     string
	Conclusion string
}

// NormalizeCheckRunConclusion validates and lower-cases a check conclusion.
func NormalizeCheckRunConclusion(conclusion string) (string, error) {
	switch c := strings.ToLower(strings.TrimSpace(conclusion)); c {
	case "success", "action_required", "failure":
		return c, nil
	default:
		return "", fmt.Errorf("check run conclusion must be success, action_required, or failure")
	}
}

// CheckRunConclusionCommitStatus maps a check conclusion onto a legacy
// commit-status state. action_required (warn) does not block merges, so it
// maps to success; callers needing the warn signal use the check run itself.
func CheckRunConclusionCommitStatus(conclusion string) (string, error) {
	c, err := NormalizeCheckRunConclusion(conclusion)
	if err != nil {
		return "", err
	}
	switch c {
	case "success", "action_required":
		return "success", nil
	default:
		return "failure", nil
	}
}

// CheckRunWriter publishes a native check run (GitHub) or its commit-status
// equivalent (GitLab, Gitea/Forgejo).
type CheckRunWriter interface {
	CreateOrUpdateCheckRun(ctx context.Context, in CheckRunInput) (CheckRunResult, error)
}

// ChangeRequestReader exposes the read/close surface automation sync needs.
type ChangeRequestReader interface {
	GetChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error)
	CloseChangeRequest(ctx context.Context, owner, repo string, number int) (ChangeRequest, error)
	CreateChangeRequestComment(ctx context.Context, owner, repo string, number int, body string) error
	CreateIssueComment(ctx context.Context, owner, repo string, number int, body string) error
	DeleteBranch(ctx context.Context, owner, repo, branch string) error
}

// FileContentReader loads one repository file as text at a ref; automation
// uses it to vet and patch manifests on every write-capable forge.
type FileContentReader interface {
	GetFileContent(ctx context.Context, owner, repo, path, ref string) (string, error)
}
