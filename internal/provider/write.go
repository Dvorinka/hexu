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
