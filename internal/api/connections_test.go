package api

import (
	"strings"
	"testing"

	"github.com/dvorinka/hexu/internal/store"
)

func TestSlugify(t *testing.T) {
	tests := map[string]string{
		"Owner/Repo.Name": "owner-repo-name",
		"OWNER/repo_2":    "owner-repo-2",
		"///":             "repository",
	}
	for in, want := range tests {
		if got := slugify(in); got != want {
			t.Fatalf("slugify(%q)=%q want %q", in, got, want)
		}
	}
}

func TestConnectionInventoryTargetSelection(t *testing.T) {
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	project := store.Project{RepoFullName: "Octo/HEXU", DefaultBranch: "main"}
	target := &connectionInventoryTarget{RepoFullName: "octo/hexu", Branch: "main", TargetCommitSHA: strings.ToUpper(sha)}
	if err := validateConnectionInventoryTarget(target); err != nil {
		t.Fatalf("valid inventory target rejected: %v", err)
	}
	if target.TargetCommitSHA != sha {
		t.Fatalf("target commit was not normalized: %q", target.TargetCommitSHA)
	}
	if got := connectionInventoryTargetCommit(target, project); got != sha {
		t.Fatalf("matching repository did not preserve target commit: %q", got)
	}
	if got := connectionInventoryTargetCommit(target, store.Project{RepoFullName: "octo/hexu", DefaultBranch: "develop"}); got != "" {
		t.Fatalf("non-default branch target was applied: %q", got)
	}
	if got := connectionInventoryTargetCommit(target, store.Project{RepoFullName: "octo/other", DefaultBranch: "main"}); got != "" {
		t.Fatalf("other repository target was applied: %q", got)
	}
	for _, invalid := range []*connectionInventoryTarget{
		{RepoFullName: "", Branch: "main", TargetCommitSHA: sha},
		{RepoFullName: "octo/hexu", Branch: "", TargetCommitSHA: sha},
		{RepoFullName: "octo/hexu", Branch: "main", TargetCommitSHA: "not-a-commit"},
	} {
		if err := validateConnectionInventoryTarget(invalid); err == nil {
			t.Fatalf("invalid inventory target accepted: %+v", invalid)
		}
	}
}
