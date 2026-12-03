package api

import "testing"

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
