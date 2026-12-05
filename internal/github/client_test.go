package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepositoryBranchAndRecursiveTree(t *testing.T) {
	const (
		repoPath   = "/repos/o%20wner/re%2Fpo"
		branchPath = "/repos/o%20wner/re%2Fpo/branches/feature%2Finventory+x"
		treePath   = "/repos/o%20wner/re%2Fpo/git/trees/treesha"
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer installation-token" {
			t.Errorf("Authorization=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.EscapedPath() {
		case repoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"default_branch": "feature/inventory+x"})
		case branchPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "feature/inventory+x",
				"commit": map[string]any{
					"sha":    "commitsha",
					"commit": map[string]any{"tree": map[string]any{"sha": "treesha"}},
				},
			})
		case "/repos/o%20wner/re%2Fpo/git/commits/exactcommitsha":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":    "exactcommitsha",
				"commit": map[string]any{"tree": map[string]any{"sha": "exacttreesha"}},
			})
		case treePath:
			if r.URL.Query().Get("recursive") != "1" {
				t.Errorf("recursive query=%q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha":       "treesha",
				"truncated": true,
				"tree": []map[string]any{
					{"path": "package.json", "mode": "100644", "type": "blob", "sha": "blobsha", "size": 42},
					{"path": "src", "mode": "040000", "type": "tree", "sha": "subdirsha"},
				},
			})
		case "/repos/o%20wner/re%2Fpo/git/blobs/blobsha":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": "blobsha", "size": 4, "encoding": "base64", "content": "aGVsb\u000a",
			})
		default:
			t.Errorf("unexpected escaped path %q", r.URL.EscapedPath())
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := New(server.URL, "installation-token")
	repo, err := client.GetRepository(context.Background(), "o wner", "re/po")
	if err != nil {
		t.Fatal(err)
	}
	if repo.DefaultBranch != "feature/inventory+x" {
		t.Fatalf("default branch=%q", repo.DefaultBranch)
	}
	branch, err := client.GetBranch(context.Background(), "o wner", "re/po", repo.DefaultBranch)
	if err != nil {
		t.Fatal(err)
	}
	if branch.Commit.SHA != "commitsha" || branch.Commit.Commit.Tree.SHA != "treesha" {
		t.Fatalf("branch commit mismatch: %+v", branch.Commit)
	}
	commit, err := client.GetGitCommit(context.Background(), "o wner", "re/po", "exactcommitsha")
	if err != nil {
		t.Fatal(err)
	}
	if commit.SHA != "exactcommitsha" || commit.Commit.Tree.SHA != "exacttreesha" {
		t.Fatalf("git commit mismatch: %+v", commit)
	}
	tree, err := client.GetRecursiveTree(context.Background(), "o wner", "re/po", branch.Commit.Commit.Tree.SHA)
	if err != nil {
		t.Fatal(err)
	}
	if !tree.Truncated {
		t.Fatal("truncated flag was not captured")
	}
	if len(tree.Entries) != 2 {
		t.Fatalf("len(entries)=%d want 2", len(tree.Entries))
	}
	if tree.Entries[0].Size == nil || *tree.Entries[0].Size != 42 {
		t.Fatalf("blob size mismatch: %+v", tree.Entries[0].Size)
	}
	if tree.Entries[1].Size != nil {
		t.Fatalf("tree entry unexpectedly has size: %+v", tree.Entries[1].Size)
	}
	blob, err := client.GetBlob(context.Background(), "o wner", "re/po", "blobsha")
	if err != nil {
		t.Fatal(err)
	}
	if blob.SHA != "blobsha" || blob.Encoding != "base64" || blob.Size != 4 || blob.Content == "" {
		t.Fatalf("blob mismatch: %+v", blob)
	}
}
