package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/torq/internal/inventory"
	"github.com/dvorinka/torq/internal/store"
)

// projectInventory returns the latest persisted tree inventory without making
// operator reads depend on GitHub availability.
func (s *Server) projectInventory(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(c.Request.Context(), user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{
			"project_id": projectID,
			"snapshot":   nil,
			"counts":     gin.H{"entries": 0, "manifests": 0, "lockfiles": 0},
			"entries":    []store.RepositoryFileEntry{},
		})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	entries, err := s.Store.RepositoryDependencyEntries(c.Request.Context(), user.OrgID, snapshot.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"project_id": projectID,
		"snapshot":   snapshot,
		"counts": gin.H{
			"entries":   snapshot.EntryCount,
			"manifests": snapshot.ManifestCount,
			"lockfiles": snapshot.LockfileCount,
		},
		"entries": entries,
	})
}

func (s *Server) enqueueInventory(ctx context.Context, orgID, projectID uuid.UUID) error {
	payload, _ := json.Marshal(map[string]string{"project_id": projectID.String()})
	_, _, err := s.Store.EnqueueInventoryJob(ctx, orgID, projectID, payload, 60)
	return err
}

func (s *Server) performProjectInventory(ctx context.Context, orgID, projectID uuid.UUID) error {
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil {
		return fmt.Errorf("load project: %w", err)
	}
	if project.Status != "active" {
		return fmt.Errorf("project %s is not active", project.RepoFullName)
	}
	if project.Provider != "github" {
		return fmt.Errorf("inventory provider %q is not implemented", project.Provider)
	}
	if project.ConnectionID == nil {
		return fmt.Errorf("project %s has no provider connection", project.RepoFullName)
	}
	conn, err := s.Store.ConnectionByID(ctx, orgID, *project.ConnectionID)
	if err != nil {
		return fmt.Errorf("load project connection: %w", err)
	}
	if conn.Status == "disconnected" {
		return fmt.Errorf("project connection %s is disconnected", conn.ID)
	}
	client, err := s.installationClient(ctx, orgID, conn)
	if err != nil {
		return fmt.Errorf("create installation client: %w", err)
	}
	owner, repoName, ok := strings.Cut(project.RepoFullName, "/")
	if !ok || owner == "" || repoName == "" {
		return fmt.Errorf("project repository full name %q is invalid", project.RepoFullName)
	}
	repo, err := client.GetRepository(ctx, owner, repoName)
	if err != nil {
		return fmt.Errorf("resolve repository default branch: %w", err)
	}
	branch := repo.DefaultBranch
	if branch == "" {
		branch = project.DefaultBranch
	}
	if branch == "" {
		branch = "main"
	}
	resolved, err := client.GetBranch(ctx, owner, repoName, branch)
	if err != nil {
		return fmt.Errorf("resolve branch %q commit: %w", branch, err)
	}
	commitSHA := resolved.Commit.SHA
	treeSHA := resolved.Commit.Commit.Tree.SHA
	if commitSHA == "" || treeSHA == "" {
		return fmt.Errorf("branch %q resolution returned incomplete commit or tree sha", branch)
	}
	tree, err := client.GetRecursiveTree(ctx, owner, repoName, treeSHA)
	if err != nil {
		return fmt.Errorf("fetch recursive repository tree: %w", err)
	}
	entries, err := inventory.NormalizeTreeEntries(tree.Entries)
	if err != nil {
		return fmt.Errorf("normalize repository tree: %w", err)
	}
	snapshotError := ""
	if tree.Truncated {
		snapshotError = "github tree response was truncated; inventory is incomplete"
	}
	_, err = s.Store.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: orgID, ProjectID: projectID, Provider: project.Provider,
		DefaultBranch: branch, CommitSHA: commitSHA, TreeSHA: treeSHA,
		Truncated: tree.Truncated, Error: snapshotError,
	}, entries)
	if err != nil {
		return fmt.Errorf("persist inventory snapshot: %w", err)
	}
	return nil
}
