package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/inventory"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/store"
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
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	relationship := strings.ToLower(strings.TrimSpace(c.Query("relationship")))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_relationship", "relationship must be direct, transitive, or unknown")
		return
	}
	var fileEntryID *uuid.UUID
	if rawFile := strings.TrimSpace(c.Query("file_entry_id")); rawFile != "" {
		parsed, err := uuid.Parse(rawFile)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_file_entry_id", "file_entry_id must be a uuid")
			return
		}
		fileEntryID = &parsed
	}
	depFilter := store.SnapshotDependenciesFilter{
		Query:        strings.TrimSpace(c.Query("q")),
		Ecosystem:    strings.TrimSpace(c.Query("ecosystem")),
		Relationship: relationship,
		FileEntryID:  fileEntryID,
		Limit:        limit,
		Offset:       offset,
	}
	snapshot, err := s.Store.LatestRepositorySnapshot(c.Request.Context(), user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{
			"project_id": projectID,
			"snapshot":   nil,
			"counts":     gin.H{"entries": 0, "manifests": 0, "lockfiles": 0},
			"entries":    []store.RepositoryFileEntry{},
			"ingestions": []store.ManifestIngestionView{},
			"ingestion_counts": gin.H{
				"total": 0, "pending": 0, "fetched": 0, "skipped": 0, "errors": 0,
				"parse_queued": 0, "parse_deferred": 0, "parse_parsed": 0, "parse_unsupported": 0, "parse_errors": 0,
			},
			"dependencies":           []store.DependencyOccurrence{},
			"dependency_counts":      gin.H{"total": 0, "direct": 0, "transitive": 0, "unknown": 0, "npm": 0, "golang": 0, "pypi": 0, "cargo": 0, "maven": 0, "gem": 0, "composer": 0},
			"dependency_file_counts": gin.H{},
			"dependency_page":        gin.H{"limit": limit, "offset": offset, "total": 0},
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
	ingestions, err := s.Store.ManifestIngestionsForSnapshot(c.Request.Context(), user.OrgID, snapshot.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	dependencyCounts, err := s.Store.DependencySummary(c.Request.Context(), user.OrgID, projectID, snapshot.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	dependencies, dependencyTotal, err := s.Store.DependenciesForSnapshotFiltered(c.Request.Context(), user.OrgID, projectID, snapshot.ID, depFilter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	dependencyFileCounts, err := s.Store.DependencyCountByIngestion(c.Request.Context(), user.OrgID, snapshot.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	ingestionCounts := gin.H{
		"total": len(entries), "pending": 0, "fetched": 0, "skipped": 0, "errors": 0,
		"parse_queued": 0, "parse_deferred": 0, "parse_parsed": 0, "parse_unsupported": 0, "parse_errors": 0,
	}
	for _, ingestion := range ingestions {
		switch ingestion.Status {
		case "fetched":
			ingestionCounts["fetched"] = ingestionCounts["fetched"].(int) + 1
		case "skipped":
			ingestionCounts["skipped"] = ingestionCounts["skipped"].(int) + 1
		case "error":
			ingestionCounts["errors"] = ingestionCounts["errors"].(int) + 1
		}
		switch ingestion.ParserStatus {
		case "queued":
			ingestionCounts["parse_queued"] = ingestionCounts["parse_queued"].(int) + 1
		case "deferred":
			ingestionCounts["parse_deferred"] = ingestionCounts["parse_deferred"].(int) + 1
		case "parsed":
			ingestionCounts["parse_parsed"] = ingestionCounts["parse_parsed"].(int) + 1
		case "unsupported":
			ingestionCounts["parse_unsupported"] = ingestionCounts["parse_unsupported"].(int) + 1
		case "error":
			ingestionCounts["parse_errors"] = ingestionCounts["parse_errors"].(int) + 1
		}
	}
	ingestionCounts["pending"] = len(entries) - len(ingestions)
	if ingestionCounts["pending"].(int) < 0 {
		ingestionCounts["pending"] = 0
	}
	c.JSON(http.StatusOK, gin.H{
		"project_id": projectID,
		"snapshot":   snapshot,
		"counts": gin.H{
			"entries":   snapshot.EntryCount,
			"manifests": snapshot.ManifestCount,
			"lockfiles": snapshot.LockfileCount,
		},
		"entries":                entries,
		"ingestions":             ingestions,
		"ingestion_counts":       ingestionCounts,
		"dependencies":           dependencies,
		"dependency_counts":      dependencyCounts,
		"dependency_file_counts": dependencyFileCounts,
		"dependency_page":        gin.H{"limit": limit, "offset": offset, "total": dependencyTotal},
	})
}

func boundedPageParams(c *gin.Context, defaultLimit, maxLimit int) (int, int, bool) {
	limit := defaultLimit
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxLimit {
			fail(c, http.StatusBadRequest, "invalid_limit", fmt.Sprintf("limit must be an integer between 1 and %d", maxLimit))
			return 0, 0, false
		}
		limit = parsed
	}
	offset := 0
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			fail(c, http.StatusBadRequest, "invalid_offset", "offset must be a non-negative integer")
			return 0, 0, false
		}
		offset = parsed
	}
	return limit, offset, true
}

func dependencyPageParams(c *gin.Context) (int, int, bool) {
	return boundedPageParams(c, 200, 500)
}

// projectDependencyGraph returns persisted dependency nodes, verified parent-child edges,
// and declared license totals for a repository snapshot without fabricating missing edges.
func (s *Server) projectDependencyGraph(c *gin.Context) {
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
	limit := 2000
	if raw := c.Query("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 2000 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 2000")
			return
		}
		limit = parsed
	}

	var snapshot store.RepositorySnapshot
	if rawSnapshot := strings.TrimSpace(c.Query("snapshot_id")); rawSnapshot != "" {
		snapshotID, err := uuid.Parse(rawSnapshot)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_snapshot_id", "snapshot_id must be a uuid")
			return
		}
		snapshot, err = s.Store.RepositorySnapshotByID(c.Request.Context(), user.OrgID, projectID, snapshotID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "snapshot not found")
				return
			}
			s.internalError(c, err)
			return
		}
	} else {
		snapshot, err = s.Store.LatestRepositorySnapshot(c.Request.Context(), user.OrgID, projectID)
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusOK, gin.H{
				"project_id":       projectID,
				"snapshot":         nil,
				"nodes":            []store.DependencyGraphNode{},
				"edges":            []store.DependencyGraphEdge{},
				"license_counts":   map[string]int{},
				"total_nodes":      0,
				"direct_count":     0,
				"transitive_count": 0,
				"truncated":        false,
			})
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
	}

	graph, err := s.Store.DependencyGraphForSnapshot(c.Request.Context(), user.OrgID, projectID, snapshot.ID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"project_id":       projectID,
		"snapshot":         snapshot,
		"nodes":            graph.Nodes,
		"edges":            graph.Edges,
		"license_counts":   graph.LicenseCounts,
		"total_nodes":      graph.TotalNodes,
		"direct_count":     graph.DirectCount,
		"transitive_count": graph.TransitiveCount,
		"truncated":        graph.Truncated,
	})
}

func (s *Server) enqueueInventoryTarget(ctx context.Context, orgID, projectID uuid.UUID, targetCommitSHA string) error {
	return s.enqueueInventoryTargetForce(ctx, orgID, projectID, targetCommitSHA, false)
}

// enqueueInventoryTargetForce enqueues inventory work; force=true records
// "force": true in the payload so performProjectInventoryForce re-fetches
// the tree even when a completed snapshot for the commit exists.
func (s *Server) enqueueInventoryTargetForce(ctx context.Context, orgID, projectID uuid.UUID, targetCommitSHA string, force bool) error {
	targetCommitSHA = strings.ToLower(targetCommitSHA)
	payloadMap := map[string]any{"project_id": projectID.String()}
	if targetCommitSHA != "" {
		payloadMap["target_commit_sha"] = targetCommitSHA
	}
	if force {
		payloadMap["force"] = true
	}
	payload, _ := json.Marshal(payloadMap)
	_, _, err := s.Store.EnqueueInventoryJob(ctx, orgID, projectID, payload, 60)
	return err
}

func (s *Server) performProjectInventory(ctx context.Context, orgID, projectID uuid.UUID, targetCommitSHA string) error {
	// ponytail: the job dispatch that would pass the payload's "force" flag
	// here lives in the connections handler (another wave's boundary);
	// force currently reaches the tree re-fetch only through
	// performProjectInventoryForce and enqueueInventoryTargetForce.
	return s.performProjectInventoryForce(ctx, orgID, projectID, targetCommitSHA, false)
}

func (s *Server) performProjectInventoryForce(ctx context.Context, orgID, projectID uuid.UUID, targetCommitSHA string, force bool) error {
	targetCommitSHA = strings.ToLower(targetCommitSHA)
	if targetCommitSHA != "" && !validGitCommitSHA(targetCommitSHA) {
		return fmt.Errorf("inventory target commit sha %q is invalid", targetCommitSHA)
	}
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil {
		return fmt.Errorf("load project: %w", err)
	}
	if project.Status != "active" {
		return fmt.Errorf("project %s is not active", project.RepoFullName)
	}
	if !provider.SupportedProvider(project.Provider) {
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
	client, err := s.providerClient(ctx, orgID, conn)
	if err != nil {
		return fmt.Errorf("create provider client: %w", err)
	}
	owner, repoName, ok := provider.SplitRepoFullName(project.RepoFullName)
	if !ok {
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
	commitSHA := targetCommitSHA
	treeSHA := ""
	if targetCommitSHA == "" {
		resolved, err := client.GetBranch(ctx, owner, repoName, branch)
		if err != nil {
			return fmt.Errorf("resolve branch %q commit: %w", branch, err)
		}
		commitSHA = resolved.Commit.SHA
		treeSHA = resolved.Commit.Commit.Tree.SHA
	} else {
		resolved, err := client.GetGitCommit(ctx, owner, repoName, targetCommitSHA)
		if err != nil {
			return fmt.Errorf("resolve pushed commit %q: %w", targetCommitSHA, err)
		}
		if resolved.SHA != targetCommitSHA {
			return fmt.Errorf("resolve pushed commit %q: provider returned %q", targetCommitSHA, resolved.SHA)
		}
		treeSHA = resolved.Tree.SHA
	}
	if commitSHA == "" || treeSHA == "" {
		return fmt.Errorf("commit resolution returned incomplete commit or tree sha")
	}
	// Reuse a completed snapshot of this exact commit: re-fetching its tree
	// and re-creating the snapshot would only repeat finished work. An
	// explicit force (job payload "force": true) always re-fetches, and a
	// truncated or errored snapshot never qualifies (RepositorySnapshotByCommit
	// filters both), so a truncated first attempt is honestly retried.
	if !force {
		if existing, reuseErr := s.Store.RepositorySnapshotByCommit(ctx, orgID, projectID, commitSHA); reuseErr == nil {
			incomplete, incErr := s.Store.SnapshotMaterializationIncompleteCount(ctx, orgID, existing.ID)
			if incErr != nil {
				return fmt.Errorf("check reused snapshot ingestion: %w", incErr)
			}
			if incomplete > 0 {
				if err := s.ingestManifestBlobs(ctx, orgID, project, existing.ID, client); err != nil {
					return fmt.Errorf("ingest manifest blobs for reused snapshot: %w", err)
				}
			}
			if err := s.enqueuePushScanJobIfEnabled(ctx, orgID, projectID, existing.ID); err != nil {
				return fmt.Errorf("enqueue push scan evaluation: %w", err)
			}
			return nil
		} else if !errors.Is(reuseErr, store.ErrNotFound) {
			return fmt.Errorf("load snapshot for commit %s: %w", commitSHA, reuseErr)
		}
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
		snapshotError = project.Provider + " tree response was truncated; inventory is incomplete"
	}
	storedSnapshot, err := s.Store.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: orgID, ProjectID: projectID, Provider: project.Provider,
		DefaultBranch: branch, CommitSHA: commitSHA, TreeSHA: treeSHA,
		Truncated: tree.Truncated, Error: snapshotError,
	}, entries)
	if err != nil {
		return fmt.Errorf("persist inventory snapshot: %w", err)
	}
	if err := s.ingestManifestBlobs(ctx, orgID, project, storedSnapshot.ID, client); err != nil {
		return fmt.Errorf("ingest manifest blobs: %w", err)
	}
	if err := s.enqueuePushScanJobIfEnabled(ctx, orgID, projectID, storedSnapshot.ID); err != nil {
		return fmt.Errorf("enqueue push scan evaluation: %w", err)
	}
	return nil
}
