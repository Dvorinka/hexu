package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

// projectInventorySnapshots lists immutable snapshot metadata used by the
// dependency comparison interface. It never contacts the provider.
func (s *Server) projectInventorySnapshots(c *gin.Context) {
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
	limit := 50
	if raw := c.Query("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 100")
			return
		}
		limit = parsed
	}
	snapshots, err := s.Store.RepositorySnapshotsForProject(c.Request.Context(), user.OrgID, projectID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project_id": projectID, "snapshots": snapshots, "limit": limit})
}

// projectDependencyDiff compares normalized dependency evidence between two
// immutable snapshots. Without explicit ids it compares the latest pair.
func (s *Server) projectDependencyDiff(c *gin.Context) {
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

	baseRaw, headRaw := strings.TrimSpace(c.Query("base")), strings.TrimSpace(c.Query("head"))
	var baseID, headID uuid.UUID
	if baseRaw == "" && headRaw == "" {
		snapshots, err := s.Store.RepositorySnapshotsForProject(c.Request.Context(), user.OrgID, projectID, 2)
		if err != nil {
			s.internalError(c, err)
			return
		}
		if len(snapshots) == 0 {
			diff := store.DiffDependencySnapshotPackages(nil, nil, 200)
			c.JSON(http.StatusOK, gin.H{"project_id": projectID, "base": nil, "head": nil, "diff": diff})
			return
		}
		headID = snapshots[0].ID
		if len(snapshots) > 1 {
			baseID = snapshots[1].ID
		}
	} else {
		if baseRaw == "" || headRaw == "" {
			fail(c, http.StatusBadRequest, "invalid_snapshot_pair", "base and head must be supplied together")
			return
		}
		baseID, err = uuid.Parse(baseRaw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_base", "base must be a snapshot uuid")
			return
		}
		headID, err = uuid.Parse(headRaw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_head", "head must be a snapshot uuid")
			return
		}
	}

	var baseSnapshot, headSnapshot *store.RepositorySnapshot
	var baseRows, headRows []store.DependencySnapshotPackage
	if baseID != uuid.Nil {
		snapshot, err := s.Store.RepositorySnapshotByID(c.Request.Context(), user.OrgID, projectID, baseID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "base_not_found", "base snapshot not found")
				return
			}
			s.internalError(c, err)
			return
		}
		baseSnapshot = &snapshot
		baseRows, err = s.Store.DependencySnapshotPackages(c.Request.Context(), user.OrgID, projectID, baseID)
		if err != nil {
			s.dependencyDiffStoreError(c, err)
			return
		}
	}
	if headID == uuid.Nil {
		diff := store.DiffDependencySnapshotPackages(nil, nil, 200)
		c.JSON(http.StatusOK, gin.H{"project_id": projectID, "base": baseSnapshot, "head": nil, "diff": diff})
		return
	}
	snapshot, err := s.Store.RepositorySnapshotByID(c.Request.Context(), user.OrgID, projectID, headID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "head_not_found", "head snapshot not found")
			return
		}
		s.internalError(c, err)
		return
	}
	headSnapshot = &snapshot
	headRows, err = s.Store.DependencySnapshotPackages(c.Request.Context(), user.OrgID, projectID, headID)
	if err != nil {
		s.dependencyDiffStoreError(c, err)
		return
	}
	diff := store.DiffDependencySnapshotPackages(baseRows, headRows, 200)
	c.JSON(http.StatusOK, gin.H{"project_id": projectID, "base": baseSnapshot, "head": headSnapshot, "diff": diff})
}

func (s *Server) dependencyDiffStoreError(c *gin.Context, err error) {
	if strings.Contains(err.Error(), "exceeds comparison limit") {
		fail(c, http.StatusConflict, "dependency_snapshot_too_large", err.Error())
		return
	}
	s.internalError(c, err)
}
