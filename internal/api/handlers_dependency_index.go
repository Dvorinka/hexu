package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) dependencyIndex(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return
	}
	vulnOnly, ok := parseBoolQuery(c, "vulnerable_only")
	if !ok {
		return
	}
	kevOnly, ok := parseBoolQuery(c, "kev_only")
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
	sortBy := strings.ToLower(strings.TrimSpace(c.Query("sort")))
	switch sortBy {
	case "", "projects", "vulns", "occurrences", "name":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be projects, vulns, occurrences, or name")
		return
	}
	entries, summary, total, err := s.Store.DependencyIndexFiltered(c.Request.Context(), user.OrgID, store.DependencyIndexFilter{
		Ecosystem:      c.Query("ecosystem"),
		ProjectID:      projectID,
		Relationship:   relationship,
		Query:          c.Query("q"),
		VulnerableOnly: vulnOnly,
		KEVOnly:        kevOnly,
		Sort:           sortBy,
		Limit:          limit,
		Offset:         offset,
	})
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_dependency_index_query", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"summary": summary,
		"page":    gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
