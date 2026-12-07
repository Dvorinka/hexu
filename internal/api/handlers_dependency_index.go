package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/hexu/internal/store"
)

func (s *Server) dependencyIndex(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := dependencyPageParams(c)
	if !ok || limit > 200 {
		if ok {
			fail(c, http.StatusBadRequest, "invalid_limit", "dependency index limit must be between 1 and 200")
		}
		return
	}
	vulnOnly, ok := parseBoolQuery(c, "vulnerable_only")
	if !ok {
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
		Query:          c.Query("q"),
		VulnerableOnly: vulnOnly,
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
