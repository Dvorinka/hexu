package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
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
	entries, total, err := s.Store.DependencyIndex(c.Request.Context(), user.OrgID, c.Query("ecosystem"), c.Query("q"), limit, offset)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_dependency_index_query", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": entries, "page": gin.H{"limit": limit, "offset": offset, "total": total}})
}
