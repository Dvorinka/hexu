package api

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/torq/internal/scancontract"
	"github.com/dvorinka/torq/internal/store"
)

// evidencePage serves one page of persisted normalized evidence. The evidence
// record states exactly which run produced the rows; nothing is aggregated or
// merged across runs.
func (s *Server) evidencePage(c *gin.Context, evidence store.ScanEvidence, packages bool) {
	user, _ := currentUser(c)
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	body := gin.H{"evidence": evidence}
	var total int
	if packages {
		rows, err := s.Store.ScanPackages(c.Request.Context(), user.OrgID, evidence.ScanRunID, limit, offset)
		if err != nil {
			s.internalError(c, err)
			return
		}
		body["packages"], total = rows, evidence.PackageCount
	} else {
		rows, err := s.Store.ScanFindings(c.Request.Context(), user.OrgID, evidence.ScanRunID, limit, offset)
		if err != nil {
			s.internalError(c, err)
			return
		}
		body["findings"], total = rows, evidence.FindingCount
	}
	body["page"] = gin.H{"limit": limit, "offset": offset, "total": total}
	c.JSON(http.StatusOK, body)
}

func (s *Server) scanRequestEvidence(packages bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, _ := currentUser(c)
		id, err := uuid.Parse(c.Param("id"))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "scan request id must be a uuid")
			return
		}
		evidence, err := s.Store.ScanEvidenceForRequest(c.Request.Context(), user.OrgID, id)
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "evidence_not_found", "no persisted scan evidence exists for this scan request")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
		s.evidencePage(c, evidence, packages)
	}
}

// projectFindings returns the findings of the most recently finished succeeded
// dependency-vulnerability scan of the project. An empty result means no scan
// has succeeded, never "no vulnerabilities".
func (s *Server) projectFindings(c *gin.Context) {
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
	evidence, err := s.Store.LatestScanEvidence(c.Request.Context(), user.OrgID, projectID, string(scancontract.ScanDependencyVulnerabilities))
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"project_id": projectID, "evidence": nil, "findings": []store.ScanFinding{}, "page": gin.H{"limit": 0, "offset": 0, "total": 0}})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.evidencePage(c, evidence, false)
}
